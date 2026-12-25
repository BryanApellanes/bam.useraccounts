using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The <c>authorization_code</c> grant (threeheadz-tracker#84; bam.useraccounts#111).  In order:
/// client authentication, the DPoP proof, taking the code once (a reused code revokes the grant made
/// from it), the code's client and redirect URI, PKCE, <c>dpop_jkt</c>, an actor client's key, and
/// that the code's passkey is still held.  Then it makes the grant and mints the tokens.  The host
/// rate-limits before calling it and parses the form, refusing repeated parameters.
/// </summary>
public sealed class TokenExchange
{
    private readonly ClientAuthentication _clients;
    private readonly DpopProofVerifier _dpop;
    private readonly AuthorizationCodes _codes;
    private readonly IGrantStore _grants;
    private readonly IPasskeyCredentialRepository _credentials;
    private readonly OidcTokenIssuer _issuer;
    private readonly RefreshTokens _refresh;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the exchange.</summary>
    public TokenExchange(ClientAuthentication clients, DpopProofVerifier dpop, AuthorizationCodes codes, IGrantStore grants,
        IPasskeyCredentialRepository credentials, OidcTokenIssuer issuer, RefreshTokens refresh, OidcIssuerOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(refresh);
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(dpop);
        ArgumentNullException.ThrowIfNull(codes);
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _clients = clients;
        _dpop = dpop;
        _codes = codes;
        _grants = grants;
        _credentials = credentials;
        _issuer = issuer;
        _refresh = refresh;
        _options = options;
        _clock = clock;
    }

    /// <summary>Exchanges a code for tokens.</summary>
    /// <param name="request">The form parameters.</param>
    /// <param name="dpopProof">The <c>DPoP</c> header, or null when it's missing.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The tokens, or the error to answer with.</returns>
    public async Task<TokenResult> ExchangeAsync(TokenRequest request, string? dpopProof, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrEmpty(request.GrantType))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidRequest, "grant_type is required.");
        }

        if (request.GrantType != TokenRequest.AuthorizationCodeGrant)
        {
            // The host sends refresh_token to RefreshExchange; anything else is unsupported.
            return TokenResult.Failed(400, TokenErrors.UnsupportedGrantType, "Only authorization_code and refresh_token are supported.");
        }

        if (string.IsNullOrEmpty(request.Code) || string.IsNullOrEmpty(request.RedirectUri) || string.IsNullOrEmpty(request.CodeVerifier) || string.IsNullOrEmpty(request.ClientId))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidRequest, "code, redirect_uri, code_verifier and client_id are required.");
        }

        ClientCheck client = await _clients.AuthenticateAsync(request, cancellationToken).ConfigureAwait(false);
        if (client.Failure is not null)
        {
            return client.Failure;
        }

        if (string.IsNullOrEmpty(dpopProof))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "A DPoP proof is required.");
        }

        DpopProofResult proof = await _dpop.VerifyAsync(dpopProof, "POST", new Uri(_options.Url(OidcRoutes.Token)), null, cancellationToken).ConfigureAwait(false);
        if (DpopFailure(proof) is TokenResult refused)
        {
            return refused;
        }

        CodeTake take = await _codes.TakeAsync(request.Code).ConfigureAwait(false);
        DateTimeOffset now = _clock.GetUtcNow();
        if (take.Outcome == CodeTakeOutcome.Reused)
        {
            await _grants.RevokeByCodeAsync(AuthorizationCodes.Hash(request.Code), now).ConfigureAwait(false);
        }

        AuthorizationCodeContext? context = take.Outcome == CodeTakeOutcome.Taken ? take.Context : null;
        if (context is null
            || context.ClientId != client.Client!.ClientId
            || context.RedirectUri != request.RedirectUri
            || !PkceVerifier.Matches(request.CodeVerifier, context.CodeChallenge))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "The code isn't valid for this request.");
        }

        DpopProof key = proof.Proof!;
        if (context.DpopJkt is not null && context.DpopJkt != key.Jkt)
        {
            return TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "The proof's key isn't the one named at authorize.");
        }

        KeyBinding binding = KeyBinding.Of(key.Jwk);
        if (client.ActorKfp is not null && client.ActorKfp != binding.Kfp)
        {
            return TokenResult.Failed(401, TokenErrors.InvalidClient, "An actor client's DPoP key must be its registered key.");
        }

        if (!_credentials.StillHeld(context.Handle, context.CredentialId))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "The passkey used to sign in is no longer held.");
        }

        // A code issued while the client could hold refresh tokens doesn't give it one after that's turned off (#160).
        IReadOnlyList<string> scopes = client.Client!.AllowOfflineAccess ? context.Scopes : context.Scopes.Where(scope => scope != OidcScopes.OfflineAccess).ToList();
        GrantRecord grant = new GrantRecord
        {
            GrantId = Guid.NewGuid().ToString("N"),
            Handle = context.Handle,
            ClientId = context.ClientId,
            Resource = context.Resource,
            Scopes = scopes,
            Jkt = binding.Jkt,
            CredentialId = context.CredentialId,
            Tenant = context.Tenant,
            CodeHash = AuthorizationCodes.Hash(request.Code),
            Created = now,
            CodeIssued = context.IssuedAt,
            AuthTime = context.AuthTime,
            // With offline_access the grant lives as long as its refresh token, and each refresh moves both on (#112).
            ExpiresAt = now + (scopes.Contains(OidcScopes.OfflineAccess) ? RefreshTokens.Lifetime : OidcTokenIssuer.AccessTokenLifetime),
        };
        GrantAddResult added = await _grants.AddAsync(grant, now).ConfigureAwait(false);
        if (added.Outcome == GrantAddOutcome.CodeRevoked || added.Outcome == GrantAddOutcome.CutOff)
        {
            // CutOff: the person disconnected the app (or a grant was revoked) after this code was issued (#112 review).
            // CodeRevoked: the code was reported reused while this redemption was being checked: no tokens (RFC 6749 §4.1.2).
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "The code isn't valid for this request.");
        }

        if (added.Outcome == GrantAddOutcome.PersonFull)
        {
            // No client holds more than its share, so none gives way (#159 reviews).  The code is spent, so
            // a retry can't succeed: the client must start sign-in again.
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "This account is connected to as many apps as it may be; disconnect one, then sign in again.");
        }

        if (added.Replaced is not null)
        {
            await _refresh.Store.RevokeGrantAsync(added.Replaced, now).ConfigureAwait(false);
        }

        TokenSet tokens = _issuer.Issue(grant, binding, context.Nonce, context.AuthTime);
        if (!grant.Scopes.Contains(OidcScopes.OfflineAccess))
        {
            return TokenResult.Issued(tokens);
        }

        RefreshMint refresh = await _refresh.MintAsync(grant, Guid.NewGuid().ToString("N"), now).ConfigureAwait(false);
        await RefreshTokens.EndShedAsync(_grants, refresh.Shed, now).ConfigureAwait(false);
        if (refresh.Token is null)
        {
            // The new family couldn't be stored: end the grant just added rather than leave it live without
            // a token, counting against the person's grants (#159 review).
            Bam.Logging.Log.Warn("OIDC token: a refresh token couldn't be stored for new grant {0} (client {1}); the grant is revoked.", grant.GrantId, grant.ClientId);
            await _grants.RevokeAsync(grant.GrantId, now).ConfigureAwait(false);
            // The code is spent, so a retry can't succeed: the client must start sign-in again (#159 review).
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "The sign-in couldn't be completed; sign in again.");
        }

        return TokenResult.Issued(tokens with { RefreshToken = refresh.Token });
    }

    /// <summary>Maps a refused proof to the answer RFC 9449 and the #318 statuses call for; null when the proof is valid.</summary>
    /// <param name="proof">The verifier's result.</param>
    /// <returns>The failure, or null.</returns>
    public static TokenResult? DpopFailure(DpopProofResult proof)
    {
        ArgumentNullException.ThrowIfNull(proof);
        return proof.Status switch
        {
            DpopProofStatus.Valid => null,
            DpopProofStatus.KeyQuotaExceeded => TokenResult.Failed(429, TokenErrors.InvalidRequest, "Too many requests.", TimeSpan.FromSeconds(10)),
            DpopProofStatus.NonceStoreFull or DpopProofStatus.NonceStoreUnavailable =>
                TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5), proof.StoreError),
            _ => TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "The DPoP proof isn't valid."),
        };
    }
}
