using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The <c>refresh_token</c> grant (RFC 6749 §6; design A7; bam.useraccounts#112).  In order: client
/// authentication, the DPoP proof, taking the token once, then the token's grant: it must be live,
/// the same client's, bound to the same key as the proof (an actor client's still its registered
/// key), and its passkey still held.  Each use rotates the token and moves the grant's expiry on.
/// A token used twice, or presented by another client or with another key, means someone else holds
/// it, so its whole family and its grant are revoked (RFC 9700 §4.14.2).  An optional <c>scope</c> may narrow what the new access token carries.
/// </summary>
public sealed class RefreshExchange
{
    private readonly ClientAuthentication _clients;
    private readonly DpopProofVerifier _dpop;
    private readonly RefreshTokens _refresh;
    private readonly IGrantStore _grants;
    private readonly IPasskeyCredentialRepository _credentials;
    private readonly OidcTokenIssuer _issuer;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the exchange.</summary>
    public RefreshExchange(ClientAuthentication clients, DpopProofVerifier dpop, RefreshTokens refresh, IGrantStore grants,
        IPasskeyCredentialRepository credentials, OidcTokenIssuer issuer, OidcIssuerOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(dpop);
        ArgumentNullException.ThrowIfNull(refresh);
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _clients = clients;
        _dpop = dpop;
        _refresh = refresh;
        _grants = grants;
        _credentials = credentials;
        _issuer = issuer;
        _options = options;
        _clock = clock;
    }

    /// <summary>Exchanges a refresh token for new tokens.</summary>
    /// <param name="request">The form parameters.</param>
    /// <param name="dpopProof">The <c>DPoP</c> header, or null when it's missing.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The tokens, or the error to answer with.</returns>
    public async Task<TokenResult> RefreshAsync(TokenRequest request, string? dpopProof, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.GrantType != TokenRequest.RefreshTokenGrant)
        {
            return TokenResult.Failed(400, TokenErrors.UnsupportedGrantType, "Only refresh_token is handled here.");
        }

        if (string.IsNullOrEmpty(request.RefreshToken) || string.IsNullOrEmpty(request.ClientId))
        {
            return TokenResult.Failed(400, TokenErrors.InvalidRequest, "refresh_token and client_id are required.");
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
        if (TokenExchange.DpopFailure(proof) is TokenResult refused)
        {
            return refused;
        }

        DateTimeOffset now = _clock.GetUtcNow();
        RefreshTake take = await _refresh.Store.TakeAsync(RefreshTokens.Hash(request.RefreshToken), now).ConfigureAwait(false);
        if (take.Outcome == RefreshTakeOutcome.Reused)
        {
            // Two parties hold this token: end the family and the grant (RFC 9700 §4.14.2).
            await RevokeAsync(take.Record!, now).ConfigureAwait(false);
            return Invalid();
        }

        RefreshTokenRecord? record = take.Outcome == RefreshTakeOutcome.Taken ? take.Record : null;
        GrantRecord? grant = record is null ? null : await _grants.FindAsync(record.GrantId).ConfigureAwait(false);
        if (record is null || grant is null || !grant.LiveAt(now))
        {
            return Invalid();
        }

        DpopProof key = proof.Proof!;
        if (grant.ClientId != client.Client!.ClientId || key.Jkt != record.Jkt || key.Jkt != grant.Jkt)
        {
            // Another client, or another key than the token is bound to (RFC 9449 §5): someone else holds the
            // token.  It's spent now either way, so end its family and grant at once rather than at the next use.
            await RevokeAsync(record, now).ConfigureAwait(false);
            return grant.ClientId != client.Client.ClientId
                ? Invalid()
                : TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "The proof's key isn't the one the token is bound to.");
        }

        KeyBinding binding = KeyBinding.Of(key.Jwk);
        if (client.ActorKfp is not null && client.ActorKfp != binding.Kfp)
        {
            return TokenResult.Failed(401, TokenErrors.InvalidClient, "An actor client's DPoP key must be its registered key.");
        }

        if (!_credentials.StillHeld(grant.Handle, grant.CredentialId))
        {
            await _grants.RevokeAsync(grant.GrantId, now).ConfigureAwait(false);
            await _refresh.Store.RevokeGrantAsync(grant.GrantId, now).ConfigureAwait(false);
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "The passkey used to sign in is no longer held.");
        }

        IReadOnlyList<string> scopes = grant.Scopes;
        if (!string.IsNullOrEmpty(request.Scope))
        {
            string[] asked = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (asked.Length == 0 || asked.Any(scope => !grant.Scopes.Contains(scope)))
            {
                return TokenResult.Failed(400, TokenErrors.InvalidScope, "A refresh can only ask for scopes already granted.");
            }

            scopes = grant.Scopes.Where(asked.Contains).ToList();
        }

        GrantRecord? extended = await _grants.ExtendAsync(grant.GrantId, now + RefreshTokens.Lifetime, now).ConfigureAwait(false);
        string? rotated = extended is null ? null : await _refresh.MintAsync(extended, record.FamilyId, now).ConfigureAwait(false);
        if (extended is null || rotated is null)
        {
            // Revoked while this refresh was being checked (a reuse elsewhere, or the owner): no tokens.
            return Invalid();
        }

        TokenSet tokens = _issuer.Issue(extended with { Scopes = scopes }, binding, null, extended.AuthTime);
        return TokenResult.Issued(tokens with { RefreshToken = rotated });
    }

    private async Task RevokeAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        await _refresh.Store.RevokeFamilyAsync(record.FamilyId, now).ConfigureAwait(false);
        await _grants.RevokeAsync(record.GrantId, now).ConfigureAwait(false);
    }

    private static TokenResult Invalid() => TokenResult.Failed(400, TokenErrors.InvalidGrant, "The refresh token isn't valid for this request.");
}
