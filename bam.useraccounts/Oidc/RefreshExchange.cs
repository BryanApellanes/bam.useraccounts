using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The <c>refresh_token</c> grant (RFC 6749 §6; design A7; bam.useraccounts#112).  In order: client
/// authentication, the DPoP proof, looking the token up without spending it, then the token's grant:
/// it must be live, the same client's, bound to the same key as the proof (an actor client's still its
/// registered key), the client still allowed offline access (bam.useraccounts#160; a refusal ends the grant
/// and its tokens), and its passkey still held.  Then the scope, room in the store and signing; only
/// then is the token taken, which is the commit point (#159 review), the grant's expiry moved on and
/// the rotated token stored.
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

        // Everything that can fail is checked, and the tokens signed, before the refresh token is spent
        // (#159 review): a 503 or a 400 must leave the client a token it can retry with.  Only a token
        // someone else holds (used, another client, another key) is acted on before that.
        DateTimeOffset now = _clock.GetUtcNow();
        RefreshTake found = await _refresh.Store.FindAsync(RefreshTokens.Hash(request.RefreshToken), now).ConfigureAwait(false);
        if (found.Outcome == RefreshTakeOutcome.Reused)
        {
            // Two parties hold this token: end the family and the grant (RFC 9700 §4.14.2).
            await RevokeAsync(found.Record!, now, "a spent refresh token was presented again", client.Client!.ClientId).ConfigureAwait(false);
            return Invalid();
        }

        RefreshTokenRecord? record = found.Outcome == RefreshTakeOutcome.Found ? found.Record : null;
        GrantRecord? grant = record is null ? null : await _grants.FindAsync(record.GrantId).ConfigureAwait(false);
        if (record is null || grant is null || !grant.LiveAt(now))
        {
            return Invalid();
        }

        DpopProof key = proof.Proof!;
        if (grant.ClientId != client.Client!.ClientId || key.Jkt != record.Jkt || key.Jkt != grant.Jkt)
        {
            // Another client, or another key than the token is bound to (RFC 9449 §5): someone else holds the
            // token, so end its family and grant at once rather than at the next use.
            await RevokeAsync(record, now, grant.ClientId != client.Client.ClientId ? "a refresh token was presented by another client" : "a refresh token was presented with another DPoP key", client.Client.ClientId).ConfigureAwait(false);
            return grant.ClientId != client.Client.ClientId
                ? Invalid()
                : TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "The proof's key isn't the one the token is bound to.");
        }

        if (!client.Client.AllowOfflineAccess)
        {
            // The token's own client may no longer hold refresh tokens (bam.useraccounts#160).  That's a policy decision,
            // not a state to retry through, so the grant and its refresh tokens end here, as when the passkey is gone:
            // turning the flag back on revives nothing, the store's space is freed, and Connected apps stops calling it
            // connected (#169 reviews).  Checked after the theft checks above, so another client's presentation still
            // ends the family as theft.
            Bam.Logging.Log.Info("OIDC refresh: client {0} may no longer hold refresh tokens; grant {1} is revoked.", client.Client.ClientId, grant.GrantId);
            await _grants.RevokeAsync(grant.GrantId, now).ConfigureAwait(false);
            await _refresh.Store.RevokeGrantAsync(grant.GrantId, now).ConfigureAwait(false);
            return TokenResult.Failed(400, TokenErrors.InvalidGrant, "This client may not use refresh tokens.");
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

        // Limits land on whoever filled them: this family, this person with this client, or the store's
        // heaviest holder (#159 reviews).  Families shed to make room lose their grants too.
        RefreshRoomResult room = await _refresh.Store.RoomAsync(record, now).ConfigureAwait(false);
        await RefreshTokens.EndShedAsync(_grants, room.Shed, now).ConfigureAwait(false);
        if (room.Room == RefreshRoom.OwnerFull)
        {
            await RevokeAsync(record, now, "this grant's refresh tokens filled a limit of the store", client.Client.ClientId).ConfigureAwait(false);
            return Invalid();
        }

        TokenSet tokens = _issuer.Issue(grant with { Scopes = scopes }, binding, null, grant.AuthTime);
        string next = RefreshTokens.NewToken();

        // The commit point: spend the token, slide the grant and store the rotated token.
        RefreshTake take = await _refresh.Store.TakeAsync(record.TokenHash, now).ConfigureAwait(false);
        if (take.Outcome == RefreshTakeOutcome.Reused)
        {
            // Spent by a concurrent refresh between the lookup and here: two parties used it.
            await RevokeAsync(record, now, "a refresh token was spent twice at once", client.Client.ClientId).ConfigureAwait(false);
            return Invalid();
        }

        GrantRecord? extended = take.Outcome == RefreshTakeOutcome.Taken ? await _grants.ExtendAsync(grant.GrantId, now + RefreshTokens.Lifetime, now).ConfigureAwait(false) : null;
        if (extended is null)
        {
            // Revoked while this refresh was being checked (a reuse elsewhere, or the owner): no tokens.
            return Invalid();
        }

        RefreshMint rotated = await _refresh.StoreAsync(next, extended, record.FamilyId, now).ConfigureAwait(false);
        await RefreshTokens.EndShedAsync(_grants, rotated.Shed, now).ConfigureAwait(false);
        if (rotated.Token is null)
        {
            // The family was revoked meanwhile, or filled a limit since the room check: the grant was just
            // extended, so end it rather than leave it live without a token (#159 review).
            await RevokeAsync(record, now, "the rotated refresh token couldn't be stored", client.Client.ClientId).ConfigureAwait(false);
            return Invalid();
        }

        return TokenResult.Issued(tokens with { RefreshToken = rotated.Token });
    }

    private async Task RevokeAsync(RefreshTokenRecord record, DateTimeOffset now, string why, string clientId)
    {
        // Ids only, never the token: the admin panel's "refresh reused" count reads this (design A7).
        Bam.Logging.Log.Warn("OIDC refresh: {0}; grant {1} (client {2}, family {3}) is revoked.", why, record.GrantId, clientId, record.FamilyId);
        await _refresh.Store.RevokeFamilyAsync(record.FamilyId, now).ConfigureAwait(false);
        await _grants.RevokeAsync(record.GrantId, now).ConfigureAwait(false);
    }

    private static TokenResult Invalid() => TokenResult.Failed(400, TokenErrors.InvalidGrant, "The refresh token isn't valid for this request.");
}
