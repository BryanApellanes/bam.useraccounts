using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>What <see cref="GrantRevocation.DisconnectAsync"/> did.</summary>
public enum DisconnectOutcome
{
    /// <summary>The grant is revoked, its refresh tokens ended and its consent forgotten.</summary>
    Disconnected,

    /// <summary>No live grant with that id belongs to the person.</summary>
    NotFound,
}

/// <summary>
/// Ends grants (design A7, "Refresh, revoke, introspect"; bam.useraccounts#112): by token for
/// <c>/oauth/revoke</c> (RFC 7009), by grant for the person's "Connected apps" and the owner's
/// <c>/admin</c>, and by person or by client for the owner.  Revoking a grant always ends its
/// refresh tokens at once, and userinfo refuses its access tokens from then on because it checks
/// that the grant is live.  Each revocation records who did it (<see cref="GrantRevokers"/>) and is
/// logged with ids only, never a token.
/// </summary>
public sealed class GrantRevocation
{
    private readonly IGrantStore _grants;
    private readonly IRefreshTokenStore _refresh;
    private readonly IConsentStore? _consent;
    private readonly OidcSigningKeys _keys;
    private readonly TimeProvider _clock;

    /// <summary>Creates the revocation.</summary>
    /// <param name="grants">The grant store.</param>
    /// <param name="refresh">The refresh token store.</param>
    /// <param name="consent">The consent store, forgotten on disconnect; null where consent isn't stored.</param>
    /// <param name="keys">The issuer keys, to read an access token's grant.</param>
    /// <param name="clock">The clock.</param>
    public GrantRevocation(IGrantStore grants, IRefreshTokenStore refresh, IConsentStore? consent, OidcSigningKeys keys, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(refresh);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(clock);
        _grants = grants;
        _refresh = refresh;
        _consent = consent;
        _keys = keys;
        _clock = clock;
    }

    /// <summary>
    /// RFC 7009: revokes the grant behind a refresh or access token, when it was issued to
    /// <paramref name="clientId"/>.  An unknown, expired or foreign token changes nothing, and the
    /// caller answers 200 either way, so the endpoint never tells whether a token exists.
    /// </summary>
    /// <param name="token">The token.</param>
    /// <param name="hint">The <c>token_type_hint</c>, which only decides what is tried first.</param>
    /// <param name="clientId">The authenticated client.</param>
    /// <returns>Whether a grant was revoked.</returns>
    public async Task<bool> RevokeTokenAsync(string token, string? hint, string clientId)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(clientId);
        string? grantId = hint == "access_token"
            ? AccessTokenGrant(token, clientId) ?? await RefreshTokenGrantAsync(token, clientId).ConfigureAwait(false)
            : await RefreshTokenGrantAsync(token, clientId).ConfigureAwait(false) ?? AccessTokenGrant(token, clientId);
        return grantId is not null && await RevokeGrantAsync(grantId, GrantRevokers.Client).ConfigureAwait(false);
    }

    /// <summary>Revokes one grant and ends its refresh tokens.</summary>
    /// <param name="grantId">The grant.</param>
    /// <param name="by">Who revoked it (<see cref="GrantRevokers"/>).</param>
    /// <returns>Whether a live grant was revoked.</returns>
    public async Task<bool> RevokeGrantAsync(string grantId, string by)
    {
        ArgumentNullException.ThrowIfNull(grantId);
        ArgumentNullException.ThrowIfNull(by);
        DateTimeOffset now = _clock.GetUtcNow();
        GrantRecord? grant = await _grants.FindAsync(grantId).ConfigureAwait(false);
        if (grant is null || !grant.LiveAt(now))
        {
            return false;
        }

        await _grants.RevokeAsync(grantId, now, by).ConfigureAwait(false);
        await _refresh.RevokeGrantAsync(grantId, now).ConfigureAwait(false);
        Bam.Logging.Log.Info("OIDC revocation: grant {0} (client {1}) revoked by {2}.", grantId, grant.ClientId, by);
        return true;
    }

    /// <summary>
    /// The person disconnects an app: their grant is revoked, its refresh tokens end, and their consent
    /// for that app and resource is forgotten, so connecting again asks them again.
    /// </summary>
    /// <param name="handle">The signed-in person.</param>
    /// <param name="grantId">One of their grants.</param>
    /// <returns>What happened.</returns>
    public async Task<DisconnectOutcome> DisconnectAsync(string handle, string grantId)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(grantId);
        GrantRecord? grant = await _grants.FindAsync(grantId).ConfigureAwait(false);
        // Another person's grant reads as not found, so ids can't be probed.
        if (grant is null || grant.Handle != handle || !await RevokeGrantAsync(grantId, GrantRevokers.Person).ConfigureAwait(false))
        {
            return DisconnectOutcome.NotFound;
        }

        _consent?.Remove(handle, grant.ClientId, grant.Resource);
        return DisconnectOutcome.Disconnected;
    }

    /// <summary>The person's live grants, oldest first.</summary>
    /// <param name="handle">The person.</param>
    /// <returns>The grants.</returns>
    public Task<IReadOnlyList<GrantRecord>> ConnectedAsync(string handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return _grants.ForPersonAsync(handle, _clock.GetUtcNow());
    }

    /// <summary>Revokes every live grant the person holds (the owner's action).</summary>
    /// <param name="handle">The person.</param>
    /// <param name="by">Who revoked them.</param>
    /// <returns>How many were revoked.</returns>
    public async Task<int> RevokePersonAsync(string handle, string by)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return await RevokeAllAsync(await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false), by).ConfigureAwait(false);
    }

    /// <summary>Revokes every live grant made to the client (the owner's action, as when blocking it).</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="by">Who revoked them.</param>
    /// <returns>How many were revoked.</returns>
    public async Task<int> RevokeClientAsync(string clientId, string by)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        return await RevokeAllAsync(await _grants.ForClientAsync(clientId, _clock.GetUtcNow()).ConfigureAwait(false), by).ConfigureAwait(false);
    }

    private async Task<int> RevokeAllAsync(IReadOnlyList<GrantRecord> grants, string by)
    {
        int revoked = 0;
        foreach (GrantRecord grant in grants)
        {
            if (await RevokeGrantAsync(grant.GrantId, by).ConfigureAwait(false))
            {
                revoked++;
            }
        }

        return revoked;
    }

    private async Task<string?> RefreshTokenGrantAsync(string token, string clientId)
    {
        RefreshTake found = await _refresh.FindAsync(RefreshTokens.Hash(token), _clock.GetUtcNow()).ConfigureAwait(false);
        return found.Record is not null && found.Record.ClientId == clientId ? found.Record.GrantId : null;
    }

    private string? AccessTokenGrant(string token, string clientId)
    {
        CompactJws? access = _keys.Verify(token, OidcTokenIssuer.AccessTokenType);
        return access is not null && access.PayloadString("client_id") == clientId ? access.PayloadString("sid") : null;
    }
}
