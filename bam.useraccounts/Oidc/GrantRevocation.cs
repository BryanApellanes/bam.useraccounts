using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>What <see cref="GrantRevocation.DisconnectAsync"/> did.</summary>
public enum DisconnectOutcome
{
    /// <summary>Every live grant the person held for the app is revoked, their refresh tokens ended and the consent forgotten.</summary>
    Disconnected,

    /// <summary>The grant isn't the person's, or they hold no live grant for its app.</summary>
    NotFound,
}

/// <summary>
/// One app as the person sees it under "Connected apps": every live grant they hold for one client
/// and resource, taken together, since signing in on two devices makes two grants for the same app
/// (bam.useraccounts#112 review).
/// </summary>
/// <param name="GrantId">The app's earliest live grant, which names it to <see cref="GrantRevocation.DisconnectAsync"/>.</param>
/// <param name="ClientId">The app's client id.</param>
/// <param name="Name">The app's name, or its client id when it's no longer configured.</param>
/// <param name="Verified">Whether the app is a verified one.</param>
/// <param name="Resource">The resource the app's tokens are for.</param>
/// <param name="Scopes">Everything the person approved across the app's grants.</param>
/// <param name="StaysConnected">Whether any of the grants holds <c>offline_access</c>, so the app stays connected when not in use.</param>
/// <param name="Connected">When the earliest grant was made.</param>
/// <param name="Expires">When the last grant ends unless the app refreshes it.</param>
/// <param name="Grants">How many live grants the app holds.</param>
public sealed record ConnectedApp(string GrantId, string ClientId, string Name, bool Verified, string Resource, IReadOnlyList<string> Scopes, bool StaysConnected, DateTimeOffset Connected, DateTimeOffset Expires, int Grants);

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
    /// The person disconnects an app: every live grant they hold for the grant's client and resource is
    /// revoked, the refresh tokens end, and their consent for that app and resource is forgotten, so
    /// connecting again asks them again.  The app is the unit, not the grant: a second sign-in's grant
    /// would otherwise keep the app connected after the person was told it was disconnected.
    /// </summary>
    /// <param name="handle">The signed-in person.</param>
    /// <param name="grantId">One of their grants for the app (<see cref="ConnectedApp.GrantId"/>).</param>
    /// <returns>What happened.</returns>
    public async Task<DisconnectOutcome> DisconnectAsync(string handle, string grantId)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(grantId);
        GrantRecord? grant = await _grants.FindAsync(grantId).ConfigureAwait(false);
        // Another person's grant reads as not found, so ids can't be probed.
        if (grant is null || grant.Handle != handle)
        {
            return DisconnectOutcome.NotFound;
        }

        IReadOnlyList<GrantRecord> live = await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false);
        List<GrantRecord> app = live.Where(held => held.ClientId == grant.ClientId && held.Resource == grant.Resource).ToList();
        if (await RevokeAllAsync(app, GrantRevokers.Person).ConfigureAwait(false) == 0)
        {
            return DisconnectOutcome.NotFound;
        }

        _consent?.Remove(handle, grant.ClientId, grant.Resource);
        return DisconnectOutcome.Disconnected;
    }

    /// <summary>
    /// The person's connected apps, earliest connected first: their live grants taken together by
    /// client and resource, named from the client store.  The account page and
    /// <c>GET /account/connected-apps</c> both show this.
    /// </summary>
    /// <param name="handle">The person.</param>
    /// <param name="clients">The client store, for names.</param>
    /// <returns>The apps.</returns>
    public async Task<IReadOnlyList<ConnectedApp>> AppsAsync(string handle, IOidcClientStore clients)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(clients);
        List<ConnectedApp> apps = new List<ConnectedApp>();
        IReadOnlyList<GrantRecord> live = await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false);
        foreach (IGrouping<(string ClientId, string Resource), GrantRecord> app in live.OrderBy(grant => grant.Created).GroupBy(grant => (grant.ClientId, grant.Resource)))
        {
            GrantRecord first = app.First();
            OidcClientRecord? client = await clients.FindAsync(first.ClientId).ConfigureAwait(false);
            List<string> scopes = app.SelectMany(grant => grant.Scopes).Distinct(StringComparer.Ordinal).ToList();
            apps.Add(new ConnectedApp(first.GrantId, first.ClientId, client?.Name ?? first.ClientId, client?.Verified ?? false, first.Resource, scopes,
                scopes.Contains(OidcScopes.OfflineAccess), first.Created, app.Max(grant => grant.ExpiresAt), app.Count()));
        }

        return apps;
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
