using System.Text;
using System.Text.Json;
using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>What <see cref="GrantRevocation.DisconnectAsync"/> did.</summary>
public enum DisconnectOutcome
{
    /// <summary>The person's consent for the app is forgotten and every live grant they held for it revoked.</summary>
    Disconnected,

    /// <summary>The id names no app, or the person neither approved it nor holds a live grant for it.</summary>
    NotFound,
}

/// <summary>
/// One app as the person sees it under "Connected apps": a client and resource the person approved or
/// holds live grants for, taken together, since signing in on two devices makes two grants, and an
/// approval outlives a short grant (bam.useraccounts#112 review, #132).  The app is named by its client
/// and resource (<see cref="Id"/>), never by one of its grants, which may end first.
/// </summary>
/// <param name="Id">The app's id: its client and resource, base64url.  <see cref="GrantRevocation.DisconnectAsync"/> takes it.</param>
/// <param name="ClientId">The app's client id.</param>
/// <param name="Name">The app's name, or its client id when it's no longer configured.</param>
/// <param name="Verified">Whether the app is a verified one.</param>
/// <param name="Resource">The resource the app's tokens are for.</param>
/// <param name="Scopes">Everything the person approved, across the consent and the live grants.</param>
/// <param name="Approved">Whether the person's consent is stored, so the app is let in again without asking.</param>
/// <param name="StaysConnected">Whether a live grant holds <c>offline_access</c>, so the app stays connected when not in use.</param>
/// <param name="Connected">When the person first approved or connected it.</param>
/// <param name="Expires">When the last live grant ends unless the app refreshes it, or null when none is live.</param>
/// <param name="Grants">How many live grants (sign-ins) the app holds.</param>
public sealed record ConnectedApp(string Id, string ClientId, string Name, bool Verified, string Resource, IReadOnlyList<string> Scopes, bool Approved, bool StaysConnected, DateTimeOffset Connected, DateTimeOffset? Expires, int Grants)
{
    // A unit separator can't appear in a client id or a resource URL.
    private const char Separator = '\u001f';

    /// <summary>The id for a client and resource.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="resource">The resource.</param>
    /// <returns>The id.</returns>
    public static string IdOf(string clientId, string resource) => Base64UrlEncoder.Default.Encode(Encoding.UTF8.GetBytes(clientId + Separator + resource));

    /// <summary>Reads an id back into its client and resource.</summary>
    /// <param name="id">The id.</param>
    /// <param name="clientId">The client.</param>
    /// <param name="resource">The resource.</param>
    /// <returns>Whether the id was well formed.</returns>
    public static bool TryRead(string id, out string clientId, out string resource)
    {
        clientId = string.Empty;
        resource = string.Empty;
        string text;
        try
        {
            text = Encoding.UTF8.GetString(Base64UrlEncoder.Default.Decode(id));
        }
        catch (FormatException)
        {
            return false;
        }

        string[] parts = text.Split(Separator);
        if (parts.Length != 2 || parts[0].Length == 0 || parts[1].Length == 0)
        {
            return false;
        }

        clientId = parts[0];
        resource = parts[1];
        return true;
    }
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
    private readonly IConsentStore _consent;
    private readonly OidcSigningKeys _keys;
    private readonly TimeProvider _clock;

    /// <summary>Creates the revocation.</summary>
    /// <param name="grants">The grant store.</param>
    /// <param name="refresh">The refresh token store.</param>
    /// <param name="consent">The consent store: listed under connected apps and forgotten on disconnect.</param>
    /// <param name="keys">The issuer keys, to read an access token's grant.</param>
    /// <param name="clock">The clock.</param>
    public GrantRevocation(IGrantStore grants, IRefreshTokenStore refresh, IConsentStore consent, OidcSigningKeys keys, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(consent);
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

    /// <summary>
    /// Revokes one grant and ends its refresh tokens.  It also refuses the person's codes for the same
    /// client and resource issued before now, on purpose: a code in flight must not reopen what was just
    /// closed.  So an app that revokes on sign-out from one device fails a sign-in in flight on another
    /// for up to a code's 60 seconds, and that sign-in simply starts again.
    /// </summary>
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

        // Codes the person was issued for this app before now can't become grants after it (#112 review).
        await _grants.CutOffAsync(grant.Handle, grant.ClientId, grant.Resource, now).ConfigureAwait(false);
        await _grants.RevokeAsync(grantId, now, by).ConfigureAwait(false);
        await _refresh.RevokeGrantAsync(grantId, now).ConfigureAwait(false);
        Bam.Logging.Log.Info("OIDC revocation: grant {0} (client {1}) revoked by {2}.", grantId, grant.ClientId, by);
        return true;
    }

    /// <summary>
    /// The person disconnects an app: their consent for its client and resource is forgotten, codes
    /// issued to it before now are refused, and every live grant they hold for it is revoked with its
    /// refresh tokens, so connecting again asks them again.  The consent goes first, so a failure
    /// while revoking grants leaves the app listed by them and the person can try again (#112 review).
    /// The in-memory cutoff can't fail; a persistent grant store must keep a failed cutoff retryable (#153).  The person comes from
    /// the session, so the id can only ever name their own app.
    /// </summary>
    /// <param name="handle">The signed-in person.</param>
    /// <param name="appId">The app (<see cref="ConnectedApp.Id"/>).</param>
    /// <returns>What happened.</returns>
    public async Task<DisconnectOutcome> DisconnectAsync(string handle, string appId)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(appId);
        if (!ConnectedApp.TryRead(appId, out string clientId, out string resource))
        {
            return DisconnectOutcome.NotFound;
        }

        // An app the person neither approved nor holds a grant for isn't theirs to disconnect: answer NotFound and
        // record nothing, so made-up ids can't grow the grant store's cutoffs (#112 review).
        if (_consent.Find(handle, clientId, resource) is null && (await LiveForAsync(handle, clientId, resource).ConfigureAwait(false)).Count == 0)
        {
            return DisconnectOutcome.NotFound;
        }

        bool forgot = _consent.Remove(handle, clientId, resource);
        await _grants.CutOffAsync(handle, clientId, resource, _clock.GetUtcNow()).ConfigureAwait(false);
        // Listed after the cutoff: a grant added before it is revoked here, and one whose code came earlier is refused.
        int revoked = await RevokeAllAsync(await LiveForAsync(handle, clientId, resource).ConfigureAwait(false), GrantRevokers.Person).ConfigureAwait(false);
        return forgot || revoked > 0 ? DisconnectOutcome.Disconnected : DisconnectOutcome.NotFound;
    }

    /// <summary>
    /// The person's connected apps, earliest first: every client and resource they approved or hold
    /// live grants for, named from the client store.  The account page and
    /// <c>GET /account/connected-apps</c> both show this.
    /// </summary>
    /// <param name="handle">The person.</param>
    /// <param name="clients">The client store, for names.</param>
    /// <returns>The apps.</returns>
    public async Task<IReadOnlyList<ConnectedApp>> AppsAsync(string handle, IOidcClientStore clients)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(clients);
        IReadOnlyList<GrantRecord> live = await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false);
        // A store may hold more than one row for an app (a persisted store has no unique key): take them together,
        // newest first, so one stray row can't fail the page (#112 review).
        Dictionary<(string ClientId, string Resource), List<ConsentRecord>> approved = _consent.ListFor(handle)
            .GroupBy(record => (record.ClientId, record.Resource))
            .ToDictionary(rows => rows.Key, rows => rows.OrderByDescending(record => record.GrantedUtc).ToList());
        List<(string ClientId, string Resource)> keys = live.Select(grant => (grant.ClientId, grant.Resource)).Concat(approved.Keys).Distinct().ToList();
        List<ConnectedApp> apps = new List<ConnectedApp>();
        foreach ((string ClientId, string Resource) key in keys)
        {
            List<GrantRecord> grants = live.Where(grant => grant.ClientId == key.ClientId && grant.Resource == key.Resource).ToList();
            approved.TryGetValue(key, out List<ConsentRecord>? consents);
            OidcClientRecord? client = await clients.FindAsync(key.ClientId).ConfigureAwait(false);
            List<ConsentRecord> rows = consents ?? new List<ConsentRecord>();
            List<string> scopes = grants.SelectMany(grant => grant.Scopes).Concat(rows.SelectMany(record => record.ScopeSet())).Distinct(StringComparer.Ordinal).ToList();
            List<DateTimeOffset> since = grants.Select(grant => grant.Created).Concat(rows.Select(record => new DateTimeOffset(DateTime.SpecifyKind(record.GrantedUtc, DateTimeKind.Utc)))).ToList();

            apps.Add(new ConnectedApp(ConnectedApp.IdOf(key.ClientId, key.Resource), key.ClientId, client?.Name ?? key.ClientId, client?.Verified ?? false, key.Resource, scopes,
                rows.Count > 0, grants.Any(grant => grant.Scopes.Contains(OidcScopes.OfflineAccess)), since.Min(),
                grants.Count == 0 ? null : grants.Max(grant => grant.ExpiresAt), grants.Count));
        }

        return apps.OrderBy(app => app.Connected).ToList();
    }

    /// <summary>The person's live grants, oldest first.</summary>
    /// <param name="handle">The person.</param>
    /// <returns>The grants.</returns>
    public Task<IReadOnlyList<GrantRecord>> ConnectedAsync(string handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return _grants.ForPersonAsync(handle, _clock.GetUtcNow());
    }

    /// <summary>
    /// Revokes every live grant the person holds (the owner's action).  It refuses earlier codes only for
    /// apps with a live grant, and leaves consent stored, so an app the person approved is let in again
    /// without asking; bam.sites#250 decides both before the owner's button calls this.
    /// </summary>
    /// <param name="handle">The person.</param>
    /// <param name="by">Who revoked them.</param>
    /// <returns>How many were revoked.</returns>
    public async Task<int> RevokePersonAsync(string handle, string by)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return await RevokeAllAsync(await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false), by).ConfigureAwait(false);
    }

    /// <summary>
    /// Revokes every live grant made to the client (the owner's action, as when blocking it).  Like
    /// <see cref="RevokePersonAsync"/> it refuses earlier codes only where a grant was live and leaves
    /// consent stored; blocking the client itself (bam.sites#250) is what stops new sign-ins.
    /// </summary>
    /// <param name="clientId">The client.</param>
    /// <param name="by">Who revoked them.</param>
    /// <returns>How many were revoked.</returns>
    public async Task<int> RevokeClientAsync(string clientId, string by)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        return await RevokeAllAsync(await _grants.ForClientAsync(clientId, _clock.GetUtcNow()).ConfigureAwait(false), by).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<GrantRecord>> LiveForAsync(string handle, string clientId, string resource)
    {
        IReadOnlyList<GrantRecord> live = await _grants.ForPersonAsync(handle, _clock.GetUtcNow()).ConfigureAwait(false);
        return live.Where(held => held.ClientId == clientId && held.Resource == resource).ToList();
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
        // An expired access token is no use to anyone and must not end a grant that outlives it, as an
        // offline_access grant does by weeks (#112 review).  Verify checks the signature only, so exp is checked here, as userinfo does.
        if (access is null
            || !access.Payload.TryGetProperty("exp", out JsonElement exp) || !exp.TryGetInt64(out long expires)
            || _clock.GetUtcNow().ToUnixTimeSeconds() >= expires)
        {
            return null;
        }

        return access.PayloadString("client_id") == clientId ? access.PayloadString("sid") : null;
    }
}
