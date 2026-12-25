namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Finds a client among the level's configured clients first, then among the clients that registered themselves
/// (bam.useraccounts#113).  A configured id always wins, so a registration can never take over a configured client.
/// A registered client neither created nor used within <see cref="OidcIssuerOptions.UnusedClientLifetime"/> is
/// treated as gone, even before <see cref="ClientRegistration"/> sweeps it out of the store.
/// </summary>
public sealed class RegisteredOidcClients : IOidcClientStore
{
    /// <summary>How often a client's use is written: at most once an hour, so a busy client isn't a write per request.</summary>
    public static readonly TimeSpan TouchInterval = TimeSpan.FromHours(1);

    private readonly ConfiguredOidcClients _configured;
    private readonly IDynamicClientStore _dynamic;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the lookup.</summary>
    /// <param name="options">The issuer settings: the configured clients and the unused-client lifetime.</param>
    /// <param name="dynamic">The registered clients.</param>
    /// <param name="clock">The clock.</param>
    public RegisteredOidcClients(OidcIssuerOptions options, IDynamicClientStore dynamic, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(dynamic);
        ArgumentNullException.ThrowIfNull(clock);
        _configured = new ConfiguredOidcClients(options.Clients);
        _dynamic = dynamic;
        _options = options;
        _clock = clock;
    }

    /// <inheritdoc />
    public async Task<OidcClientRecord?> FindAsync(string clientId)
    {
        OidcClientRecord? configured = await _configured.FindAsync(clientId);
        if (configured is not null || string.IsNullOrEmpty(clientId))
        {
            return configured;
        }
        DynamicClientRecord? registered = _dynamic.Find(clientId);
        return registered is null || Expired(registered) ? null : registered.ToClient(_options.RegistrationOfflineAccess);
    }

    /// <summary>
    /// Records that a client got a code or a token, which keeps a registered client from expiring.  It writes at most
    /// once per <see cref="TouchInterval"/> and does nothing for a configured client.
    /// </summary>
    /// <param name="clientId">The client's id.</param>
    public void MarkUsed(string clientId)
    {
        if (string.IsNullOrEmpty(clientId) || _options.Clients.Any(client => string.Equals(client.ClientId, clientId, StringComparison.Ordinal)))
        {
            return;
        }
        DynamicClientRecord? registered = _dynamic.Find(clientId);
        DateTime now = _clock.GetUtcNow().UtcDateTime;
        if (registered is not null && !Expired(registered) && (registered.LastUsedUtc is null || now - registered.LastUsedUtc.Value >= TouchInterval))
        {
            _dynamic.Touch(clientId, now);
        }
    }

    private bool Expired(DynamicClientRecord client)
    {
        return client.LastActiveUtc < _clock.GetUtcNow().UtcDateTime - _options.UnusedClientLifetime;
    }
}
