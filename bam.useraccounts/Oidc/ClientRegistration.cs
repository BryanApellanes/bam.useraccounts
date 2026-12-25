using System.Security.Cryptography;
using Newtonsoft.Json;

namespace Bam.UserAccounts.Oidc;

/// <summary>The RFC 7591 client information response: what was registered.</summary>
public sealed record ClientRegistrationResponse
{
    /// <summary>The client id the provider made.</summary>
    [JsonProperty("client_id")] public required string ClientId { get; init; }

    /// <summary>When it was issued, in seconds since the epoch.</summary>
    [JsonProperty("client_id_issued_at")] public required long ClientIdIssuedAt { get; init; }

    /// <summary>The registered name.</summary>
    [JsonProperty("client_name")] public required string ClientName { get; init; }

    /// <summary>The registered redirect URIs.</summary>
    [JsonProperty("redirect_uris")] public required IReadOnlyList<string> RedirectUris { get; init; }

    /// <summary>The registered grant types.</summary>
    [JsonProperty("grant_types")] public required IReadOnlyList<string> GrantTypes { get; init; }

    /// <summary>Always <c>code</c>.</summary>
    [JsonProperty("response_types")] public IReadOnlyList<string> ResponseTypes { get; init; } = new[] { "code" };

    /// <summary>Always <c>none</c>: a public client.</summary>
    [JsonProperty("token_endpoint_auth_method")] public string TokenEndpointAuthMethod { get; init; } = OidcClientRecord.PublicClient;

    /// <summary>The scopes the client may ask for.</summary>
    [JsonProperty("scope")] public required string Scope { get; init; }

    /// <summary>Always true (RFC 9449 section 5.2).</summary>
    [JsonProperty("dpop_bound_access_tokens")] public bool DpopBoundAccessTokens { get; init; } = true;
}

/// <summary>The outcome of one registration: the response, or the refusal.</summary>
/// <param name="Registered">The client information, when registered.</param>
/// <param name="Refused">Why not, when refused.</param>
public sealed record ClientRegistrationResult(ClientRegistrationResponse? Registered, RegistrationRefusal? Refused, bool Limited = false);

/// <summary>
/// Registers a client after <see cref="ClientRegistrationPolicy"/> accepts it (bam.useraccounts#113, design
/// "Registration").  The provider makes the id: 128 random bits, prefixed <see cref="ClientIdPrefix"/> so a registered
/// client is told apart from a configured one at a glance.  Each registration first deletes the clients that have been
/// unused for <see cref="OidcIssuerOptions.UnusedClientLifetime"/>, so the store can't grow past what the endpoint's
/// daily limit lets in during one lifetime.  It issues no registration access token: RFC 7592 management isn't offered.
/// </summary>
public sealed class ClientRegistration
{
    /// <summary>The prefix on every registered client's id.</summary>
    public const string ClientIdPrefix = "dyn_";

    private readonly ClientRegistrationPolicy _policy;
    private readonly IDynamicClientStore _store;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the registration.</summary>
    /// <param name="policy">The owner's policy.</param>
    /// <param name="store">Where registered clients are kept.</param>
    /// <param name="options">The issuer settings.</param>
    /// <param name="clock">The clock.</param>
    public ClientRegistration(ClientRegistrationPolicy policy, IDynamicClientStore store, OidcIssuerOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _policy = policy;
        _store = store;
        _options = options;
        _clock = clock;
    }

    /// <summary>Checks the metadata and, when the policy accepts it, stores a new client.</summary>
    /// <param name="request">The metadata.</param>
    /// <param name="admit">
    /// Asked only once the policy accepts the metadata, before anything is stored; false answers <c>Limited</c>.  The web
    /// endpoint passes the daily limit for everyone here, so refused or junk requests can't use it up (the #164 reviews).
    /// </param>
    /// <returns>The client information, the refusal, or <c>Limited</c>.</returns>
    public ClientRegistrationResult Register(ClientRegistrationRequest request, Func<bool>? admit = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        RegistrationCheck check = _policy.Check(request);
        if (check.Accepted is not AcceptedRegistration accepted)
        {
            return new ClientRegistrationResult(null, check.Refused);
        }
        if (admit is not null && !admit())
        {
            return new ClientRegistrationResult(null, null, Limited: true);
        }
        DateTimeOffset now = _clock.GetUtcNow();
        _store.DeleteUnused(now.UtcDateTime - _options.UnusedClientLifetime);
        DynamicClientRecord client = new DynamicClientRecord
        {
            ClientId = ClientIdPrefix + Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(16)),
            Name = accepted.Name,
            RedirectUris = DynamicClientRecord.Join(accepted.RedirectUris),
            AllowedScopes = DynamicClientRecord.Join(accepted.Scopes),
            AllowedResources = DynamicClientRecord.Join(accepted.Resources),
            CreatedUtc = now.UtcDateTime
        };
        _store.Add(client);
        return new ClientRegistrationResult(new ClientRegistrationResponse
        {
            ClientId = client.ClientId,
            ClientIdIssuedAt = now.ToUnixTimeSeconds(),
            ClientName = accepted.Name,
            RedirectUris = accepted.RedirectUris,
            GrantTypes = accepted.GrantTypes,
            Scope = string.Join(' ', accepted.Scopes)
        }, null);
    }
}
