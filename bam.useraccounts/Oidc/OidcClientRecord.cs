namespace Bam.UserAccounts.Oidc;

/// <summary>Where a client came from: the level's configuration, or dynamic registration (bam.useraccounts#113).</summary>
public enum OidcClientOrigin
{
    /// <summary>Configured per level, such as the bamapps.net sample.</summary>
    Static,

    /// <summary>Registered itself through RFC 7591.</summary>
    Dynamic,
}

/// <summary>
/// A client of the OpenID provider (threeheadz-tracker#84, design A6).  Clients never hold a
/// secret: a public client authenticates with nothing but PKCE and DPoP, and a bam actor client
/// with an assertion signed by its registered key.
/// </summary>
public sealed record OidcClientRecord
{
    /// <summary>The public client auth method.</summary>
    public const string PublicClient = "none";

    /// <summary>The bam actor client auth method: <c>client_id</c> is the actor handle.</summary>
    public const string ActorClient = "private_key_jwt";

    /// <summary>The client id.</summary>
    public required string ClientId { get; init; }

    /// <summary>The name shown on the consent screen.</summary>
    public required string Name { get; init; }

    /// <summary>The redirect URIs, each matched exactly (no wildcards, no prefix matching).</summary>
    public required IReadOnlyList<string> RedirectUris { get; init; }

    /// <summary><see cref="PublicClient"/> or <see cref="ActorClient"/>.</summary>
    public string TokenEndpointAuthMethod { get; init; } = PublicClient;

    /// <summary>Where the client came from.</summary>
    public OidcClientOrigin Origin { get; init; } = OidcClientOrigin.Static;

    /// <summary>Whether Three Headz vouches for the client; unverified clients are labelled on consent.</summary>
    public bool Verified { get; init; }

    /// <summary>Whether the owner has blocked the client; a blocked client cannot start an authorization.</summary>
    public bool Blocked { get; init; }

    /// <summary>
    /// Whether the consent page may show this client without the "not verified" label: only a verified client configured
    /// for the level (design A11).  A self-registered client always carries the label, whatever its <see cref="Verified"/>
    /// flag says, so a registrar or admin action that sets the flag can't take the label away (bam.useraccounts#133 review).
    /// </summary>
    public bool ShownAsVerified => Verified && Origin == OidcClientOrigin.Static;

    /// <summary>Whether <paramref name="redirectUri"/> is one of <see cref="RedirectUris"/>, compared ordinally.</summary>
    /// <param name="redirectUri">The redirect URI from the request.</param>
    /// <returns>True for an exact match.</returns>
    public bool Allows(string redirectUri)
    {
        return RedirectUris.Any(registered => string.Equals(registered, redirectUri, StringComparison.Ordinal));
    }

    /// <summary>
    /// Why <paramref name="redirectUri"/> cannot be registered, or null when it can: https, or
    /// http on a loopback IP literal with a port (RFC 8252), absolute, with no fragment, user
    /// info or wildcard.
    /// </summary>
    /// <param name="redirectUri">The candidate.</param>
    /// <returns>The problem, or null.</returns>
    public static string? RedirectUriProblem(string? redirectUri)
    {
        if (string.IsNullOrWhiteSpace(redirectUri) || redirectUri.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) || redirectUri.Contains('*'))
        {
            return $"'{redirectUri}' is empty or has whitespace, control characters or a wildcard.";
        }
        if (redirectUri.Any(c => c > '\u007e'))
        {
            // A Location header is ASCII: register an internationalized host or path in its punycode or percent-encoded form.
            return $"'{redirectUri}' has characters outside printable ASCII; use the punycode host and percent-encoded path.";
        }
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out Uri? uri) || uri.Host.Length == 0)
        {
            return $"'{redirectUri}' is not an absolute URL with a host.";
        }
        if (redirectUri.Contains('#') || uri.UserInfo.Length > 0)
        {
            return $"'{redirectUri}' has a fragment or user info.";
        }
        bool loopback = uri.Scheme == Uri.UriSchemeHttp && (uri.Host == "127.0.0.1" || uri.Host == "[::1]") && !uri.IsDefaultPort;
        if (uri.Scheme != Uri.UriSchemeHttps && !loopback)
        {
            return $"'{redirectUri}' must be https, or http on 127.0.0.1 or [::1] with a port.";
        }
        return null;
    }
}

/// <summary>Finds the provider's clients.  bam.useraccounts#113 adds the dynamic-registration operations.</summary>
public interface IOidcClientStore
{
    /// <summary>The client with this id, or null.</summary>
    /// <param name="clientId">The id from the request.</param>
    /// <returns>The client, or null.</returns>
    Task<OidcClientRecord?> FindAsync(string clientId);
}

/// <summary>The level's configured (static) clients, from <see cref="OidcIssuerOptions.Clients"/>.</summary>
public sealed class ConfiguredOidcClients : IOidcClientStore
{
    private readonly Dictionary<string, OidcClientRecord> _clients;

    /// <summary>Creates the store over the configured clients.</summary>
    /// <param name="clients">The clients; ids are compared ordinally.</param>
    public ConfiguredOidcClients(IEnumerable<OidcClientRecord> clients)
    {
        ArgumentNullException.ThrowIfNull(clients);
        _clients = clients.ToDictionary(client => client.ClientId, StringComparer.Ordinal);
    }

    /// <inheritdoc />
    public Task<OidcClientRecord?> FindAsync(string clientId)
    {
        return Task.FromResult(clientId is not null && _clients.TryGetValue(clientId, out OidcClientRecord? client) ? client : null);
    }
}
