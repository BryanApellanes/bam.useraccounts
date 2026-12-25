using System.Text;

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

    /// <summary>
    /// The redirect URIs, each matched exactly (no wildcards, no prefix matching), except that a loopback
    /// redirect matches on any port (RFC 8252 section 7.3, see <see cref="Allows"/>).
    /// </summary>
    public required IReadOnlyList<string> RedirectUris { get; init; }

    /// <summary>
    /// Where the client may send people back to after signing them out at the provider (RP-Initiated Logout
    /// <c>post_logout_redirect_uri</c>; bam.useraccounts#161), each matched exactly, loopback ports included.
    /// Empty by default: the person ends on the provider's signed-out page.  Registered clients have none.
    /// </summary>
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = Array.Empty<string>();

    /// <summary><see cref="PublicClient"/> or <see cref="ActorClient"/>.</summary>
    public string TokenEndpointAuthMethod { get; init; } = PublicClient;

    /// <summary>Where the client came from.</summary>
    public OidcClientOrigin Origin { get; init; } = OidcClientOrigin.Static;

    /// <summary>Whether Three Headz vouches for the client; unverified clients are labelled on consent.</summary>
    public bool Verified { get; init; }

    /// <summary>Whether the owner has blocked the client; a blocked client cannot start an authorization.</summary>
    public bool Blocked { get; init; }

    /// <summary>
    /// The resources the client may ask tokens for, or null for any resource the level offers.  Configured
    /// clients leave it null; a registered client gets the level's <see cref="OidcIssuerOptions.RegistrationResources"/>
    /// (bam.useraccounts#113, from the #133 review).
    /// </summary>
    public IReadOnlyList<string>? AllowedResources { get; init; }

    /// <summary>
    /// The scopes the client may ask for, or null for any scope its resource offers.  A registered client gets the
    /// scopes it registered, which <see cref="ClientRegistrationPolicy"/> keeps within its allowed resources.
    /// </summary>
    public IReadOnlyList<string>? AllowedScopes { get; init; }

    /// <summary>
    /// Whether the client may hold refresh tokens (<c>offline_access</c>), default false (bam.useraccounts#160).
    /// A client without it that asks for <c>offline_access</c> has the scope dropped at authorize, so its sign-in
    /// still works, the consent page doesn't mention it, and no refresh token is issued.  Turning it off later ends
    /// the client's existing refresh tokens and their grants at their next use, so turning it back on revives none.  A registered client has it when it registered <c>offline_access</c> with the
    /// <c>refresh_token</c> grant, unless <see cref="OidcIssuerOptions.RegistrationOfflineAccess"/> is false.
    /// </summary>
    public bool AllowOfflineAccess { get; init; }

    /// <summary>When a registered client registered; null for a configured client.</summary>
    public DateTime? CreatedUtc { get; init; }

    /// <summary>When a registered client last got a code or a token; null until it does, or for a configured client.</summary>
    public DateTime? LastUsedUtc { get; init; }

    /// <summary>
    /// Whether the consent page may show this client without the "not verified" label: only a verified client configured
    /// for the level (design A11).  A self-registered client always carries the label, whatever its <see cref="Verified"/>
    /// flag says, so a registrar or admin action that sets the flag can't take the label away (bam.useraccounts#133 review).
    /// </summary>
    public bool ShownAsVerified => Verified && Origin == OidcClientOrigin.Static;

    /// <summary>
    /// Whether <see cref="Name"/> has a character a person can see.  Some characters pass the registration's plain-text check
    /// but render as nothing, such as U+3164 (Hangul filler) or U+2800 (blank Braille); the consent page shows such a client
    /// as unnamed rather than as a blank (bam.useraccounts#165).
    /// </summary>
    public bool HasVisibleName => Name is not null && Name.EnumerateRunes().Any(rune => !Rune.IsWhiteSpace(rune) && !BlankLooking.Contains(rune.Value)
        && Rune.GetUnicodeCategory(rune) is not (System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.Control
            or System.Globalization.UnicodeCategory.NonSpacingMark or System.Globalization.UnicodeCategory.EnclosingMark));

    // Letters and symbols by category that draw nothing.
    private static readonly HashSet<int> BlankLooking = new HashSet<int> { 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0 };

    /// <summary>
    /// Whether <paramref name="redirectUri"/> is one of <see cref="RedirectUris"/>, compared ordinally.  A loopback
    /// redirect (<c>http://127.0.0.1</c> or <c>http://[::1]</c>) matches on everything but the port, since a native or
    /// MCP client picks a free port each run (RFC 8252 section 7.3, bam.useraccounts#125 review).
    /// </summary>
    /// <param name="redirectUri">The redirect URI from the request.</param>
    /// <returns>True for a match.</returns>
    public bool Allows(string redirectUri)
    {
        if (redirectUri is null)
        {
            return false;
        }
        string? requested = WithoutLoopbackPort(redirectUri);
        return RedirectUris.Any(registered => string.Equals(registered, redirectUri, StringComparison.Ordinal)
            || (requested is not null && string.Equals(WithoutLoopbackPort(registered), requested, StringComparison.Ordinal)));
    }

    /// <summary>Whether <paramref name="redirectUri"/> is one of <see cref="PostLogoutRedirectUris"/>, compared ordinally and exactly.</summary>
    /// <param name="redirectUri">The <c>post_logout_redirect_uri</c> from the request.</param>
    /// <returns>True for a match.</returns>
    public bool AllowsAfterLogout(string redirectUri)
    {
        return redirectUri is not null && PostLogoutRedirectUris is not null && PostLogoutRedirectUris.Contains(redirectUri, StringComparer.Ordinal);
    }

    /// <summary>Whether the client may ask for <paramref name="resource"/>.</summary>
    /// <param name="resource">The resource indicator.</param>
    /// <returns>True when it's allowed.</returns>
    public bool MayUseResource(string resource)
    {
        return AllowedResources is null || AllowedResources.Contains(resource, StringComparer.Ordinal);
    }

    /// <summary>Whether the client may ask for <paramref name="scope"/>.</summary>
    /// <param name="scope">The scope.</param>
    /// <returns>True when it's allowed.</returns>
    public bool MayAskFor(string scope)
    {
        return AllowedScopes is null || AllowedScopes.Contains(scope, StringComparer.Ordinal);
    }

    // A loopback redirect with its port taken out, compared as text: "http://127.0.0.1" + path and query; null when the
    // URI isn't a loopback redirect with an explicit port, so every other redirect is compared exactly.
    private static string? WithoutLoopbackPort(string uri)
    {
        foreach (string host in new[] { "http://127.0.0.1:", "http://[::1]:" })
        {
            if (!uri.StartsWith(host, StringComparison.Ordinal))
            {
                continue;
            }
            int digits = 0;
            while (host.Length + digits < uri.Length && char.IsAsciiDigit(uri[host.Length + digits]))
            {
                digits++;
            }
            if (digits == 0 || digits > 5 || int.Parse(uri.AsSpan(host.Length, digits), System.Globalization.CultureInfo.InvariantCulture) is < 1 or > 65535)
            {
                return null;
            }
            string rest = uri.Substring(host.Length + digits);
            return rest.Length == 0 || rest[0] == '/' || rest[0] == '?' ? host.TrimEnd(':') + rest : null;
        }
        return null;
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

/// <summary>
/// Finds the provider's clients.  Registered clients are kept by <see cref="IDynamicClientStore"/>, and
/// <see cref="RegisteredOidcClients"/> finds both kinds (bam.useraccounts#113).
/// </summary>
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
