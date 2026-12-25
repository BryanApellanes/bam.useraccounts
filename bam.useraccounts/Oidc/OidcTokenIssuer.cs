using System.Security.Cryptography;
using System.Text;
using Bam.Protocol.Profile;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Mints the access and ID tokens for a grant (design A3, A7, A8; bam.useraccounts#111), signed with
/// the issuer key through <see cref="OidcSigningKeys.Sign"/>.
/// <list type="bullet">
/// <item>The <b>access token</b> is an RFC 9068 <c>at+jwt</c> for one resource, bound to the client's
/// key by both <c>cnf.jkt</c> and <c>kfp</c> from one <see cref="KeyBinding"/>.</item>
/// <item>The <b>ID token</b>, when <c>openid</c> was granted, always carries <c>auth_time</c>
/// (bam.useraccounts#130), and <c>at_hash</c> for the access token.</item>
/// </list>
/// </summary>
public sealed class OidcTokenIssuer
{
    /// <summary>How long an access token lasts (design A7).</summary>
    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromMinutes(10);

    /// <summary>How long an ID token lasts (design A7).</summary>
    public static readonly TimeSpan IdTokenLifetime = TimeSpan.FromMinutes(5);

    /// <summary>The access token's <c>typ</c> (RFC 9068).</summary>
    public const string AccessTokenType = "at+jwt";

    /// <summary>The <c>typ</c> of the ID tokens this issuer signs, so <see cref="OidcSigningKeys.Verify"/> can tell them from access tokens.</summary>
    public const string IdTokenType = "JWT";

    private readonly OidcSigningKeys _keys;
    private readonly OidcIssuerOptions _options;
    private readonly IOidcPersonClaims _people;
    private readonly TimeProvider _clock;

    /// <summary>Creates the issuer.</summary>
    /// <param name="keys">The signing keys.</param>
    /// <param name="options">The issuer URL.</param>
    /// <param name="people">Where names and emails come from.</param>
    /// <param name="clock">The clock.</param>
    public OidcTokenIssuer(OidcSigningKeys keys, OidcIssuerOptions options, IOidcPersonClaims people, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(people);
        ArgumentNullException.ThrowIfNull(clock);
        _keys = keys;
        _options = options;
        _people = people;
        _clock = clock;
    }

    /// <summary>Mints the tokens for a grant.</summary>
    /// <param name="grant">The grant.</param>
    /// <param name="binding">The client key's thumbprint and fingerprint.</param>
    /// <param name="nonce">The authorize request's nonce, if any.</param>
    /// <param name="authTime">When the person signed in.</param>
    /// <returns>The tokens.</returns>
    public TokenSet Issue(GrantRecord grant, KeyBinding binding, string? nonce, DateTimeOffset authTime)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(binding);
        DateTimeOffset now = _clock.GetUtcNow();
        long issuedAt = now.ToUnixTimeSeconds();
        string scope = string.Join(' ', grant.Scopes);

        Dictionary<string, object> access = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["iss"] = _options.Issuer,
            ["sub"] = grant.Handle,
            ["aud"] = grant.Resource,
            ["client_id"] = grant.ClientId,
            ["scope"] = scope,
            ["iat"] = issuedAt,
            ["exp"] = (now + AccessTokenLifetime).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["sid"] = grant.GrantId,
            ["cnf"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["jkt"] = binding.Jkt },
            ["kfp"] = binding.Kfp,
        };
        if (grant.Tenant is not null)
        {
            access["tid"] = grant.Tenant;
        }

        string accessToken = _keys.Sign(AccessTokenType, access);
        string? idToken = grant.Scopes.Contains(OidcScopes.OpenId) ? IdToken(grant, nonce, authTime, issuedAt, now, accessToken) : null;
        return new TokenSet(accessToken, idToken, (int)AccessTokenLifetime.TotalSeconds, scope);
    }

    /// <summary>The OIDC <c>at_hash</c>: the left half of the access token's SHA-256, base64url.</summary>
    /// <param name="accessToken">The access token.</param>
    /// <returns>The hash.</returns>
    public static string AccessTokenHash(string accessToken)
    {
        byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
        return Convert.ToBase64String(hash, 0, hash.Length / 2).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private string IdToken(GrantRecord grant, string? nonce, DateTimeOffset authTime, long issuedAt, DateTimeOffset now, string accessToken)
    {
        Dictionary<string, object> claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["iss"] = _options.Issuer,
            ["sub"] = grant.Handle,
            ["aud"] = grant.ClientId,
            ["iat"] = issuedAt,
            ["exp"] = (now + IdTokenLifetime).ToUnixTimeSeconds(),
            ["auth_time"] = authTime.ToUnixTimeSeconds(),
            ["amr"] = new[] { "hwk" },
            ["at_hash"] = AccessTokenHash(accessToken),
        };
        if (nonce is not null)
        {
            claims["nonce"] = nonce;
        }

        bool wantsName = grant.Scopes.Contains(OidcScopes.Profile);
        bool wantsEmail = grant.Scopes.Contains(OidcScopes.Email);
        OidcPersonClaims? person = wantsName || wantsEmail ? _people.Find(grant.Handle) : null;
        if (wantsName && !string.IsNullOrEmpty(person?.Name))
        {
            claims["name"] = person.Name;
        }

        if (wantsEmail && !string.IsNullOrEmpty(person?.Email))
        {
            claims["email"] = person.Email;
            // Nothing verifies an account's email yet, so say so: an RP must not link accounts by it (OIDC Core §5.1; #148 review).
            claims["email_verified"] = false;
        }

        return _keys.Sign(IdTokenType, claims);
    }
}
