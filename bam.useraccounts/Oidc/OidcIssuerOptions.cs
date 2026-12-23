namespace Bam.UserAccounts.Oidc;

/// <summary>
/// One level's OpenID provider settings: its issuer and where its signing key is kept
/// (threeheadz-tracker#84, design A1 and A10).  Later stories add lifetimes, DPoP and
/// registration settings here.
/// </summary>
public sealed record OidcIssuerOptions
{
    /// <summary>The name the issuer's signing key is stored under in <c>INamedKeyStorage</c>.</summary>
    public const string DefaultSigningKeyName = "oidc-issuer-key";

    /// <summary>The longest <see cref="MetadataMaxAge"/> accepted.</summary>
    public static readonly TimeSpan LongestMetadataMaxAge = TimeSpan.FromHours(24);

    /// <summary>
    /// The issuer identifier, for example <c>https://test.whoiam.is</c>: https, a host, no path,
    /// query, fragment, user info or trailing slash.  Every advertised endpoint is built from it.
    /// </summary>
    public required string Issuer { get; init; }

    /// <summary>The name of the current signing key in <c>INamedKeyStorage</c>.</summary>
    public string SigningKeyName { get; init; } = DefaultSigningKeyName;

    /// <summary>
    /// The name of the previous signing key, still published in JWKS until the tokens it
    /// signed have expired (design A10).  Optional: absent means only the current key is published.
    /// </summary>
    public string PreviousSigningKeyName => SigningKeyName + ".previous";

    /// <summary>
    /// Whether the provider makes a new P-256 signing key when none is stored.  Dev and test
    /// turn this on; prod leaves it off and gets its key through the secrets hand-off.
    /// </summary>
    public bool CreateSigningKeyIfMissing { get; init; }

    /// <summary>How long clients may cache the discovery document and JWKS.</summary>
    public TimeSpan MetadataMaxAge { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Throws <see cref="ArgumentException"/> naming every setting that is wrong.</summary>
    public void Validate()
    {
        List<string> problems = new List<string>();
        if (!IsIssuer(Issuer))
        {
            problems.Add($"Issuer '{Issuer}' must be an https URL with a host and nothing after it (no path, query, fragment, user info or trailing slash).");
        }
        if (string.IsNullOrWhiteSpace(SigningKeyName))
        {
            problems.Add("SigningKeyName must name a key.");
        }
        if (MetadataMaxAge < TimeSpan.Zero || MetadataMaxAge > LongestMetadataMaxAge)
        {
            problems.Add($"MetadataMaxAge must be between zero and {LongestMetadataMaxAge}.");
        }
        if (problems.Count > 0)
        {
            throw new ArgumentException("The OpenID provider options are not valid. " + string.Join(" ", problems));
        }
    }

    /// <summary>Builds an absolute URL for one of <see cref="OidcRoutes"/>.</summary>
    /// <param name="route">A path starting with <c>/</c>.</param>
    /// <returns>The issuer followed by the path.</returns>
    public string Url(string route)
    {
        return Issuer + route;
    }

    private static bool IsIssuer(string? issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer) || issuer.EndsWith('/') || issuer.Any(char.IsWhiteSpace))
        {
            return false;
        }
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out Uri? uri))
        {
            return false;
        }
        return uri.Scheme == Uri.UriSchemeHttps
            && uri.Host.Length > 0
            && uri.UserInfo.Length == 0
            && uri.AbsolutePath == "/"
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0
            && string.Equals(uri.GetLeftPart(UriPartial.Authority), issuer, StringComparison.Ordinal);
    }
}
