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

    /// <summary>How long an authorization code may be redeemed (design A7: 60 seconds, single use).</summary>
    public TimeSpan CodeLifetime { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How many live, unredeemed codes one person may hold at once (bam.useraccounts#128), from 1 to
    /// 100.  It bounds only live, unredeemed codes: redeemed codes are still remembered for about 16
    /// minutes to catch reuse, and they don't count, so a person who redeems every code is bounded by
    /// the host's rate limit on authorize and token instead (bam.useraccounts#111).  A real sign-in needs one.
    /// </summary>
    public int MaxLiveCodesPerPerson { get; init; } = 10;

    /// <summary>The level's configured (static) clients.  Clients that register themselves are kept by <see cref="IDynamicClientStore"/>.</summary>
    public IReadOnlyList<OidcClientRecord> Clients { get; init; } = Array.Empty<OidcClientRecord>();

    /// <summary>
    /// The resources a client that registers itself may ask tokens for (bam.useraccounts#113, from the #133 review),
    /// each one of <see cref="Resources"/>.  Empty, the default, turns registration off: the endpoint isn't mapped and
    /// discovery doesn't advertise it.  Listing a resource is the owner's choice to open registration for it.
    /// </summary>
    public IReadOnlyList<string> RegistrationResources { get; init; } = Array.Empty<string>();

    /// <summary>Whether clients may register themselves: <see cref="RegistrationResources"/> lists at least one resource.</summary>
    public bool RegistrationEnabled => RegistrationResources is { Count: > 0 };

    /// <summary>
    /// Whether a client that registers itself may hold refresh tokens (bam.useraccounts#170).  True, the default, lets a
    /// registration that asks for <c>offline_access</c> with the <c>refresh_token</c> grant keep both, so an MCP client
    /// stays connected; the refresh-token store limits (bam.useraccounts#159) bound one family, one person's use of a
    /// client, and the whole store.  False
    /// strips <c>offline_access</c> and the <c>refresh_token</c> grant from every new registration, and clients that
    /// registered earlier lose <see cref="OidcClientRecord.AllowOfflineAccess"/> at their next lookup, so their refresh
    /// tokens end at their next use.  Configured clients aren't affected.
    /// </summary>
    public bool RegistrationOfflineAccess { get; init; } = true;

    /// <summary>
    /// How long a registered client lasts without getting a code or a token before it's deleted (design: 30 days),
    /// from 1 to 365 days.
    /// </summary>
    public TimeSpan UnusedClientLifetime { get; init; } = TimeSpan.FromDays(30);

    /// <summary>The resources the level issues access tokens for (design A5).</summary>
    public IReadOnlyList<ProtectedResourceRecord> Resources { get; init; } = Array.Empty<ProtectedResourceRecord>();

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
        if (CodeLifetime <= TimeSpan.Zero || CodeLifetime > TimeSpan.FromMinutes(10))
        {
            problems.Add("CodeLifetime must be more than zero and at most 10 minutes.");
        }
        if (MaxLiveCodesPerPerson < 1 || MaxLiveCodesPerPerson > 100)
        {
            problems.Add("MaxLiveCodesPerPerson must be from 1 to 100.");
        }
        ValidateClients(problems);
        ValidateResources(problems);
        ValidateRegistration(problems);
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

    private void ValidateClients(List<string> problems)
    {
        HashSet<string> ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (OidcClientRecord client in Clients ?? Array.Empty<OidcClientRecord>())
        {
            if (string.IsNullOrWhiteSpace(client.ClientId) || !ids.Add(client.ClientId))
            {
                problems.Add($"Client id '{client.ClientId}' is blank or configured twice.");
            }
            if (client.TokenEndpointAuthMethod != OidcClientRecord.PublicClient && client.TokenEndpointAuthMethod != OidcClientRecord.ActorClient)
            {
                problems.Add($"Client '{client.ClientId}' uses '{client.TokenEndpointAuthMethod}'; only 'none' and 'private_key_jwt' are allowed (no client secrets).");
            }
            if (client.AllowOfflineAccess && client.AllowedScopes is not null && !client.AllowedScopes.Contains(OidcScopes.OfflineAccess, StringComparer.Ordinal))
            {
                // The flag could never be used: offline_access would be refused as a scope the client may not ask for (#169 review).
                problems.Add($"Client '{client.ClientId}' allows offline access but its AllowedScopes don't list offline_access.");
            }
            if (client.RedirectUris is null || client.RedirectUris.Count == 0)
            {
                problems.Add($"Client '{client.ClientId}' has no redirect URI.");
                continue;
            }
            foreach (string uri in client.RedirectUris)
            {
                string? problem = OidcClientRecord.RedirectUriProblem(uri);
                if (problem is not null)
                {
                    problems.Add($"Client '{client.ClientId}': {problem}");
                }
            }
            foreach (string uri in client.PostLogoutRedirectUris ?? Array.Empty<string>())
            {
                // The same rules as a redirect URI: after logout the person lands there with the client's state (bam.useraccounts#161).
                string? problem = OidcClientRecord.RedirectUriProblem(uri);
                if (problem is not null)
                {
                    problems.Add($"Client '{client.ClientId}' post-logout redirect: {problem}");
                }
            }
        }
    }

    private void ValidateRegistration(List<string> problems)
    {
        if (UnusedClientLifetime < TimeSpan.FromDays(1) || UnusedClientLifetime > TimeSpan.FromDays(365))
        {
            problems.Add("UnusedClientLifetime must be from 1 to 365 days.");
        }
        HashSet<string> known = new HashSet<string>((Resources ?? Array.Empty<ProtectedResourceRecord>()).Select(resource => resource.Resource ?? string.Empty), StringComparer.Ordinal);
        foreach (string resource in RegistrationResources ?? Array.Empty<string>())
        {
            if (!known.Contains(resource ?? string.Empty))
            {
                problems.Add($"RegistrationResources lists '{resource}', which isn't one of Resources.");
            }
        }
    }

    private void ValidateResources(List<string> problems)
    {
        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (ProtectedResourceRecord resource in Resources ?? Array.Empty<ProtectedResourceRecord>())
        {
            if (!Uri.TryCreate(resource.Resource, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps || resource.Resource.Contains('#') || uri.UserInfo.Length > 0)
            {
                problems.Add($"Resource '{resource.Resource}' must be an absolute https URI with no fragment or user info.");
            }
            if (!seen.Add(resource.Resource ?? string.Empty))
            {
                problems.Add($"Resource '{resource.Resource}' is configured twice.");
            }
            foreach (string scope in resource.Scopes.Keys)
            {
                if (OidcScopes.All.Contains(scope) || string.IsNullOrEmpty(scope) || !scope.All(c => c > ' ' && c < 127 && c != '"' && c != '\\'))
                {
                    problems.Add($"Resource '{resource.Resource}' scope '{scope}' is blank, not a scope token, or an OpenID scope.");
                }
            }
            foreach (KeyValuePair<string, string> description in resource.ScopeDescriptions ?? new Dictionary<string, string>())
            {
                if (!resource.Scopes.ContainsKey(description.Key))
                {
                    problems.Add($"Resource '{resource.Resource}' describes scope '{description.Key}', which it doesn't have.");
                }
                if (string.IsNullOrWhiteSpace(description.Value) || description.Value.Length > ProtectedResourceRecord.MaxScopeDescriptionLength || description.Value.Any(IsHiddenCharacter))
                {
                    problems.Add($"Resource '{resource.Resource}' scope '{description.Key}' needs a description of 1 to {ProtectedResourceRecord.MaxScopeDescriptionLength} characters on one line.");
                }
            }
        }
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

    // Control characters, and the invisible ones that reorder or break text (right-to-left overrides,
    // zero-width marks, line and paragraph separators): a description must read as what it says.
    private static bool IsHiddenCharacter(char character)
    {
        System.Globalization.UnicodeCategory category = char.GetUnicodeCategory(character);
        return char.IsControl(character) || category == System.Globalization.UnicodeCategory.Format
            || category == System.Globalization.UnicodeCategory.LineSeparator || category == System.Globalization.UnicodeCategory.ParagraphSeparator;
    }
}
