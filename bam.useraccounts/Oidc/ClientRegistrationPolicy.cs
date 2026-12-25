using Newtonsoft.Json;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The client metadata an RFC 7591 registration request carries, as far as this provider reads it.  Fields it doesn't
/// read (<c>logo_uri</c>, <c>client_uri</c>, <c>jwks</c>, <c>software_statement</c> and the rest) are ignored and never
/// stored or echoed, so a registered client can't put a third-party image or link on the consent page.
/// </summary>
public sealed record ClientRegistrationRequest
{
    /// <summary>The redirect URIs.  Required.</summary>
    [JsonProperty("redirect_uris")] public IReadOnlyList<string>? RedirectUris { get; init; }

    /// <summary>The token endpoint auth method; only <c>none</c> is accepted.  Absent means <c>none</c>.</summary>
    [JsonProperty("token_endpoint_auth_method")] public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>The grant types; within <c>authorization_code</c> and <c>refresh_token</c>.</summary>
    [JsonProperty("grant_types")] public IReadOnlyList<string>? GrantTypes { get; init; }

    /// <summary>The response types; only <c>code</c>.</summary>
    [JsonProperty("response_types")] public IReadOnlyList<string>? ResponseTypes { get; init; }

    /// <summary>The name shown on consent, labelled not verified.</summary>
    [JsonProperty("client_name")] public string? ClientName { get; init; }

    /// <summary>The scopes the client will ask for, space-separated.  Absent means every scope it may have.</summary>
    [JsonProperty("scope")] public string? Scope { get; init; }

    /// <summary>RFC 9449 section 5.2: every client here gets DPoP-bound tokens, so false is refused.</summary>
    [JsonProperty("dpop_bound_access_tokens")] public bool? DpopBoundAccessTokens { get; init; }
}

/// <summary>A refused registration: the RFC 7591 error code and a description.</summary>
/// <param name="Error">The error code.</param>
/// <param name="Description">What's wrong, safe to send back.</param>
public sealed record RegistrationRefusal(string Error, string Description);

/// <summary>A registration the policy accepted, normalized: what will be stored.</summary>
/// <param name="Name">The name.</param>
/// <param name="RedirectUris">The redirect URIs.</param>
/// <param name="GrantTypes">The grant types.</param>
/// <param name="Scopes">The scopes the client may ask for.</param>
/// <param name="Resources">The resources the client may ask tokens for.</param>
public sealed record AcceptedRegistration(string Name, IReadOnlyList<string> RedirectUris, IReadOnlyList<string> GrantTypes, IReadOnlyList<string> Scopes, IReadOnlyList<string> Resources);

/// <summary>The policy's answer: <see cref="Accepted"/> or <see cref="Refused"/>, never both.</summary>
public sealed record RegistrationCheck
{
    /// <summary>The normalized registration, when accepted.</summary>
    public AcceptedRegistration? Accepted { get; init; }

    /// <summary>Why it was refused, when refused.</summary>
    public RegistrationRefusal? Refused { get; init; }

    /// <summary>A refusal.</summary>
    /// <param name="error">The error code.</param>
    /// <param name="description">The description.</param>
    /// <returns>The check.</returns>
    public static RegistrationCheck Refuse(string error, string description) => new RegistrationCheck { Refused = new RegistrationRefusal(error, description) };
}

/// <summary>
/// The owner's registration policy (threeheadz-tracker#84 Open Question 2, 2026-12-24: open self-registration with
/// limits; bam.useraccounts#113).  It decides from the metadata alone:
/// <list type="bullet">
/// <item>public clients only (<c>token_endpoint_auth_method: none</c>), never a secret, and DPoP-bound tokens;</item>
/// <item>one to <see cref="MaxRedirectUris"/> redirect URIs, each https, or http on a loopback IP literal with a port
/// (RFC 8252), with no wildcard, fragment or user info (<see cref="OidcClientRecord.RedirectUriProblem"/>);</item>
/// <item>only the code flow, with refresh tokens if asked for;</item>
/// <item>a plain name of at most <see cref="MaxNameLength"/> characters, shown on consent as not verified;</item>
/// <item>scopes only from the OpenID scopes and the scopes of the level's <see cref="OidcIssuerOptions.RegistrationResources"/>,
/// and those resources are the only ones the client may ask tokens for.</item>
/// </list>
/// Rate limits, blocking and deleting unused clients are enforced by the endpoint, <see cref="IDynamicClientStore"/> and
/// <see cref="ClientRegistration"/>.  Nothing in the metadata can make a client verified.
/// </summary>
public sealed class ClientRegistrationPolicy
{
    /// <summary>The most redirect URIs one client may register.</summary>
    public const int MaxRedirectUris = 5;

    /// <summary>The longest name accepted.</summary>
    public const int MaxNameLength = 100;

    /// <summary>The RFC 7591 error for a bad redirect URI.</summary>
    public const string InvalidRedirectUri = "invalid_redirect_uri";

    /// <summary>The RFC 7591 error for any other bad metadata.</summary>
    public const string InvalidClientMetadata = "invalid_client_metadata";

    /// <summary>The name used when a client registers none.</summary>
    public const string UnnamedClient = "Unnamed app";

    private static readonly string[] AllowedGrantTypes = { "authorization_code", "refresh_token" };

    private static readonly string[] OpenIdScopes = { OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email, OidcScopes.OfflineAccess };

    private readonly OidcIssuerOptions _options;
    private readonly IProtectedResourceRegistry _resources;

    /// <summary>Creates the policy.</summary>
    /// <param name="options">The issuer settings: which resources registered clients may use.</param>
    /// <param name="resources">The level's resources.</param>
    public ClientRegistrationPolicy(OidcIssuerOptions options, IProtectedResourceRegistry resources)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(resources);
        _options = options;
        _resources = resources;
    }

    /// <summary>Checks one registration request.</summary>
    /// <param name="request">The metadata.</param>
    /// <returns>The normalized registration, or why it's refused.</returns>
    public RegistrationCheck Check(ClientRegistrationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RedirectUris is null || request.RedirectUris.Count == 0 || request.RedirectUris.Count > MaxRedirectUris)
        {
            return RegistrationCheck.Refuse(InvalidRedirectUri, $"Register from 1 to {MaxRedirectUris} redirect_uris.");
        }
        foreach (string uri in request.RedirectUris)
        {
            string? problem = OidcClientRecord.RedirectUriProblem(uri);
            if (problem is not null)
            {
                return RegistrationCheck.Refuse(InvalidRedirectUri, problem);
            }
        }
        if (request.RedirectUris.Distinct(StringComparer.Ordinal).Count() != request.RedirectUris.Count)
        {
            return RegistrationCheck.Refuse(InvalidRedirectUri, "A redirect URI is listed twice.");
        }
        if (request.TokenEndpointAuthMethod is not null && request.TokenEndpointAuthMethod != OidcClientRecord.PublicClient)
        {
            return RegistrationCheck.Refuse(InvalidClientMetadata, "Only public clients can register: token_endpoint_auth_method must be none.");
        }
        if (request.DpopBoundAccessTokens == false)
        {
            return RegistrationCheck.Refuse(InvalidClientMetadata, "Every client here gets DPoP-bound access tokens; dpop_bound_access_tokens can't be false.");
        }
        IReadOnlyList<string> grantTypes = request.GrantTypes ?? new[] { "authorization_code" };
        if (grantTypes.Count == 0 || grantTypes.Any(grant => !AllowedGrantTypes.Contains(grant, StringComparer.Ordinal)) || !grantTypes.Contains("authorization_code", StringComparer.Ordinal))
        {
            return RegistrationCheck.Refuse(InvalidClientMetadata, "grant_types must include authorization_code and may add refresh_token; nothing else.");
        }
        if (request.ResponseTypes is not null && (request.ResponseTypes.Count == 0 || request.ResponseTypes.Any(type => type != "code")))
        {
            return RegistrationCheck.Refuse(InvalidClientMetadata, "response_types may only be code.");
        }
        string name = (request.ClientName ?? string.Empty).Trim();
        if (name.Length > MaxNameLength || name.Any(NotPlainText))
        {
            return RegistrationCheck.Refuse(InvalidClientMetadata, $"client_name must be plain text of at most {MaxNameLength} characters.");
        }
        List<string> resources = _options.RegistrationResources.ToList();
        HashSet<string> offered = new HashSet<string>(OidcScopes.All, StringComparer.Ordinal);
        foreach (string resource in resources)
        {
            ProtectedResourceRecord? record = _resources.Find(resource);
            if (record is not null)
            {
                offered.UnionWith(record.Scopes.Keys);
            }
        }
        List<string> scopes;
        if (request.Scope is null)
        {
            scopes = OpenIdScopes.Concat(offered.Except(OpenIdScopes).OrderBy(scope => scope, StringComparer.Ordinal)).ToList();
        }
        else
        {
            scopes = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();
            if (scopes.Count == 0 || scopes.Any(scope => !offered.Contains(scope)))
            {
                return RegistrationCheck.Refuse(InvalidClientMetadata, "scope lists a scope this provider doesn't offer to registered clients.");
            }
        }
        if (!_options.RegistrationOfflineAccess)
        {
            // The operator keeps refresh tokens from registered clients (bam.useraccounts#170): drop both halves, so the
            // registration response says what the client really gets.
            scopes.Remove(OidcScopes.OfflineAccess);
            grantTypes = grantTypes.Where(grant => grant != "refresh_token").ToList();
            if (scopes.Count == 0)
            {
                return RegistrationCheck.Refuse(InvalidClientMetadata, "offline_access isn't offered to registered clients here; ask for another scope too.");
            }
        }
        if (!grantTypes.Contains("refresh_token", StringComparer.Ordinal))
        {
            scopes.Remove(OidcScopes.OfflineAccess);
        }
        if (scopes.Count == 0)
        {
            // Only offline_access, without the refresh_token grant: the client could never ask for anything (the #164 review).
            return RegistrationCheck.Refuse(InvalidClientMetadata, "offline_access needs the refresh_token grant; ask for another scope too, or add the grant.");
        }
        return new RegistrationCheck
        {
            Accepted = new AcceptedRegistration(name.Length == 0 ? UnnamedClient : name, request.RedirectUris.ToList(), grantTypes.Distinct(StringComparer.Ordinal).ToList(), scopes, resources)
        };
    }

    // A name is shown on the consent page, so it must read as what it is: no control, format (bidirectional overrides,
    // marks, zero-width characters), line or paragraph separator, surrogate, private-use or unassigned characters
    // (the #164 reviews).  By category rather than a list, so nothing in those classes is missed.
    private static bool NotPlainText(char c)
    {
        return System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c) switch
        {
            System.Globalization.UnicodeCategory.Control => true,
            System.Globalization.UnicodeCategory.Format => true,
            System.Globalization.UnicodeCategory.LineSeparator => true,
            System.Globalization.UnicodeCategory.ParagraphSeparator => true,
            System.Globalization.UnicodeCategory.Surrogate => true,
            System.Globalization.UnicodeCategory.PrivateUse => true,
            System.Globalization.UnicodeCategory.OtherNotAssigned => true,
            _ => false
        };
    }
}
