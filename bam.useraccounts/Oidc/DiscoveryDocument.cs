using Newtonsoft.Json;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The provider's metadata, served both as the OpenID Connect Discovery document and as
/// RFC 8414 authorization server metadata (threeheadz-tracker#84).  It advertises what the
/// design commits to: the code flow with S256 PKCE only, ES256 everywhere, DPoP, no client
/// secrets and the <c>iss</c> authorization response parameter (RFC 9207).  Optional endpoints
/// (revocation, introspection, registration) are added by the stories that serve them.
/// </summary>
public sealed record DiscoveryDocument
{
    [JsonProperty("issuer")] public required string Issuer { get; init; }
    [JsonProperty("authorization_endpoint")] public required string AuthorizationEndpoint { get; init; }
    [JsonProperty("token_endpoint")] public required string TokenEndpoint { get; init; }
    [JsonProperty("jwks_uri")] public required string JwksUri { get; init; }

    /// <summary>The userinfo endpoint (bam.useraccounts#111).</summary>
    [JsonProperty("userinfo_endpoint")] public required string UserInfoEndpoint { get; init; }
    /// <summary>The revocation endpoint (RFC 7009; bam.useraccounts#112).</summary>
    [JsonProperty("revocation_endpoint")] public required string RevocationEndpoint { get; init; }
    /// <summary>How a client authenticates at the revocation endpoint: as at the token endpoint.</summary>
    [JsonProperty("revocation_endpoint_auth_methods_supported")] public required IReadOnlyList<string> RevocationEndpointAuthMethodsSupported { get; init; }
    /// <summary>The end-session endpoint (RP-Initiated Logout 1.0; bam.useraccounts#161).</summary>
    [JsonProperty("end_session_endpoint")] public required string EndSessionEndpoint { get; init; }

    /// <summary>The client registration endpoint (bam.useraccounts#113), or null when registration is off.</summary>
    [JsonProperty("registration_endpoint", NullValueHandling = NullValueHandling.Ignore)] public string? RegistrationEndpoint { get; init; }
    [JsonProperty("scopes_supported")] public required IReadOnlyList<string> ScopesSupported { get; init; }
    [JsonProperty("response_types_supported")] public required IReadOnlyList<string> ResponseTypesSupported { get; init; }
    [JsonProperty("response_modes_supported")] public required IReadOnlyList<string> ResponseModesSupported { get; init; }
    [JsonProperty("grant_types_supported")] public required IReadOnlyList<string> GrantTypesSupported { get; init; }
    [JsonProperty("subject_types_supported")] public required IReadOnlyList<string> SubjectTypesSupported { get; init; }
    [JsonProperty("id_token_signing_alg_values_supported")] public required IReadOnlyList<string> IdTokenSigningAlgValuesSupported { get; init; }
    [JsonProperty("token_endpoint_auth_methods_supported")] public required IReadOnlyList<string> TokenEndpointAuthMethodsSupported { get; init; }
    [JsonProperty("token_endpoint_auth_signing_alg_values_supported")] public required IReadOnlyList<string> TokenEndpointAuthSigningAlgValuesSupported { get; init; }
    [JsonProperty("prompt_values_supported")] public required IReadOnlyList<string> PromptValuesSupported { get; init; }
    [JsonProperty("code_challenge_methods_supported")] public required IReadOnlyList<string> CodeChallengeMethodsSupported { get; init; }
    [JsonProperty("dpop_signing_alg_values_supported")] public required IReadOnlyList<string> DpopSigningAlgValuesSupported { get; init; }
    [JsonProperty("claims_supported")] public required IReadOnlyList<string> ClaimsSupported { get; init; }
    [JsonProperty("authorization_response_iss_parameter_supported")] public bool AuthorizationResponseIssParameterSupported { get; init; } = true;

    /// <summary>Builds the document for one issuer.</summary>
    /// <param name="options">The validated issuer options.</param>
    /// <returns>The document.</returns>
    public static DiscoveryDocument Compose(OidcIssuerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        return new DiscoveryDocument
        {
            Issuer = options.Issuer,
            AuthorizationEndpoint = options.Url(OidcRoutes.Authorize),
            TokenEndpoint = options.Url(OidcRoutes.Token),
            JwksUri = options.Url(OidcRoutes.Jwks),
            UserInfoEndpoint = options.Url(OidcRoutes.UserInfo),
            RevocationEndpoint = options.Url(OidcRoutes.Revoke),
            RevocationEndpointAuthMethodsSupported = new[] { "none", "private_key_jwt" },
            EndSessionEndpoint = options.Url(OidcRoutes.EndSession),
            RegistrationEndpoint = options.RegistrationEnabled ? options.Url(OidcRoutes.Register) : null,
            ScopesSupported = new[] { OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email, OidcScopes.OfflineAccess },
            ResponseTypesSupported = new[] { "code" },
            ResponseModesSupported = new[] { "query" },
            GrantTypesSupported = new[] { "authorization_code", "refresh_token" },
            SubjectTypesSupported = new[] { "public" },
            IdTokenSigningAlgValuesSupported = new[] { "ES256" },
            TokenEndpointAuthMethodsSupported = new[] { "none", "private_key_jwt" },
            TokenEndpointAuthSigningAlgValuesSupported = new[] { "ES256" },
            CodeChallengeMethodsSupported = new[] { "S256" },
            PromptValuesSupported = new[] { "none", "login", "consent" },
            DpopSigningAlgValuesSupported = new[] { "ES256" },
            ClaimsSupported = new[] { "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "name", "email" }
        };
    }
}
