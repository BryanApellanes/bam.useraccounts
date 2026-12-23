namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The paths the OpenID provider answers on, relative to its issuer
/// (threeheadz-tracker#84, design A1).  Routes a later story adds are named here only once
/// they are served.
/// </summary>
public static class OidcRoutes
{
    /// <summary>The OpenID Connect Discovery document.</summary>
    public const string OpenIdConfiguration = "/.well-known/openid-configuration";

    /// <summary>The RFC 8414 authorization server metadata (the same document, for OAuth-only clients such as MCP clients).</summary>
    public const string AuthorizationServerMetadata = "/.well-known/oauth-authorization-server";

    /// <summary>The issuer's public signing keys (JWKS).</summary>
    public const string Jwks = "/oauth/jwks";

    /// <summary>The authorization endpoint (bam.useraccounts#110).</summary>
    public const string Authorize = "/oauth/authorize";

    /// <summary>The token endpoint (bam.useraccounts#111).</summary>
    public const string Token = "/oauth/token";
}
