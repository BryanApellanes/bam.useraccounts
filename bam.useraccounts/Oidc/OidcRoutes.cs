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

    /// <summary>The consent page (bam.sites#193): under the account prefix so the account pages' script covers it.</summary>
    public const string Consent = "/account/consent";

    /// <summary>Where the consent page posts the person's answer; its own path, since the page itself accepts form posts.</summary>
    public const string ConsentDecision = "/account/consent/decision";

    /// <summary>The token endpoint (bam.useraccounts#111).</summary>
    public const string Token = "/oauth/token";

    /// <summary>The userinfo endpoint (bam.useraccounts#111).</summary>
    public const string UserInfo = "/oauth/userinfo";

    /// <summary>The revocation endpoint (RFC 7009; bam.useraccounts#112).</summary>
    public const string Revoke = "/oauth/revoke";

    /// <summary>The signed-in person's connected apps: GET lists them, DELETE <c>/{appId}</c> (its client and resource) disconnects one.</summary>
    public const string ConnectedApps = "/account/connected-apps";

    /// <summary>The end-session endpoint (OpenID Connect RP-Initiated Logout 1.0; bam.useraccounts#161), GET or POST.</summary>
    public const string EndSession = "/oauth/logout";

    /// <summary>The page that asks the person before signing them out, when the request doesn't prove whose sign-in it ends.</summary>
    public const string Logout = "/account/logout";

    /// <summary>Where the logout page posts the person's answer.</summary>
    public const string LogoutDecision = "/account/logout/decision";

    /// <summary>The RFC 7591 client registration endpoint (bam.useraccounts#113), mapped only when registration is on.</summary>
    public const string Register = "/oauth/register";
}
