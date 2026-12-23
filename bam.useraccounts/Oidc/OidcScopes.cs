namespace Bam.UserAccounts.Oidc;

/// <summary>The OpenID scopes the provider supports (design A5).  Resource scopes are declared per resource.</summary>
public static class OidcScopes
{
    /// <summary>Asks for an ID token.</summary>
    public const string OpenId = "openid";

    /// <summary>The person's display name.</summary>
    public const string Profile = "profile";

    /// <summary>The person's email address.</summary>
    public const string Email = "email";

    /// <summary>A refresh token.</summary>
    public const string OfflineAccess = "offline_access";

    /// <summary>Every OpenID scope.</summary>
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { OpenId, Profile, Email, OfflineAccess };
}
