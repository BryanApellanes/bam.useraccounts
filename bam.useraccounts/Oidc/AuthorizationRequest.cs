namespace Bam.UserAccounts.Oidc;

/// <summary>An authorize request that passed <see cref="AuthorizationRequestValidator"/>.</summary>
public sealed record AuthorizationRequest
{
    /// <summary>The client.</summary>
    public required OidcClientRecord Client { get; init; }

    /// <summary>The redirect URI, exactly as registered.</summary>
    public required string RedirectUri { get; init; }

    /// <summary>The S256 PKCE challenge.</summary>
    public required string CodeChallenge { get; init; }

    /// <summary>The requested scopes, in request order, without duplicates.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }

    /// <summary>The one resource the access token will be for.</summary>
    public required ProtectedResourceRecord Resource { get; init; }

    /// <summary>The client's <c>state</c>, returned unchanged.</summary>
    public string? State { get; init; }

    /// <summary>The client's <c>nonce</c>, bound into the code for the ID token.</summary>
    public string? Nonce { get; init; }

    /// <summary>The thumbprint of the key the client will prove at the token endpoint (RFC 9449 §10), when it named one.</summary>
    public string? DpopJkt { get; init; }

    /// <summary>Whether the client asked not to show any page (<c>prompt=none</c>).</summary>
    public bool PromptNone { get; init; }

    /// <summary>Whether the client asked the person to sign in again (<c>prompt=login</c>, bam.useraccounts#124).</summary>
    public bool PromptLogin { get; init; }

    /// <summary>Whether the client asked to show the consent page even when consent was given before (<c>prompt=consent</c>, bam.useraccounts#134).</summary>
    public bool PromptConsent { get; init; }

    /// <summary>
    /// The client's <c>max_age</c> in seconds, when it sent one: a sign-in older than this must be
    /// repeated.  Zero always asks again, like <see cref="PromptLogin"/> (OIDC Core §3.1.2.1).
    /// </summary>
    public int? MaxAge { get; init; }

    /// <summary>Whether a sign-in at <paramref name="authTime"/> is too old for this request at <paramref name="now"/>.</summary>
    /// <param name="authTime">When the person signed in.</param>
    /// <param name="now">The current time.</param>
    /// <returns>True when the person must sign in again.</returns>
    public bool NeedsFreshSignIn(DateTimeOffset authTime, DateTimeOffset now)
    {
        return PromptLogin || MaxAge == 0 || (MaxAge is int maxAge && (now - authTime).TotalSeconds > maxAge);
    }
}

/// <summary>What <see cref="AuthorizationRequestValidator"/> decided.</summary>
public enum AuthorizationCheckKind
{
    /// <summary>The request is good.</summary>
    Valid,

    /// <summary>
    /// The client or redirect URI can't be trusted: the error is shown on the provider and the
    /// browser is never sent to the redirect URI (RFC 6749 §4.1.2.1).
    /// </summary>
    ShowError,

    /// <summary>The client and redirect URI are good, so the error goes back to the client.</summary>
    RedirectError,
}

/// <summary>The outcome of validating an authorize request.</summary>
public sealed record AuthorizationRequestCheck
{
    /// <summary>What was decided.</summary>
    public required AuthorizationCheckKind Kind { get; init; }

    /// <summary>The request, when valid.</summary>
    public AuthorizationRequest? Request { get; init; }

    /// <summary>The OAuth error code, when not valid.</summary>
    public string? Error { get; init; }

    /// <summary>A short description of the error, safe to show and to send to the client.</summary>
    public string? ErrorDescription { get; init; }

    /// <summary>Where a <see cref="AuthorizationCheckKind.RedirectError"/> goes.</summary>
    public string? RedirectUri { get; init; }

    /// <summary>The client's <c>state</c>, echoed with a redirected error.</summary>
    public string? State { get; init; }

    internal static AuthorizationRequestCheck Show(string error, string description)
    {
        return new AuthorizationRequestCheck { Kind = AuthorizationCheckKind.ShowError, Error = error, ErrorDescription = description };
    }

    internal static AuthorizationRequestCheck Back(string redirectUri, string? state, string error, string description)
    {
        return new AuthorizationRequestCheck { Kind = AuthorizationCheckKind.RedirectError, RedirectUri = redirectUri, State = state, Error = error, ErrorDescription = description };
    }
}

/// <summary>The OAuth error codes the authorize endpoint uses.</summary>
public static class AuthorizationErrors
{
    public const string InvalidRequest = "invalid_request";
    public const string UnauthorizedClient = "unauthorized_client";
    public const string UnsupportedResponseType = "unsupported_response_type";
    public const string InvalidScope = "invalid_scope";
    public const string InvalidTarget = "invalid_target";
    public const string AccessDenied = "access_denied";
    public const string LoginRequired = "login_required";
    public const string ConsentRequired = "consent_required";
    public const string TemporarilyUnavailable = "temporarily_unavailable";
    public const string RequestNotSupported = "request_not_supported";
    public const string RequestUriNotSupported = "request_uri_not_supported";
}
