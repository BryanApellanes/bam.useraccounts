namespace Bam.UserAccounts.Oidc;

/// <summary>
/// A token request's form parameters (RFC 6749 §4.1.3, RFC 7523 §2.2), already checked by the host
/// for repeated parameters.  Every member is as sent; null when absent.
/// </summary>
public sealed record TokenRequest
{
    /// <summary>The <c>client_assertion_type</c> an actor client must send.</summary>
    public const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>The authorization code grant (RFC 6749 §4.1.3).</summary>
    public const string AuthorizationCodeGrant = "authorization_code";

    /// <summary>The refresh token grant (RFC 6749 §6; bam.useraccounts#112).</summary>
    public const string RefreshTokenGrant = "refresh_token";

    /// <summary><c>grant_type</c>.</summary>
    public string? GrantType { get; init; }

    /// <summary><c>code</c>.</summary>
    public string? Code { get; init; }

    /// <summary><c>redirect_uri</c>, exactly as sent to authorize.</summary>
    public string? RedirectUri { get; init; }

    /// <summary><c>code_verifier</c> (PKCE S256).</summary>
    public string? CodeVerifier { get; init; }

    /// <summary><c>client_id</c>.</summary>
    public string? ClientId { get; init; }

    /// <summary><c>refresh_token</c>, for the refresh grant.</summary>
    public string? RefreshToken { get; init; }

    /// <summary><c>scope</c>, which the refresh grant accepts only when it names no more than was granted.</summary>
    public string? Scope { get; init; }

    /// <summary><c>client_assertion_type</c>.</summary>
    public string? ClientAssertionType { get; init; }

    /// <summary><c>client_assertion</c>.</summary>
    public string? ClientAssertion { get; init; }
}

/// <summary>The tokens a successful exchange returns.</summary>
/// <param name="AccessToken">The <c>at+jwt</c> access token.</param>
/// <param name="IdToken">The ID token, when <c>openid</c> was granted.</param>
/// <param name="ExpiresIn">The access token's lifetime in seconds.</param>
/// <param name="Scope">The granted scopes, space separated.</param>
/// <param name="RefreshToken">The refresh token, when <c>offline_access</c> was granted (bam.useraccounts#112).</param>
public sealed record TokenSet(string AccessToken, string? IdToken, int ExpiresIn, string Scope, string? RefreshToken = null);

/// <summary>
/// The outcome of a token request: tokens, or an HTTP status and OAuth error.  The description is
/// fixed text and never carries a code, token, proof or exception message.
/// </summary>
public sealed record TokenResult
{
    /// <summary>The HTTP status to answer with.</summary>
    public int Status { get; init; }

    /// <summary>The tokens, on success.</summary>
    public TokenSet? Tokens { get; init; }

    /// <summary>The OAuth <c>error</c>, on failure.</summary>
    public string? Error { get; init; }

    /// <summary>The <c>error_description</c>, on failure.</summary>
    public string? ErrorDescription { get; init; }

    /// <summary>How long the client should wait, for 429 and 503 answers.</summary>
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>What a failing store threw, for the host's log only; never returned.</summary>
    public Exception? StoreError { get; init; }

    /// <summary>Whether tokens were issued.</summary>
    public bool Succeeded => Tokens is not null;

    /// <summary>A 200 with tokens.</summary>
    public static TokenResult Issued(TokenSet tokens) => new TokenResult { Status = 200, Tokens = tokens };

    /// <summary>A failure.</summary>
    public static TokenResult Failed(int status, string error, string description, TimeSpan? retryAfter = null, Exception? storeError = null) =>
        new TokenResult { Status = status, Error = error, ErrorDescription = description, RetryAfter = retryAfter, StoreError = storeError };
}

/// <summary>OAuth error codes the token endpoint answers with.</summary>
public static class TokenErrors
{
    /// <summary>A missing, repeated or malformed parameter, or too many requests.</summary>
    public const string InvalidRequest = "invalid_request";

    /// <summary>Client authentication failed.</summary>
    public const string InvalidClient = "invalid_client";

    /// <summary>The code, redirect URI, verifier or passkey doesn't hold.</summary>
    public const string InvalidGrant = "invalid_grant";

    /// <summary>A grant type this endpoint doesn't serve.</summary>
    public const string UnsupportedGrantType = "unsupported_grant_type";

    /// <summary>A refresh asked for scopes the grant doesn't have (RFC 6749 §5.2).</summary>
    public const string InvalidScope = "invalid_scope";

    /// <summary>A missing or bad DPoP proof (RFC 9449 §5).</summary>
    public const string InvalidDpopProof = "invalid_dpop_proof";

    /// <summary>A store the endpoint needs is full or down.</summary>
    public const string TemporarilyUnavailable = "temporarily_unavailable";
}

/// <summary>A person's claims for ID tokens and userinfo.</summary>
/// <param name="Name">The display name, if any.</param>
/// <param name="Email">The email address, if any.</param>
public sealed record OidcPersonClaims(string? Name, string? Email);

/// <summary>Looks up a person's display name and email by handle.</summary>
public interface IOidcPersonClaims
{
    /// <summary>The person's claims, or null when the handle is unknown.</summary>
    /// <param name="handle">The person's handle.</param>
    OidcPersonClaims? Find(string handle);
}
