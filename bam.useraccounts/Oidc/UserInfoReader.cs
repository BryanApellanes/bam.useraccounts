using System.Text.Json;
using Bam.Protocol;
using Newtonsoft.Json;

namespace Bam.UserAccounts.Oidc;

/// <summary>The outcome of <see cref="UserInfoReader.ReadAsync"/>.</summary>
public sealed record UserInfoResult
{
    /// <summary>The HTTP status.</summary>
    public int Status { get; init; }

    /// <summary>The claims, on success.</summary>
    public UserInfoClaims? Claims { get; init; }

    /// <summary>The <c>WWW-Authenticate</c> header for a 401 or 403 (RFC 6750 §3, RFC 9449 §7.1).</summary>
    public string? WwwAuthenticate { get; init; }

    /// <summary>The OAuth error for a 429 or 503 body.</summary>
    public string? Error { get; init; }

    /// <summary>How long to wait, for 429 and 503.</summary>
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>What a failing store threw, for the log only.</summary>
    public Exception? StoreError { get; init; }
}

/// <summary>
/// The userinfo answer (OIDC Core §5.3.2): <c>sub</c> always, <c>name</c> with the <c>profile</c>
/// scope, and <c>email</c> with the <c>email</c> scope, always with <c>email_verified: false</c> because
/// nothing verifies an account's email yet (bam.useraccounts#148 review).  Absent members are omitted.
/// </summary>
/// <param name="Sub">The person's handle.</param>
/// <param name="Name">Their display name, or null.</param>
/// <param name="Email">Their email, or null.</param>
/// <param name="EmailVerified">Whether the email is verified; set only when <paramref name="Email"/> is.</param>
public sealed record UserInfoClaims(
    [property: JsonProperty("sub")] string Sub,
    [property: JsonProperty("name", NullValueHandling = NullValueHandling.Ignore)] string? Name,
    [property: JsonProperty("email", NullValueHandling = NullValueHandling.Ignore)] string? Email,
    [property: JsonProperty("email_verified", NullValueHandling = NullValueHandling.Ignore)] bool? EmailVerified);

/// <summary>
/// Answers userinfo (OIDC Core §5.3; bam.useraccounts#111) for a DPoP-bound access token: the token
/// must be this issuer's <c>at+jwt</c>, unexpired, for the userinfo resource
/// (<see cref="OidcRoutes.UserInfo"/> under the issuer), sent with the <c>DPoP</c> scheme and a proof
/// for this request whose key is the token's <c>cnf.jkt</c> and whose <c>ath</c> is its hash.  Its
/// grant must be live and the token must carry <c>openid</c>.  It returns <c>sub</c>, plus
/// <c>name</c> with <c>profile</c> and <c>email</c> with <c>email</c>.
/// </summary>
public sealed class UserInfoReader
{
    private const string Challenge = "DPoP algs=\"ES256\"";

    private readonly OidcSigningKeys _keys;
    private readonly DpopProofVerifier _dpop;
    private readonly IGrantStore _grants;
    private readonly IOidcPersonClaims _people;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the reader.</summary>
    public UserInfoReader(OidcSigningKeys keys, DpopProofVerifier dpop, IGrantStore grants, IOidcPersonClaims people, OidcIssuerOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(dpop);
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(people);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _keys = keys;
        _dpop = dpop;
        _grants = grants;
        _people = people;
        _options = options;
        _clock = clock;
    }

    /// <summary>Reads the person's claims for a request.</summary>
    /// <param name="authorization">The <c>Authorization</c> header, or null.</param>
    /// <param name="dpopProof">The <c>DPoP</c> header, or null.</param>
    /// <param name="method">The request method.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The claims or the refusal.</returns>
    public async Task<UserInfoResult> ReadAsync(string? authorization, string? dpopProof, string method, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        if (string.IsNullOrEmpty(authorization))
        {
            return new UserInfoResult { Status = 401, WwwAuthenticate = Challenge };
        }

        if (!authorization.StartsWith("DPoP ", StringComparison.OrdinalIgnoreCase))
        {
            return Unauthorized("invalid_token", "the token is DPoP-bound; send it with the DPoP scheme");
        }

        string accessToken = authorization.Substring(5).Trim();
        CompactJws? token = _keys.Verify(accessToken, OidcTokenIssuer.AccessTokenType);
        DateTimeOffset now = _clock.GetUtcNow();
        string userInfo = _options.Url(OidcRoutes.UserInfo);
        if (token is null
            || token.HeaderString("typ") != OidcTokenIssuer.AccessTokenType
            || token.PayloadString("iss") != _options.Issuer
            || token.PayloadString("aud") != userInfo
            || !token.Payload.TryGetProperty("exp", out JsonElement exp) || !exp.TryGetInt64(out long expires) || now.ToUnixTimeSeconds() >= expires
            || token.PayloadString("sub") is not string sub
            || token.PayloadString("sid") is not string sid
            || !token.Payload.TryGetProperty("cnf", out JsonElement cnf) || cnf.ValueKind != JsonValueKind.Object
            || !cnf.TryGetProperty("jkt", out JsonElement jktElement) || jktElement.ValueKind != JsonValueKind.String)
        {
            return Unauthorized("invalid_token", "the access token isn't valid here");
        }

        if (string.IsNullOrEmpty(dpopProof))
        {
            return Unauthorized("invalid_dpop_proof", "a DPoP proof is required");
        }

        DpopProofResult proof = await _dpop.VerifyAsync(dpopProof, method, new Uri(userInfo), accessToken, cancellationToken).ConfigureAwait(false);
        switch (proof.Status)
        {
            case DpopProofStatus.Valid:
                break;
            case DpopProofStatus.KeyQuotaExceeded:
                return new UserInfoResult { Status = 429, Error = TokenErrors.InvalidRequest, RetryAfter = TimeSpan.FromSeconds(10) };
            case DpopProofStatus.NonceStoreFull:
            case DpopProofStatus.NonceStoreUnavailable:
                return new UserInfoResult { Status = 503, Error = TokenErrors.TemporarilyUnavailable, RetryAfter = TimeSpan.FromSeconds(5), StoreError = proof.StoreError };
            default:
                return Unauthorized("invalid_dpop_proof", "the DPoP proof isn't valid");
        }

        string jkt = jktElement.GetString()!;
        GrantRecord? grant = await _grants.FindAsync(sid).ConfigureAwait(false);
        if (proof.Proof!.Jkt != jkt || grant is null || !grant.LiveAt(now) || grant.Jkt != jkt || grant.Handle != sub)
        {
            return Unauthorized("invalid_token", "the access token isn't valid here");
        }

        string[] scopes = (token.PayloadString("scope") ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!scopes.Contains(OidcScopes.OpenId))
        {
            return new UserInfoResult { Status = 403, WwwAuthenticate = Challenge + ", error=\"insufficient_scope\"" };
        }

        bool wantsName = scopes.Contains(OidcScopes.Profile);
        bool wantsEmail = scopes.Contains(OidcScopes.Email);
        OidcPersonClaims? person = wantsName || wantsEmail ? _people.Find(sub) : null;
        string? name = wantsName && !string.IsNullOrEmpty(person?.Name) ? person.Name : null;
        string? email = wantsEmail && !string.IsNullOrEmpty(person?.Email) ? person.Email : null;
        return new UserInfoResult { Status = 200, Claims = new UserInfoClaims(sub, name, email, email is null ? null : false) };
    }

    private static UserInfoResult Unauthorized(string error, string description) =>
        new UserInfoResult { Status = 401, WwwAuthenticate = $"{Challenge}, error=\"{error}\", error_description=\"{description}\"" };
}
