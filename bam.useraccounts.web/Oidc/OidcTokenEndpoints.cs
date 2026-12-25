using System.Globalization;
using Bam.Logging;
using Bam.UserAccounts.Oidc;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;
using Newtonsoft.Json;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// The token and userinfo routes (bam.useraccounts#111): HTTP only.  The checks live in
/// <see cref="TokenExchange"/> and <see cref="UserInfoReader"/>; these parse the request, refuse
/// repeated parameters and oversized bodies, apply the per-address limit before any proof is
/// verified, and write the answer with <c>Cache-Control: no-store</c>.
/// </summary>
internal static class OidcTokenEndpoints
{
    /// <summary>The largest token request body read.</summary>
    public const int MaxTokenBody = 16 * 1024;

    private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings { NullValueHandling = NullValueHandling.Ignore };

    // POST /oauth/token
    public static async Task<IResult> TokenAsync(HttpContext context, TokenExchange exchange, RefreshExchange refresh, OidcRequestLimits limits, RegisteredOidcClients registered)
    {
        NoStore(context);
        if (!limits.TryAddress(context))
        {
            return Error(context, TokenResult.Failed(429, TokenErrors.InvalidRequest, "Too many requests.", limits.RetryAfter));
        }

        SmallForm read = await ReadSmallFormAsync(context);
        if (read.Form is null)
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidRequest, read.Problem!));
        }

        IFormCollection form = read.Form;

        if (form.Any(pair => pair.Value.Count > 1))
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidRequest, "A parameter is repeated."));
        }

        StringValues proofs = context.Request.Headers["DPoP"];
        if (proofs.Count > 1)
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidDpopProof, "Send one DPoP proof."));
        }

        TokenRequest request = new TokenRequest
        {
            GrantType = Single(form, "grant_type"),
            Code = Single(form, "code"),
            RedirectUri = Single(form, "redirect_uri"),
            CodeVerifier = Single(form, "code_verifier"),
            ClientId = Single(form, "client_id"),
            ClientAssertionType = Single(form, "client_assertion_type"),
            ClientAssertion = Single(form, "client_assertion"),
            RefreshToken = Single(form, "refresh_token"),
            Scope = Single(form, "scope"),
        };
        TokenResult result;
        try
        {
            string? proof = proofs.Count == 1 ? proofs[0] : null;
            result = request.GrantType == TokenRequest.RefreshTokenGrant
                ? await refresh.RefreshAsync(request, proof, context.RequestAborted)
                : await exchange.ExchangeAsync(request, proof, context.RequestAborted);
        }
        catch (Exception e) when (e is not OperationCanceledException || !context.RequestAborted.IsCancellationRequested)
        {
            // A store, the credential repository or the signing key failed: fixed text, never the message (#144 review).
            Log.Warn("OpenID token request failed: {0}", e.GetType().Name);
            return Error(context, TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5)));
        }
        if (!result.Succeeded)
        {
            return Error(context, result);
        }

        OidcEndpoints.MarkUsed(registered, request.ClientId);
        TokenSet tokens = result.Tokens!;
        TokenResponse body = new TokenResponse(tokens.AccessToken, "DPoP", tokens.ExpiresIn, tokens.Scope, tokens.IdToken, tokens.RefreshToken);
        return Results.Content(JsonConvert.SerializeObject(body, Settings), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
    }

    // POST /oauth/revoke (RFC 7009; #112): the client authenticates as at the token endpoint, and the answer is 200 whether
    // or not the token was known, so the route can't be used to test tokens.
    public static async Task<IResult> RevokeAsync(HttpContext context, ClientAuthentication clients, GrantRevocation revocation, OidcRequestLimits limits)
    {
        NoStore(context);
        if (!limits.TryAddress(context))
        {
            return Error(context, TokenResult.Failed(429, TokenErrors.InvalidRequest, "Too many requests.", limits.RetryAfter));
        }

        SmallForm read = await ReadSmallFormAsync(context);
        if (read.Form is null)
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidRequest, read.Problem!));
        }

        IFormCollection form = read.Form;

        if (form.Any(pair => pair.Value.Count > 1))
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidRequest, "A parameter is repeated."));
        }

        string? token = Single(form, "token");
        if (string.IsNullOrEmpty(token) || token.Length > 4096)
        {
            return Error(context, TokenResult.Failed(400, TokenErrors.InvalidRequest, "Send the token to revoke."));
        }

        try
        {
            ClientCheck client = await clients.AuthenticateAsync(new TokenRequest
            {
                ClientId = Single(form, "client_id"),
                ClientAssertionType = Single(form, "client_assertion_type"),
                ClientAssertion = Single(form, "client_assertion"),
            }, context.RequestAborted);
            if (client.Failure is not null)
            {
                return Error(context, client.Failure);
            }

            await revocation.RevokeTokenAsync(token, Single(form, "token_type_hint"), client.Client!.ClientId);
        }
        catch (Exception e) when (e is not OperationCanceledException || !context.RequestAborted.IsCancellationRequested)
        {
            Log.Warn("OpenID revocation failed: {0}", e.GetType().Name);
            return Error(context, TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5)));
        }

        return Results.Ok();
    }

    // GET or POST /oauth/userinfo
    public static async Task<IResult> UserInfoAsync(HttpContext context, UserInfoReader reader, OidcRequestLimits limits)
    {
        NoStore(context);
        if (!limits.TryAddress(context))
        {
            return Error(context, TokenResult.Failed(429, TokenErrors.InvalidRequest, "Too many requests.", limits.RetryAfter));
        }

        StringValues authorization = context.Request.Headers.Authorization;
        StringValues proofs = context.Request.Headers["DPoP"];
        UserInfoResult result;
        try
        {
            result = await reader.ReadAsync(
                authorization.Count == 1 ? authorization[0] : null,
                proofs.Count == 1 ? proofs[0] : null,
                context.Request.Method,
                context.RequestAborted);
        }
        catch (Exception e) when (e is not OperationCanceledException || !context.RequestAborted.IsCancellationRequested)
        {
            Log.Warn("OpenID userinfo failed: {0}", e.GetType().Name);
            return Error(context, TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5)));
        }
        if (result.StoreError is not null)
        {
            Log.Warn("OpenID userinfo refused: the DPoP nonce store failed ({0})", result.StoreError.GetType().Name);
        }

        if (result.WwwAuthenticate is not null)
        {
            context.Response.Headers.WWWAuthenticate = result.WwwAuthenticate;
        }

        if (result.Status == StatusCodes.Status200OK)
        {
            return Results.Content(JsonConvert.SerializeObject(result.Claims, Settings), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
        }

        if (result.Error is not null)
        {
            return Error(context, TokenResult.Failed(result.Status, result.Error, result.Status == 429 ? "Too many requests." : "Try again shortly.", result.RetryAfter));
        }

        return Results.StatusCode(result.Status);
    }

    private static IResult Error(HttpContext context, TokenResult result)
    {
        if (result.StoreError is not null)
        {
            Log.Warn("OpenID token request refused: a store failed ({0})", result.StoreError.GetType().Name);
        }

        if (result.RetryAfter is TimeSpan wait)
        {
            context.Response.Headers.RetryAfter = ((int)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }

        if (result.Status == StatusCodes.Status401Unauthorized)
        {
            // RFC 6749 §5.2: a 401 for invalid_client names the scheme the client should use.
            context.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_client\"";
        }

        string body = JsonConvert.SerializeObject(new OAuthError(result.Error ?? TokenErrors.InvalidRequest, result.ErrorDescription), Settings);
        return Results.Content(body, "application/json", System.Text.Encoding.UTF8, result.Status);
    }

    /// <summary>
    /// Reads a form body of at most <see cref="MaxTokenBody"/> for the provider's anonymous form routes (token, revoke,
    /// logout): the length is checked before reading and capped while reading, and an unreadable form is a problem to
    /// report as a 400, never an exception (#173 review).
    /// </summary>
    /// <param name="context">The request.</param>
    /// <returns>The form, or why it can't be read.</returns>
    internal static async Task<SmallForm> ReadSmallFormAsync(HttpContext context)
    {
        if (!context.Request.HasFormContentType || context.Request.ContentLength > MaxTokenBody)
        {
            return new SmallForm(null, "Send the request as a form of at most 16 KB.");
        }

        IHttpMaxRequestBodySizeFeature? size = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (size is not null && !size.IsReadOnly)
        {
            size.MaxRequestBodySize = MaxTokenBody;
        }

        try
        {
            return new SmallForm(await context.Request.ReadFormAsync(context.RequestAborted), null);
        }
        catch (Exception e) when (e is InvalidDataException || e is BadHttpRequestException || e is IOException)
        {
            return new SmallForm(null, "The form can't be read.");
        }
    }

    /// <summary>A form read by <see cref="ReadSmallFormAsync"/>, or the problem that stopped it.</summary>
    /// <param name="Form">The form, when it was read.</param>
    /// <param name="Problem">Why it wasn't.</param>
    internal sealed record SmallForm(IFormCollection? Form, string? Problem);

    private static void NoStore(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }

    private static string? Single(IFormCollection form, string name) => form.TryGetValue(name, out StringValues value) && value.Count == 1 ? value[0] : null;

    private sealed record TokenResponse(
        [property: JsonProperty("access_token")] string AccessToken,
        [property: JsonProperty("token_type")] string TokenType,
        [property: JsonProperty("expires_in")] int ExpiresIn,
        [property: JsonProperty("scope")] string Scope,
        [property: JsonProperty("id_token")] string? IdToken,
        [property: JsonProperty("refresh_token")] string? RefreshToken);

    private sealed record OAuthError(
        [property: JsonProperty("error")] string Error,
        [property: JsonProperty("error_description")] string? ErrorDescription);
}
