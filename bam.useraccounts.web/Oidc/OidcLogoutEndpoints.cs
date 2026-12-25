using Bam.Logging;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>What the logout page posts: the end-session query it was shown.</summary>
public sealed class LogoutDecisionRequest
{
    /// <summary>The end-session request's query string, starting with <c>?</c>, exactly as the page received it.</summary>
    public string Query { get; set; } = string.Empty;
}

/// <summary>Where the logout page goes after signing the person out.</summary>
public sealed class LogoutDecisionResponse
{
    /// <summary>The client's registered <c>post_logout_redirect_uri</c> with <c>state</c>, or this site's signed-out page.</summary>
    public string NextUrl { get; set; } = string.Empty;
}

/// <summary>
/// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0; bam.useraccounts#161).
/// <para>
/// <c>GET</c> or <c>POST {iss}/oauth/logout</c> checks the request (<see cref="EndSessionRequestValidator"/>).  A
/// refused request is answered here, signing nobody out and redirecting nowhere.  When the request carries an
/// <c>id_token_hint</c> for the person signed in, or nobody's session is visible, the person is signed out and sent
/// on: to the client's registered <c>post_logout_redirect_uri</c> with <c>state</c>, or to this site's signed-out page.
/// Otherwise (no hint, or a hint for someone else) the logout page asks first, so a forged link can't silently sign
/// people out.
/// </para>
/// <para>
/// The session cookie is SameSite, so a cross-site <c>POST</c> arrives without it.  With a valid hint the cookie is
/// cleared anyway (the response's <c>Set-Cookie</c> still applies); without one, the logout page is shown, since it's
/// reached by a top-level <c>GET</c> that does carry the cookie and so sees whether anyone is signed in.
/// </para>
/// </summary>
public static class OidcLogoutEndpoints
{
    /// <summary>The longest query the logout page passes on, well above any valid end-session request.</summary>
    public const int MaxQueryLength = 16384;

    /// <summary>Handles <c>GET</c> and <c>POST /oauth/logout</c>.</summary>
    /// <param name="context">The request.</param>
    /// <param name="validator">The end-session validator.</param>
    /// <param name="session">The account session.</param>
    /// <param name="site">The account site options, for the signed-out page.</param>
    /// <returns>A redirect, or the reason the request was refused.</returns>
    public static async Task<IResult> EndSessionAsync(HttpContext context, EndSessionRequestValidator validator, AccountSession session, AccountSiteOptions site)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        Dictionary<string, IReadOnlyList<string>> parameters = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        IEnumerable<KeyValuePair<string, StringValues>> source = context.Request.Query;
        if (HttpMethods.IsPost(context.Request.Method))
        {
            if (!context.Request.HasFormContentType)
            {
                return Refused("The request must be form-encoded.");
            }

            source = await context.Request.ReadFormAsync();
        }

        foreach (KeyValuePair<string, StringValues> pair in source)
        {
            parameters[pair.Key] = pair.Value.Select(value => value ?? string.Empty).ToList();
        }

        EndSessionCheck check = await validator.ValidateAsync(parameters);
        if (check.Kind != EndSessionCheckKind.Valid)
        {
            Log.Info("OpenID logout refused: {0}", check.ErrorDescription ?? string.Empty);
            return Refused(check.ErrorDescription!);
        }

        string? handle = AccountPrincipal.Handle(context.User);
        bool signedIn = context.User.Identity?.IsAuthenticated == true && handle is not null;
        bool proven = signedIn ? check.EndsSignInOf(handle!) : check.HasHint;
        if (!proven)
        {
            // Ask first: no hint, a hint for someone else, or a cross-site POST that couldn't show whether anyone is signed in.
            string query = QueryString.Create(parameters.SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value)))).Value ?? string.Empty;
            if (query.Length > MaxQueryLength)
            {
                return Refused("The request is too long.");
            }

            return Results.Redirect(OidcRoutes.Logout + query);
        }

        await session.SignOutAsync(context);
        Log.Info("OpenID logout: {0} signed out by client {1}", handle ?? "(no visible session)", check.Client?.ClientId ?? string.Empty);
        return Results.Redirect(check.NextUrl(site.SignedOutUrl));
    }

    /// <summary>
    /// <c>POST /account/logout/decision</c>: the person pressed "Sign out" on the logout page.  It re-checks the request
    /// rather than trusting the page, accepts only a same-site request from this site's own origin (as the consent
    /// decision does), signs the person out and says where to go.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <param name="validator">The end-session validator.</param>
    /// <param name="session">The account session.</param>
    /// <param name="site">The account site options.</param>
    /// <param name="passkeys">The passkey options, for the site's own origins.</param>
    /// <returns>The next URL, or a refusal.</returns>
    public static async Task<IResult> DecideAsync(HttpContext context, EndSessionRequestValidator validator, AccountSession session, AccountSiteOptions site, PasskeyOptions passkeys)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!OidcConsentEndpoint.FromOwnSite(context.Request, passkeys))
        {
            Log.Warn("OpenID logout decision refused: missing {0} header, or not from this site's own origin", AccountRoutes.RequestHeader);
            return AccountEndpoints.Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.RequestRefused, site.Strings.ActionFailedMessage);
        }

        LogoutDecisionRequest? body = await AccountEndpoints.ReadAsync<LogoutDecisionRequest>(context.Request);
        if (body is null || body.Query is null || body.Query.Length > MaxQueryLength || (body.Query.Length > 0 && body.Query[0] != '?'))
        {
            return AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.BadRequest, site.Strings.ActionFailedMessage);
        }

        EndSessionCheck check = await validator.ValidateAsync(Parse(body.Query));
        if (check.Kind != EndSessionCheckKind.Valid)
        {
            return AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.BadRequest, site.Strings.ActionFailedMessage);
        }

        string? handle = AccountPrincipal.Handle(context.User);
        await session.SignOutAsync(context);
        Log.Info("OpenID logout: {0} chose to sign out for client {1}", handle ?? "(not signed in)", check.Client?.ClientId ?? string.Empty);
        return AccountEndpoints.Json(new LogoutDecisionResponse { NextUrl = check.NextUrl(site.SignedOutUrl) });
    }

    /// <summary>Parses a query string into the validator's shape.</summary>
    /// <param name="query">The query, starting with <c>?</c>, or empty.</param>
    /// <returns>The parameters.</returns>
    internal static Dictionary<string, IReadOnlyList<string>> Parse(string query)
    {
        Dictionary<string, IReadOnlyList<string>> parameters = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, StringValues> pair in QueryHelpers.ParseQuery(query))
        {
            parameters[pair.Key] = pair.Value.Select(value => value ?? string.Empty).ToList();
        }

        return parameters;
    }

    private static IResult Refused(string description)
    {
        return Results.Content($"{AuthorizationErrors.InvalidRequest}: {description}", "text/plain", System.Text.Encoding.UTF8, StatusCodes.Status400BadRequest);
    }
}
