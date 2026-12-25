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
/// <c>GET {iss}/oauth/logout</c> checks the request (<see cref="EndSessionRequestValidator"/>).  A refused request is
/// answered here, signing nobody out and redirecting nowhere.  When the request carries an <c>id_token_hint</c> for the
/// person whose session cookie came with it, they're signed out and sent on: to the client's registered
/// <c>post_logout_redirect_uri</c> with <c>state</c>, or to this site's signed-out page.  When the cookie is
/// <c>SameSite=Lax</c> and none came, nobody is signed in here, so the person is just sent on.  Otherwise (no hint, a
/// hint for someone else, or a <c>Strict</c> cookie a cross-site visit can't carry) the logout page asks first, so a
/// forged link can't silently sign people out.
/// </para>
/// <para>
/// A cross-site <c>POST</c> never carries the SameSite cookie, so it can't show whose sign-in the hint ends, and a hint
/// alone isn't proof: anyone can hold an ID token of their own (#173 reviews).  So a <c>POST</c> is checked and sent on
/// as the same request by <c>GET</c> (303), a top-level navigation that carries a <c>Lax</c> cookie.
/// </para>
/// </summary>
public static class OidcLogoutEndpoints
{
    /// <summary>
    /// The longest query sent on by redirect to the logout route or page.  The browser's next request carries it in its
    /// request line, which Kestrel caps at 8 KB by default, so a longer one is refused here with a reason rather than
    /// failing there with a 414 (#173 review).  An ID token from this provider is about 1 KB.
    /// </summary>
    public const int MaxQueryLength = 7 * 1024;

    /// <summary>Handles <c>GET</c> and <c>POST /oauth/logout</c>.</summary>
    /// <param name="context">The request.</param>
    /// <param name="validator">The end-session validator.</param>
    /// <param name="session">The account session.</param>
    /// <param name="site">The account site options, for the signed-out page and the cookie's SameSite mode.</param>
    /// <param name="limits">The per-address limit the token and revocation routes use, since each hint costs a signature check.</param>
    /// <returns>A redirect, or the reason the request was refused.</returns>
    public static async Task<IResult> EndSessionAsync(HttpContext context, EndSessionRequestValidator validator, AccountSession session, AccountSiteOptions site, OidcRequestLimits limits)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (!limits.TryAddress(context))
        {
            context.Response.Headers.RetryAfter = ((long)Math.Ceiling(limits.RetryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return Results.Content($"{AuthorizationErrors.InvalidRequest}: Too many requests.", "text/plain", System.Text.Encoding.UTF8, StatusCodes.Status429TooManyRequests);
        }

        bool posted = HttpMethods.IsPost(context.Request.Method);
        IEnumerable<KeyValuePair<string, StringValues>> source = context.Request.Query;
        if (posted)
        {
            OidcTokenEndpoints.SmallForm read = await OidcTokenEndpoints.ReadSmallFormAsync(context);
            if (read.Form is null)
            {
                return Refused(read.Problem!);
            }

            source = read.Form;
        }

        Dictionary<string, IReadOnlyList<string>> parameters = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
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

        string query = QueryString.Create(parameters.SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value)))).Value ?? string.Empty;
        if (query.Length > MaxQueryLength)
        {
            return Refused("The request is too long.");
        }

        if (posted)
        {
            // The same request by GET, which carries a Lax cookie and so can tell whose sign-in the hint ends.
            context.Response.Headers.Location = OidcRoutes.EndSession + query;
            return Results.StatusCode(StatusCodes.Status303SeeOther);
        }

        string? handle = AccountPrincipal.Handle(context.User);
        if (context.User.Identity?.IsAuthenticated == true && handle is not null)
        {
            if (!check.EndsSignInOf(handle))
            {
                // No hint, or someone else's: ask.
                return Results.Redirect(OidcRoutes.Logout + query);
            }

            await session.SignOutAsync(context);
            Log.Info("OpenID logout: {0} signed out by client {1}", handle, check.Client?.ClientId ?? string.Empty);
            return Results.Redirect(check.NextUrl(site.SignedOutUrl));
        }

        if (site.Cookie.SameSite != SameSiteMode.Lax)
        {
            // A Strict cookie doesn't come on a visit from another site, so not seeing one proves nothing: the page asks,
            // and its button's same-site request carries the cookie.
            return Results.Redirect(OidcRoutes.Logout + query);
        }

        // A top-level GET carries a Lax cookie, so nobody is signed in here: nothing to sign out.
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
