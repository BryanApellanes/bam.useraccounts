using Bam.Logging;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>What the consent page posts: the authorize query it was shown, and the person's answer.</summary>
public sealed class ConsentDecisionRequest
{
    /// <summary>The authorize request's query string, starting with <c>?</c>, exactly as the page received it.</summary>
    public string Query { get; set; } = string.Empty;

    /// <summary>True to approve, false to deny.</summary>
    public bool Approve { get; set; }
}

/// <summary>Where the page goes next.</summary>
public sealed class ConsentDecisionResponse
{
    /// <summary>
    /// After approving, the same authorize request on this site, which now finds the consent and
    /// issues the code.  After denying, the client's registered redirect URI with
    /// <c>error=access_denied</c>, <c>state</c> and <c>iss</c>.
    /// </summary>
    public string NextUrl { get; set; } = string.Empty;
}

/// <summary>
/// <c>POST /account/consent/decision</c> (bam.sites#193): records the person's answer on the consent page.
/// It re-validates the whole authorize request rather than trusting the page, so the client,
/// redirect URI, resource and scopes approved are the ones the provider would honour.  It accepts
/// only a same-site request from this site's own origins (the account header, an <c>Origin</c>
/// that is this host or one of its passkey origins, and never a related origin), from a person
/// whose passkey is still registered.
/// </summary>
public static class OidcConsentEndpoint
{
    /// <summary>The longest query accepted, well above any valid authorize request.</summary>
    public const int MaxQueryLength = 16384;

    /// <summary>Handles the post.</summary>
    /// <param name="context">The request.</param>
    /// <param name="validator">The authorize request validator.</param>
    /// <param name="store">The consent store.</param>
    /// <param name="session">The account session.</param>
    /// <param name="site">The account site options.</param>
    /// <param name="passkeys">The passkey options, for the site's own origins.</param>
    /// <param name="options">The issuer options.</param>
    /// <param name="consentGiven">The consent tickets, so a <c>prompt=consent</c> request comes back once.</param>
    /// <param name="clock">The clock.</param>
    /// <returns>The next URL, or a refusal.</returns>
    public static async Task<IResult> DecideAsync(HttpContext context, AuthorizationRequestValidator validator, IConsentStore store, AccountSession session, AccountSiteOptions site, PasskeyOptions passkeys, OidcIssuerOptions options, ConsentGivenTickets consentGiven, TimeProvider clock)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!FromOwnSite(context.Request, passkeys))
        {
            Log.Warn("OpenID consent refused: missing {0} header, or not from this site's own origin", AccountRoutes.RequestHeader);
            return AccountEndpoints.Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.RequestRefused, site.Strings.ActionFailedMessage);
        }
        string? handle = AccountPrincipal.Handle(context.User);
        string? credentialId = AccountPrincipal.CredentialId(context.User);
        if (context.User.Identity?.IsAuthenticated != true || handle is null || credentialId is null || !session.StillHeld(handle, credentialId))
        {
            return AccountEndpoints.Refusal(StatusCodes.Status401Unauthorized, AccountErrorCodes.NotSignedIn, site.Strings.ActionFailedMessage);
        }
        ConsentDecisionRequest? body = await AccountEndpoints.ReadAsync<ConsentDecisionRequest>(context.Request);
        if (body is null || string.IsNullOrEmpty(body.Query) || body.Query[0] != '?' || body.Query.Length > MaxQueryLength)
        {
            return AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.BadRequest, site.Strings.ActionFailedMessage);
        }
        Dictionary<string, IReadOnlyList<string>> query = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, StringValues> pair in QueryHelpers.ParseQuery(body.Query))
        {
            query[pair.Key] = pair.Value.Select(value => value ?? string.Empty).ToList();
        }
        AuthorizationRequestCheck check = await validator.ValidateAsync(query);
        if (check.Kind != AuthorizationCheckKind.Valid)
        {
            return AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.BadRequest, site.Strings.ActionFailedMessage);
        }
        AuthorizationRequest request = check.Request!;
        if (!body.Approve)
        {
            Log.Info("OpenID consent: {0} denied client {1} for {2}", handle, request.Client.ClientId, request.Resource.Resource);
            string denied = OidcEndpoints.BackUrl(request.RedirectUri, options, request.State, ("error", AuthorizationErrors.AccessDenied), ("error_description", "The person did not approve this client."));
            return AccountEndpoints.Json(new ConsentDecisionResponse { NextUrl = denied });
        }
        store.Approve(handle, request.Client.ClientId, request.Resource.Resource, request.Scopes, clock.GetUtcNow().UtcDateTime, request.ReturnTarget);
        Log.Info("OpenID consent: {0} approved client {1} for {2} ({3})", handle, request.Client.ClientId, request.Resource.Resource, string.Join(" ", request.Scopes));
        // prompt=consent would ask again on the way back; the ticket says this person just answered (bam.useraccounts#134).
        string next = OidcRoutes.Authorize + AuthorizeQuery.Without(query, ConsentGivenTickets.Parameter);
        if (request.PromptConsent)
        {
            next += (next.Contains('?', StringComparison.Ordinal) ? "&" : "?") + ConsentGivenTickets.Parameter + "=" + Uri.EscapeDataString(consentGiven.Issue(query, handle));
        }
        return AccountEndpoints.Json(new ConsentDecisionResponse { NextUrl = next });
    }

    // The account header (a cross-site page can't send it without a preflight this site never
    // answers), an Origin that is exactly this site, and no cross-site fetch metadata.  Unlike the
    // account endpoints, a related origin doesn't count: another site may sign in with these
    // passkeys, but it must never approve a client on the person's behalf; nor does an app origin
    // (android:apk-key-hash), which no browser page sends.
    internal static bool FromOwnSite(HttpRequest request, PasskeyOptions passkeys)
    {
        if (string.IsNullOrWhiteSpace(request.Headers[AccountRoutes.RequestHeader]))
        {
            return false;
        }
        string? fetchSite = request.Headers["Sec-Fetch-Site"];
        if (!string.IsNullOrEmpty(fetchSite) && !string.Equals(fetchSite, "same-origin", StringComparison.Ordinal))
        {
            return false;
        }
        string? origin = request.Headers.Origin;
        if (string.IsNullOrEmpty(origin))
        {
            return false;
        }
        string own = request.Scheme + "://" + request.Host.Value;
        return string.Equals(origin, own, StringComparison.OrdinalIgnoreCase) || passkeys.AllowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase);
    }
}
