using Bam.Logging;
using Bam.Protocol;
using Bam.UserAccounts.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// The OpenID provider's HTTP surface (threeheadz-tracker#84).  bam.useraccounts#109 maps the
/// public metadata: the discovery document at both well-known paths and the JWKS.  They are
/// public, carry no secrets and are fetched cross-origin by browser clients, so they answer
/// any origin without credentials and may be cached for <see cref="OidcIssuerOptions.MetadataMaxAge"/>.
/// </summary>
public static class OidcEndpoints
{
    private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings { NullValueHandling = NullValueHandling.Ignore };

    /// <summary>Maps the provider's routes after checking its prerequisites (<see cref="OidcWebRegistration.VerifyPrerequisites"/>).</summary>
    /// <param name="routes">The host's routes.</param>
    /// <returns>The routes.</returns>
    public static IEndpointRouteBuilder MapOidc(this IEndpointRouteBuilder routes)
    {
        ArgumentNullException.ThrowIfNull(routes);
        OidcWebRegistration.VerifyPrerequisites(routes.ServiceProvider);
        routes.MapGet(OidcRoutes.OpenIdConfiguration, Discovery).WithMetadata(new AnonymousAccessAttribute());
        routes.MapGet(OidcRoutes.AuthorizationServerMetadata, Discovery).WithMetadata(new AnonymousAccessAttribute());
        routes.MapGet(OidcRoutes.Jwks, Jwks).WithMetadata(new AnonymousAccessAttribute());
        routes.MapGet(OidcRoutes.Authorize, AuthorizeAsync).WithMetadata(new AnonymousAccessAttribute());
        routes.MapPost(OidcRoutes.ConsentDecision, OidcConsentEndpoint.DecideAsync).WithMetadata(new AnonymousAccessAttribute());
        routes.MapPost(OidcRoutes.Token, OidcTokenEndpoints.TokenAsync).WithMetadata(new AnonymousAccessAttribute());
        routes.MapPost(OidcRoutes.Revoke, OidcTokenEndpoints.RevokeAsync).WithMetadata(new AnonymousAccessAttribute());
        // RP-initiated logout (bam.useraccounts#161): GET or POST, and the logout page's answer.
        routes.MapMethods(OidcRoutes.EndSession, new[] { Microsoft.AspNetCore.Http.HttpMethods.Get, Microsoft.AspNetCore.Http.HttpMethods.Post }, OidcLogoutEndpoints.EndSessionAsync).WithMetadata(new AnonymousAccessAttribute()).DisableAntiforgery();
        routes.MapPost(OidcRoutes.LogoutDecision, OidcLogoutEndpoints.DecideAsync).WithMetadata(new AnonymousAccessAttribute());
        OidcConnectedAppsEndpoints.Map(routes);
        routes.MapMethods(OidcRoutes.UserInfo, new[] { Microsoft.AspNetCore.Http.HttpMethods.Get, Microsoft.AspNetCore.Http.HttpMethods.Post }, OidcTokenEndpoints.UserInfoAsync).WithMetadata(new AnonymousAccessAttribute());
        // Client registration (bam.useraccounts#113) exists only when the owner has opened it for a resource.
        if (routes.ServiceProvider.GetRequiredService<OidcIssuerOptions>().RegistrationEnabled)
        {
            routes.MapPost(OidcRoutes.Register, OidcRegistrationEndpoint.RegisterAsync).WithMetadata(new AnonymousAccessAttribute());
            routes.MapMethods(OidcRoutes.Register, new[] { Microsoft.AspNetCore.Http.HttpMethods.Options }, OidcRegistrationEndpoint.Preflight).WithMetadata(new AnonymousAccessAttribute());
        }
        return routes;
    }

    private static IResult Discovery(HttpContext context, DiscoveryDocument document, OidcIssuerOptions options)
    {
        return Metadata(context, document, options);
    }

    private static IResult Jwks(HttpContext context, OidcSigningKeys keys, OidcIssuerOptions options)
    {
        JwksDocument document;
        try
        {
            document = keys.Jwks();
        }
        catch (InvalidOperationException)
        {
            // The key was removed or damaged after start: say so without caching the failure.
            // Same CORS as the success path, so a browser client can read the error rather than an opaque CORS failure.
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.AccessControlAllowOrigin = "*";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            return Results.Content("{\"error\":\"temporarily_unavailable\"}", "application/json", System.Text.Encoding.UTF8, StatusCodes.Status503ServiceUnavailable);
        }
        return Metadata(context, document, options);
    }

    // GET /oauth/authorize (bam.useraccounts#110): validate, make sure the person is signed in
    // with a passkey, ask the consent decision, then send a single-use code back to the client.
    private static async Task<IResult> AuthorizeAsync(HttpContext context, AuthorizationRequestValidator validator, AuthorizationCodes codes, IConsentDecision consent, AccountSession session, OidcIssuerOptions options, FreshSignInTickets fresh, ConsentGivenTickets consentGiven, TimeProvider clock, OidcRequestLimits limits, RegisteredOidcClients registered)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        Dictionary<string, IReadOnlyList<string>> query = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues> pair in context.Request.Query)
        {
            query[pair.Key] = pair.Value.Select(value => value ?? string.Empty).ToList();
        }
        AuthorizationRequestCheck check = await validator.ValidateAsync(query);
        if (check.Kind == AuthorizationCheckKind.ShowError)
        {
            // The redirect URI isn't trusted: never redirect, say what's wrong here.
            return Results.Content($"{check.Error}: {check.ErrorDescription}", "text/plain", System.Text.Encoding.UTF8, StatusCodes.Status400BadRequest);
        }
        if (check.Kind == AuthorizationCheckKind.RedirectError)
        {
            return Back(check.RedirectUri!, options, check.State, ("error", check.Error!), ("error_description", check.ErrorDescription!));
        }
        AuthorizationRequest request = check.Request!;
        string? handle = AccountPrincipal.Handle(context.User);
        string? credentialId = AccountPrincipal.CredentialId(context.User);
        DateTimeOffset? signedInAt = AuthTime(context.User);
        // A session without a readable auth_time can't show how old it is, so it doesn't count (bam.useraccounts#124).
        bool signedIn = context.User.Identity?.IsAuthenticated == true && handle is not null && credentialId is not null && signedInAt is not null;
        if (signedIn && !session.StillHeld(handle!, credentialId!))
        {
            // The cookie is only rechecked every RevalidateEvery; a code is a new grant, so check
            // now that the session's passkey is still registered, and end the session if not.
            Log.Info("OpenID authorization for {0} refused: the session's passkey is no longer registered", handle!);
            await session.SignOutAsync(context);
            signedIn = false;
        }
        bool asksForFresh = request.PromptLogin || request.MaxAge is not null;
        if (!signedIn)
        {
            if (request.PromptNone)
            {
                return Fail(request, options, AuthorizationErrors.LoginRequired, "The person is not signed in.");
            }
            // Sign in with a passkey, then come back to this same request.  When the client asked
            // for a fresh sign-in, the ticket lets that sign-in count when the person returns.
            return SignInAgain(context, query, fresh, asksForFresh);
        }
        DateTimeOffset authTime = signedInAt!.Value;
        if (request.NeedsFreshSignIn(authTime, clock.GetUtcNow()) && !fresh.SignedInFreshFor(query, authTime))
        {
            if (request.PromptNone)
            {
                return Fail(request, options, AuthorizationErrors.LoginRequired, "The person's sign-in is older than max_age.");
            }
            return SignInAgain(context, query, fresh, ticket: true);
        }
        // prompt=consent asks again whatever the store holds, unless this person approved this very
        // request just now on the consent page (bam.useraccounts#134); prompt=none can't be combined with it.
        bool askAgain = request.PromptConsent && !consentGiven.GivenFor(query, handle!);
        if (askAgain || await consent.DecideAsync(handle!, request) != ConsentAnswer.Approved)
        {
            if (request.PromptNone)
            {
                return Fail(request, options, AuthorizationErrors.ConsentRequired, "The person has not approved this client yet.");
            }
            // Ask on the consent page (bam.sites#193), carrying the query, fresh_signin included, so
            // approving comes straight back here.  A stale consent ticket is left behind.
            return Results.Redirect(OidcRoutes.Consent + AuthorizeQuery.Without(query, ConsentGivenTickets.Parameter));
        }
        if (!limits.TryPerson(handle!))
        {
            // Redeemed codes are remembered to catch reuse, so a person looping authorize and token is bounded here (bam.useraccounts#129 review).
            Log.Warn("OpenID authorization for {0} refused: over the per-person code limit", handle!);
            return Fail(request, options, AuthorizationErrors.TemporarilyUnavailable, "Too many sign-ins for this person; wait a minute.");
        }
        string? code = await codes.IssueAsync(new AuthorizationCodeContext
        {
            ClientId = request.Client.ClientId,
            RedirectUri = request.RedirectUri,
            CodeChallenge = request.CodeChallenge,
            DpopJkt = request.DpopJkt,
            Nonce = request.Nonce,
            Scopes = request.Scopes,
            Resource = request.Resource.Resource,
            Handle = handle!,
            CredentialId = credentialId!,
            AuthTime = authTime
        });
        if (code is null)
        {
            Log.Warn("OpenID authorization for {0} refused: the person already holds {1} unredeemed codes", handle!, options.MaxLiveCodesPerPerson);
            return Fail(request, options, AuthorizationErrors.TemporarilyUnavailable, "Too many sign-ins are in progress for this person; finish or wait a minute.");
        }
        MarkUsed(registered, request.Client.ClientId);
        return Back(request.RedirectUri, options, request.State, ("code", code));
    }

    /// <summary>
    /// Records that a client got a code or a token, so a registered client doesn't expire while it's in use
    /// (bam.useraccounts#113).  A store failure is logged and never fails the request that used the client.
    /// </summary>
    /// <param name="registered">The client lookup.</param>
    /// <param name="clientId">The client's id.</param>
    internal static void MarkUsed(RegisteredOidcClients registered, string? clientId)
    {
        if (string.IsNullOrEmpty(clientId))
        {
            return;
        }
        try
        {
            registered.MarkUsed(clientId);
        }
        catch (Exception e)
        {
            Log.Warn("OpenID client {0} couldn't be marked used: {1}", clientId, e.GetType().Name);
        }
    }

    // Sends the person to the passkey sign-in page with this request as the way back, carrying a
    // fresh-sign-in ticket when the client asked for one (bam.useraccounts#124).  The page always
    // asks for a passkey, even when a session cookie exists, and replaces the cookie.
    private static IResult SignInAgain(HttpContext context, IReadOnlyDictionary<string, IReadOnlyList<string>> query, FreshSignInTickets fresh, bool ticket)
    {
        string back = context.Request.Path + FreshSignInTickets.WithoutTicket(query);
        if (ticket)
        {
            back += (back.Contains('?') ? "&" : "?") + FreshSignInTickets.Parameter + "=" + Uri.EscapeDataString(fresh.Issue(query));
        }
        return Results.Redirect(AccountRoutes.WithReturnUrl(AccountRoutes.SignIn, back));
    }

    // Answers an authorize error after the request was validated.  A client that registered itself has a redirect URI
    // nobody vouches for, so its errors are shown here rather than redirected (RFC 9700 section 4.11.2, the #164 reviews);
    // everyone else's go back with state and iss.
    private static IResult Fail(AuthorizationRequest request, OidcIssuerOptions options, string error, string description)
    {
        if (request.Client.Origin == OidcClientOrigin.Dynamic)
        {
            return Results.Content($"{error}: {description}", "text/plain", System.Text.Encoding.UTF8, StatusCodes.Status400BadRequest);
        }
        return Back(request.RedirectUri, options, request.State, ("error", error), ("error_description", description));
    }

    // Redirects to the client's (already trusted) redirect URI with the response parameters,
    // state when the client sent one, and iss (RFC 9207, a mix-up defence).
    private static IResult Back(string redirectUri, OidcIssuerOptions options, string? state, params (string Name, string Value)[] parameters)
    {
        return Results.Redirect(BackUrl(redirectUri, options, state, parameters));
    }

    internal static string BackUrl(string redirectUri, OidcIssuerOptions options, string? state, params (string Name, string Value)[] parameters)
    {
        List<KeyValuePair<string, string?>> query = parameters.Select(parameter => new KeyValuePair<string, string?>(parameter.Name, parameter.Value)).ToList();
        if (state is not null)
        {
            query.Add(new KeyValuePair<string, string?>("state", state));
        }
        query.Add(new KeyValuePair<string, string?>("iss", options.Issuer));
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(redirectUri, query);
    }

    private static DateTimeOffset? AuthTime(System.Security.Claims.ClaimsPrincipal principal)
    {
        string? value = principal.FindFirst(AccountClaims.AuthenticationTime)?.Value;
        return value is not null && value.Length <= 12 && long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;
    }

    private static IResult Metadata<TDocument>(HttpContext context, TDocument document, OidcIssuerOptions options) where TDocument : class
    {
        context.Response.Headers.CacheControl = "public, max-age=" + (long)options.MetadataMaxAge.TotalSeconds;
        context.Response.Headers.AccessControlAllowOrigin = "*";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return Results.Content(JsonConvert.SerializeObject(document, Settings), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
    }
}
