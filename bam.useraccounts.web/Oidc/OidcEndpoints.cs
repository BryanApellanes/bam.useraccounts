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
    private static async Task<IResult> AuthorizeAsync(HttpContext context, AuthorizationRequestValidator validator, AuthorizationCodes codes, IConsentDecision consent, AccountSession session, OidcIssuerOptions options)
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
        bool signedIn = context.User.Identity?.IsAuthenticated == true && handle is not null && credentialId is not null;
        if (signedIn && !session.StillHeld(handle!, credentialId!))
        {
            // The cookie is only rechecked every RevalidateEvery; a code is a new grant, so check
            // now that the session's passkey is still registered, and end the session if not.
            Log.Info("OpenID authorization for {0} refused: the session's passkey is no longer registered", handle!);
            await session.SignOutAsync(context);
            signedIn = false;
        }
        if (!signedIn)
        {
            if (request.PromptNone)
            {
                return Back(request.RedirectUri, options, request.State, ("error", AuthorizationErrors.LoginRequired), ("error_description", "The person is not signed in."));
            }
            // Sign in with a passkey, then come back to this same request.
            return Results.Redirect(AccountRoutes.WithReturnUrl(AccountRoutes.SignIn, context.Request.Path + context.Request.QueryString));
        }
        if (await consent.DecideAsync(handle!, request) != ConsentAnswer.Approved)
        {
            return Back(request.RedirectUri, options, request.State, ("error", AuthorizationErrors.ConsentRequired), ("error_description", "The person has not approved this client yet."));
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
            AuthTime = AuthTime(context.User)
        });
        if (code is null)
        {
            Log.Warn("OpenID authorization for {0} refused: the person already holds {1} unredeemed codes", handle!, options.MaxLiveCodesPerPerson);
            return Back(request.RedirectUri, options, request.State, ("error", AuthorizationErrors.TemporarilyUnavailable), ("error_description", "Too many sign-ins are in progress for this person; finish or wait a minute."));
        }
        return Back(request.RedirectUri, options, request.State, ("code", code));
    }

    // Redirects to the client's (already trusted) redirect URI with the response parameters,
    // state when the client sent one, and iss (RFC 9207, a mix-up defence).
    private static IResult Back(string redirectUri, OidcIssuerOptions options, string? state, params (string Name, string Value)[] parameters)
    {
        List<KeyValuePair<string, string?>> query = parameters.Select(parameter => new KeyValuePair<string, string?>(parameter.Name, parameter.Value)).ToList();
        if (state is not null)
        {
            query.Add(new KeyValuePair<string, string?>("state", state));
        }
        query.Add(new KeyValuePair<string, string?>("iss", options.Issuer));
        return Results.Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(redirectUri, query));
    }

    private static DateTimeOffset AuthTime(System.Security.Claims.ClaimsPrincipal principal)
    {
        string? value = principal.FindFirst(AccountClaims.AuthenticationTime)?.Value;
        return long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : DateTimeOffset.UtcNow;
    }

    private static IResult Metadata<TDocument>(HttpContext context, TDocument document, OidcIssuerOptions options) where TDocument : class
    {
        context.Response.Headers.CacheControl = "public, max-age=" + (long)options.MetadataMaxAge.TotalSeconds;
        context.Response.Headers.AccessControlAllowOrigin = "*";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return Results.Content(JsonConvert.SerializeObject(document, Settings), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
    }
}
