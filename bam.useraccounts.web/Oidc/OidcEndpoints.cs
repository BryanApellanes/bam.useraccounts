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

    private static IResult Metadata<TDocument>(HttpContext context, TDocument document, OidcIssuerOptions options) where TDocument : class
    {
        context.Response.Headers.CacheControl = "public, max-age=" + (long)options.MetadataMaxAge.TotalSeconds;
        context.Response.Headers.AccessControlAllowOrigin = "*";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return Results.Content(JsonConvert.SerializeObject(document, Settings), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
    }
}
