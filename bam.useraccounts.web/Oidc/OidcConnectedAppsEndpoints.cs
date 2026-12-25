using Bam.Protocol;
using Bam.UserAccounts.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// The signed-in person's "Connected apps" (design: <c>/account</c> gains a list that calls
/// <see cref="GrantRevocation"/>; bam.useraccounts#112).  <c>GET</c> lists their live grants;
/// <c>DELETE /{grantId}</c> disconnects one: the grant is revoked, its refresh tokens end at once,
/// userinfo refuses its access tokens, and the consent is forgotten so connecting again asks again.
/// Both need the account session.  The delete goes through the account routes' guard (the
/// <c>X-Bam-Account</c> header and an own origin), like removing a passkey.
/// </summary>
internal static class OidcConnectedAppsEndpoints
{
    /// <summary>Maps the two routes.</summary>
    /// <param name="routes">The host's routes.</param>
    public static void Map(IEndpointRouteBuilder routes)
    {
        RouteGroupBuilder group = routes.MapGroup(OidcRoutes.ConnectedApps).WithMetadata(new AnonymousAccessAttribute());
        group.AddEndpointFilter(AccountEndpoints.GuardAsync);
        group.MapGet(string.Empty, ListAsync).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapDelete("/{grantId}", DisconnectAsync).RequireAuthorization(AccountWebRegistration.Policy);
    }

    // A GET, so the guard's origin check doesn't run, as for GET /account/passkeys: the session cookie is SameSite, and
    // without CORS a cross-site page can't read the reply.
    private static async Task<IResult> ListAsync(HttpContext context, GrantRevocation revocation, IOidcClientStore clients)
    {
        context.Response.Headers.CacheControl = "no-store";
        string handle = AccountPrincipal.Handle(context.User)!;
        ConnectedAppsResponse response = new ConnectedAppsResponse();
        foreach (GrantRecord grant in await revocation.ConnectedAsync(handle))
        {
            OidcClientRecord? client = await clients.FindAsync(grant.ClientId);
            response.Apps.Add(new ConnectedAppSummary
            {
                GrantId = grant.GrantId,
                ClientId = grant.ClientId,
                Name = client?.Name ?? grant.ClientId,
                Verified = client?.Verified ?? false,
                Resource = grant.Resource,
                Scopes = grant.Scopes.ToList(),
                StaysConnected = grant.Scopes.Contains(OidcScopes.OfflineAccess),
                ConnectedUtc = grant.Created.UtcDateTime,
                ExpiresUtc = grant.ExpiresAt.UtcDateTime,
            });
        }

        return AccountEndpoints.Json(response);
    }

    private static async Task<IResult> DisconnectAsync(string grantId, HttpContext context, GrantRevocation revocation, AccountSiteOptions site)
    {
        context.Response.Headers.CacheControl = "no-store";
        string handle = AccountPrincipal.Handle(context.User)!;
        if (grantId.Length > 64 || await revocation.DisconnectAsync(handle, grantId) != DisconnectOutcome.Disconnected)
        {
            return AccountEndpoints.Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }

        return Results.NoContent();
    }
}

/// <summary>The answer to <c>GET /account/connected-apps</c>.</summary>
public sealed class ConnectedAppsResponse
{
    /// <summary>The person's live grants, oldest first.</summary>
    public List<ConnectedAppSummary> Apps { get; set; } = new List<ConnectedAppSummary>();
}

/// <summary>One connected app.</summary>
public sealed class ConnectedAppSummary
{
    /// <summary>The grant, which <c>DELETE /account/connected-apps/{grantId}</c> disconnects.</summary>
    public string GrantId { get; set; } = string.Empty;

    /// <summary>The app's client id.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>The app's name, or its client id when it's no longer configured.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Whether the app is a verified (configured) one.</summary>
    public bool Verified { get; set; }

    /// <summary>The resource the app's tokens are for.</summary>
    public string Resource { get; set; } = string.Empty;

    /// <summary>What the person approved.</summary>
    public List<string> Scopes { get; set; } = new List<string>();

    /// <summary>Whether the app holds a refresh token (<c>offline_access</c>) and stays connected when not in use.</summary>
    public bool StaysConnected { get; set; }

    /// <summary>When the person connected it.</summary>
    public DateTime ConnectedUtc { get; set; }

    /// <summary>When the grant ends unless the app refreshes it.</summary>
    public DateTime ExpiresUtc { get; set; }
}
