using Bam.Protocol;
using Bam.UserAccounts.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// The signed-in person's "Connected apps" (design: <c>/account</c> gains a list that calls
/// <see cref="GrantRevocation"/>; bam.useraccounts#112, #132).  <c>GET</c> lists the apps they approved or
/// hold live grants for; <c>DELETE /{appId}</c> disconnects one: every live grant for it is revoked, its refresh tokens end at once,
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
        group.MapDelete("/{appId}", DisconnectAsync).RequireAuthorization(AccountWebRegistration.Policy);
    }

    // A GET, so the guard's origin check doesn't run, as for GET /account/passkeys: the session cookie is SameSite, and
    // without CORS a cross-site page can't read the reply.
    private static async Task<IResult> ListAsync(HttpContext context, GrantRevocation revocation, IOidcClientStore clients)
    {
        context.Response.Headers.CacheControl = "no-store";
        string handle = AccountPrincipal.Handle(context.User)!;
        ConnectedAppsResponse response = new ConnectedAppsResponse();
        foreach (ConnectedApp app in await revocation.AppsAsync(handle, clients))
        {
            response.Apps.Add(new ConnectedAppSummary
            {
                AppId = app.Id,
                ClientId = app.ClientId,
                Name = app.Name,
                Verified = app.Verified,
                Resource = app.Resource,
                Scopes = app.Scopes.ToList(),
                Approved = app.Approved,
                StaysConnected = app.StaysConnected,
                ConnectedUtc = app.Connected.UtcDateTime,
                ExpiresUtc = app.Expires?.UtcDateTime,
                SignIns = app.Grants,
            });
        }

        return AccountEndpoints.Json(response);
    }

    private static async Task<IResult> DisconnectAsync(string appId, HttpContext context, GrantRevocation revocation, AccountSiteOptions site)
    {
        context.Response.Headers.CacheControl = "no-store";
        string handle = AccountPrincipal.Handle(context.User)!;
        if (appId.Length > 2048 || await revocation.DisconnectAsync(handle, appId) != DisconnectOutcome.Disconnected)
        {
            return AccountEndpoints.Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }

        return Results.NoContent();
    }
}

/// <summary>The answer to <c>GET /account/connected-apps</c>.</summary>
public sealed class ConnectedAppsResponse
{
    /// <summary>The apps the person approved or holds live grants for, by client and resource, earliest first.</summary>
    public List<ConnectedAppSummary> Apps { get; set; } = new List<ConnectedAppSummary>();
}

/// <summary>One connected app.</summary>
public sealed class ConnectedAppSummary
{
    /// <summary>The app's id (its client and resource), which <c>DELETE /account/connected-apps/{appId}</c> takes.</summary>
    public string AppId { get; set; } = string.Empty;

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

    /// <summary>Whether the person's approval is stored, so the app is let in again without asking.</summary>
    public bool Approved { get; set; }

    /// <summary>Whether the app holds a refresh token (<c>offline_access</c>) and stays connected when not in use.</summary>
    public bool StaysConnected { get; set; }

    /// <summary>When the person connected it.</summary>
    public DateTime ConnectedUtc { get; set; }

    /// <summary>When the app's last live grant ends unless the app refreshes it; null when none is live.</summary>
    public DateTime? ExpiresUtc { get; set; }

    /// <summary>How many sign-ins (live grants) the app holds, as when the person uses it on two devices.</summary>
    public int SignIns { get; set; }
}
