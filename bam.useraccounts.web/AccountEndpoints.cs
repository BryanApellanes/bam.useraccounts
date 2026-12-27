using System.Security.Claims;
using Bam.Logging;
using Bam.Protocol;
using Bam.UserAccounts.Passkeys;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Bam.Encryption.WebAuthn;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The JSON endpoints the browser module (and any non-browser client) calls, under
/// <see cref="AccountRoutes.Prefix"/>.  Bodies are the types in <c>AccountWire.cs</c>, camelCase.
/// <para>
/// Every state-changing request must carry the <see cref="AccountRoutes.RequestHeader"/> header,
/// and an <c>Origin</c> header, when the client sends one, must be this site's own or one of
/// <see cref="PasskeyOptions.AllowedOrigins"/> (<see cref="PasskeyOptions.IsOriginAllowed"/>).  A listed
/// <see cref="PasskeyOptions.RelatedOrigins"/> entry is admitted only when its host and port are this request's
/// own <c>Host</c>: that is the related site's own pages calling it, which still holds behind a TLS-terminating
/// proxy that doesn't forward the scheme.  A related origin is never admitted for another host's requests.  The
/// signed-in endpoints take the person from
/// the session cookie and never from the body.
/// </para>
/// </summary>
public static class AccountEndpoints
{
    private const int MaxBodyBytes = 64 * 1024;

    /// <summary>Maps the endpoint group and checks the host's registry (<see cref="AccountWebRegistration.VerifyPrerequisites"/>).</summary>
    /// <param name="routes">The host's endpoint route builder.</param>
    /// <returns>The group, for further conventions.</returns>
    public static RouteGroupBuilder MapPasskeyAccounts(this IEndpointRouteBuilder routes)
    {
        ArgumentNullException.ThrowIfNull(routes);
        AccountWebRegistration.VerifyPrerequisites(routes.ServiceProvider);
        AccountSiteOptions site = routes.ServiceProvider.GetRequiredService<AccountSiteOptions>();

        // The anonymous-access marker lets a host that also runs bam.protocol.aspnetcore's actor
        // middleware pass these routes through; the session cookie, not a bearer token, guards them.
        RouteGroupBuilder group = routes.MapGroup(AccountRoutes.Prefix).WithMetadata(new AnonymousAccessAttribute());
        group.AddEndpointFilter(GuardAsync);

        group.MapPost("/passkey/registration/begin", BeginRegistrationAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/passkey/registration/complete", CompleteRegistrationAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/passkey/assertion/begin", BeginAssertionAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/passkey/assertion/complete", CompleteAssertionAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        // Asking for a passkey again, for the signed-in person only: their passkeys are listed, so no other account's can
        // answer, and passkey/assertion/complete re-issues the session with a new auth_time (bam.useraccounts#192).  A
        // confirmation for a removal names the passkey being removed, which is left out (bam.useraccounts#203).
        group.MapPost("/passkey/reauthentication/begin", BeginReauthenticationAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        // Beginning to add a passkey, and removing one, need a recent passkey sign-in (bam.useraccounts#192).  A first
        // passkey, at sign-up, goes through registration/begin and isn't affected.
        group.MapPost("/passkey/additional/begin", BeginAdditional).RequireAuthorization(AccountWebRegistration.Policy).RequireRecentSignIn();
        group.MapPost("/passkey/additional/complete", CompleteAdditionalAsync).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapPost("/signout", SignOutAsync);
        if (site.SignUp.AllowHandleAvailabilityCheck)
        {
            group.MapGet("/handle/{handle}/availability", CheckHandle).RequireRateLimiting(AccountRateLimitOptions.AvailabilityPolicy);
        }
        group.MapGet("/passkeys", ListPasskeys).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapGet("/passkeys/{credentialId}/pin", PinSettings).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapPost("/passkeys/{credentialId}/name", RenameAsync).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapDelete("/passkeys/{credentialId}", RemoveAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRecentSignIn();
        // Signed in, but each begin stores a challenge row and each complete runs a ceremony, so
        // they share the ceremony endpoints' per-client budget rather than going unlimited.
        group.MapPost("/passkeys/{credentialId}/handover/begin", BeginHandoverAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/passkeys/{credentialId}/handover/complete", CompleteHandoverAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        // Lost-device recovery (bam.protocol#85): begin and complete run a ceremony, like the handover.
        group.MapPost("/keyset/recovery/begin", BeginRecoveryAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/keyset/recovery/complete", CompleteRecoveryAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/keyset/recovery/{recoveryId}/cancel", CancelRecovery).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost("/profile", CompleteProfileAsync).RequireAuthorization(AccountWebRegistration.Policy);
        if (site.DeviceLinking.Enabled)
        {
            // Off by default: a host that doesn't link devices grows no anonymous link routes.
            group.MapDeviceLinking(site);
        }
        return group;
    }

    /// <summary>
    /// Whether a request is addressed to these endpoints rather than to a page: it carries the
    /// <see cref="AccountRoutes.RequestHeader"/> header or its path is under one of the endpoint
    /// segments.  An unauthenticated endpoint request is answered with a status, not a redirect.
    /// </summary>
    /// <param name="request">The request.</param>
    public static bool IsEndpointRequest(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!string.IsNullOrEmpty(request.Headers[AccountRoutes.RequestHeader]))
        {
            return true;
        }
        return request.Path.StartsWithSegments(AccountRoutes.Prefix + "/passkey")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/passkeys")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/signout")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/profile")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/keyset")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/handle")
            || request.Path.StartsWithSegments(AccountRoutes.Prefix + "/devices")
            || request.Path.StartsWithSegments(Bam.UserAccounts.Oidc.OidcRoutes.ConnectedApps);
    }

    internal static async ValueTask<object?> GuardAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next)
    {
        HttpRequest request = invocation.HttpContext.Request;
        if (!Microsoft.AspNetCore.Http.HttpMethods.IsGet(request.Method) && !Microsoft.AspNetCore.Http.HttpMethods.IsHead(request.Method))
        {
            AccountSiteOptions site = invocation.HttpContext.RequestServices.GetRequiredService<AccountSiteOptions>();
            PasskeyOptions passkeys = invocation.HttpContext.RequestServices.GetRequiredService<PasskeyOptions>();
            if (string.IsNullOrWhiteSpace(request.Headers[AccountRoutes.RequestHeader]) || !IsOwnOrigin(request, passkeys))
            {
                Log.Warn("Account request to {0} refused: missing {1} header or foreign origin", invocation.HttpContext.GetEndpoint()?.DisplayName ?? "an account endpoint", AccountRoutes.RequestHeader);
                return Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.RequestRefused, site.Strings.ActionFailedMessage);
            }
        }
        return await next(invocation);
    }

    private static bool IsOwnOrigin(HttpRequest request, PasskeyOptions passkeys)
    {
        string? origin = request.Headers.Origin;
        if (string.IsNullOrEmpty(origin))
        {
            // Browsers send Origin on every cross-site POST and DELETE; a client that sends none is not a browser.
            return true;
        }
        string own = request.Scheme + "://" + request.Host.Value;
        return string.Equals(origin, own, StringComparison.OrdinalIgnoreCase) || passkeys.IsOriginAllowed(origin) || IsOwnRelatedOrigin(request, passkeys, origin);
    }

    // A related origin served by this very host (airroamer listing its own https origin, with RpId on whoiam.is).
    // Behind a proxy that terminates TLS, request.Scheme is http, so the own-origin comparison above misses it.
    private static bool IsOwnRelatedOrigin(HttpRequest request, PasskeyOptions passkeys, string origin)
    {
        if (passkeys.IsOriginAllowed(origin) || !passkeys.IsAssertionOriginAllowed(origin)
            || !request.Host.HasValue || !Uri.TryCreate(origin, UriKind.Absolute, out Uri? presented))
        {
            return false;
        }
        bool samePort = request.Host.Port is int port ? presented.Port == port : presented.IsDefaultPort;
        return samePort && string.Equals(presented.Host, request.Host.Host, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<IResult> BeginRegistrationAsync(HttpContext context, IPasskeySignUp signUp, AccountSiteOptions site)
    {
        PasskeySignUpRequest? request = await ReadAsync<PasskeySignUpRequest>(context.Request);
        if (request is null)
        {
            return BadRequest(site);
        }
        PasskeySignUpBeginResult begun = signUp.Begin(request);
        if (!begun.Success || begun.Options is null)
        {
            return SignUpRefused(begun.Refusal, site);
        }
        return Json(new CreationOptionsResponse { Options = begun.Options, CeremonyId = begun.Options.CeremonyId ?? string.Empty });
    }

    private static async Task<IResult> CompleteRegistrationAsync(HttpContext context, IPasskeySignUp signUp, AccountSession session, AccountSiteOptions site)
    {
        RegistrationCompleteRequest? body = await ReadAsync<RegistrationCompleteRequest>(context.Request);
        if (body is null || body.Credential is null)
        {
            return BadRequest(site);
        }
        PasskeySignUpRequest request = new PasskeySignUpRequest { Handle = body.Handle, DisplayName = body.DisplayName, Email = body.Email, InviteCode = body.InviteCode };
        PasskeySignUpResult result = signUp.Complete(request, WithCeremony(body.Credential, body.CeremonyId));
        ClaimsPrincipal? principal = AccountPrincipal.From(result, session.Now);
        if (principal is null)
        {
            return SignUpRefused(result.Refusal, site);
        }
        await session.SignInAsync(context, principal);
        return Json(new SignedInResponse
        {
            Handle = AccountPrincipal.Handle(principal)!,
            DisplayName = AccountPrincipal.DisplayName(principal)!,
            // A post-sign-up step's page first, then where the visitor was going, then the host's default (bam.useraccounts#85).
            NextUrl = AccountRoutes.LocalOr(result.NextUrl, AccountRoutes.LocalOr(body.ReturnUrl, site.DefaultReturnUrl)),
            ProfileCreated = result.ProfileCreated
        });
    }

    private static async Task<IResult> BeginAssertionAsync(HttpContext context, IPasskeyCeremony ceremony, AccountSiteOptions site)
    {
        AssertionBeginRequest? body = await ReadAsync<AssertionBeginRequest>(context.Request);
        if (body is null)
        {
            return BadRequest(site);
        }
        // A handle-scoped ceremony lists the handle's passkeys, which says the handle exists. A
        // host that keeps handles private gets a discoverable ceremony whatever was sent.
        string handle = site.SignUp.AllowHandleAvailabilityCheck ? SignUpPolicy.NormalizeHandle(body.Handle) : string.Empty;
        // A handle no sign-up could have made never reaches the ceremony, which would store it in the pending
        // challenge's binding row (bam.useraccounts#61); SignUpPolicy.MaxHandleLength bounds an acceptable one
        // whatever the host's pattern. It gets a discoverable ceremony instead: the same options an unknown handle
        // gets (no credentials listed), so nothing says which handles exist, and someone whose handle a later policy
        // change no longer accepts can still sign in with a discoverable passkey.
        if (handle.Length > 0 && !site.SignUp.IsHandleAcceptable(handle))
        {
            handle = string.Empty;
        }
        PasskeyRequestOptions options = ceremony.BeginAssertion(handle.Length == 0 ? null : handle);
        return Json(new RequestOptionsResponse { Options = options, CeremonyId = options.CeremonyId ?? string.Empty });
    }

    private static async Task<IResult> CompleteAssertionAsync(HttpContext context, IPasskeyCeremony ceremony, IKeySetRecovery recovery, AccountSession session, AccountSiteOptions site)
    {
        AssertionCompleteRequest? body = await ReadAsync<AssertionCompleteRequest>(context.Request);
        if (body is null || body.Credential is null)
        {
            return BadRequest(site);
        }
        PasskeyAssertionResponse response = body.Credential with { CeremonyId = string.IsNullOrEmpty(body.CeremonyId) ? body.Credential.CeremonyId : body.CeremonyId };
        PasskeySignInResult result = ceremony.CompleteAssertion(response);
        ClaimsPrincipal? principal = AccountPrincipal.From(result, session.Now, await CurrentDisplayNameAsync(context, result));
        if (principal is null)
        {
            // One code and one message for every cause: the response never says which check failed.
            return Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.SignInFailed, site.Strings.SignInFailedMessage);
        }
        await session.SignInAsync(context, principal);
        return Json(SignedIn(principal, recovery, site, body.ReturnUrl));
    }

    // The display name of the session this request already carries, when it is the same person's: confirming with a
    // passkey (bam.useraccounts#192) keeps the name they chose rather than falling back to the handle.  The endpoint is
    // anonymous and a host may have another default scheme, so the account scheme is authenticated explicitly.  A name
    // never carries over to a different handle.
    private static async Task<string?> CurrentDisplayNameAsync(HttpContext context, PasskeySignInResult result)
    {
        if (!result.Success || string.IsNullOrEmpty(result.PersonHandle))
        {
            return null;
        }
        AuthenticateResult current = await context.AuthenticateAsync(AccountCookieOptions.Scheme);
        if (!current.Succeeded || !string.Equals(AccountPrincipal.Handle(current.Principal), result.PersonHandle, StringComparison.Ordinal))
        {
            return null;
        }
        return AccountPrincipal.DisplayName(current.Principal);
    }

    /// <summary>
    /// What every way of signing in answers once the cookie is issued: passkey sign-in, and a browser linked from
    /// another device (bam.useraccounts#98).  A due recovery is settled; a recovery still waiting sends the person to
    /// the manage page, ahead of any return URL; otherwise they go to a local <paramref name="returnUrl"/>, else the
    /// host's default.
    /// </summary>
    /// <param name="principal">The signed-in person.</param>
    /// <param name="recovery">The key-set recovery.</param>
    /// <param name="site">The host's account options.</param>
    /// <param name="returnUrl">Where the person was going, from the page; used only when it is a path on this site.</param>
    /// <returns>The response.</returns>
    internal static SignedInResponse SignedIn(ClaimsPrincipal principal, IKeySetRecovery recovery, AccountSiteOptions site, string? returnUrl)
    {
        string handle = AccountPrincipal.Handle(principal)!;
        // A due recovery moves the key set on the person's next sign-in; it never fails the sign-in.
        recovery.Settle(handle);
        // A recovery still waiting is shown at every sign-in, and the person lands on the manage
        // page, where they can cancel it: the delay protects them only if they see it.
        // A store fault here is logged and answers with no waiting recovery rather than failing a
        // sign-in whose cookie is already issued; the manage page reads it again.
        PendingKeySetRecoveryData? pending;
        try
        {
            pending = recovery.Pending(handle);
        }
        catch (Exception e)
        {
            Log.Warn("Sign-in for {0} could not read its waiting recovery: {1}", WebAuthnText.Printable(handle), WebAuthnText.Printable(e.Message, PasskeyVerification.MaxDetailLength));
            pending = null;
        }
        return new SignedInResponse
        {
            Handle = handle,
            DisplayName = AccountPrincipal.DisplayName(principal)!,
            NextUrl = pending is null ? AccountRoutes.LocalOr(returnUrl, site.DefaultReturnUrl) : AccountRoutes.Manage,
            PendingRecovery = pending is null ? null : PendingRecoverySummary.Of(pending)
        };
    }

    // The body's ceremony id wins; a client that put it on the credential instead (as assertion/complete allows) still works.
    private static PasskeyRegistrationResponse WithCeremony(PasskeyRegistrationResponse credential, string? ceremonyId)
    {
        return credential with { CeremonyId = string.IsNullOrEmpty(ceremonyId) ? credential.CeremonyId : ceremonyId };
    }

    // Assertion options scoped to the session's own handle; the ceremony refuses a completion with anyone else's passkey.
    // A confirmation for removing one of the person's passkeys leaves that passkey out (bam.useraccounts#203), so
    // confirming can't renew the session on the passkey the removal then takes away.  The body is optional: a request
    // without one, or without the id, begins exactly as before.
    private static async Task<IResult> BeginReauthenticationAsync(HttpContext context, IPasskeyCeremony ceremony, AccountSiteOptions site)
    {
        ReauthenticationBeginRequest? body = await ReadAsync<ReauthenticationBeginRequest>(context.Request);
        string handle = AccountPrincipal.Handle(context.User)!;
        PasskeyReauthenticationStart start = ceremony.BeginReauthentication(handle, body?.RemovingCredentialId);
        if (start.Refusal == PasskeyReauthenticationRefusal.LastCredential)
        {
            // The answer removing the person's only passkey gets.
            return Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.LastPasskey, site.Strings.LastPasskeyMessage);
        }
        if (start.Options is null)
        {
            return BadRequest(site);
        }
        return Json(new RequestOptionsResponse { Options = start.Options, CeremonyId = start.Options.CeremonyId ?? string.Empty });
    }

    private static IResult BeginAdditional(HttpContext context, IPasskeyCeremony ceremony)
    {
        if (SessionPasskeyGone(context))
        {
            return SessionEnded(context);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        PasskeyCreationOptions options = ceremony.BeginAdditionalRegistration(handle, AccountPrincipal.DisplayName(context.User) ?? handle);
        return Json(new CreationOptionsResponse { Options = options, CeremonyId = options.CeremonyId ?? string.Empty });
    }

    private static async Task<IResult> CompleteAdditionalAsync(HttpContext context, IPasskeyCeremony ceremony, IPasskeyInventory inventory, AccountSiteOptions site)
    {
        if (SessionPasskeyGone(context))
        {
            return SessionEnded(context);
        }
        AdditionalCompleteRequest? body = await ReadAsync<AdditionalCompleteRequest>(context.Request);
        if (body is null || body.Credential is null)
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        // Checked again as the passkey is saved, in the same step, so a removal since the check above can't slip through.
        PasskeyRegistrationResult result = ceremony.CompleteAdditionalRegistration(handle, WithCeremony(body.Credential, body.CeremonyId), AccountPrincipal.CredentialId(context.User)!);
        if (result.Failure == PasskeyVerificationFailure.SessionCredentialNotHeld)
        {
            return SessionEnded(context);
        }
        if (!result.Success || string.IsNullOrEmpty(result.CredentialId))
        {
            return Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.PasskeyNotAdded, site.Strings.ActionFailedMessage);
        }
        if (!string.IsNullOrWhiteSpace(body.Name))
        {
            inventory.Rename(handle, result.CredentialId, body.Name);
        }
        Log.Info("Passkey {0} added for {1}", result.CredentialId, handle);
        return Json(new PasskeyAddedResponse { CredentialId = result.CredentialId });
    }

    private static async Task<IResult> SignOutAsync(HttpContext context, AccountSession session, AccountSiteOptions site)
    {
        await session.SignOutAsync(context);
        return Json(new SignedOutResponse { SignedOut = true, NextUrl = site.SignedOutUrl });
    }

    private static IResult CheckHandle(string handle, IPasskeySignUp signUp)
    {
        HandleAvailability availability = signUp.CheckHandle(handle);
        return Json(new AvailabilityResponse { Handle = availability.Handle, Available = availability.Available, Reason = availability.Reason.ToString() });
    }

    private static IResult ListPasskeys(HttpContext context, IPasskeyInventory inventory, IKeySetRecovery recovery)
    {
        string handle = AccountPrincipal.Handle(context.User)!;
        string? current = AccountPrincipal.CredentialId(context.User);
        // A due recovery settles here, so a client that only reads the list sees the key set move.
        recovery.Settle(handle);
        PasskeyListResponse response = new PasskeyListResponse();
        foreach (PasskeyCredentialData credential in inventory.List(handle).OrderBy(credential => credential.CreatedUtc))
        {
            response.Passkeys.Add(PasskeySummary.Of(credential, current));
        }
        PendingKeySetRecoveryData? pending = recovery.Pending(handle);
        response.PendingRecovery = pending is null ? null : PendingRecoverySummary.Of(pending);
        response.KeySetRecoverable = pending is null && recovery.IsRecoverable(handle);
        response.KeySetUnrecoverable = pending is null && !response.KeySetRecoverable && recovery.IsUnrecoverable(handle);
        return Json(response);
    }

    // The values another site needs to accept exactly this passkey (bam.useraccounts#54): all public, but only for
    // the signed-in person's own passkeys, and never cached, because the user handle ties one person's credentials together.
    // A GET, so GuardAsync's origin check doesn't run, as for GET /passkeys: the session cookie is SameSite, so a
    // cross-site request carries no session, and without CORS a cross-site page can't read the reply anyway.
    private static IResult PinSettings(string credentialId, HttpContext context, IPasskeyInventory inventory, PasskeyOptions passkeys, AccountSiteOptions site)
    {
        context.Response.Headers.CacheControl = "no-store";
        string handle = AccountPrincipal.Handle(context.User)!;
        PasskeyCredentialData? credential = inventory.List(handle)
            .FirstOrDefault(candidate => string.Equals(candidate.CredentialId, credentialId, StringComparison.Ordinal));
        if (credential is null)
        {
            return Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }
        return Json(PasskeyPinSettings.Of(credential, passkeys.RpId, handle));
    }

    private static async Task<IResult> RenameAsync(string credentialId, HttpContext context, IPasskeyInventory inventory, AccountSiteOptions site)
    {
        RenameRequest? body = await ReadAsync<RenameRequest>(context.Request);
        if (body is null)
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        if (!inventory.Rename(handle, credentialId, body.Name))
        {
            return Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }
        return Results.NoContent();
    }

    private static async Task<IResult> CompleteProfileAsync(HttpContext context, IPasskeySignUp signUp, AccountSiteOptions site)
    {
        ProfileRequest? body = await ReadAsync<ProfileRequest>(context.Request);
        if (body is null)
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        ProfileCompletion completion = signUp.CompleteProfile(handle, body.DisplayName, body.Email);
        switch (completion)
        {
            case ProfileCompletion.Created:
            case ProfileCompletion.AlreadyExists:
                return Results.NoContent();
            case ProfileCompletion.InvalidEmail:
                return Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.EmailRequired, site.Strings.EmailRequiredMessage);
            default:
                return Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.ProfileNotSaved, site.Strings.ProfileNotSavedMessage);
        }
    }

    private static async Task<IResult> RemoveAsync(string credentialId, HttpContext context, IPasskeyInventory inventory, AccountSession session, AccountSiteOptions site)
    {
        string handle = AccountPrincipal.Handle(context.User)!;
        // ?keySet=keep removes the key-set passkey without moving the key set (option A), so a lost
        // key-set device can always be removed (bam.useraccounts#20). Ignored where it changes nothing.
        bool keepKeySet = string.Equals(context.Request.Query["keySet"], "keep", StringComparison.Ordinal);
        PasskeyRemoval removal = inventory.Remove(handle, credentialId, keepKeySet);
        if (removal == PasskeyRemoval.LastCredential)
        {
            return Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.LastPasskey, site.Strings.LastPasskeyMessage);
        }
        if (removal == PasskeyRemoval.KeySetHandoverRequired)
        {
            return Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.KeySetHandoverRequired, site.Strings.KeySetHandoverPrompt);
        }
        if (removal != PasskeyRemoval.Removed)
        {
            return Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }
        return await RemovedAsync(context, session, site, credentialId);
    }

    private static async Task<IResult> BeginHandoverAsync(string credentialId, HttpContext context, IKeySetHandover handover, AccountSiteOptions site)
    {
        HandoverBeginRequest? body = await ReadAsync<HandoverBeginRequest>(context.Request);
        if (body is null)
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        KeySetHandoverStart start = handover.Begin(handle, credentialId, string.IsNullOrWhiteSpace(body.Heir) ? null : body.Heir, AccountPrincipal.CredentialId(context.User));
        if (!start.Success || start.Options is null || start.HandoverId is null)
        {
            return HandoverRefused(start.Refusal, site);
        }
        return Json(new HandoverBeginResponse { HandoverId = start.HandoverId, Options = start.Options });
    }

    private static async Task<IResult> CompleteHandoverAsync(string credentialId, HttpContext context, IKeySetHandover handover, AccountSession session, AccountSiteOptions site)
    {
        HandoverCompleteRequest? body = await ReadAsync<HandoverCompleteRequest>(context.Request);
        if (body is null || body.Credential is null || string.IsNullOrEmpty(body.HandoverId))
        {
            return BadRequest(site);
        }
        // The handoverId names the passkey being removed; {credentialId} in the route is only its address.
        string handle = AccountPrincipal.Handle(context.User)!;
        byte[] assertionJson = System.Text.Encoding.UTF8.GetBytes(PasskeyJson.Serialize(body.Credential));
        KeySetHandoverResult result = handover.Complete(handle, body.HandoverId, assertionJson);
        if (!result.Success)
        {
            return HandoverRefused(result.Refusal, site);
        }
        Log.Info("Key set of {0} handed over from passkey {1} to {2}", handle, result.RemovedCredentialId ?? string.Empty, result.HeirCredentialId ?? string.Empty);
        return await RemovedAsync(context, session, site, result.RemovedCredentialId ?? credentialId);
    }

    private static async Task<IResult> BeginRecoveryAsync(HttpContext context, IKeySetRecovery recovery, AccountSiteOptions site)
    {
        RecoveryBeginRequest? body = await ReadAsync<RecoveryBeginRequest>(context.Request);
        if (body is null)
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        KeySetRecoveryStart start = recovery.Begin(handle, string.IsNullOrWhiteSpace(body.Removes) ? null : body.Removes,
            string.IsNullOrWhiteSpace(body.Heir) ? null : body.Heir, AccountPrincipal.CredentialId(context.User));
        if (start.Refusal == KeySetRecoveryRefusal.HeirTooNew && start.EligibleUtc is DateTime eligibleUtc)
        {
            HeirTooNewError error = new HeirTooNewError { Message = site.Strings.RecoveryHeirTooNewMessage, EligibleUtc = eligibleUtc };
            return Results.Content(PasskeyJson.Serialize(error), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status409Conflict);
        }
        if (!start.Success || start.Options is null || start.RecoveryId is null)
        {
            return RecoveryRefused(start.Refusal, site);
        }
        return Json(new RecoveryBeginResponse { RecoveryId = start.RecoveryId, Options = start.Options });
    }

    private static async Task<IResult> CompleteRecoveryAsync(HttpContext context, IKeySetRecovery recovery, AccountSession session, AccountSiteOptions site)
    {
        RecoveryCompleteRequest? body = await ReadAsync<RecoveryCompleteRequest>(context.Request);
        if (body is null || body.Credential is null || string.IsNullOrEmpty(body.RecoveryId))
        {
            return BadRequest(site);
        }
        string handle = AccountPrincipal.Handle(context.User)!;
        byte[] assertionJson = System.Text.Encoding.UTF8.GetBytes(PasskeyJson.Serialize(body.Credential));
        KeySetRecoveryResult result = recovery.Complete(handle, body.RecoveryId, assertionJson);
        if (!result.Success || result.EffectiveUtc is null)
        {
            return RecoveryRefused(result.Refusal, site);
        }
        // The removed passkey's other sessions end on their next request (the session check finds no
        // credential); this one ends now if it was opened with it.
        bool wasCurrent = result.RemovedCredentialId is not null && string.Equals(AccountPrincipal.CredentialId(context.User), result.RemovedCredentialId, StringComparison.Ordinal);
        if (wasCurrent)
        {
            await session.SignOutAsync(context);
        }
        RecoveryCompleteResponse response = new RecoveryCompleteResponse { SignedOut = wasCurrent, NextUrl = wasCurrent ? site.SignedOutUrl : null, EffectiveUtc = result.EffectiveUtc.Value };
        return Results.Content(PasskeyJson.Serialize(response), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status202Accepted);
    }

    private static IResult CancelRecovery(string recoveryId, HttpContext context, IKeySetRecovery recovery, AccountSiteOptions site)
    {
        string handle = AccountPrincipal.Handle(context.User)!;
        if (!recovery.Cancel(handle, recoveryId, AccountPrincipal.CredentialId(context.User)))
        {
            return Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, site.Strings.ActionFailedMessage);
        }
        return Results.NoContent();
    }

    private static IResult RecoveryRefused(KeySetRecoveryRefusal refusal, AccountSiteOptions site)
    {
        AccountStrings strings = site.Strings;
        return refusal switch
        {
            KeySetRecoveryRefusal.NotFound => Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, strings.ActionFailedMessage),
            KeySetRecoveryRefusal.NotKeySet => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.NotKeySet, strings.ActionFailedMessage),
            KeySetRecoveryRefusal.InvalidHeir => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.InvalidHeir, strings.ActionFailedMessage),
            KeySetRecoveryRefusal.RemovesRequired => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.RemovesRequired, strings.ActionFailedMessage),
            KeySetRecoveryRefusal.HeirTooNew => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.HeirTooNew, strings.RecoveryHeirTooNewMessage),
            KeySetRecoveryRefusal.RecoveryPending => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.RecoveryPending, strings.RecoveryPendingMessage),
            KeySetRecoveryRefusal.NoKeySet => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.NoKeySet, strings.ActionFailedMessage),
            KeySetRecoveryRefusal.RotationUnavailable => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.RotationUnavailable, strings.KeySetRotationUnavailableMessage),
            KeySetRecoveryRefusal.RecoveryExpired => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.HandoverExpired, strings.RecoveryFailedMessage),
            KeySetRecoveryRefusal.KeySetChanged => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.KeySetChanged, strings.RecoveryFailedMessage),
            KeySetRecoveryRefusal.HeirGone => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.HeirGone, strings.RecoveryFailedMessage),
            _ => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.ProofRefused, strings.RecoveryFailedMessage)
        };
    }

    // The body DELETE and handover/complete both return: a session signed in with the removed passkey ends.
    private static async Task<IResult> RemovedAsync(HttpContext context, AccountSession session, AccountSiteOptions site, string removedCredentialId)
    {
        bool wasCurrent = string.Equals(AccountPrincipal.CredentialId(context.User), removedCredentialId, StringComparison.Ordinal);
        if (wasCurrent)
        {
            await session.SignOutAsync(context);
        }
        return Json(new SignedOutResponse { SignedOut = wasCurrent, NextUrl = wasCurrent ? site.SignedOutUrl : null });
    }

    private static IResult HandoverRefused(KeySetHandoverRefusal refusal, AccountSiteOptions site)
    {
        AccountStrings strings = site.Strings;
        return refusal switch
        {
            KeySetHandoverRefusal.NotFound => Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.NotFound, strings.ActionFailedMessage),
            KeySetHandoverRefusal.LastCredential => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.LastCredential, strings.LastPasskeyMessage),
            KeySetHandoverRefusal.InvalidHeir => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.InvalidHeir, strings.ActionFailedMessage),
            KeySetHandoverRefusal.NotKeySet => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.NotKeySet, strings.ActionFailedMessage),
            KeySetHandoverRefusal.RotationUnavailable => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.RotationUnavailable, strings.KeySetRotationUnavailableMessage),
            KeySetHandoverRefusal.RecoveryPending => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.RecoveryPending, strings.RecoveryPendingMessage),
            KeySetHandoverRefusal.HandoverExpired => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.HandoverExpired, strings.HandoverFailedMessage),
            KeySetHandoverRefusal.KeySetChanged => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.KeySetChanged, strings.HandoverFailedMessage),
            KeySetHandoverRefusal.HeirGone => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.HeirGone, strings.HandoverFailedMessage),
            _ => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.ProofRefused, strings.HandoverFailedMessage)
        };
    }

    private static IResult SignUpRefused(SignUpRefusal refusal, AccountSiteOptions site)
    {
        AccountStrings strings = site.Strings;
        if (refusal == SignUpRefusal.HandleTaken && !site.SignUp.AllowHandleAvailabilityCheck)
        {
            // A host that treats handles as private never says a handle exists, at any step.
            refusal = SignUpRefusal.CeremonyFailed;
        }
        return refusal switch
        {
            SignUpRefusal.SignUpClosed => Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.SignUpClosed, strings.SignUpClosed),
            SignUpRefusal.InviteRequired => Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.InviteRequired, strings.InviteRequiredMessage),
            SignUpRefusal.InvalidHandle => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.InvalidHandle, strings.HandleInvalidMessage),
            SignUpRefusal.HandleTaken => Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.HandleTaken, strings.HandleTakenMessage),
            SignUpRefusal.EmailRequired => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.EmailRequired, strings.EmailRequiredMessage),
            _ => Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.SignUpFailed, strings.SignUpFailedMessage)
        };
    }

    // Whether the session's own passkey is gone (bam.useraccounts#201), checked as authorize and consent check it
    // (AccountSession.StillHeld), rather than waiting for the cookie's next revalidation.
    private static bool SessionPasskeyGone(HttpContext context)
    {
        string? handle = AccountPrincipal.Handle(context.User);
        string? credentialId = AccountPrincipal.CredentialId(context.User);
        AccountSession session = context.RequestServices.GetRequiredService<AccountSession>();
        if (handle is not null && credentialId is not null && session.StillHeld(handle, credentialId))
        {
            return false;
        }
        Log.Info("Account request by {0} refused: the session's passkey is no longer registered", WebAuthnText.Printable(handle ?? string.Empty));
        return true;
    }

    // How a session that has ended is answered, as consent answers it: 401 NotSignedIn.
    private static IResult SessionEnded(HttpContext context)
    {
        AccountSiteOptions site = context.RequestServices.GetRequiredService<AccountSiteOptions>();
        return Refusal(StatusCodes.Status401Unauthorized, AccountErrorCodes.NotSignedIn, site.Strings.ActionFailedMessage);
    }

    internal static IResult BadRequest(AccountSiteOptions site)
    {
        return Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.BadRequest, site.Strings.ActionFailedMessage);
    }

    internal static IResult Refusal(int statusCode, string code, string message)
    {
        return Results.Content(PasskeyJson.Serialize(new AccountError { Error = code, Message = message }), "application/json", System.Text.Encoding.UTF8, statusCode);
    }

    internal static IResult Json<TBody>(TBody body) where TBody : class
    {
        return Results.Content(PasskeyJson.Serialize(body), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status200OK);
    }

    // Reads a JSON body of at most MaxBodyBytes; null for a missing, oversized, non-JSON or malformed body.
    internal static async Task<TBody?> ReadAsync<TBody>(HttpRequest request) where TBody : class
    {
        if (request.ContentType is null || !request.ContentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        if (request.ContentLength is long declared && declared > MaxBodyBytes)
        {
            return null;
        }
        using MemoryStream buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = await request.Body.ReadAsync(chunk.AsMemory(0, chunk.Length), request.HttpContext.RequestAborted)) > 0)
        {
            if (buffer.Length + read > MaxBodyBytes)
            {
                return null;
            }
            buffer.Write(chunk, 0, read);
        }
        if (buffer.Length == 0)
        {
            return null;
        }
        try
        {
            return PasskeyJson.Deserialize<TBody>(buffer.ToArray());
        }
        catch (WebAuthnFormatException)
        {
            return null;
        }
    }
}
