using System.Security.Claims;
using Bam.UserAccounts.Passkeys;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The device-link routes under <c>/account/devices/link/</c> (threeheadz-tracker#77), mapped onto
/// the account group by <see cref="AccountEndpoints.MapPasskeyAccounts"/> only when
/// <see cref="AccountSiteOptions.DeviceLinking"/> is enabled, so they inherit its request-header,
/// Origin and body-size guard.
/// <list type="bullet">
/// <item>The new device, not signed in: <c>request</c> and <c>finish</c>, rate-limited as anonymous ceremony routes; <c>claim</c>, which the device polls, has its own limit (<see cref="AccountRateLimitOptions.DeviceClaimPermitLimit"/>, bam.useraccounts#84).</item>
/// <item>The signed-in person: <c>preview</c> and <c>deny</c> need the session; <c>approve/begin</c> and
/// <c>approve/complete</c> need it too and share the ceremony routes' rate limit, because each stores a
/// challenge or runs a ceremony.</item>
/// </list>
/// The approving handle always comes from the session cookie, never from a body.
/// </summary>
public static class DeviceLinkEndpoints
{
    /// <summary>The routes' common path, under <see cref="AccountRoutes.Prefix"/>.</summary>
    public const string Path = "/devices/link";

    /// <summary>Maps the device-link routes onto the account group.</summary>
    /// <param name="group">The account group from <see cref="AccountEndpoints.MapPasskeyAccounts"/>.</param>
    /// <param name="site">The host's options.</param>
    /// <returns>The group.</returns>
    public static RouteGroupBuilder MapDeviceLinking(this RouteGroupBuilder group, AccountSiteOptions site)
    {
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(site);
        group.MapPost(Path + "/request", RequestAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        // Polled every few seconds: its own count, so waiting can't starve the approver's sign-in limit (bam.useraccounts#84).
        group.MapPost(Path + "/claim", ClaimAsync).RequireRateLimiting(AccountRateLimitOptions.DeviceClaimPolicy);
        group.MapPost(Path + "/finish", FinishAsync).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost(Path + "/preview", PreviewAsync).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapPost(Path + "/deny", DenyAsync).RequireAuthorization(AccountWebRegistration.Policy);
        group.MapPost(Path + "/approve/begin", BeginApprovalAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        group.MapPost(Path + "/approve/complete", CompleteApprovalAsync).RequireAuthorization(AccountWebRegistration.Policy).RequireRateLimiting(AccountRateLimitOptions.AnonymousPolicy);
        return group;
    }

    /// <summary>What identifies a session for the wrong-code lockout: its handle and the passkey it was opened with.</summary>
    /// <param name="user">The request's user.</param>
    public static string SessionKey(ClaimsPrincipal user)
    {
        return (AccountPrincipal.Handle(user) ?? string.Empty) + "|" + (AccountPrincipal.CredentialId(user) ?? string.Empty);
    }

    /// <summary>
    /// Where the person enters a code: the manage page at this host's configured https origin. Behind a proxy that
    /// terminates TLS the request's own scheme reads http unless forwarded headers are trusted, so the configured
    /// origin wins (bam.maui#42 review), from the allowed or related origins; with none for this host, the
    /// request's scheme and host are used.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="passkeys">The passkey settings, with the host's allowed origins.</param>
    /// <returns>An absolute URL.</returns>
    public static string VerificationUri(HttpRequest request, PasskeyOptions passkeys)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(passkeys);
        string host = request.Host.Value ?? string.Empty;
        foreach (string origin in passkeys.AllowedOrigins.Concat(passkeys.RelatedOrigins))
        {
            if (Uri.TryCreate(origin, UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps && string.Equals(uri.Authority, host, StringComparison.OrdinalIgnoreCase))
            {
                return uri.GetLeftPart(UriPartial.Authority) + AccountRoutes.Manage;
            }
        }
        return request.Scheme + "://" + host + AccountRoutes.Manage;
    }

    private static async Task<IResult> RequestAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site, PasskeyOptions passkeys)
    {
        DeviceLinkRequestBody? body = await AccountEndpoints.ReadAsync<DeviceLinkRequestBody>(context.Request);
        if (body is null)
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkOpened opened = linking.Open(body.DeviceName, body.Platform, PurposeOf(body.Purpose));
        if (!opened.Success)
        {
            return Refused(opened.Refusal, site, opened.Interval);
        }
        return AccountEndpoints.Json(new DeviceLinkOpenedResponse
        {
            LinkId = opened.LinkId!,
            LinkSecret = opened.LinkSecret!,
            UserCode = opened.UserCode!,
            VerificationUri = VerificationUri(context.Request, passkeys),
            ExpiresIn = (int)opened.ExpiresIn.TotalSeconds,
            Interval = (int)opened.Interval.TotalSeconds,
            Purpose = opened.Purpose.ToString()
        });
    }

    private static async Task<IResult> PreviewAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site)
    {
        DeviceLinkCodeRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkCodeRequest>(context.Request);
        if (body is null)
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkPreview preview = linking.Preview(AccountPrincipal.Handle(context.User)!, body.Code, SessionKey(context.User));
        if (!preview.Success)
        {
            return Refused(preview.Refusal, site, TimeSpan.Zero);
        }
        return AccountEndpoints.Json(new DeviceLinkPreviewResponse
        {
            LinkId = preview.LinkId!,
            // The server's own label for a device that gave no name isn't something the device said (#197 review).
            DeviceName = preview.DeviceName is null || preview.DeviceName == DeviceLinking.UnnamedDevice ? string.Empty : preview.DeviceName,
            Platform = preview.Platform ?? string.Empty,
            RequestedUtc = preview.RequestedUtc,
            Warning = site.Strings.DeviceLinkWarning,
            Purpose = preview.Purpose.ToString()
        });
    }

    private static async Task<IResult> BeginApprovalAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site)
    {
        DeviceLinkCodeRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkCodeRequest>(context.Request);
        if (body is null)
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkApprovalStart start = linking.BeginApproval(AccountPrincipal.Handle(context.User)!, body.Code, SessionKey(context.User), body.Pairing);
        if (!start.Success || start.Options is null)
        {
            return Refused(start.Refusal, site, TimeSpan.Zero);
        }
        return AccountEndpoints.Json(new DeviceLinkApprovalBeginResponse { LinkId = start.LinkId!, Options = start.Options });
    }

    private static async Task<IResult> CompleteApprovalAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site)
    {
        DeviceLinkApprovalCompleteRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkApprovalCompleteRequest>(context.Request);
        if (body is null || body.Credential is null || string.IsNullOrEmpty(body.LinkId))
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkDecision decision = linking.CompleteApproval(AccountPrincipal.Handle(context.User)!, body.LinkId, body.Credential, body.Pairing);
        if (!decision.Success)
        {
            return Refused(decision.Refusal, site, TimeSpan.Zero);
        }
        return AccountEndpoints.Json(new DeviceLinkDecisionResponse { LinkId = decision.LinkId!, Outcome = "approved" });
    }

    private static async Task<IResult> DenyAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site)
    {
        DeviceLinkIdRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkIdRequest>(context.Request);
        if (body is null || string.IsNullOrEmpty(body.LinkId))
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkDecision decision = linking.Deny(AccountPrincipal.Handle(context.User)!, body.LinkId);
        if (!decision.Success)
        {
            return Refused(decision.Refusal, site, TimeSpan.Zero);
        }
        return AccountEndpoints.Json(new DeviceLinkDecisionResponse { LinkId = decision.LinkId!, Outcome = "denied" });
    }

    private static async Task<IResult> ClaimAsync(HttpContext context, IDeviceLinking linking, AccountSiteOptions site)
    {
        DeviceLinkClaimRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkClaimRequest>(context.Request);
        if (body is null)
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkClaim claim = linking.Claim(body.LinkId, body.LinkSecret);
        if (!claim.Success || claim.Options is null)
        {
            return Refused(claim.Refusal, site, claim.Interval);
        }
        return AccountEndpoints.Json(new DeviceLinkClaimResponse { Options = claim.Options });
    }

    private static async Task<IResult> FinishAsync(HttpContext context, IDeviceLinking linking, IKeySetRecovery recovery, AccountSession session, AccountSiteOptions site)
    {
        DeviceLinkFinishRequest? body = await AccountEndpoints.ReadAsync<DeviceLinkFinishRequest>(context.Request);
        if (body is null || body.Credential is null)
        {
            return AccountEndpoints.BadRequest(site);
        }
        DeviceLinkFinished finished = linking.Finish(body.LinkId, body.LinkSecret, body.Credential, body.Name);
        ClaimsPrincipal? principal = AccountPrincipal.From(finished, session.Now);
        if (principal is null)
        {
            return Refused(finished.Refusal, site, TimeSpan.Zero);
        }
        await session.SignInAsync(context, principal);
        // The same rule as passkey sign-in (bam.useraccounts#98): settle a due recovery, and while one waits send the
        // person to the manage page ahead of where they were going (bam.useraccounts#96).
        return AccountEndpoints.Json(AccountEndpoints.SignedIn(principal, recovery, site, body.ReturnUrl));
    }

    // A pairing only for the string Pair, case ignored; anything else, or none, opens an ordinary link.
    internal static DeviceLinkPurpose PurposeOf(string? purpose)
    {
        return string.Equals(purpose?.Trim(), nameof(DeviceLinkPurpose.Pair), StringComparison.OrdinalIgnoreCase) ? DeviceLinkPurpose.Pair : DeviceLinkPurpose.Passkey;
    }

    internal static IResult Refused(DeviceLinkRefusal refusal, AccountSiteOptions site, TimeSpan interval)
    {
        AccountStrings strings = site.Strings;
        if (refusal == DeviceLinkRefusal.Pending)
        {
            DeviceLinkPendingError pending = new DeviceLinkPendingError { Message = strings.DeviceLinkPendingMessage, Interval = (int)interval.TotalSeconds };
            return Results.Content(PasskeyJson.Serialize(pending), "application/json", System.Text.Encoding.UTF8, StatusCodes.Status409Conflict);
        }
        return refusal switch
        {
            DeviceLinkRefusal.CodeInvalid => AccountEndpoints.Refusal(StatusCodes.Status404NotFound, AccountErrorCodes.DeviceLinkCodeInvalid, strings.DeviceLinkCodeInvalidMessage),
            DeviceLinkRefusal.Expired => AccountEndpoints.Refusal(StatusCodes.Status410Gone, AccountErrorCodes.DeviceLinkExpired, strings.DeviceLinkExpiredMessage),
            DeviceLinkRefusal.Denied => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.DeviceLinkDenied, strings.DeviceLinkDeniedMessage),
            DeviceLinkRefusal.Locked => AccountEndpoints.Refusal(StatusCodes.Status423Locked, AccountErrorCodes.DeviceLinkLocked, strings.DeviceLinkLockedMessage),
            DeviceLinkRefusal.Used => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.DeviceLinkUsed, strings.DeviceLinkUsedMessage),
            DeviceLinkRefusal.ApprovalRefused => AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.DeviceLinkApprovalRefused, strings.DeviceLinkApprovalFailedMessage),
            DeviceLinkRefusal.RegistrationFailed => AccountEndpoints.Refusal(StatusCodes.Status400BadRequest, AccountErrorCodes.PasskeyNotAdded, strings.DeviceLinkRegistrationFailedMessage),
            DeviceLinkRefusal.PurposeMismatch => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.DeviceLinkPurposeMismatch, strings.DeviceLinkPurposeMismatchMessage),
            DeviceLinkRefusal.NotPaired => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.NotPaired, strings.DeviceLinkNotPairedMessage),
            DeviceLinkRefusal.PairingDisabled => AccountEndpoints.Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.PairingDisabled, strings.PairingDisabledMessage),
            DeviceLinkRefusal.PairingWindowClosed => AccountEndpoints.Refusal(StatusCodes.Status410Gone, AccountErrorCodes.PairingWindowClosed, strings.PairingWindowClosedMessage),
            DeviceLinkRefusal.PairingOutOfOrder => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.PairingOutOfOrder, strings.PairingOutOfOrderMessage),
            DeviceLinkRefusal.PairingAlreadyAdded => AccountEndpoints.Refusal(StatusCodes.Status409Conflict, AccountErrorCodes.PairingAlreadyAdded, strings.PairingAlreadyAddedMessage),
            _ => AccountEndpoints.BadRequest(site)
        };
    }
}
