using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// The device-link pages (bam.useraccounts#71): the manage page's code entry and linked-device
/// notice, and the sign-in page's way in for a device with no passkey yet.  The browser side is
/// checked by BrowserModule/passkeys.check.mjs.
/// </summary>
[UnitTestMenu("DeviceLinkPages Should", Selector = "dlpg")]
public class DeviceLinkPagesShould : UnitTestMenuContainer
{
    private const string Link = "/account/devices/link/";

    public DeviceLinkPagesShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void ShowLinkingOnlyWhenTheHostTurnsItOn()
    {
        When.A<AccountHost>("renders the sign-in and manage pages with linking off, then on",
            () => new AccountHost(),
            (off) =>
            {
                AccountHost on = new AccountHost(site => site.DeviceLinking.Enabled = true);
                try
                {
                    string offSession = off.SignUp("alice", "Alice", new SyntheticAuthenticator()).SessionCookie!;
                    string onSession = on.SignUp("alice", "Alice", new SyntheticAuthenticator()).SessionCookie!;
                    return new PagesOutcome(off.Get("/account/signin"), off.Get("/account", offSession), on.Get("/account/signin"), on.Get("/account", onSession))
                    {
                        SignInReturning = on.Get("/account/signin?returnUrl=%2Fchat")
                    };
                }
                finally
                {
                    off.Dispose();
                    on.Dispose();
                }
            })
        .TheTest
        .ShouldPass<PagesOutcome>((because, outcome) =>
        {
            because.ItsTrue("with linking off, sign-in offers no other-device way in", outcome.SignInOff.Status == HttpStatusCode.OK && !outcome.SignInOff.Body.Contains("data-account-action=\"linkdevice\"", StringComparison.Ordinal));
            because.ItsTrue("and the manage page has no code entry", outcome.ManageOff.Status == HttpStatusCode.OK && !outcome.ManageOff.Body.Contains("data-account-action=\"linkpreview\"", StringComparison.Ordinal));
            because.ItsTrue("with linking on, sign-in offers it, its panel hidden until used",
                outcome.SignInOn.Body.Contains("data-account-action=\"linkdevice\"", StringComparison.Ordinal) && outcome.SignInOn.Body.Contains("data-account-link-panel hidden", StringComparison.Ordinal)
                && outcome.SignInOn.Body.Contains("data-account-action=\"linkfinish\"", StringComparison.Ordinal));
            because.ItsTrue("the link-finish button carries the page's return URL, as the sign-in button does (#96)",
                System.Text.RegularExpressions.Regex.Matches(outcome.SignInReturning!.Body, "data-account-return=\"/chat\"").Count == 2);
            because.ItsTrue($"and tells the person where to enter the code ({Around(outcome.SignInOn.Body, "open ")})", outcome.SignInOn.Body.Contains("/account, choose Link a device", StringComparison.Ordinal));
            because.ItsTrue("the manage page has the code entry, approve and deny",
                outcome.ManageOn.Body.Contains("data-account-action=\"linkpreview\"", StringComparison.Ordinal) && outcome.ManageOn.Body.Contains("data-account-action=\"linkapprove\"", StringComparison.Ordinal)
                && outcome.ManageOn.Body.Contains("data-account-action=\"linkdeny\"", StringComparison.Ordinal) && outcome.ManageOn.Body.Contains("data-account-link-preview hidden", StringComparison.Ordinal)
                && outcome.ManageOn.Body.Contains("data-account-action=\"linktakeback\"", StringComparison.Ordinal));
            because.ItsTrue("and hands the module the host's wording for each refusal code",
                outcome.ManageOn.Body.Contains("link.DeviceLinkExpired", StringComparison.Ordinal) && outcome.ManageOn.Body.Contains("link.DeviceLinkLocked", StringComparison.Ordinal)
                && outcome.ManageOn.Body.Contains("link.PasskeyNotAdded", StringComparison.Ordinal));
            because.ItsTrue("including how a waiting device's name is shown: as the device's own claim (#197)",
                outcome.ManageOn.Body.Contains("linkCallsItself", StringComparison.Ordinal) && outcome.ManageOn.Body.Contains("It calls itself {0}.", StringComparison.Ordinal)
                && outcome.ManageOn.Body.Contains("linkGaveNoName", StringComparison.Ordinal));
            because.ItsTrue("with the site's words around the device's element, not inside it (#197 review)",
                outcome.ManageOn.Body.Contains("<span data-account-link-claim-before></span><strong data-account-link-device></strong><span data-account-link-claim-after></span>", StringComparison.Ordinal));
            because.ItsFalse("no device was linked, so there's no notice", outcome.ManageOn.Body.Contains("account-linked-notice", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NameALinkedDeviceOnTheManagePage()
    {
        When.A<AccountHost>("links a phone to alice's account, then shows her laptop's manage page",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice", laptop).SessionCookie!;
                    DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Chrome on Android", Platform = "Chrome on Android" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkApprovalBeginResponse start = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, session).As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = start.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge), start.Options.CeremonyId)
                    }, session);
                    DeviceLinkClaimResponse claimed = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret }).As<DeviceLinkClaimResponse>();
                    SyntheticAuthenticator phone = new SyntheticAuthenticator();
                    AccountReply finished = host.Post(Link + "finish", new DeviceLinkFinishRequest
                    {
                        LinkId = opened.LinkId,
                        LinkSecret = opened.LinkSecret,
                        Credential = phone.Register(Base64UrlEncoder.Default.Decode(claimed.Options.Challenge))
                    });
                    // The phone's session signed in with the phone's passkey.
                    string phoneCredential = host.Get("/account/passkeys", finished.SessionCookie).As<PasskeyListResponse>().Passkeys.First(passkey => passkey.Current).Id;
                    // Whoever holds the phone renames its passkey to look like one of alice's own (#75 review, C2).
                    AccountReply renamed = host.Post("/account/passkeys/" + phoneCredential + "/name", new RenameRequest { Name = "Alice's laptop" }, finished.SessionCookie);
                    AccountReply manage = host.Get("/account", session);
                    AccountReply phonePage = host.Get("/account", finished.SessionCookie);
                    return new NoticeOutcome(finished, renamed, manage, phonePage, phoneCredential);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<NoticeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the phone finished linking ({outcome.Finished.Status} {outcome.Finished.ErrorCode})", outcome.Finished.Status == HttpStatusCode.OK);
            because.ItsTrue($"the laptop's manage page names the linked device ({Around(outcome.Manage.Body, "was linked")})",
                outcome.Manage.Body.Contains("account-linked-notice", StringComparison.Ordinal) && outcome.Manage.Body.Contains("Chrome on Android was linked to your account on", StringComparison.Ordinal));
            because.ItsTrue($"the phone renamed its passkey ({outcome.Renamed.Status})", outcome.Renamed.Status == HttpStatusCode.OK || outcome.Renamed.Status == HttpStatusCode.NoContent);
            because.ItsFalse("the notice keeps the name approved, not the new one", outcome.Manage.Body.Contains("Alice&#x27;s laptop was linked", StringComparison.Ordinal) || outcome.Manage.Body.Contains("Alice's laptop was linked", StringComparison.Ordinal));
            because.ItsFalse($"the phone's own page doesn't warn it about itself ({outcome.PhonePage.Status})", outcome.PhonePage.Body.Contains("account-linked-notice", StringComparison.Ordinal));
            because.ItsTrue("with a button that removes that device's passkey",
                outcome.Manage.Body.Contains("Not me: remove it", StringComparison.Ordinal)
                && outcome.Manage.Body.Contains("data-account-credential=\"" + outcome.PhoneCredential + "\"", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Around(string body, string marker)
    {
        int at = body.IndexOf(marker, StringComparison.Ordinal);
        return at < 0 ? "(not found)" : body.Substring(Math.Max(0, at - 60), Math.Min(160, body.Length - Math.Max(0, at - 60)));
    }

    private sealed record PagesOutcome(AccountReply SignInOff, AccountReply ManageOff, AccountReply SignInOn, AccountReply ManageOn)
    {
        public AccountReply? SignInReturning { get; init; }
    }

    [UnitTest]
    public void TimeTheLinkedNoticeOnTheHostsClock()
    {
        When.A<ManualClock>("on a host clock eight days ahead of real time, links a phone, reads the manage page, then lets the host clock pass the notice window", () => new ManualClock(), clock => LinkOnTheHostsClock(clock, null))
        .TheTest
        .ShouldPass<LinkedClockOutcome>((because, outcome) => AssertTheNoticeFollowsTheHostsClock(because, outcome))
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void TimeTheLinkedNoticeOnTheHostsClockWhenTheHostAddsAuthenticationFirst()
    {
        // ASP.NET's AddAuthentication registers TimeProvider.System; called ahead of the template, it used to win (bam.useraccounts#141).
        When.A<ManualClock>("as above, on a host that calls AddAuthentication before AddPasskeyAccounts", () => new ManualClock(), clock => LinkOnTheHostsClock(clock, services => services.AddAuthentication()))
        .TheTest
        .ShouldPass<LinkedClockOutcome>((because, outcome) => AssertTheNoticeFollowsTheHostsClock(because, outcome))
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static LinkedClockOutcome LinkOnTheHostsClock(ManualClock clock, Action<IServiceCollection>? beforeAccounts)
    {
        // Ahead, not behind: a clock behind real time issues session cookies the test client already treats as expired.
        clock.Advance(TimeSpan.FromDays(8));
        using AccountHost host = new AccountHost(site => site.DeviceLinking.Enabled = true, bind: registry => registry.For<TimeProvider>().UseSingleton(clock), beforeAccounts: beforeAccounts);
        SyntheticAuthenticator laptop = new SyntheticAuthenticator();
        string session = host.SignUp("alice", "Alice", laptop).SessionCookie!;
        AccountReply finished = LinkPhone(host, laptop, session);
        AccountReply fresh = host.Get("/account", session);
        clock.Advance(Bam.UserAccounts.Web.Pages.Manage.LinkedNoticeWindow + TimeSpan.FromMinutes(1));
        AccountReply later = host.Get("/account", session);
        return new LinkedClockOutcome(finished, fresh, later);
    }

    private static void AssertTheNoticeFollowsTheHostsClock(Because because, LinkedClockOutcome outcome)
    {
        because.ItsTrue($"the phone finished linking ({outcome.Finished.Status} {outcome.Finished.ErrorCode})", outcome.Finished.Status == HttpStatusCode.OK);
        because.ItsTrue($"just after linking, the manage page warns about it ({outcome.Fresh.Status})", outcome.Fresh.Body.Contains("account-linked-notice", StringComparison.Ordinal));
        // On the system clock, still a week and more behind the link's EndedUtc, the warning would never end.
        because.ItsFalse($"once the host's clock passes the window, the warning is gone ({outcome.Later.Status})", outcome.Later.Body.Contains("account-linked-notice", StringComparison.Ordinal));
        because.ItsTrue("and the page still renders for the signed-in person", outcome.Later.Status == HttpStatusCode.OK && outcome.Later.Body.Contains("data-account-action", StringComparison.Ordinal));
    }

    // Links a phone to the session's account, approved with the laptop's passkey; returns the phone's finish reply.
    private static AccountReply LinkPhone(AccountHost host, SyntheticAuthenticator laptop, string session)
    {
        DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Chrome on Android", Platform = "Chrome on Android" }).As<DeviceLinkOpenedResponse>();
        DeviceLinkApprovalBeginResponse start = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, session).As<DeviceLinkApprovalBeginResponse>();
        laptop.SignCount++;
        host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
        {
            LinkId = start.LinkId,
            Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge), start.Options.CeremonyId)
        }, session);
        DeviceLinkClaimResponse claimed = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret }).As<DeviceLinkClaimResponse>();
        return host.Post(Link + "finish", new DeviceLinkFinishRequest
        {
            LinkId = opened.LinkId,
            LinkSecret = opened.LinkSecret,
            Credential = new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(claimed.Options.Challenge))
        });
    }

    private sealed record LinkedClockOutcome(AccountReply Finished, AccountReply Fresh, AccountReply Later);

    private sealed record NoticeOutcome(AccountReply Finished, AccountReply Renamed, AccountReply Manage, AccountReply PhonePage, string PhoneCredential);
}
