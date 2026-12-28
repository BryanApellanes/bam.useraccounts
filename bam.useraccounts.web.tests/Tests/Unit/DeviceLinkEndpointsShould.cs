using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// The device-link routes (bam.useraccounts#70, threeheadz-tracker#77) over the real account
/// template: a browser that isn't signed in requests a link, a signed-in session previews and
/// approves it with a user-verified passkey, and the new browser claims, finishes and is signed in.
/// </summary>
[UnitTestMenu("DeviceLinkEndpoints Should", Selector = "dlep")]
public class DeviceLinkEndpointsShould : UnitTestMenuContainer
{
    private const string Link = "/account/devices/link/";

    public DeviceLinkEndpointsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LinkABrowserWhileSignUpIsClosed()
    {
        When.A<AccountHost>("signs alice up, closes sign-up, then links a second browser to her account",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", laptop).SessionCookie!;
                    host.Site.SignUp.OpenSignUp = false;

                    AccountReply requested = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Pixel 8", Platform = "Android phone", DeviceKeySpki = "reserved" });
                    DeviceLinkOpenedResponse opened = requested.As<DeviceLinkOpenedResponse>();
                    AccountReply pending = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret });
                    AccountReply preview = host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = opened.UserCode }, session);
                    AccountReply begun = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode.ToLowerInvariant() }, session);
                    DeviceLinkApprovalBeginResponse start = begun.As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    AccountReply approved = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = start.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge), start.Options.CeremonyId)
                    }, session);
                    AccountReply claimed = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret });
                    SyntheticAuthenticator phone = new SyntheticAuthenticator();
                    AccountReply finished = host.Post(Link + "finish", new DeviceLinkFinishRequest
                    {
                        LinkId = opened.LinkId,
                        LinkSecret = opened.LinkSecret,
                        Credential = phone.Register(Base64UrlEncoder.Default.Decode(claimed.As<DeviceLinkClaimResponse>().Options.Challenge)),
                        Name = "Phone"
                    });
                    AccountReply phoneList = host.Get("/account/passkeys", finished.SessionCookie);
                    AccountReply reused = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret });
                    return new FlowOutcome(requested, opened, pending, preview, begun, approved, claimed, finished, phoneList, reused);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<FlowOutcome>((because, outcome) =>
        {
            because.ItsTrue($"an anonymous browser can request a link ({outcome.Requested.Status})", outcome.Requested.Status == HttpStatusCode.OK
                && outcome.Opened.UserCode.Length == 9 && outcome.Opened.LinkSecret.Length > 0 && outcome.Opened.ExpiresIn == 600 && outcome.Opened.Interval == 5
                && outcome.Opened.VerificationUri.EndsWith("/account", StringComparison.Ordinal));
            because.ItsTrue($"before approval a claim waits ({outcome.Pending.Status} {outcome.Pending.ErrorCode})", outcome.Pending.Status == HttpStatusCode.Conflict
                && outcome.Pending.ErrorCode == AccountErrorCodes.DeviceLinkPending && outcome.Pending.As<DeviceLinkPendingError>().Interval == 5);
            DeviceLinkPreviewResponse preview = outcome.Preview.As<DeviceLinkPreviewResponse>();
            because.ItsTrue("the preview names the device and warns, with no IP or user agent", outcome.Preview.Status == HttpStatusCode.OK && preview.DeviceName == "Pixel 8"
                && preview.Platform == "Android phone" && preview.Warning.Length > 0 && !outcome.Preview.Body.Contains("127.0.0.1", StringComparison.Ordinal));
            because.ItsTrue("the approval asks for user verification", outcome.Begun.Status == HttpStatusCode.OK && outcome.Begun.As<DeviceLinkApprovalBeginResponse>().Options.UserVerification == "required");
            because.ItsTrue($"the approval is recorded ({outcome.Approved.Status} {outcome.Approved.ErrorCode})", outcome.Approved.Status == HttpStatusCode.OK
                && outcome.Approved.As<DeviceLinkDecisionResponse>().Outcome == "approved");
            because.ItsTrue("the claim offers creation options for alice's account", outcome.Claimed.Status == HttpStatusCode.OK
                && outcome.Claimed.As<DeviceLinkClaimResponse>().Options.User.Name == "alice");
            because.ItsTrue($"finishing signs the new browser in as alice, with sign-up closed ({outcome.Finished.Status} {outcome.Finished.ErrorCode})", outcome.Finished.Status == HttpStatusCode.OK
                && outcome.Finished.SessionCookie is not null && outcome.Finished.As<SignedInResponse>().Handle == "alice");
            because.ItsTrue("the new session sees both passkeys", outcome.PhoneList.Status == HttpStatusCode.OK && outcome.PhoneList.As<PasskeyListResponse>().Passkeys.Count == 2);
            because.ItsTrue("the link is used up", outcome.Reused.ErrorCode == AccountErrorCodes.DeviceLinkUsed);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ApproveWithTheCredentialAsClientsSendIt()
    {
        When.A<AccountHost>("approves one link with the platform's assertion and no ceremony id, as bam.maui and passkeys.js send it, and refuses another naming a different ceremony (bam.useraccounts#185)",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", laptop).SessionCookie!;

                    DeviceLinkOpenedResponse first = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Pixel 8", Platform = "Android phone" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkApprovalBeginResponse firstStart = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = first.UserCode }, session).As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    AccountReply plain = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = firstStart.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(firstStart.Options.Challenge))
                    }, session);
                    AccountReply claimed = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = first.LinkId, LinkSecret = first.LinkSecret });

                    DeviceLinkOpenedResponse second = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Tablet", Platform = "Android tablet" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkApprovalBeginResponse secondStart = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = second.UserCode }, session).As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    AccountReply namesAnother = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = secondStart.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(secondStart.Options.Challenge), firstStart.Options.CeremonyId)
                    }, session);
                    AccountReply secondPending = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = second.LinkId, LinkSecret = second.LinkSecret });
                    return new ClientShapeOutcome(plain, claimed, namesAnother, secondPending);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<ClientShapeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the platform's assertion alone approves ({outcome.Plain.Status} {outcome.Plain.ErrorCode})", outcome.Plain.Status == HttpStatusCode.OK
                && outcome.Plain.As<DeviceLinkDecisionResponse>().Outcome == "approved");
            because.ItsTrue($"so the device's claim gets creation options ({outcome.Claimed.Status})", outcome.Claimed.Status == HttpStatusCode.OK
                && outcome.Claimed.As<DeviceLinkClaimResponse>().Options.User.Name == "alice");
            because.ItsTrue($"an assertion naming another ceremony is refused ({outcome.NamesAnother.Status} {outcome.NamesAnother.ErrorCode})", outcome.NamesAnother.Status == HttpStatusCode.BadRequest
                && outcome.NamesAnother.ErrorCode == AccountErrorCodes.DeviceLinkApprovalRefused);
            because.ItsTrue($"and that link still waits ({outcome.SecondPending.ErrorCode})", outcome.SecondPending.ErrorCode == AccountErrorCodes.DeviceLinkPending);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetTheApproverInWhileTheDeviceKeepsPolling()
    {
        When.A<AccountHost>("polls claim twelve times from the approver's own address, then approves, then polls on",
            () => new AccountHost(site =>
            {
                site.DeviceLinking.Enabled = true;
                // The shipped limits, not the test host's raised ones.
                site.RateLimits.PermitLimit = new AccountRateLimitOptions().PermitLimit;
                site.RateLimits.DeviceClaimPermitLimit = new AccountRateLimitOptions().DeviceClaimPermitLimit;
            }),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", laptop).SessionCookie!;
                    DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Pixel 8", Platform = "Android phone", DeviceKeySpki = "reserved" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkClaimRequest claim = new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret };
                    List<HttpStatusCode> polls = new List<HttpStatusCode>();
                    for (int count = 0; count < 12; count++)
                    {
                        polls.Add(host.Post(Link + "claim", claim).Status);
                    }
                    AccountReply begun = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, session);
                    DeviceLinkApprovalBeginResponse start = begun.As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    AccountReply approved = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = start.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge), start.Options.CeremonyId)
                    }, session);
                    List<HttpStatusCode> more = new List<HttpStatusCode>();
                    for (int count = 0; count < 19; count++)
                    {
                        more.Add(host.Post(Link + "claim", claim).Status);
                    }
                    return new PollingOutcome(polls, begun.Status, approved.Status, more);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<PollingOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a minute of polls all wait ({string.Join(",", outcome.Polls.Select(status => (int)status))})", outcome.Polls.All(status => status == HttpStatusCode.Conflict));
            because.ItsTrue($"and the approver on the same address still begins and completes ({outcome.Begun}, {outcome.Approved})", outcome.Begun == HttpStatusCode.OK && outcome.Approved == HttpStatusCode.OK);
            because.ItsTrue($"polls have their own limit: the 31st in the minute is refused ({string.Join(",", outcome.More.Select(status => (int)status))})",
                outcome.More.Take(18).All(status => status != HttpStatusCode.TooManyRequests) && outcome.More[18] == HttpStatusCode.TooManyRequests);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendALinkedBrowserWhereItWasGoing()
    {
        When.A<AccountHost>("links three browsers to alice: with a local return URL, a foreign one and none",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", laptop).SessionCookie!;
                    List<string?> nextUrls = new List<string?>();
                    foreach (string? returnUrl in new[] { "/chat?room=1", "https://evil.example/", null, "/\\evil.example/" })
                    {
                        DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Pixel 8", Platform = "Android phone", DeviceKeySpki = "reserved" }).As<DeviceLinkOpenedResponse>();
                        DeviceLinkApprovalBeginResponse start = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, session).As<DeviceLinkApprovalBeginResponse>();
                        laptop.SignCount++;
                        host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                        {
                            LinkId = start.LinkId,
                            Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge), start.Options.CeremonyId)
                        }, session);
                        DeviceLinkClaimResponse claimed = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret }).As<DeviceLinkClaimResponse>();
                        AccountReply finished = host.Post(Link + "finish", new DeviceLinkFinishRequest
                        {
                            LinkId = opened.LinkId,
                            LinkSecret = opened.LinkSecret,
                            Credential = new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(claimed.Options.Challenge)),
                            ReturnUrl = returnUrl
                        });
                        nextUrls.Add(finished.Status == HttpStatusCode.OK ? finished.As<SignedInResponse>().NextUrl : finished.Status + " " + finished.Body);
                    }
                    return nextUrls;
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<List<string?>>((because, nextUrls) =>
        {
            because.ItsTrue($"a linked browser goes where it was going ({string.Join(" | ", nextUrls)})", nextUrls[0] == "/chat?room=1");
            because.ItsTrue("a foreign, missing or backslash return URL falls back to the default", nextUrls[1] == "/account" && nextUrls[2] == "/account" && nextUrls[3] == "/account");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void GuardTheLinkRoutes()
    {
        When.A<AccountHost>("calls the link routes without a session, without the header, from another origin, and with a body naming another handle",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator alice = new SyntheticAuthenticator();
                    string aliceSession = host.SignUp("alice", "Alice", alice).SessionCookie!;
                    SyntheticAuthenticator bob = new SyntheticAuthenticator();
                    string bobSession = host.SignUp("bob", "Bob", bob).SessionCookie!;
                    DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Phone" }).As<DeviceLinkOpenedResponse>();

                    AccountReply anonymousPreview = host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = opened.UserCode });
                    // No header: only the path says this is an endpoint, so it must still get a status, not a sign-in redirect.
                    AccountReply anonymousNoHeader = host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = opened.UserCode }, withHeader: false);
                    AccountReply anonymousApprove = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode });
                    AccountReply anonymousDeny = host.Post(Link + "deny", new DeviceLinkIdRequest { LinkId = opened.LinkId });
                    AccountReply noHeader = host.Post(Link + "request", new DeviceLinkRequestBody(), withHeader: false);
                    AccountReply foreign = host.Post(Link + "request", new DeviceLinkRequestBody(), origin: "https://evil.example");

                    // Bob begins the approval in his own session; the handle comes from his cookie, so the
                    // options list Bob's passkey and Alice's passkey can't complete it.
                    DeviceLinkApprovalBeginResponse bobStart = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, bobSession).As<DeviceLinkApprovalBeginResponse>();
                    bool listsOnlyBob = bobStart.Options.AllowCredentials.All(credential => credential.Id == bob.CredentialIdBase64Url);
                    alice.SignCount++;
                    AccountReply aliceAssertsInBobsSession = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = bobStart.LinkId,
                        Credential = alice.Assert(Base64UrlEncoder.Default.Decode(bobStart.Options.Challenge), bobStart.Options.CeremonyId)
                    }, bobSession);

                    // An assertion without user verification is refused at complete, whatever begin asked for.
                    DeviceLinkApprovalBeginResponse aliceStart = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = opened.UserCode }, aliceSession).As<DeviceLinkApprovalBeginResponse>();
                    alice.SignCount++;
                    alice.UserVerified = false;
                    AccountReply noUv = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = aliceStart.LinkId,
                        Credential = alice.Assert(Base64UrlEncoder.Default.Decode(aliceStart.Options.Challenge), aliceStart.Options.CeremonyId)
                    }, aliceSession);
                    AccountReply stillPending = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret });
                    AccountReply wrongSecret = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = "not-the-secret" });
                    AccountReply denied = host.Post(Link + "deny", new DeviceLinkIdRequest { LinkId = opened.LinkId }, aliceSession);
                    AccountReply claimDenied = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = opened.LinkId, LinkSecret = opened.LinkSecret });
                    return new GuardOutcome(anonymousPreview, anonymousNoHeader, anonymousApprove, anonymousDeny, noHeader, foreign, listsOnlyBob, aliceAssertsInBobsSession, noUv, stillPending,
                        wrongSecret, denied, claimDenied);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<GuardOutcome>((because, outcome) =>
        {
            because.ItsTrue($"preview without a session is 401, not a redirect ({outcome.AnonymousPreview.Status})", outcome.AnonymousPreview.Status == HttpStatusCode.Unauthorized
                && outcome.AnonymousPreview.Location is null);
            because.ItsTrue($"without the header it's still 401, by path ({outcome.AnonymousNoHeader.Status} {outcome.AnonymousNoHeader.Location})",
                outcome.AnonymousNoHeader.Status == HttpStatusCode.Unauthorized && outcome.AnonymousNoHeader.Location is null);
            because.ItsTrue($"approve and deny need a session ({outcome.AnonymousApprove.Status}, {outcome.AnonymousDeny.Status})", outcome.AnonymousApprove.Status == HttpStatusCode.Unauthorized
                && outcome.AnonymousDeny.Status == HttpStatusCode.Unauthorized);
            because.ItsTrue($"a request without the header is refused ({outcome.NoHeader.Status})", outcome.NoHeader.Status == HttpStatusCode.Forbidden);
            because.ItsTrue($"a request from another origin is refused ({outcome.Foreign.Status})", outcome.Foreign.Status == HttpStatusCode.Forbidden);
            because.ItsTrue("the approver is the session's person: Bob's begin lists only Bob's passkey", outcome.ListsOnlyBob);
            because.ItsTrue($"Alice's passkey can't approve in Bob's session ({outcome.AliceAssertsInBobsSession.ErrorCode})", outcome.AliceAssertsInBobsSession.ErrorCode == AccountErrorCodes.DeviceLinkApprovalRefused);
            because.ItsTrue($"an assertion without user verification is refused ({outcome.NoUv.ErrorCode})", outcome.NoUv.Status == HttpStatusCode.BadRequest
                && outcome.NoUv.ErrorCode == AccountErrorCodes.DeviceLinkApprovalRefused);
            because.ItsTrue("so the link is still waiting", outcome.StillPending.ErrorCode == AccountErrorCodes.DeviceLinkPending);
            because.ItsTrue($"a wrong secret looks like no link ({outcome.WrongSecret.Status})", outcome.WrongSecret.Status == HttpStatusCode.NotFound
                && outcome.WrongSecret.ErrorCode == AccountErrorCodes.DeviceLinkCodeInvalid);
            because.ItsTrue("the link can be denied, and its device is told", outcome.Denied.Status == HttpStatusCode.OK && outcome.ClaimDenied.ErrorCode == AccountErrorCodes.DeviceLinkDenied);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MapNoLinkRoutesWhenLinkingIsOff()
    {
        When.A<AccountHost>("calls the link routes on a host that leaves linking off", () => new AccountHost(), (host) =>
        {
            try
            {
                string session = host.SignUp("alice", "Alice", new SyntheticAuthenticator()).SessionCookie!;
                AccountReply request = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Phone" });
                AccountReply preview = host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = "ABCD-2345" }, session);
                bool unbound = !host.Registry.Contains<IDeviceLinking>();
                return new OffOutcome(request, preview, unbound, host.Site.DeviceLinking.Enabled);
            }
            finally
            {
                host.Dispose();
            }
        })
        .TheTest
        .ShouldPass<OffOutcome>((because, outcome) =>
        {
            because.ItsFalse("linking is off by default", outcome.Enabled);
            because.ItsTrue($"no request route is mapped ({outcome.Request.Status})", outcome.Request.Status == HttpStatusCode.NotFound && outcome.Request.ErrorCode is null);
            because.ItsTrue($"no preview route is mapped ({outcome.Preview.Status})", outcome.Preview.Status == HttpStatusCode.NotFound && outcome.Preview.ErrorCode is null);
            because.ItsTrue("and nothing is registered", outcome.Unbound);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PointTheCodeAtTheConfiguredHttpsOrigin()
    {
        When.A<AccountHost>("requests links on a plain-http host whose passkey settings name https://accounts.lumberjack.live",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true, passkeys: options => options.AllowedOrigins.Add("https://accounts.lumberjack.live")),
            (host) =>
            {
                try
                {
                    AccountReply proxied = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Phone" }, host: "accounts.lumberjack.live");
                    AccountReply direct = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Phone" });
                    return new UriOutcome(proxied.As<DeviceLinkOpenedResponse>().VerificationUri, direct.As<DeviceLinkOpenedResponse>().VerificationUri);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<UriOutcome>((because, outcome) =>
        {
            because.ItsTrue($"behind a proxy that ends TLS, the code points at the configured https origin ({outcome.Proxied})", outcome.Proxied == "https://accounts.lumberjack.live/account");
            because.ItsTrue($"a host with no configured origin uses the request's own ({outcome.Direct})", outcome.Direct.StartsWith("http://127.0.0.1:", StringComparison.Ordinal) && outcome.Direct.EndsWith("/account", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NotPresentTheServersPlaceholderAsTheDevicesName()
    {
        When.A<AccountHost>("previews a link from a device that sent no name or platform",
            () => new AccountHost(site => site.DeviceLinking.Enabled = true),
            (host) =>
            {
                try
                {
                    string session = host.SignUp("alice", "Alice Example", new SyntheticAuthenticator()).SessionCookie!;
                    DeviceLinkOpenedResponse opened = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceKeySpki = "reserved" }).As<DeviceLinkOpenedResponse>();
                    return host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = opened.UserCode }, session);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<AccountReply>((because, preview) =>
        {
            DeviceLinkPreviewResponse body = preview.As<DeviceLinkPreviewResponse>();
            because.ItsTrue($"the preview answers ({preview.Status})", preview.Status == HttpStatusCode.OK);
            because.ItsTrue($"with no name rather than the server's own label ({body.DeviceName})", body.DeviceName.Length == 0 && body.Platform.Length == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void OpenAPairingLinkThatGivesNoPasskeyBeforeItsPairing()
    {
        When.A<AccountHost>("requests a pairing link, previews and approves it with and without the flag, claims it, then turns pairing off",
            () => new AccountHost(site => { site.DeviceLinking.Enabled = true; site.DeviceLinking.Pairing.Enabled = true; }),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator laptop = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", laptop).SessionCookie!;
                    DeviceLinkOpenedResponse pair = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Pixel 8", Purpose = "pair" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkOpenedResponse plain = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Laptop", Purpose = "Something" }).As<DeviceLinkOpenedResponse>();
                    DeviceLinkPreviewResponse preview = host.Post(Link + "preview", new DeviceLinkCodeRequest { Code = pair.UserCode }, session).As<DeviceLinkPreviewResponse>();
                    AccountReply unflagged = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = pair.UserCode }, session);
                    AccountReply begun = host.Post(Link + "approve/begin", new DeviceLinkCodeRequest { Code = pair.UserCode, Pairing = true }, session);
                    DeviceLinkApprovalBeginResponse start = begun.As<DeviceLinkApprovalBeginResponse>();
                    laptop.SignCount++;
                    AccountReply approved = host.Post(Link + "approve/complete", new DeviceLinkApprovalCompleteRequest
                    {
                        LinkId = start.LinkId,
                        Credential = laptop.Assert(Base64UrlEncoder.Default.Decode(start.Options.Challenge)),
                        Pairing = true
                    }, session);
                    AccountReply claim = host.Post(Link + "claim", new DeviceLinkClaimRequest { LinkId = pair.LinkId, LinkSecret = pair.LinkSecret });
                    host.Site.DeviceLinking.Pairing.Enabled = false;
                    AccountReply off = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Tablet", Purpose = "Pair" });
                    AccountReply stillOrdinary = host.Post(Link + "request", new DeviceLinkRequestBody { DeviceName = "Tablet" });
                    return new PairWebOutcome(pair, plain, preview, unflagged, approved, claim, off, stillOrdinary);
                }
                finally
                {
                    host.Dispose();
                }
            })
        .TheTest
        .ShouldPass<PairWebOutcome>((because, outcome) =>
        {
            because.ItsTrue("a pairing request is echoed as Pair, case ignored", outcome.Pair.Purpose == "Pair");
            because.ItsTrue("any other purpose opens an ordinary link, echoed as Passkey", outcome.Plain.Purpose == "Passkey");
            because.ItsTrue("the preview says it's a pairing", outcome.Preview.Purpose == "Pair");
            because.ItsTrue($"approving it without the flag is refused with its code ({outcome.Unflagged.Status} {outcome.Unflagged.ErrorCode})",
                outcome.Unflagged.Status == HttpStatusCode.Conflict && outcome.Unflagged.ErrorCode == AccountErrorCodes.DeviceLinkPurposeMismatch);
            because.ItsTrue($"with the flag it's approved ({outcome.Approved.Status} {outcome.Approved.ErrorCode})", outcome.Approved.Status == HttpStatusCode.OK);
            because.ItsTrue($"but its passkey can't be claimed before the pairing ({outcome.Claim.Status} {outcome.Claim.ErrorCode})",
                outcome.Claim.Status == HttpStatusCode.Conflict && outcome.Claim.ErrorCode == AccountErrorCodes.NotPaired);
            because.ItsTrue($"with pairing off a pairing request is refused with its own code ({outcome.Off.Status} {outcome.Off.ErrorCode})",
                outcome.Off.Status == HttpStatusCode.Forbidden && outcome.Off.ErrorCode == AccountErrorCodes.PairingDisabled);
            because.ItsTrue("and ordinary links still open", outcome.StillOrdinary.Status == HttpStatusCode.OK);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record UriOutcome(string Proxied, string Direct);

    private sealed record ClientShapeOutcome(AccountReply Plain, AccountReply Claimed, AccountReply NamesAnother, AccountReply SecondPending);

    private sealed record FlowOutcome(AccountReply Requested, DeviceLinkOpenedResponse Opened, AccountReply Pending, AccountReply Preview, AccountReply Begun, AccountReply Approved,
        AccountReply Claimed, AccountReply Finished, AccountReply PhoneList, AccountReply Reused);

    private sealed record GuardOutcome(AccountReply AnonymousPreview, AccountReply AnonymousNoHeader, AccountReply AnonymousApprove, AccountReply AnonymousDeny, AccountReply NoHeader, AccountReply Foreign,
        bool ListsOnlyBob, AccountReply AliceAssertsInBobsSession, AccountReply NoUv, AccountReply StillPending, AccountReply WrongSecret, AccountReply Denied, AccountReply ClaimDenied);

    private sealed record OffOutcome(AccountReply Request, AccountReply Preview, bool Unbound, bool Enabled);

    private sealed record PollingOutcome(List<HttpStatusCode> Polls, HttpStatusCode Begun, HttpStatusCode Approved, List<HttpStatusCode> More);

    private sealed record PairWebOutcome(DeviceLinkOpenedResponse Pair, DeviceLinkOpenedResponse Plain, DeviceLinkPreviewResponse Preview, AccountReply Unflagged, AccountReply Approved,
        AccountReply Claim, AccountReply Off, AccountReply StillOrdinary);
}
