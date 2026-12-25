using System.Net;
using System.Security.Claims;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("OIDC authorize Should", Selector = "oidcz")]
public class OidcAuthorizeShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";
    private const string Redirect = "https://test.bamapps.net/samples/oidc/callback";
    private const string LoopbackRedirect = "http://127.0.0.1:8123/callback";
    private const string Resource = "https://test.whoiam.is/oauth/userinfo";
    private const string McpResource = "https://test.bambot.net/mcp";
    // Angle brackets prove the description renders as text (threeheadz-tracker#92).
    private const string WriteDescription = "Change files in your bambot folder <each change still asks you first>";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    // The test host's passkey origin (PasskeyFixture.DefaultOptions), as a browser on the site sends it.
    private const string OwnOrigin = "https://lumberjack.live";
    private const string Jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    public OidcAuthorizeShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void SendAPersonWhoIsNotSignedInToSignInAndBack()
    {
        When.A<string>("starts an authorization without a session, with and without prompt=none", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: true);
            AccountReply first = host.Get(path);
            AccountReply silent = host.Get(path + "&prompt=none");
            return new SignInOutcome(path, first, silent);
        })
        .TheTest
        .ShouldPass<SignInOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it goes to the passkey sign-in page with this request as the return URL ({outcome.First.Status} {outcome.First.Location})",
                outcome.First.Status == HttpStatusCode.Redirect && outcome.First.Location == AccountRoutes.WithReturnUrl(AccountRoutes.SignIn, outcome.Path));
            because.ItsTrue($"and isn't cached ({outcome.First.CacheControl})", outcome.First.CacheControl == "no-store");
            Dictionary<string, StringValues> silent = Params(outcome.Silent.Location);
            because.ItsTrue($"with prompt=none it goes back to the client: login_required, state and iss ({outcome.Silent.Location})",
                outcome.Silent.Location!.StartsWith(Redirect + "?", StringComparison.Ordinal) && silent["error"] == "login_required" && silent["state"] == "s-1" && silent["iss"] == Issuer && !silent.ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendASignedInPersonBackWithASingleUseCode()
    {
        When.A<string>("signs up, then authorizes with a consent decision that approves and a dpop_jkt", () => Authorize() + "&dpop_jkt=" + Jkt, (path) =>
        {
            using AccountHost host = OidcHost(approve: true);
            string cookie = host.SignUp("alice", "Alice", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply reply = host.Get(path, cookie);
            Dictionary<string, StringValues> parameters = Params(reply.Location);
            AuthorizationCodes codes = host.Services.GetRequiredService<AuthorizationCodes>();
            CodeTake take = codes.TakeAsync(parameters.TryGetValue("code", out StringValues code) ? code.ToString() : null).GetAwaiter().GetResult();
            CodeTake again = codes.TakeAsync(code.ToString()).GetAwaiter().GetResult();
            return new CodeOutcome(reply, parameters, take, again);
        })
        .TheTest
        .ShouldPass<CodeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it redirects to the client with code, state and iss ({outcome.Reply.Location})",
                outcome.Reply.Status == HttpStatusCode.Redirect && outcome.Reply.Location!.StartsWith(Redirect + "?", StringComparison.Ordinal)
                && outcome.Parameters.ContainsKey("code") && outcome.Parameters["state"] == "s-1" && outcome.Parameters["iss"] == Issuer && !outcome.Parameters.ContainsKey("error"));
            AuthorizationCodeContext? context = outcome.Take.Context;
            because.ItsTrue("the code is bound to the person, client, redirect, challenge, nonce, scopes and resource",
                outcome.Take.Outcome == CodeTakeOutcome.Taken && context is not null && context.Handle == "alice" && context.CredentialId.Length > 0
                && context.ClientId == "sample" && context.RedirectUri == Redirect && context.CodeChallenge == Challenge && context.Nonce == "n-1"
                && string.Join(" ", context.Scopes) == "openid profile" && context.Resource == Resource && context.Tenant is null);
            because.ItsTrue($"and to the DPoP key the client named ({context!.DpopJkt})", context.DpopJkt == Jkt);
            because.ItsTrue("and it's the person's real sign-in time", context!.AuthTime > DateTimeOffset.UtcNow.AddMinutes(-5));
            because.ItsTrue("it can be taken only once", outcome.Again.Outcome == CodeTakeOutcome.Reused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IssueNoCodeToTheSessionOfARemovedPasskey()
    {
        When.A<string>("removes the passkey a session was opened with, then authorizes from that session inside the recheck interval", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: true, configure: site => site.Cookie.RevalidateEvery = TimeSpan.FromMinutes(5));
            SyntheticAuthenticator first = new SyntheticAuthenticator();
            SyntheticAuthenticator second = new SyntheticAuthenticator();
            string firstSession = host.SignUp("carol", "Carol", first).SessionCookie!;
            AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession);
            byte[] challenge = Base64UrlEncoder.Default.Decode(begun.As<CreationOptionsResponse>().Options.Challenge);
            host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = begun.As<CreationOptionsResponse>().CeremonyId, Credential = second.Register(challenge) }, firstSession);
            string secondSession = host.SignIn(second, "carol").SessionCookie!;
            AccountReply before = host.Get(path + "&prompt=none", firstSession);
            AccountReply removed = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, secondSession);
            AccountReply silent = host.Get(path + "&prompt=none", firstSession);
            AccountReply interactive = host.Get(path, firstSession);
            AccountReply survivor = host.Get(path + "&prompt=none", secondSession);
            return new RemovedOutcome(path, before, removed, silent, interactive, survivor);
        })
        .TheTest
        .ShouldPass<RemovedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"before the removal the session gets a code ({outcome.Before.Location})", Params(outcome.Before.Location).ContainsKey("code"));
            because.ItsTrue($"the passkey is removed from the other session ({outcome.Removed.Status})", outcome.Removed.Status == HttpStatusCode.OK);
            Dictionary<string, StringValues> silent = Params(outcome.Silent.Location);
            because.ItsTrue($"afterwards prompt=none gets login_required and no code ({outcome.Silent.Location})",
                silent.TryGetValue("error", out StringValues error) && error == "login_required" && !silent.ContainsKey("code"));
            because.ItsTrue("and the session's cookie is cleared", outcome.Silent.ClearsSession);
            because.ItsTrue($"an interactive request goes to sign-in ({outcome.Interactive.Location})",
                outcome.Interactive.Status == HttpStatusCode.Redirect && outcome.Interactive.Location == AccountRoutes.WithReturnUrl(AccountRoutes.SignIn, outcome.Path));
            because.ItsTrue($"the session that removed it still gets a code ({outcome.Survivor.Location})", Params(outcome.Survivor.Location).ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void FollowTheHostsClockForMaxAgeWithoutWaiting()
    {
        When.A<string>("moves the host's clock a day ahead of real time, signs up, moves it an hour on, then authorizes with max_age=3000 and max_age=4000, with the clock bound in the services and then in the registry", () => Authorize(), (path) =>
        {
            Dictionary<string, SignInOutcome> outcomes = new Dictionary<string, SignInOutcome>();
            foreach (bool inRegistry in new[] { false, true })
            {
                ManualClock clock = new ManualClock();
                clock.Advance(TimeSpan.FromDays(1));
                using AccountHost host = OidcHost(approve: true, clock: clock, clockInRegistry: inRegistry);
                string cookie = host.SignUp("gus", "Gus", new SyntheticAuthenticator()).SessionCookie!;
                clock.Advance(TimeSpan.FromHours(1));
                outcomes[inRegistry ? "registry" : "services"] = new SignInOutcome(path, host.Get(path + "&max_age=3000", cookie), host.Get(path + "&max_age=4000", cookie));
            }
            return new ClockOutcome(outcomes);
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            foreach (KeyValuePair<string, SignInOutcome> one in outcome.ByBinding)
            {
                // A system-clock auth_time would be a day older than the host's clock, so max_age=4000 would ask again too.
                because.ItsTrue($"with the clock in the {one.Key}, an hour on the host's clock is past max_age=3000, so it asks for the passkey again ({one.Value.First.Location})", IsSignIn(one.Value.First));
                because.ItsTrue($"and within max_age=4000, so the code is issued: auth_time came from the host's clock ({one.Value.Silent.Location})", Params(one.Value.Silent.Location).ContainsKey("code"));
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RecheckTheSessionsPasskeyOnlyOncePerIntervalOnTheHostsClock()
    {
        When.A<string>("removes the passkey a session was opened with, then opens the account page inside the recheck interval and after it, on a clock a day ahead", () => "/account", (page) =>
        {
            ManualClock clock = new ManualClock();
            clock.Advance(TimeSpan.FromDays(1));
            using AccountHost host = OidcHost(approve: true, clock: clock, configure: site => site.Cookie.RevalidateEvery = TimeSpan.FromMinutes(5));
            SyntheticAuthenticator first = new SyntheticAuthenticator();
            SyntheticAuthenticator second = new SyntheticAuthenticator();
            string firstSession = host.SignUp("hal", "Hal", first).SessionCookie!;
            AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession);
            byte[] challenge = Base64UrlEncoder.Default.Decode(begun.As<CreationOptionsResponse>().Options.Challenge);
            host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = begun.As<CreationOptionsResponse>().CeremonyId, Credential = second.Register(challenge) }, firstSession);
            string secondSession = host.SignIn(second, "hal").SessionCookie!;
            host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, secondSession);
            clock.Advance(TimeSpan.FromMinutes(4));
            AccountReply inside = host.Get(page, firstSession);
            clock.Advance(TimeSpan.FromMinutes(2));
            AccountReply after = host.Get(page, firstSession);
            return new RecheckOutcome(inside, after);
        })
        .TheTest
        .ShouldPass<RecheckOutcome>((because, outcome) =>
        {
            because.ItsTrue($"four minutes on the host's clock is inside the interval: no recheck yet, the session stands ({outcome.Inside.Status})", outcome.Inside.Status == HttpStatusCode.OK && !outcome.Inside.ClearsSession);
            because.ItsTrue($"six minutes is past it: the passkey is rechecked and the session ends ({outcome.After.Status} {outcome.After.Location})", outcome.After.ClearsSession);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskForThePasskeyAgainWhenMaxAgeIsZeroAndComeBackOnlyOnce()
    {
        When.A<string>("signs up, waits, authorizes with max_age=0, signs in again and returns", () => Authorize() + "&max_age=0", (path) =>
        {
            ManualClock clock = new ManualClock();
            using AccountHost host = OidcHost(approve: true, clock: clock);
            SyntheticAuthenticator passkey = new SyntheticAuthenticator();
            string oldCookie = host.SignUp("erin", "Erin", passkey).SessionCookie!;
            // auth_time is in whole seconds: make the old session clearly older than the ticket, on the host's clock (bam.useraccounts#131).
            clock.Advance(TimeSpan.FromSeconds(2));
            AccountReply forced = host.Get(path, oldCookie);
            string back = ReturnUrl(forced.Location);
            AccountReply oldSessionBack = host.Get(back, oldCookie);
            string newCookie = host.SignIn(passkey, "erin", back).SessionCookie!;
            AccountReply freshBack = host.Get(back, newCookie);
            string ticket = Params(back)[FreshSignInTickets.Parameter]!;
            AccountReply moved = host.Get(path.Replace("state=s-1", "state=s-2", StringComparison.Ordinal) + "&" + FreshSignInTickets.Parameter + "=" + Uri.EscapeDataString(ticket), newCookie);
            AccountReply forged = host.Get(path + "&" + FreshSignInTickets.Parameter + "=bm90LWEtdGlja2V0", newCookie);
            return new FreshSignInOutcome(forced, back, oldSessionBack, freshBack, moved, forged);
        })
        .TheTest
        .ShouldPass<FreshSignInOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a signed-in person is sent to the passkey sign-in page, the way back carrying a ticket ({outcome.Forced.Location})",
                outcome.Forced.Status == HttpStatusCode.Redirect && outcome.Forced.Location!.StartsWith(AccountRoutes.SignIn + "?returnUrl=", StringComparison.Ordinal)
                && outcome.Back.StartsWith(OidcRoutes.Authorize + "?", StringComparison.Ordinal) && Params(outcome.Back).ContainsKey(FreshSignInTickets.Parameter));
            because.ItsTrue($"coming back with the old session isn't enough ({outcome.OldSessionBack.Location})", IsSignIn(outcome.OldSessionBack));
            Dictionary<string, StringValues> fresh = Params(outcome.FreshBack.Location);
            because.ItsTrue($"after signing in again it comes back once and gets a code, with no second sign-in ({outcome.FreshBack.Location})",
                outcome.FreshBack.Location!.StartsWith(Redirect + "?", StringComparison.Ordinal) && fresh.ContainsKey("code") && fresh["state"] == "s-1");
            because.ItsTrue($"the ticket doesn't work on a different request ({outcome.Moved.Location})", IsSignIn(outcome.Moved));
            because.ItsTrue($"a made-up ticket doesn't work ({outcome.Forged.Location})", IsSignIn(outcome.Forged));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void HonourPromptLoginAndMaxAgeWindowsAndPromptNone()
    {
        When.A<string>("signs up, then authorizes with max_age=3600, prompt=login, max_age=0 with prompt=none, and max_age=0 without a session", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: true);
            SyntheticAuthenticator passkey = new SyntheticAuthenticator();
            string cookie = host.SignUp("fern", "Fern", passkey).SessionCookie!;
            AccountReply withinWindow = host.Get(path + "&max_age=3600", cookie);
            AccountReply login = host.Get(path + "&prompt=login", cookie);
            AccountReply silent = host.Get(path + "&max_age=0&prompt=none", cookie);
            AccountReply noSession = host.Get(path + "&max_age=0");
            string back = ReturnUrl(noSession.Location);
            string signedIn = host.SignIn(passkey, "fern", back).SessionCookie!;
            AccountReply afterSignIn = host.Get(back, signedIn);
            return new PromptOutcome(withinWindow, login, silent, noSession, afterSignIn);
        })
        .TheTest
        .ShouldPass<PromptOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a sign-in within max_age isn't asked again ({outcome.WithinWindow.Location})", Params(outcome.WithinWindow.Location).ContainsKey("code"));
            because.ItsTrue($"prompt=login asks again ({outcome.Login.Location})", IsSignIn(outcome.Login) && Params(ReturnUrl(outcome.Login.Location)).ContainsKey(FreshSignInTickets.Parameter));
            Dictionary<string, StringValues> silent = Params(outcome.Silent.Location);
            because.ItsTrue($"with prompt=none a sign-in that's too old goes back as login_required ({outcome.Silent.Location})",
                outcome.Silent.Location!.StartsWith(Redirect + "?", StringComparison.Ordinal) && silent["error"] == "login_required" && !silent.ContainsKey("code"));
            because.ItsTrue($"without a session, max_age=0 signs in once and then gets a code ({outcome.AfterSignIn.Location})",
                IsSignIn(outcome.NoSession) && Params(outcome.AfterSignIn.Location).ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void TreatASessionWithoutAnAuthTimeAsNotSignedIn()
    {
        When.A<string>("signs up, swaps the session for one without auth_time, then authorizes with and without prompt=none", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: true, routes: app => app.MapGet("/test/drop-auth-time", async (HttpContext context, AccountSession session) =>
            {
                // A cookie from before auth_time was issued, or one whose claim was damaged.
                ClaimsIdentity identity = new ClaimsIdentity(context.User.Claims.Where(claim => claim.Type != AccountClaims.AuthenticationTime), AccountCookieOptions.Scheme, AccountClaims.Handle, ClaimTypes.Role);
                await session.SignInAsync(context, new ClaimsPrincipal(identity));
                return Results.Ok();
            }));
            string cookie = host.SignUp("gale", "Gale", new SyntheticAuthenticator()).SessionCookie!;
            string stripped = host.Get("/test/drop-auth-time", cookie).SessionCookie!;
            AccountReply reply = host.Get(path, stripped);
            AccountReply silent = host.Get(path + "&prompt=none", stripped);
            return new SignInOutcome(path, reply, silent);
        })
        .TheTest
        .ShouldPass<SignInOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it goes to the passkey sign-in page rather than issuing a code ({outcome.First.Location})", IsSignIn(outcome.First));
            Dictionary<string, StringValues> silent = Params(outcome.Silent.Location);
            because.ItsTrue($"with prompt=none it's login_required ({outcome.Silent.Location})", silent.TryGetValue("error", out StringValues error) && error == "login_required" && !silent.ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendThePersonBackWhenTooManyCodesAreOutstanding()
    {
        When.A<string>("signs up, then authorizes three times with a cap of two live codes", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: true, maxLiveCodes: 2);
            string cookie = host.SignUp("dana", "Dana", new SyntheticAuthenticator()).SessionCookie!;
            List<AccountReply> replies = Enumerable.Range(0, 3).Select(_ => host.Get(path, cookie)).ToList();
            return replies;
        })
        .TheTest
        .ShouldPass<List<AccountReply>>((because, replies) =>
        {
            because.ItsTrue("the first two get codes", replies.Take(2).All(reply => Params(reply.Location).ContainsKey("code")));
            Dictionary<string, StringValues> third = Params(replies[2].Location);
            because.ItsTrue($"the third goes back to the client with temporarily_unavailable, state and iss, and no code ({replies[2].Location})",
                replies[2].Status == HttpStatusCode.Redirect && third.TryGetValue("error", out StringValues error) && error == "temporarily_unavailable"
                && third["state"] == "s-1" && third["iss"] == Issuer && !third.ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IssueNoCodeUntilThePersonHasApproved()
    {
        When.A<string>("signs up, then authorizes with the default consent decision, with and without prompt=none", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("bob", "Bob", new SyntheticAuthenticator()).SessionCookie!;
            return new SignInOutcome(path, host.Get(path, cookie), host.Get(path + "&prompt=none", cookie));
        })
        .TheTest
        .ShouldPass<SignInOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it goes to the consent page with the authorize query unchanged ({outcome.First.Location})",
                outcome.First.Status == HttpStatusCode.Redirect && outcome.First.Location == OidcRoutes.Consent + outcome.Path.Substring(OidcRoutes.Authorize.Length));
            Dictionary<string, StringValues> parameters = Params(outcome.Silent.Location);
            because.ItsTrue($"with prompt=none it goes back to the client with consent_required and no code ({outcome.Silent.Location})",
                outcome.Silent.Status == HttpStatusCode.Redirect && parameters["error"] == "consent_required" && !parameters.ContainsKey("code") && parameters["state"] == "s-1");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveOfflineAccessOffTheConsentPageForAClientNotAllowedIt()
    {
        When.A<string>("a client without AllowOfflineAccess asks for openid and offline_access (bam.useraccounts#160)",
            () => Authorize().Replace("client_id=sample", "client_id=lookalike", StringComparison.Ordinal).Replace("scope=openid%20profile", "scope=openid%20offline_access", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("hana", "Hana", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(path, cookie);
            AccountReply page = toConsent.Location is null ? toConsent : host.Get(toConsent.Location, cookie);
            return new OfflineConsentOutcome(toConsent, page);
        })
        .TheTest
        .ShouldPass<OfflineConsentOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the sign-in goes on to consent rather than failing ({outcome.ToConsent.Status} {outcome.ToConsent.Location})", outcome.ToConsent.Status == HttpStatusCode.Redirect && outcome.Page.Status == HttpStatusCode.OK);
            because.ItsTrue("and the page doesn't offer to stay connected", !outcome.Page.Body.Contains("Stay connected", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DescribeEmailAndOfflineAccessInPlainWords()
    {
        When.A<string>("reads the consent page for openid, email and offline_access (bam.useraccounts#112)", () => Authorize().Replace("scope=openid%20profile", "scope=openid%20email%20offline_access", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("hana", "Hana", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(path, cookie);
            return host.Get(toConsent.Location!, cookie);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, page) =>
        {
            because.ItsTrue($"the page answers ({page.Status})", page.Status == HttpStatusCode.OK);
            because.ItsTrue("email reads as plain words", page.Body.Contains("See your email address", StringComparison.Ordinal));
            because.ItsTrue("and so does offline_access, saying how long it lasts",
                page.Body.Contains("Stay connected when you&#x27;re not using it, until you disconnect it or it goes unused for 30 days", StringComparison.Ordinal)
                || page.Body.Contains("Stay connected when you're not using it, until you disconnect it or it goes unused for 30 days", StringComparison.Ordinal));
            because.ItsTrue("neither falls back to the raw scope wording", !page.Body.Contains("(limited access)", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShowTheConsentPageAndIssueTheCodeOnceApproved()
    {
        When.A<string>("signs up, authorizes, reads the consent page, approves, follows the way back, then authorizes again and with a wider scope", () => Authorize().Replace("scope=openid%20profile", "scope=openid", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("hana", "Hana", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(path, cookie);
            AccountReply page = host.Get(toConsent.Location!, cookie);
            string query = toConsent.Location!.Substring(OidcRoutes.Consent.Length);
            AccountReply approved = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = true }, cookie, origin: OwnOrigin);
            string next = approved.As<ConsentDecisionResponse>().NextUrl;
            AccountReply code = host.Get(next, cookie);
            AccountReply again = host.Get(path, cookie);
            AccountReply wider = host.Get(path.Replace("scope=openid", "scope=openid%20profile", StringComparison.Ordinal), cookie);
            return new ConsentOutcome(page, approved, next, query, code, again, wider);
        })
        .TheTest
        .ShouldPass<ConsentOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the page names the client, the resource and what it asks for, and isn't framed or cached ({outcome.Page.Status})",
                outcome.Page.Status == HttpStatusCode.OK && outcome.Page.Body.Contains("OIDC sample is asking to use your account.", StringComparison.Ordinal)
                && outcome.Page.Body.Contains("whoiam.is userinfo", StringComparison.Ordinal) && outcome.Page.Body.Contains("Confirm who you are (your handle)", StringComparison.Ordinal)
                && outcome.Page.Body.Contains("Signed in as hana.", StringComparison.Ordinal) && !outcome.Page.Body.Contains("data-account-consent-unverified", StringComparison.Ordinal)
                && outcome.Page.CacheControl == "no-store");
            because.ItsTrue($"the page can't be framed and sends no referrer ({outcome.Page.FrameOptions}; {outcome.Page.ContentSecurityPolicy}; {outcome.Page.ReferrerPolicy})",
                outcome.Page.FrameOptions == "DENY" && outcome.Page.ContentSecurityPolicy is not null && outcome.Page.ContentSecurityPolicy.Contains("frame-ancestors 'none'", StringComparison.Ordinal)
                && outcome.Page.ReferrerPolicy == "no-referrer");
            because.ItsTrue($"approving answers with the same authorize request ({outcome.Approved.Status} {outcome.Next})", outcome.Approved.Status == HttpStatusCode.OK && outcome.Next == OidcRoutes.Authorize + outcome.Query);
            because.ItsTrue($"which now issues the code ({outcome.Code.Location})", Params(outcome.Code.Location).ContainsKey("code") && Params(outcome.Code.Location)["state"] == "s-1");
            because.ItsTrue($"the next sign-in with the same scopes isn't asked again ({outcome.Again.Location})", Params(outcome.Again.Location).ContainsKey("code"));
            because.ItsTrue($"asking for more scopes asks again ({outcome.Wider.Location})", outcome.Wider.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DescribeAScopeInTheResourcesOwnWords()
    {
        When.A<string>("signs up and reads the consent page for bambot's MCP resource asking to read and write", () => Authorize()
            .Replace("scope=openid%20profile", "scope=openid%20mcp%3Aread%20mcp%3Awrite", StringComparison.Ordinal)
            .Replace("resource=" + Uri.EscapeDataString(Resource), "resource=" + Uri.EscapeDataString(McpResource), StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("ines", "Ines", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(path, cookie);
            return host.Get(toConsent.Location!, cookie);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, page) =>
        {
            because.ItsTrue($"the page names the resource ({page.Status})", page.Status == HttpStatusCode.OK && page.Body.Contains("bambot MCP", StringComparison.Ordinal));
            because.ItsTrue("the write scope reads in the resource's own words, as text",
                page.Body.Contains("Change files in your bambot folder &lt;each change still asks you first&gt;", StringComparison.Ordinal) && !page.Body.Contains("<each change", StringComparison.Ordinal));
            because.ItsTrue("beside the scope and the access it grants, which the words can't hide",
                page.Body.Contains("&lt;each change still asks you first&gt; (mcp:write, write access)", StringComparison.Ordinal));
            because.ItsTrue("a scope without a description keeps the access line", page.Body.Contains("mcp:read (read access)", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendThePersonBackWithAccessDeniedWhenTheyDeny()
    {
        When.A<string>("signs up, reaches the consent page for an unverified client and denies", () => Authorize().Replace("client_id=sample", "client_id=lookalike", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("ines", "Ines", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(path, cookie);
            AccountReply page = host.Get(toConsent.Location!, cookie);
            string query = toConsent.Location!.Substring(OidcRoutes.Consent.Length);
            AccountReply denied = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = false }, cookie, origin: OwnOrigin);
            AccountReply afterwards = host.Get(path, cookie);
            return new DenyOutcome(page, denied.As<ConsentDecisionResponse>().NextUrl, afterwards);
        })
        .TheTest
        .ShouldPass<DenyOutcome>((because, outcome) =>
        {
            because.ItsTrue("the page labels a client nobody verified", outcome.Page.Body.Contains("Not verified by Three Headz", StringComparison.Ordinal) && outcome.Page.Body.Contains("OIDC sampel", StringComparison.Ordinal));
            Dictionary<string, StringValues> back = Params(outcome.Next);
            because.ItsTrue($"denying goes back to the registered redirect URI with access_denied, state and iss and no code ({outcome.Next})",
                outcome.Next.StartsWith(Redirect + "?", StringComparison.Ordinal) && back["error"] == "access_denied" && back["state"] == "s-1" && back["iss"] == Issuer && !back.ContainsKey("code"));
            because.ItsTrue($"and nothing was stored: the next try asks again ({outcome.Afterwards.Location})", outcome.Afterwards.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SayWhereASelfRegisteredAppSendsThePersonBack()
    {
        When.A<string>("opens the consent page for a configured app, a registered https app, a registered loopback app and a blank-named one (bam.useraccounts#165)", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("noa", "Noa", new SyntheticAuthenticator()).SessionCookie!;
            string loopback = path.Replace("client_id=sample", "client_id=loopback", StringComparison.Ordinal)
                .Replace(Uri.EscapeDataString(Redirect), Uri.EscapeDataString("http://127.0.0.1:50123/callback"), StringComparison.Ordinal);
            List<string> pages = new List<string>();
            foreach (string each in new[] { path, path.Replace("client_id=sample", "client_id=registered", StringComparison.Ordinal), loopback, path.Replace("client_id=sample", "client_id=blank", StringComparison.Ordinal) })
            {
                AccountReply first = host.Get(each, cookie);
                pages.Add(first.Location is null ? first.Status + " " + first.Body : host.Get(first.Location, cookie).Body);
            }
            return pages;
        })
        .TheTest
        .ShouldPass<List<string>>((because, pages) =>
        {
            because.ItsTrue("a configured app gets no line", pages[0].Contains("data-account-consent", StringComparison.Ordinal) && !pages[0].Contains("data-account-consent-return", StringComparison.Ordinal));
            because.ItsTrue("a registered https app shows its host", pages[1].Contains("Sends you back to test.bamapps.net", StringComparison.Ordinal));
            because.ItsTrue("a registered loopback app, on any port, says this computer", pages[2].Contains("Sends you back to this computer", StringComparison.Ordinal) && pages[2].Contains("Loop app is asking", StringComparison.Ordinal));
            because.ItsTrue("a name that draws nothing shows as an unnamed app, still labelled", pages[3].Contains("Unnamed app is asking to use your account.", StringComparison.Ordinal)
                && pages[3].Contains("data-account-consent-unverified", StringComparison.Ordinal) && pages[3].Contains("Sends you back to test.bamapps.net", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskAgainWhenASelfRegisteredAppSendsThePersonSomewhereTheyWereNotShown()
    {
        When.A<string>("approves a two-redirect registered app on this computer, then authorizes it to its https host (bam.useraccounts#166 review)", () => Authorize().Replace("client_id=sample", "client_id=twolinks", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("omar", "Omar", new SyntheticAuthenticator()).SessionCookie!;
            string loopback = path.Replace(Uri.EscapeDataString(Redirect), Uri.EscapeDataString("http://127.0.0.1:50123/callback"), StringComparison.Ordinal);
            AccountReply toConsent = host.Get(loopback, cookie);
            string query = toConsent.Location!.Substring(OidcRoutes.Consent.Length);
            host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = true }, cookie, origin: OwnOrigin);
            AccountReply again = host.Get(loopback, cookie);
            AccountReply toHost = host.Get(path, cookie);
            AccountReply hostPage = toHost.Location is not null && toHost.Location.StartsWith(OidcRoutes.Consent, StringComparison.Ordinal) ? host.Get(toHost.Location, cookie) : toHost;
            return new TwoLinksOutcome(again, toHost, hostPage);
        })
        .TheTest
        .ShouldPass<TwoLinksOutcome>((because, outcome) =>
        {
            because.ItsTrue($"this computer again isn't asked ({outcome.Again.Location})", Params(outcome.Again.Location).ContainsKey("code"));
            because.ItsTrue($"its https host goes to the consent page, not back with a code ({outcome.ToHost.Location})", outcome.ToHost.Location is not null && outcome.ToHost.Location.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
            because.ItsTrue("which shows that host", outcome.HostPage.Body.Contains("Sends you back to test.bamapps.net", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LabelASelfRegisteredAppAsNotVerifiedEvenWhenItsFlagSaysVerified()
    {
        When.A<string>("signs up and opens the consent page for a self-registered app marked verified", () => Authorize().Replace("client_id=sample", "client_id=registered", StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("mia", "Mia", new SyntheticAuthenticator()).SessionCookie!;
            return host.Get(host.Get(path, cookie).Location!, cookie);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, page) =>
        {
            because.ItsTrue($"the page still says it isn't verified ({page.Status})", page.Status == HttpStatusCode.OK && page.Body.Contains("data-account-consent-unverified", StringComparison.Ordinal)
                && page.Body.Contains("Three Headz is asking to use your account.", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseConsentAnswersThatDidNotComeFromThePersonOnThisSite()
    {
        When.A<string>("posts consent without the header, from a related origin, cross-site, signed out, for a changed request, and as a bare query", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false, passkeys: options => options.RelatedOrigins.Add("https://partner.example"));
            string cookie = host.SignUp("jun", "Jun", new SyntheticAuthenticator()).SessionCookie!;
            string query = path.Substring(OidcRoutes.Authorize.Length);
            ConsentDecisionRequest approve = new ConsentDecisionRequest { Query = query, Approve = true };
            Dictionary<string, AccountReply> replies = new Dictionary<string, AccountReply>
            {
                ["no header"] = host.Post(OidcRoutes.ConsentDecision, approve, cookie, withHeader: false, origin: OwnOrigin),
                ["no origin"] = host.Post(OidcRoutes.ConsentDecision, approve, cookie),
                ["a related origin"] = host.Post(OidcRoutes.ConsentDecision, approve, cookie, origin: "https://partner.example"),
                ["a foreign origin"] = host.Post(OidcRoutes.ConsentDecision, approve, cookie, origin: "https://evil.example"),
                ["cross-site fetch metadata"] = host.Post(OidcRoutes.ConsentDecision, approve, cookie, origin: OwnOrigin, headers: new Dictionary<string, string> { ["Sec-Fetch-Site"] = "cross-site" }),
                ["signed out"] = host.Post(OidcRoutes.ConsentDecision, approve, null, origin: OwnOrigin),
                ["another redirect URI"] = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query.Replace(Uri.EscapeDataString(Redirect), Uri.EscapeDataString("https://evil.example/cb"), StringComparison.Ordinal), Approve = true }, cookie, origin: OwnOrigin),
                ["an unknown client"] = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query.Replace("client_id=sample", "client_id=nobody", StringComparison.Ordinal), Approve = true }, cookie, origin: OwnOrigin),
                ["not a query"] = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = "client_id=sample", Approve = true }, cookie, origin: OwnOrigin)
            };
            AccountReply afterwards = host.Get(path, cookie);
            return new RefusalOutcome(replies, afterwards);
        })
        .TheTest
        .ShouldPass<RefusalOutcome>((because, outcome) =>
        {
            List<string> statuses = outcome.Replies.Select(pair => $"{pair.Key}={(int)pair.Value.Status}").ToList();
            because.ItsTrue($"each is refused ({string.Join(", ", statuses)})", outcome.Replies.Values.All(reply => reply.Status == HttpStatusCode.Forbidden || reply.Status == HttpStatusCode.Unauthorized || reply.Status == HttpStatusCode.BadRequest));
            because.ItsTrue("the site-origin checks answer 403", new[] { "no header", "no origin", "a related origin", "a foreign origin", "cross-site fetch metadata" }.All(key => outcome.Replies[key].Status == HttpStatusCode.Forbidden));
            because.ItsTrue("signed out answers 401", outcome.Replies["signed out"].Status == HttpStatusCode.Unauthorized);
            because.ItsTrue("a request the provider wouldn't honour answers 400", new[] { "another redirect URI", "an unknown client", "not a query" }.All(key => outcome.Replies[key].Status == HttpStatusCode.BadRequest));
            because.ItsTrue($"and nothing was approved: authorize still asks ({outcome.Afterwards.Location})", outcome.Afterwards.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskForConsentAgainWhenPromptIsConsentAndComeBackOnlyOnce()
    {
        When.A<string>("approves once, then authorizes with prompt=consent, approves again, follows the way back, and tries the ticket elsewhere", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("ivy", "Ivy", new SyntheticAuthenticator()).SessionCookie!;
            string firstQuery = host.Get(path, cookie).Location!.Substring(OidcRoutes.Consent.Length);
            string firstNext = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = firstQuery, Approve = true }, cookie, origin: OwnOrigin).As<ConsentDecisionResponse>().NextUrl;
            AccountReply stored = host.Get(path, cookie);
            AccountReply asked = host.Get(path + "&prompt=consent", cookie);
            string query = asked.Location!.Substring(OidcRoutes.Consent.Length);
            string next = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = true }, cookie, origin: OwnOrigin).As<ConsentDecisionResponse>().NextUrl;
            AccountReply back = host.Get(next, cookie);
            AccountReply moved = host.Get(next.Replace("state=s-1", "state=s-2", StringComparison.Ordinal), cookie);
            // Jun has approved this client too, so only the ticket's person binding stands between them and a code.
            string otherCookie = host.SignUp("jun", "Jun", new SyntheticAuthenticator()).SessionCookie!;
            string junQuery = host.Get(path, otherCookie).Location!.Substring(OidcRoutes.Consent.Length);
            host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = junQuery, Approve = true }, otherCookie, origin: OwnOrigin);
            AccountReply otherPerson = host.Get(next, otherCookie);
            AccountReply forged = host.Get(path + "&prompt=consent&" + ConsentGivenTickets.Parameter + "=forged", cookie);
            AccountReply silent = host.Get(path + "&prompt=none%20consent", cookie);
            // The ticket only cancels the extra ask: once Ivy's stored consent is gone, a still-valid ticket can't stand in for it.
            host.Services.GetRequiredService<IConsentStore>().Remove("ivy", "sample", Resource);
            AccountReply revoked = host.Get(next, cookie);
            return new ConsentAgainOutcome(firstNext, stored, asked, next, back, moved, otherPerson, forged, silent, revoked);
        })
        .TheTest
        .ShouldPass<ConsentAgainOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a plain approval comes back without a ticket ({outcome.FirstNext})", !outcome.FirstNext.Contains(ConsentGivenTickets.Parameter, StringComparison.Ordinal));
            because.ItsTrue($"with consent stored, a plain request isn't asked again ({outcome.Stored.Location})", Params(outcome.Stored.Location).ContainsKey("code"));
            because.ItsTrue($"prompt=consent asks again anyway ({outcome.Asked.Location})", outcome.Asked.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
            because.ItsTrue($"approving it comes back with a consent ticket ({outcome.Next})", outcome.Next.StartsWith(OidcRoutes.Authorize + "?", StringComparison.Ordinal) && Params(outcome.Next).ContainsKey(ConsentGivenTickets.Parameter));
            because.ItsTrue($"which issues the code instead of asking a third time ({outcome.Back.Location})", Params(outcome.Back.Location).ContainsKey("code") && Params(outcome.Back.Location)["state"] == "s-1");
            because.ItsTrue($"the ticket on another request asks again ({outcome.Moved.Location})", outcome.Moved.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
            because.ItsTrue($"the ticket in another person's session asks them ({outcome.OtherPerson.Location})", outcome.OtherPerson.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
            because.ItsTrue($"a forged ticket asks again, and the consent page doesn't get it ({outcome.Forged.Location})",
                outcome.Forged.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal) && !Params(outcome.Forged.Location).ContainsKey(ConsentGivenTickets.Parameter));
            because.ItsTrue($"prompt=none can't be combined with consent ({outcome.Silent.Location})", Params(outcome.Silent.Location)["error"] == "invalid_request");
            because.ItsTrue($"a valid ticket doesn't replace consent that has since been removed ({outcome.Revoked.Location})", outcome.Revoked.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepBothTicketsForPromptLoginConsent()
    {
        When.A<string>("signs up, waits, authorizes with prompt=login consent, signs in again, approves and follows the way back", () => Authorize() + "&prompt=login%20consent", (path) =>
        {
            ManualClock clock = new ManualClock();
            using AccountHost host = OidcHost(approve: false, clock: clock);
            SyntheticAuthenticator passkey = new SyntheticAuthenticator();
            string oldCookie = host.SignUp("lee", "Lee", passkey).SessionCookie!;
            clock.Advance(TimeSpan.FromSeconds(2));
            string back = ReturnUrl(host.Get(path, oldCookie).Location);
            string cookie = host.SignIn(passkey, "lee", back).SessionCookie!;
            AccountReply toConsent = host.Get(back, cookie);
            string query = toConsent.Location!.Substring(OidcRoutes.Consent.Length);
            string next = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = true }, cookie, origin: OwnOrigin).As<ConsentDecisionResponse>().NextUrl;
            return new PromptOutcome(toConsent, host.Get(next, cookie), host.Get(next, cookie), host.Get(next, cookie), host.Get(next, cookie));
        })
        .TheTest
        .ShouldPass<PromptOutcome>((because, outcome) =>
        {
            because.ItsTrue($"after the fresh sign-in, consent is asked, with the fresh ticket kept ({outcome.WithinWindow.Location})",
                outcome.WithinWindow.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal) && Params(outcome.WithinWindow.Location).ContainsKey(FreshSignInTickets.Parameter));
            because.ItsTrue($"and after approving, a code comes back: neither ticket voids the other ({outcome.Login.Location})", Params(outcome.Login.Location).ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepTheFreshSignInTicketThroughConsent()
    {
        When.A<string>("signs up, waits, authorizes with max_age=0, signs in again, approves and follows the way back", () => Authorize() + "&max_age=0", (path) =>
        {
            ManualClock clock = new ManualClock();
            using AccountHost host = OidcHost(approve: false, clock: clock);
            SyntheticAuthenticator passkey = new SyntheticAuthenticator();
            string oldCookie = host.SignUp("kai", "Kai", passkey).SessionCookie!;
            clock.Advance(TimeSpan.FromSeconds(2));
            string back = ReturnUrl(host.Get(path, oldCookie).Location);
            string cookie = host.SignIn(passkey, "kai", back).SessionCookie!;
            AccountReply toConsent = host.Get(back, cookie);
            string query = toConsent.Location!.Substring(OidcRoutes.Consent.Length);
            string next = host.Post(OidcRoutes.ConsentDecision, new ConsentDecisionRequest { Query = query, Approve = true }, cookie, origin: OwnOrigin).As<ConsentDecisionResponse>().NextUrl;
            return new PromptOutcome(toConsent, host.Get(next, cookie), host.Get(next, cookie), host.Get(next, cookie), host.Get(next, cookie));
        })
        .TheTest
        .ShouldPass<PromptOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the consent page gets the ticket with the rest of the query ({outcome.WithinWindow.Location})",
                outcome.WithinWindow.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal) && Params(outcome.WithinWindow.Location).ContainsKey(FreshSignInTickets.Parameter));
            because.ItsTrue($"and after approving, the way back issues a code without a second sign-in ({outcome.Login.Location})", Params(outcome.Login.Location).ContainsKey("code"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShowNothingToApproveForABadRequestAndSignInFirstWithoutASession()
    {
        When.A<string>("opens the consent page for an unknown client signed in, and for a good request signed out", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("lena", "Lena", new SyntheticAuthenticator()).SessionCookie!;
            string query = path.Substring(OidcRoutes.Authorize.Length);
            AccountReply bad = host.Get(OidcRoutes.Consent + query.Replace("client_id=sample", "client_id=nobody", StringComparison.Ordinal), cookie);
            AccountReply signedOut = host.Get(OidcRoutes.Consent + query);
            return new SignInOutcome(query, bad, signedOut);
        })
        .TheTest
        .ShouldPass<SignInOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a request the provider wouldn't honour shows the invalid message and no buttons ({outcome.First.Status})",
                outcome.First.Status == HttpStatusCode.OK && outcome.First.Body.Contains("data-account-consent-invalid", StringComparison.Ordinal) && !outcome.First.Body.Contains("consentapprove", StringComparison.Ordinal));
            because.ItsTrue($"without a session it goes through authorize, which signs the person in ({outcome.Silent.Status} {outcome.Silent.Location})",
                outcome.Silent.Status == HttpStatusCode.Redirect && Uri.UnescapeDataString(outcome.Silent.Location!).EndsWith(Uri.UnescapeDataString(OidcRoutes.Authorize + outcome.Path), StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShowAnUntrustedRedirectErrorWithoutRedirecting()
    {
        When.A<string>("authorizes with a redirect URI the client didn't register", () => Authorize().Replace(Uri.EscapeDataString(Redirect), Uri.EscapeDataString("https://evil.example/cb"), StringComparison.Ordinal), (path) =>
        {
            using AccountHost host = OidcHost(approve: true);
            string cookie = host.SignUp("carol", "Carol", new SyntheticAuthenticator()).SessionCookie!;
            return host.Get(path, cookie);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, reply) =>
        {
            because.ItsTrue($"it answers 400 on the provider and doesn't redirect ({reply.Status} {reply.Location} {reply.Body})",
                reply.Status == HttpStatusCode.BadRequest && reply.Location is null && reply.Body.StartsWith("invalid_request", StringComparison.Ordinal) && !reply.Body.Contains("evil.example", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Authorize()
    {
        return OidcRoutes.Authorize + "?client_id=sample&redirect_uri=" + Uri.EscapeDataString(Redirect) + "&response_type=code&scope=openid%20profile&state=s-1&nonce=n-1"
            + "&code_challenge=" + Challenge + "&code_challenge_method=S256&resource=" + Uri.EscapeDataString(Resource);
    }

    private static AccountHost OidcHost(bool approve, Action<AccountSiteOptions>? configure = null, int maxLiveCodes = 10, Action<WebApplication>? routes = null, Action<PasskeyOptions>? passkeys = null, TimeProvider? clock = null, bool clockInRegistry = false)
    {
        INamedKeyStorage storage = new MemoryNamedKeyStorage();
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            MaxLiveCodesPerPerson = maxLiveCodes,
            Clients = new[]
            {
                new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true, AllowOfflineAccess = true },
                new OidcClientRecord { ClientId = "lookalike", Name = "OIDC sampel", RedirectUris = new[] { Redirect }, Verified = false },
                new OidcClientRecord { ClientId = "loopback", Name = "Loop app", RedirectUris = new[] { LoopbackRedirect }, Origin = OidcClientOrigin.Dynamic },
                new OidcClientRecord { ClientId = "twolinks", Name = "Two links", RedirectUris = new[] { LoopbackRedirect, Redirect }, Origin = OidcClientOrigin.Dynamic },
                new OidcClientRecord { ClientId = "blank", Name = "\u3164", RedirectUris = new[] { Redirect }, Origin = OidcClientOrigin.Dynamic },
                new OidcClientRecord { ClientId = "registered", Name = "Three Headz", RedirectUris = new[] { Redirect }, Verified = true, Origin = OidcClientOrigin.Dynamic }
            },
            Resources = new[]
            {
                new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" },
                new ProtectedResourceRecord
                {
                    Resource = McpResource,
                    Name = "bambot MCP",
                    Scopes = new Dictionary<string, BamAccess> { ["mcp:read"] = BamAccess.Read, ["mcp:write"] = BamAccess.Write },
                    ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = WriteDescription }
                }
            }
        };
        return new AccountHost(
            configure: configure,
            passkeys: passkeys,
            bind: registry =>
            {
                registry.For<INamedKeyStorage>().UseSingleton(storage);
                if (clock is not null && clockInRegistry)
                {
                    registry.For<TimeProvider>().UseSingleton(clock);
                }
            },
            services: (services, registry) =>
            {
                if (clock is not null && !clockInRegistry)
                {
                    services.AddSingleton(clock);
                }
                services.AddOidcProvider(registry, options);
                if (approve)
                {
                    services.AddSingleton<IConsentDecision>(new ApproveAll());
                }
            },
            routes: app =>
            {
                app.MapOidc();
                routes?.Invoke(app);
            });
    }

    private static bool IsSignIn(AccountReply reply)
    {
        return reply.Status == HttpStatusCode.Redirect && reply.Location is not null && reply.Location.StartsWith(AccountRoutes.SignIn + "?returnUrl=", StringComparison.Ordinal);
    }

    private static string ReturnUrl(string? location)
    {
        return Params(location)["returnUrl"]!;
    }

    private static Dictionary<string, StringValues> Params(string? location)
    {
        if (location is null || !location.Contains('?'))
        {
            return new Dictionary<string, StringValues>();
        }
        return QueryHelpers.ParseQuery(location.Substring(location.IndexOf('?'))).ToDictionary(pair => pair.Key, pair => pair.Value);
    }

    private sealed class ApproveAll : IConsentDecision
    {
        public Task<ConsentAnswer> DecideAsync(string handle, AuthorizationRequest request) => Task.FromResult(ConsentAnswer.Approved);
    }

    private sealed record ConsentOutcome(AccountReply Page, AccountReply Approved, string Next, string Query, AccountReply Code, AccountReply Again, AccountReply Wider);

    private sealed record DenyOutcome(AccountReply Page, string Next, AccountReply Afterwards);

    private sealed record RefusalOutcome(Dictionary<string, AccountReply> Replies, AccountReply Afterwards);

    private sealed record ClockOutcome(Dictionary<string, SignInOutcome> ByBinding);

    private sealed record RecheckOutcome(AccountReply Inside, AccountReply After);

    private sealed record FreshSignInOutcome(AccountReply Forced, string Back, AccountReply OldSessionBack, AccountReply FreshBack, AccountReply Moved, AccountReply Forged);

    private sealed record ConsentAgainOutcome(string FirstNext, AccountReply Stored, AccountReply Asked, string Next, AccountReply Back, AccountReply Moved, AccountReply OtherPerson, AccountReply Forged, AccountReply Silent, AccountReply Revoked);

    private sealed record PromptOutcome(AccountReply WithinWindow, AccountReply Login, AccountReply Silent, AccountReply NoSession, AccountReply AfterSignIn);

    private sealed record SignInOutcome(string Path, AccountReply First, AccountReply Silent);

    private sealed record RemovedOutcome(string Path, AccountReply Before, AccountReply Removed, AccountReply Silent, AccountReply Interactive, AccountReply Survivor);

    private sealed record CodeOutcome(AccountReply Reply, Dictionary<string, StringValues> Parameters, CodeTake Take, CodeTake Again);
    private sealed record TwoLinksOutcome(AccountReply Again, AccountReply ToHost, AccountReply HostPage);

    private sealed record OfflineConsentOutcome(AccountReply ToConsent, AccountReply Page);
}
