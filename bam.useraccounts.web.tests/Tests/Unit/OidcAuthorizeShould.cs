using System.Net;
using System.Security.Claims;
using Bam.DependencyInjection;
using Bam.Encryption;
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
    private const string Resource = "https://test.whoiam.is/oauth/userinfo";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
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
    public void AskForThePasskeyAgainWhenMaxAgeIsZeroAndComeBackOnlyOnce()
    {
        When.A<string>("signs up, waits, authorizes with max_age=0, signs in again and returns", () => Authorize() + "&max_age=0", (path) =>
        {
            using AccountHost host = OidcHost(approve: true);
            SyntheticAuthenticator passkey = new SyntheticAuthenticator();
            string oldCookie = host.SignUp("erin", "Erin", passkey).SessionCookie!;
            // auth_time is in whole seconds: make the old session clearly older than the ticket.
            Thread.Sleep(TimeSpan.FromMilliseconds(1100));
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
        When.A<string>("signs up, then authorizes with the default consent decision", () => Authorize(), (path) =>
        {
            using AccountHost host = OidcHost(approve: false);
            string cookie = host.SignUp("bob", "Bob", new SyntheticAuthenticator()).SessionCookie!;
            return host.Get(path, cookie);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, reply) =>
        {
            Dictionary<string, StringValues> parameters = Params(reply.Location);
            because.ItsTrue($"it goes back to the client with consent_required and no code ({reply.Location})",
                reply.Status == HttpStatusCode.Redirect && parameters["error"] == "consent_required" && !parameters.ContainsKey("code") && parameters["state"] == "s-1");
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

    private static AccountHost OidcHost(bool approve, Action<AccountSiteOptions>? configure = null, int maxLiveCodes = 10, Action<WebApplication>? routes = null)
    {
        INamedKeyStorage storage = new MemoryNamedKeyStorage();
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            MaxLiveCodesPerPerson = maxLiveCodes,
            Clients = new[] { new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true } },
            Resources = new[] { new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" } }
        };
        return new AccountHost(
            configure: configure,
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) =>
            {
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

    private sealed record FreshSignInOutcome(AccountReply Forced, string Back, AccountReply OldSessionBack, AccountReply FreshBack, AccountReply Moved, AccountReply Forged);

    private sealed record PromptOutcome(AccountReply WithinWindow, AccountReply Login, AccountReply Silent, AccountReply NoSession, AccountReply AfterSignIn);

    private sealed record SignInOutcome(string Path, AccountReply First, AccountReply Silent);

    private sealed record RemovedOutcome(string Path, AccountReply Before, AccountReply Removed, AccountReply Silent, AccountReply Interactive, AccountReply Survivor);

    private sealed record CodeOutcome(AccountReply Reply, Dictionary<string, StringValues> Parameters, CodeTake Take, CodeTake Again);
}
