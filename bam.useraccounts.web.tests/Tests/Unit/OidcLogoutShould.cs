using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.AspNetCore;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json.Linq;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("OIDC logout Should", Selector = "oidclo")]
public class OidcLogoutShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";
    private const string Redirect = "https://test.bamapps.net/samples/oidc/callback";
    private const string AfterLogout = "https://test.bamapps.net/samples/oidc/signedout";
    private const string Resource = "https://test.whoiam.is/oauth/userinfo";
    private const string OwnOrigin = "https://lumberjack.live";

    public OidcLogoutShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void SignOutAndSendThePersonBackWhenTheHintIsTheirs()
    {
        When.A<string>("alice is signed in and the sample sends her ID token, its redirect and state by GET (bam.useraccounts#161)", () => "alice", (handle) =>
        {
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply bySample = host.Get(EndSession(("id_token_hint", Hint(host, "sample", handle)), ("post_logout_redirect_uri", AfterLogout), ("state", "s-1")), cookie);
            AccountReply noRedirect = host.Get(EndSession(("id_token_hint", Hint(host, "sample", handle))), cookie);
            // A cross-site POST arrives without the SameSite cookie, so it's sent on by GET, which carries it.
            AccountReply posted = host.Send(Form(("id_token_hint", Hint(host, "sample", handle)), ("post_logout_redirect_uri", AfterLogout)));
            AccountReply postedThenGot = posted.Location is null ? posted : host.Get(posted.Location, cookie);
            // Nobody signed in, Lax cookie: nothing to sign out, so straight back.
            AccountReply nobody = host.Get(EndSession(("id_token_hint", Hint(host, "sample", handle)), ("post_logout_redirect_uri", AfterLogout)));
            JObject discovery = JObject.Parse(host.Get(OidcRoutes.OpenIdConfiguration).Body);
            return new HintOutcome(bySample, noRedirect, posted, postedThenGot, nobody, discovery["end_session_endpoint"]?.ToString());
        })
        .TheTest
        .ShouldPass<HintOutcome>((because, outcome) =>
        {
            because.ItsTrue($"she's sent back to the registered redirect with state ({outcome.BySample.Status} {outcome.BySample.Location})",
                outcome.BySample.Status == HttpStatusCode.Redirect && outcome.BySample.Location == AfterLogout + "?state=s-1");
            because.ItsTrue("signed out, without being asked", outcome.BySample.ClearsSession);
            because.ItsTrue($"and it isn't cached ({outcome.BySample.CacheControl})", outcome.BySample.CacheControl is not null && outcome.BySample.CacheControl.Contains("no-store", StringComparison.Ordinal));
            because.ItsTrue($"without a redirect she ends on the signed-out page ({outcome.NoRedirect.Location})", outcome.NoRedirect.Location == AccountRoutes.SignedOut && outcome.NoRedirect.ClearsSession);
            because.ItsTrue($"a form POST is sent on by GET, clearing nothing itself ({outcome.Posted.Status} {outcome.Posted.Location})",
                outcome.Posted.Status == HttpStatusCode.SeeOther && outcome.Posted.Location!.StartsWith(OidcRoutes.EndSession + "?", StringComparison.Ordinal) && !outcome.Posted.ClearsSession);
            because.ItsTrue($"and that GET, carrying her cookie, signs her out and sends her back ({outcome.PostedThenGot.Location})",
                outcome.PostedThenGot.Location == AfterLogout && outcome.PostedThenGot.ClearsSession);
            because.ItsTrue($"with nobody signed in it goes straight back, clearing nothing ({outcome.Nobody.Location})", outcome.Nobody.Location == AfterLogout && !outcome.Nobody.ClearsSession);
            because.ItsTrue($"discovery advertises the endpoint ({outcome.Discovery})", outcome.Discovery == Issuer + OidcRoutes.EndSession);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskBeforeSigningOutWhenTheRequestProvesNothing()
    {
        When.A<string>("alice is signed in; a logout arrives without a hint, then with bob's, then she answers on the page (bam.useraccounts#161)", () => "alice", (handle) =>
        {
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply noHint = host.Get(EndSession(("client_id", "sample"), ("post_logout_redirect_uri", AfterLogout), ("state", "s-1")), cookie);
            AccountReply page = noHint.Location is null ? noHint : host.Get(noHint.Location, cookie);
            AccountReply othersHint = host.Get(EndSession(("id_token_hint", Hint(host, "sample", "bob"))), cookie);
            // Bob's page auto-posts his own ID token: the browser sends no cookie with it (#173 reviews).
            AccountReply bobsPost = host.Send(Form(("id_token_hint", Hint(host, "sample", "bob"))));
            AccountReply bobsPostThenGot = bobsPost.Location is null ? bobsPost : host.Get(bobsPost.Location, cookie);
            // A same-site form POST does carry the cookie; it's still sent on by GET before the session is read.
            AccountReply sameSitePost = host.Send(WithCookie(Form(("id_token_hint", Hint(host, "sample", handle))), cookie));
            // A query the browser couldn't send back by GET is refused here, with a reason.
            AccountReply tooLong = host.Send(Form(("client_id", "sample"), ("state", new string('s', 2000)), ("logout_hint", new string('l', 2000)), ("x", new string('x', 4000))));
            AccountReply bare = host.Get(OidcRoutes.EndSession, cookie);
            AccountReply barePage = bare.Location is null ? bare : host.Get(bare.Location, cookie);
            string query = noHint.Location is null ? string.Empty : noHint.Location.Substring(noHint.Location.IndexOf('?'));
            AccountReply crossSite = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, origin: "https://evil.example");
            AccountReply noHeader = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, withHeader: false, origin: OwnOrigin);
            AccountReply badQuery = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = "?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F&client_id=sample" }, cookie, origin: OwnOrigin);
            AccountReply decided = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, origin: OwnOrigin);
            return new AskOutcome(noHint, page, othersHint, bobsPost, bobsPostThenGot, sameSitePost, tooLong, bare, barePage, crossSite, noHeader, badQuery, decided);
        })
        .TheTest
        .ShouldPass<AskOutcome>((because, outcome) =>
        {
            because.ItsTrue($"without a hint she's sent to the logout page, still signed in ({outcome.NoHint.Status} {outcome.NoHint.Location})",
                outcome.NoHint.Status == HttpStatusCode.Redirect && outcome.NoHint.Location!.StartsWith(OidcRoutes.Logout + "?", StringComparison.Ordinal) && !outcome.NoHint.ClearsSession);
            because.ItsTrue($"which names the app and asks ({outcome.Page.Status})",
                outcome.Page.Status == HttpStatusCode.OK && outcome.Page.Body.Contains("OIDC sample is asking to sign you out here.", StringComparison.Ordinal)
                && outcome.Page.Body.Contains("data-account-action=\"logoutconfirm\"", StringComparison.Ordinal) && outcome.Page.Body.Contains("data-account-logout-stay", StringComparison.Ordinal));
            because.ItsTrue($"and can't be framed ({outcome.Page.FrameOptions})", outcome.Page.FrameOptions == "DENY" && outcome.Page.CacheControl == "no-store");
            because.ItsTrue($"bob's hint doesn't sign alice out: she's asked ({outcome.OthersHint.Location})",
                outcome.OthersHint.Location!.StartsWith(OidcRoutes.Logout + "?", StringComparison.Ordinal) && !outcome.OthersHint.ClearsSession);
            because.ItsTrue($"a same-site POST with her cookie still goes on by GET, clearing nothing ({outcome.SameSitePost.Status})",
                outcome.SameSitePost.Status == HttpStatusCode.SeeOther && !outcome.SameSitePost.ClearsSession);
            because.ItsTrue($"a query too long to send back is refused with a reason ({outcome.TooLong.Status} {outcome.TooLong.Body})",
                outcome.TooLong.Status == HttpStatusCode.BadRequest && outcome.TooLong.Body.Contains("too long", StringComparison.Ordinal) && outcome.TooLong.Location is null);
            because.ItsTrue($"nor does bob's hint posted cross-site: it clears nothing and, by GET, she's asked ({outcome.BobsPost.Status} {outcome.BobsPostThenGot.Location})",
                !outcome.BobsPost.ClearsSession && !outcome.BobsPostThenGot.ClearsSession && outcome.BobsPostThenGot.Location!.StartsWith(OidcRoutes.Logout + "?", StringComparison.Ordinal));
            because.ItsTrue($"a bare logout asks too, naming no app ({outcome.Bare.Location})",
                outcome.Bare.Location == OidcRoutes.Logout && outcome.BarePage.Body.Contains("A link is asking to sign you out here.", StringComparison.Ordinal));
            because.ItsTrue($"the answer is refused from another origin ({outcome.CrossSite.Status}) or without the header ({outcome.NoHeader.Status})",
                outcome.CrossSite.Status == HttpStatusCode.Forbidden && !outcome.CrossSite.ClearsSession && outcome.NoHeader.Status == HttpStatusCode.Forbidden);
            because.ItsTrue($"and for a request that isn't valid ({outcome.BadQuery.Status})", outcome.BadQuery.Status == HttpStatusCode.BadRequest && !outcome.BadQuery.ClearsSession);
            JObject next = JObject.Parse(outcome.Decided.Status == HttpStatusCode.OK ? outcome.Decided.Body : "{}");
            because.ItsTrue($"answering signs her out and sends her back with state ({outcome.Decided.Status} {outcome.Decided.Body})",
                outcome.Decided.ClearsSession && next["nextUrl"]?.ToString() == AfterLogout + "?state=s-1");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseLogoutRequestsItCannotTrust()
    {
        When.A<string>("alice is signed in and receives logout links that must be refused (bam.useraccounts#161)", () => "alice", (handle) =>
        {
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            Dictionary<string, AccountReply> refused = new Dictionary<string, AccountReply>(StringComparer.Ordinal)
            {
                ["a hint this provider didn't sign"] = host.Get(EndSession(("id_token_hint", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln")), cookie),
                ["an unregistered redirect"] = host.Get(EndSession(("id_token_hint", Hint(host, "sample", handle)), ("post_logout_redirect_uri", "https://evil.example/")), cookie),
                ["a redirect with no client"] = host.Get(EndSession(("post_logout_redirect_uri", AfterLogout)), cookie),
                ["a registered client's redirect"] = host.Get(EndSession(("client_id", "registered"), ("post_logout_redirect_uri", Redirect)), cookie),
                ["a JSON POST"] = host.PostRaw(OidcRoutes.EndSession, "{}", "application/json"),
            };
            AccountReply invalidPage = host.Get(OidcRoutes.Logout + "?client_id=nobody", cookie);
            return new RefuseOutcome(refused, invalidPage);
        })
        .TheTest
        .ShouldPass<RefuseOutcome>((because, outcome) =>
        {
            List<string> wrong = outcome.Refused.Where(pair => pair.Value.Status != HttpStatusCode.BadRequest || pair.Value.ClearsSession || pair.Value.Location is not null).Select(pair => $"{pair.Key} ({pair.Value.Status} {pair.Value.Location})").ToList();
            because.ItsTrue($"each is a 400 that signs nobody out and redirects nowhere ({string.Join(", ", wrong)})", wrong.Count == 0);
            because.ItsTrue("each says why", outcome.Refused.Values.All(reply => reply.Body.StartsWith("invalid_request: ", StringComparison.Ordinal)));
            because.ItsTrue("the logout page shows an invalid request as invalid, with no button",
                outcome.InvalidPage.Body.Contains("data-account-logout-invalid", StringComparison.Ordinal) && !outcome.InvalidPage.Body.Contains("logoutconfirm", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendThePersonStraightBackWhenNobodyIsSignedIn()
    {
        When.A<string>("nobody is signed in when the sample's logout arrives without a hint, and the logout page is opened directly (bam.useraccounts#161)", () => "sample", (_) =>
        {
            using AccountHost host = OidcHost();
            string query = "?client_id=sample&post_logout_redirect_uri=" + Uri.EscapeDataString(AfterLogout) + "&state=s-1";
            AccountReply back = host.Get(OidcRoutes.EndSession + query);
            AccountReply page = host.Get(OidcRoutes.Logout + query);
            return new SignedOutOutcome(back, page);
        })
        .TheTest
        .ShouldPass<SignedOutOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a top-level GET carries a Lax cookie, so with none it goes straight back with state ({outcome.Back.Location})",
                outcome.Back.Location == AfterLogout + "?state=s-1" && !outcome.Back.ClearsSession);
            because.ItsTrue("the logout page says she's already signed out, with no button", outcome.Page.Body.Contains("data-account-logout-signedout", StringComparison.Ordinal) && !outcome.Page.Body.Contains("logoutconfirm", StringComparison.Ordinal));
            because.ItsTrue("and links back to the app with state",
                outcome.Page.Body.Contains("Continue to test.bamapps.net", StringComparison.Ordinal) && outcome.Page.Body.Contains(AfterLogout + "?state=s-1", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LimitAndBoundTheEndpointLikeTheTokenRoutes()
    {
        When.A<string>("sends logout requests over the address limit, an oversized form and a malformed one (#173 reviews)", () => "guards", (_) =>
        {
            AccountReply oversized;
            AccountReply malformed;
            using (AccountHost roomy = OidcHost())
            {
                oversized = roomy.Send(Form(("state", new string('s', OidcTokenEndpoints.MaxTokenBody + 1))));
                using HttpRequestMessage broken = new HttpRequestMessage(HttpMethod.Post, OidcRoutes.EndSession)
                {
                    Content = new StringContent("--x\r\nnot a part", System.Text.Encoding.UTF8)
                };
                broken.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse("multipart/form-data; boundary=x");
                malformed = roomy.Send(broken);
            }
            using AccountHost host = OidcHost(site => site.RateLimits.OidcPermitLimit = 2);
            List<AccountReply> burst = Enumerable.Range(0, 3).Select(_ => host.Get(OidcRoutes.EndSession + "?client_id=sample")).ToList();
            return new GuardOutcome(oversized, malformed, burst);
        })
        .TheTest
        .ShouldPass<GuardOutcome>((because, outcome) =>
        {
            because.ItsTrue($"an oversized form is a 400 ({outcome.Oversized.Status} {outcome.Oversized.Body})", outcome.Oversized.Status == HttpStatusCode.BadRequest);
            because.ItsTrue($"so is a malformed one, not a 500 ({outcome.Malformed.Status} {outcome.Malformed.Body})", outcome.Malformed.Status == HttpStatusCode.BadRequest);
            because.ItsTrue($"over the address limit it's a 429 with Retry-After ({string.Join(" ", outcome.Burst.Select(reply => (int)reply.Status))} {outcome.Burst[2].RetryAfter})",
                outcome.Burst[0].Status == HttpStatusCode.Redirect && outcome.Burst[2].Status == HttpStatusCode.TooManyRequests && outcome.Burst[2].RetryAfter is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskWhenAStrictCookieCannotBeSeenFromAnotherSite()
    {
        When.A<string>("the site uses a Strict cookie and alice's own hint arrives without it (#173 review)", () => "alice", (handle) =>
        {
            using AccountHost host = OidcHost(site => site.Cookie.SameSite = Microsoft.AspNetCore.Http.SameSiteMode.Strict);
            string hint = Hint(host, "sample", handle);
            AccountReply arrived = host.Get(EndSession(("id_token_hint", hint), ("post_logout_redirect_uri", AfterLogout)));
            AccountReply page = arrived.Location is null ? arrived : host.Get(arrived.Location);
            return new StrictOutcome(arrived, page);
        })
        .TheTest
        .ShouldPass<StrictOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it isn't taken as nobody signed in: the page asks ({outcome.Arrived.Location})",
                outcome.Arrived.Location!.StartsWith(OidcRoutes.Logout + "?", StringComparison.Ordinal) && !outcome.Arrived.ClearsSession);
            because.ItsTrue("and offers the button, whose same-site request carries the cookie",
                outcome.Page.Body.Contains("data-account-action=\"logoutconfirm\"", StringComparison.Ordinal) && !outcome.Page.Body.Contains("data-account-logout-signedout", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string EndSession(params (string Name, string Value)[] parameters)
    {
        return OidcRoutes.EndSession + "?" + string.Join("&", parameters.Select(parameter => parameter.Name + "=" + Uri.EscapeDataString(parameter.Value)));
    }

    private static HttpRequestMessage Form(params (string Name, string Value)[] parameters)
    {
        return new HttpRequestMessage(HttpMethod.Post, OidcRoutes.EndSession)
        {
            Content = new FormUrlEncodedContent(parameters.Select(parameter => new KeyValuePair<string, string>(parameter.Name, parameter.Value)))
        };
    }

    private static HttpRequestMessage WithCookie(HttpRequestMessage request, string cookie)
    {
        request.Headers.Add("Cookie", cookie);
        return request;
    }

    // An ID token signed with the host's issuer key, as the token endpoint would sign one.
    private static string Hint(AccountHost host, string audience, string subject)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Dictionary<string, object> claims = new Dictionary<string, object>(StringComparer.Ordinal) { ["iss"] = Issuer, ["aud"] = audience, ["sub"] = subject, ["iat"] = now, ["exp"] = now + 300 };
        return host.Services.GetRequiredService<OidcSigningKeys>().Sign(OidcTokenIssuer.IdTokenType, claims);
    }

    private static AccountHost OidcHost(Action<AccountSiteOptions>? configure = null)
    {
        INamedKeyStorage storage = new MemoryNamedKeyStorage();
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = new[]
            {
                new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true, PostLogoutRedirectUris = new[] { AfterLogout } },
                new OidcClientRecord { ClientId = "registered", Name = "Three Headz", RedirectUris = new[] { Redirect }, Origin = OidcClientOrigin.Dynamic },
            },
            Resources = new[] { new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" } }
        };
        return new AccountHost(
            configure: configure,
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) => services.AddOidcProvider(registry, options),
            routes: app => app.MapOidc());
    }

    private sealed record HintOutcome(AccountReply BySample, AccountReply NoRedirect, AccountReply Posted, AccountReply PostedThenGot, AccountReply Nobody, string? Discovery);

    private sealed record AskOutcome(AccountReply NoHint, AccountReply Page, AccountReply OthersHint, AccountReply BobsPost, AccountReply BobsPostThenGot, AccountReply SameSitePost, AccountReply TooLong, AccountReply Bare, AccountReply BarePage, AccountReply CrossSite, AccountReply NoHeader, AccountReply BadQuery, AccountReply Decided);

    private sealed record RefuseOutcome(Dictionary<string, AccountReply> Refused, AccountReply InvalidPage);

    private sealed record GuardOutcome(AccountReply Oversized, AccountReply Malformed, List<AccountReply> Burst);

    private sealed record StrictOutcome(AccountReply Arrived, AccountReply Page);

    private sealed record SignedOutOutcome(AccountReply Back, AccountReply Page);
}
