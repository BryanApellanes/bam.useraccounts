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
            // A cross-site POST arrives without the SameSite cookie; with a valid hint the cookie is cleared anyway.
            AccountReply posted = host.Send(Form(("id_token_hint", Hint(host, "sample", handle)), ("post_logout_redirect_uri", AfterLogout)));
            JObject discovery = JObject.Parse(host.Get(OidcRoutes.OpenIdConfiguration).Body);
            return new HintOutcome(bySample, noRedirect, posted, discovery["end_session_endpoint"]?.ToString());
        })
        .TheTest
        .ShouldPass<HintOutcome>((because, outcome) =>
        {
            because.ItsTrue($"she's sent back to the registered redirect with state ({outcome.BySample.Status} {outcome.BySample.Location})",
                outcome.BySample.Status == HttpStatusCode.Redirect && outcome.BySample.Location == AfterLogout + "?state=s-1");
            because.ItsTrue("signed out, without being asked", outcome.BySample.ClearsSession);
            because.ItsTrue($"and it isn't cached ({outcome.BySample.CacheControl})", outcome.BySample.CacheControl is not null && outcome.BySample.CacheControl.Contains("no-store", StringComparison.Ordinal));
            because.ItsTrue($"without a redirect she ends on the signed-out page ({outcome.NoRedirect.Location})", outcome.NoRedirect.Location == AccountRoutes.SignedOut && outcome.NoRedirect.ClearsSession);
            because.ItsTrue($"a form POST without the cookie still clears it and redirects ({outcome.Posted.Status} {outcome.Posted.Location})",
                outcome.Posted.Status == HttpStatusCode.Redirect && outcome.Posted.Location == AfterLogout && outcome.Posted.ClearsSession);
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
            AccountReply bare = host.Get(OidcRoutes.EndSession, cookie);
            AccountReply barePage = bare.Location is null ? bare : host.Get(bare.Location, cookie);
            string query = noHint.Location is null ? string.Empty : noHint.Location.Substring(noHint.Location.IndexOf('?'));
            AccountReply crossSite = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, origin: "https://evil.example");
            AccountReply noHeader = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, withHeader: false, origin: OwnOrigin);
            AccountReply badQuery = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = "?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F&client_id=sample" }, cookie, origin: OwnOrigin);
            AccountReply decided = host.Post(OidcRoutes.LogoutDecision, new LogoutDecisionRequest { Query = query }, cookie, origin: OwnOrigin);
            return new AskOutcome(noHint, page, othersHint, bare, barePage, crossSite, noHeader, badQuery, decided);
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
    public void SayWhenNobodyIsSignedInAndOfferTheWayBack()
    {
        When.A<string>("nobody is signed in when the sample's logout arrives without a hint (bam.useraccounts#161)", () => "sample", (_) =>
        {
            using AccountHost host = OidcHost();
            AccountReply toPage = host.Get(EndSession(("client_id", "sample"), ("post_logout_redirect_uri", AfterLogout), ("state", "s-1")));
            AccountReply page = toPage.Location is null ? toPage : host.Get(toPage.Location);
            return new SignedOutOutcome(toPage, page);
        })
        .TheTest
        .ShouldPass<SignedOutOutcome>((because, outcome) =>
        {
            because.ItsTrue($"it goes to the logout page, which can see the cookie a POST couldn't ({outcome.ToPage.Location})", outcome.ToPage.Location!.StartsWith(OidcRoutes.Logout + "?", StringComparison.Ordinal));
            because.ItsTrue("which says she's already signed out, with no button", outcome.Page.Body.Contains("data-account-logout-signedout", StringComparison.Ordinal) && !outcome.Page.Body.Contains("logoutconfirm", StringComparison.Ordinal));
            because.ItsTrue("and links back to the app with state",
                outcome.Page.Body.Contains("Continue to test.bamapps.net", StringComparison.Ordinal) && outcome.Page.Body.Contains(AfterLogout + "?state=s-1", StringComparison.Ordinal));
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

    // An ID token signed with the host's issuer key, as the token endpoint would sign one.
    private static string Hint(AccountHost host, string audience, string subject)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Dictionary<string, object> claims = new Dictionary<string, object>(StringComparer.Ordinal) { ["iss"] = Issuer, ["aud"] = audience, ["sub"] = subject, ["iat"] = now, ["exp"] = now + 300 };
        return host.Services.GetRequiredService<OidcSigningKeys>().Sign(OidcTokenIssuer.IdTokenType, claims);
    }

    private static AccountHost OidcHost()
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
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) => services.AddOidcProvider(registry, options),
            routes: app => app.MapOidc());
    }

    private sealed record HintOutcome(AccountReply BySample, AccountReply NoRedirect, AccountReply Posted, string? Discovery);

    private sealed record AskOutcome(AccountReply NoHint, AccountReply Page, AccountReply OthersHint, AccountReply Bare, AccountReply BarePage, AccountReply CrossSite, AccountReply NoHeader, AccountReply BadQuery, AccountReply Decided);

    private sealed record RefuseOutcome(Dictionary<string, AccountReply> Refused, AccountReply InvalidPage);

    private sealed record SignedOutOutcome(AccountReply ToPage, AccountReply Page);
}
