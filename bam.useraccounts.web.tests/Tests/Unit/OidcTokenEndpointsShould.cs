using System.Net;
using System.Security.Cryptography;
using System.Text;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.AspNetCore;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Newtonsoft.Json.Linq;
using NSubstitute;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>The token and userinfo routes over HTTP (bam.useraccounts#111).</summary>
[UnitTestMenu("OIDC token endpoints Should", Selector = "oidct")]
public class OidcTokenEndpointsShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";
    private const string Redirect = "https://test.bamapps.net/samples/oidc/callback";
    private const string Resource = "https://test.whoiam.is/oauth/userinfo";
    private const string McpResource = "https://test.bambot.net/mcp";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string TokenUrl = Issuer + "/oauth/token";

    public OidcTokenEndpointsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void IssueTokensAndAnswerUserInfoForADpopBoundCode()
    {
        When.A<string>("signs up, authorizes with a dpop_jkt, redeems the code, then reads userinfo with GET and POST", () => "alice", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            // Stubbed after sign-up: a profile found for the handle beforehand would make sign-up see it as taken.
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            host.Fixture.Profiles.FindProfileByHandle(handle).Returns(new ProfileData { Name = "Alice A" });
            host.Fixture.Profiles.FindPersonByHandle(handle).Returns(new PersonData { Handle = handle, Email = "alice@example.test" });
            string code = CodeFor(host, cookie, key, "openid profile");
            AccountReply token = host.Send(TokenRequest(Form(code), Proof(key, "POST", TokenUrl)));
            string accessToken = token.Status == HttpStatusCode.OK ? JObject.Parse(token.Body)["access_token"]!.ToString() : string.Empty;
            AccountReply get = host.Send(UserInfo(HttpMethod.Get, accessToken, Proof(key, "GET", Resource, accessToken)));
            AccountReply post = host.Send(UserInfo(HttpMethod.Post, accessToken, Proof(key, "POST", Resource, accessToken)));
            string withEmail = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid email")), Proof(key, "POST", TokenUrl))).Body)["access_token"]!.ToString();
            AccountReply email = host.Send(UserInfo(HttpMethod.Get, withEmail, Proof(key, "GET", Resource, withEmail)));
            return new FlowOutcome(token, get, post, email);
        })
        .TheTest
        .ShouldPass<FlowOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the token endpoint answers 200 ({outcome.Token.Status} {outcome.Token.Body})", outcome.Token.Status == HttpStatusCode.OK);
            JObject body = JObject.Parse(outcome.Token.Body);
            because.ItsTrue($"with a DPoP access token, an ID token, the lifetime and the scope ({outcome.Token.Body})",
                body["token_type"]?.ToString() == "DPoP" && body["access_token"] is not null && body["id_token"] is not null
                && body["expires_in"]?.ToObject<int>() == 600 && body["scope"]?.ToString() == "openid profile");
            because.ItsTrue($"and isn't cached ({outcome.Token.CacheControl} {outcome.Token.Pragma})", outcome.Token.CacheControl == "no-store" && outcome.Token.Pragma == "no-cache");
            because.ItsTrue($"userinfo by GET answers 200 ({outcome.Get.Status} {outcome.Get.Body})", outcome.Get.Status == HttpStatusCode.OK);
            JObject claims = JObject.Parse(outcome.Get.Status == HttpStatusCode.OK ? outcome.Get.Body : "{}");
            because.ItsTrue($"with sub and, for profile, the name ({outcome.Get.Body})", claims["sub"]?.ToString() == "alice" && claims["name"]?.ToString() == "Alice A");
            because.ItsTrue("but not the email, which wasn't asked for", claims["email"] is null);
            because.ItsTrue($"and by POST too ({outcome.Post.Status})", outcome.Post.Status == HttpStatusCode.OK && outcome.Post.CacheControl == "no-store");
            JObject email = JObject.Parse(outcome.Email.Status == HttpStatusCode.OK ? outcome.Email.Body : "{}");
            because.ItsTrue($"with the email scope it gives the email, marked unverified, and no name ({outcome.Email.Body})",
                email["email"]?.ToString() == "alice@example.test" && email["email_verified"]?.Type == JTokenType.Boolean && (bool?)email["email_verified"] == false && email["name"] is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefreshOverTheTokenRoute()
    {
        When.A<string>("redeems an offline_access code, refreshes it, then replays the spent token (bam.useraccounts#112)", () => "alice", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply token = host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid offline_access")), Proof(key, "POST", TokenUrl)));
            string first = JObject.Parse(token.Body)["refresh_token"]?.ToString() ?? string.Empty;
            AccountReply refreshed = host.Send(TokenRequest(RefreshForm(first), Proof(key, "POST", TokenUrl)));
            string accessToken = refreshed.Status == HttpStatusCode.OK ? JObject.Parse(refreshed.Body)["access_token"]!.ToString() : string.Empty;
            AccountReply userInfo = host.Send(UserInfo(HttpMethod.Get, accessToken, Proof(key, "GET", Resource, accessToken)));
            AccountReply replay = host.Send(TokenRequest(RefreshForm(first), Proof(key, "POST", TokenUrl)));
            AccountReply withoutOffline = host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid")), Proof(key, "POST", TokenUrl)));
            return new RefreshOutcome(token, refreshed, userInfo, replay, withoutOffline);
        })
        .TheTest
        .ShouldPass<RefreshOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the code gives a refresh token ({outcome.Token.Body})", outcome.Token.Status == HttpStatusCode.OK && JObject.Parse(outcome.Token.Body)["refresh_token"] is not null);
            JObject refreshed = JObject.Parse(outcome.Refreshed.Status == HttpStatusCode.OK ? outcome.Refreshed.Body : "{}");
            because.ItsTrue($"the refresh answers 200 with a new DPoP access token and a rotated refresh token ({outcome.Refreshed.Status} {outcome.Refreshed.Body})",
                outcome.Refreshed.Status == HttpStatusCode.OK && refreshed["token_type"]?.ToString() == "DPoP" && refreshed["access_token"] is not null
                && refreshed["refresh_token"] is not null && refreshed["refresh_token"]!.ToString() != JObject.Parse(outcome.Token.Body)["refresh_token"]!.ToString());
            because.ItsTrue($"and isn't cached ({outcome.Refreshed.CacheControl})", outcome.Refreshed.CacheControl == "no-store");
            because.ItsTrue($"the new access token reads userinfo ({outcome.UserInfo.Status})", outcome.UserInfo.Status == HttpStatusCode.OK);
            because.ItsTrue($"replaying the spent token is refused ({outcome.Replay.Status} {outcome.Replay.Body})",
                outcome.Replay.Status == HttpStatusCode.BadRequest && JObject.Parse(outcome.Replay.Body)["error"]?.ToString() == "invalid_grant");
            because.ItsTrue($"without offline_access there's no refresh token ({outcome.WithoutOffline.Body})",
                outcome.WithoutOffline.Status == HttpStatusCode.OK && JObject.Parse(outcome.WithoutOffline.Body)["refresh_token"] is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeOverTheRevocationRoute()
    {
        When.A<string>("revokes a refresh token over /oauth/revoke, then tries the tokens, an unknown token, no token and an unknown client (RFC 7009; bam.useraccounts#112)", () => "alice", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            JObject tokens = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid offline_access")), Proof(key, "POST", TokenUrl))).Body);
            string refresh = tokens["refresh_token"]!.ToString();
            string access = tokens["access_token"]!.ToString();
            AccountReply revoked = host.Send(RevokeRequest(refresh, "sample"));
            AccountReply refreshed = host.Send(TokenRequest(RefreshForm(refresh), Proof(key, "POST", TokenUrl)));
            AccountReply userInfo = host.Send(UserInfo(HttpMethod.Get, access, Proof(key, "GET", Resource, access)));
            AccountReply unknown = host.Send(RevokeRequest("not-a-token", "sample"));
            List<AccountReply> missing = new List<AccountReply> { host.Send(RevokeRequest(null, "sample")), host.Send(RevokeRequest(string.Empty, "sample")), host.Send(RevokeRequest(new string('a', 4097), "sample")) };
            AccountReply badClient = host.Send(RevokeRequest("not-a-token", "nobody"));
            JObject discovery = JObject.Parse(host.Get(OidcRoutes.OpenIdConfiguration).Body);
            return new RevokeRouteOutcome(revoked, refreshed, userInfo, unknown, missing, badClient, discovery["revocation_endpoint"]?.ToString());
        })
        .TheTest
        .ShouldPass<RevokeRouteOutcome>((because, outcome) =>
        {
            because.ItsTrue($"revocation answers 200, not cached ({outcome.Revoked.Status} {outcome.Revoked.CacheControl})", outcome.Revoked.Status == HttpStatusCode.OK && outcome.Revoked.CacheControl == "no-store");
            because.ItsTrue($"the refresh token is dead ({outcome.Refreshed.Status} {outcome.Refreshed.Body})", outcome.Refreshed.Status == HttpStatusCode.BadRequest && JObject.Parse(outcome.Refreshed.Body)["error"]?.ToString() == "invalid_grant");
            because.ItsTrue($"and userinfo refuses the grant's access token at once ({outcome.UserInfo.Status})", outcome.UserInfo.Status == HttpStatusCode.Unauthorized);
            because.ItsTrue($"an unknown token also answers 200 ({outcome.Unknown.Status})", outcome.Unknown.Status == HttpStatusCode.OK);
            because.ItsTrue($"no token, an empty one or an oversized one is a bad request ({string.Join(", ", outcome.Missing.Select(reply => reply.Status))})",
                outcome.Missing.All(reply => reply.Status == HttpStatusCode.BadRequest && JObject.Parse(reply.Body)["error"]?.ToString() == "invalid_request"));
            because.ItsTrue($"an unknown client is refused ({outcome.BadClient.Status} {outcome.BadClient.Body})", outcome.BadClient.Status == HttpStatusCode.Unauthorized && JObject.Parse(outcome.BadClient.Body)["error"]?.ToString() == "invalid_client");
            because.ItsTrue($"discovery names the route ({outcome.Advertised})", outcome.Advertised == Issuer + OidcRoutes.Revoke);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ListAndDisconnectConnectedApps()
    {
        When.A<string>("lists alice's connected apps, refuses a header-less or foreign disconnect, then disconnects (bam.useraccounts#112)", () => "alice", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            string bob = host.SignUp("bob", "Bob", new SyntheticAuthenticator()).SessionCookie!;
            JObject tokens = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid offline_access")), Proof(key, "POST", TokenUrl))).Body);
            AccountReply anonymous = host.Get(OidcRoutes.ConnectedApps);
            AccountReply listed = host.Get(OidcRoutes.ConnectedApps, cookie);
            string grantId = JObject.Parse(listed.Body)["apps"]?[0]?["appId"]?.ToString() ?? "none";
            IConsentStore consent = host.Services.GetRequiredService<IConsentStore>();
            consent.Approve(handle, "sample", Resource, new[] { "openid" }, DateTime.UtcNow);
            HttpRequestMessage headerless = new HttpRequestMessage(HttpMethod.Delete, OidcRoutes.ConnectedApps + "/" + grantId);
            headerless.Headers.Add("Cookie", cookie);
            AccountReply noHeader = host.Send(headerless);
            AccountReply byBob = host.Delete(OidcRoutes.ConnectedApps + "/" + grantId, bob);
            AccountReply page = host.Get(AccountRoutes.Manage, cookie);
            AccountReply disconnected = host.Delete(OidcRoutes.ConnectedApps + "/" + grantId, cookie);
            AccountReply after = host.Get(OidcRoutes.ConnectedApps, cookie);
            AccountReply refreshed = host.Send(TokenRequest(RefreshForm(tokens["refresh_token"]!.ToString()), Proof(key, "POST", TokenUrl)));
            bool consentGone = consent.Find(handle, "sample", Resource) is null;
            return new ConnectedOutcome(anonymous, listed, noHeader, byBob, page, disconnected, after, refreshed, consentGone);
        })
        .TheTest
        .ShouldPass<ConnectedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the list needs a session, answered with a status rather than a sign-in redirect ({outcome.Anonymous.Status})", outcome.Anonymous.Status == HttpStatusCode.Unauthorized);
            JObject listed = JObject.Parse(outcome.Listed.Status == HttpStatusCode.OK ? outcome.Listed.Body : "{}");
            because.ItsTrue($"it names the app and that it stays connected, not cached ({outcome.Listed.Body})", outcome.Listed.Status == HttpStatusCode.OK && outcome.Listed.CacheControl == "no-store"
                && listed["apps"]?[0]?["name"]?.ToString() == "OIDC sample" && (bool?)listed["apps"]?[0]?["staysConnected"] == true);
            because.ItsTrue($"a disconnect without the account header is refused ({outcome.NoHeader.Status})", outcome.NoHeader.Status == HttpStatusCode.Forbidden);
            because.ItsTrue($"another person's disconnect finds nothing ({outcome.ByBob.Status})", outcome.ByBob.Status == HttpStatusCode.NotFound);
            because.ItsTrue("the account page shows the app with a Disconnect button", outcome.Page.Body.Contains("Connected apps", StringComparison.Ordinal) && outcome.Page.Body.Contains("data-account-action=\"disconnect\"", StringComparison.Ordinal));
            because.ItsTrue($"the person's disconnect succeeds ({outcome.Disconnected.Status})", outcome.Disconnected.Status == HttpStatusCode.NoContent);
            because.ItsTrue($"the list is then empty ({outcome.After.Body})", JObject.Parse(outcome.After.Body)["apps"]?.Count() == 0);
            because.ItsTrue($"and the app's refresh token is dead ({outcome.Refreshed.Status})", outcome.Refreshed.Status == HttpStatusCode.BadRequest);
            because.ItsTrue("and the host's consent store forgot the approval", outcome.ConsentGone);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void WorkWhenTheOidcRegistryHoldsOnlyKeys()
    {
        When.A<string>("composes the host like bam.sites: a keys-only OpenID registry beside the account registry (bam.useraccounts#155)", () => "alice", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Bam.Data.Repositories.IRepository repository = Substitute.For<Bam.Data.Repositories.IRepository>();
            using AccountHost host = SplitHost(repository);
            string cookie = host.SignUp(handle, "Alice", new SyntheticAuthenticator()).SessionCookie!;
            host.Fixture.Profiles.FindProfileByHandle(handle).Returns(new ProfileData { Name = "Alice A" });
            AccountReply badCode = host.Send(TokenRequest(Form("not-a-code"), Proof(key, "POST", TokenUrl)));
            AccountReply token = host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid profile")), Proof(key, "POST", TokenUrl)));
            string? idToken = token.Status == HttpStatusCode.OK ? JObject.Parse(token.Body)["id_token"]?.ToString() : null;
            string? name = idToken is null ? null : PayloadOf(idToken)["name"]?.ToString();
            bool persistedConsent = host.Services.GetRequiredService<IConsentStore>() is PersistedConsentStore;
            return new SplitOutcome(badCode, token, name, persistedConsent);
        })
        .TheTest
        .ShouldPass<SplitOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a bad code is refused, not a 500 ({outcome.BadCode.Status} {outcome.BadCode.Body})",
                outcome.BadCode.Status == HttpStatusCode.BadRequest && JObject.Parse(outcome.BadCode.Body)["error"]?.ToString() == "invalid_grant");
            because.ItsTrue($"a good code gives tokens ({outcome.Token.Status} {outcome.Token.Body})", outcome.Token.Status == HttpStatusCode.OK);
            because.ItsTrue($"the ID token carries the profile name from the account registry ({outcome.Name})", outcome.Name == "Alice A");
            because.ItsTrue("consent is kept in the account registry's repository", outcome.PersistedConsent);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnActorClientWhoseIdWasTakenBySignUp()
    {
        When.A<string>("signs up with an actor client's id as the handle over the real account store, then signs a client assertion for that client with the passkey (#156 review)", () => Path.Combine(Path.GetTempPath(), "oidc-actor-" + Guid.NewGuid().ToString("N")), (root) =>
        {
            const string actor = "bambot";
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            AccountHost host = SplitHost(Substitute.For<Bam.Data.Repositories.IRepository>(), actor, RealAccountStore(root));
            try
            {
                SyntheticAuthenticator mallory = new SyntheticAuthenticator();
                host.SignUp(actor, "Mallory", mallory);
                Dictionary<string, object> claims = new Dictionary<string, object>
                {
                    ["iss"] = actor,
                    ["sub"] = actor,
                    ["aud"] = TokenUrl,
                    ["exp"] = DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds(),
                    ["jti"] = Guid.NewGuid().ToString("N"),
                };
                string assertion = Es256CompactJws.Sign(new Dictionary<string, object> { ["alg"] = Es256CompactJws.Algorithm, ["typ"] = "JWT" }, claims, mallory.PrivateKey);
                List<KeyValuePair<string, string>> form = new List<KeyValuePair<string, string>>
                {
                    new KeyValuePair<string, string>("grant_type", "authorization_code"),
                    new KeyValuePair<string, string>("code", "not-a-code"),
                    new KeyValuePair<string, string>("redirect_uri", Redirect),
                    new KeyValuePair<string, string>("code_verifier", Verifier),
                    new KeyValuePair<string, string>("client_id", actor),
                    new KeyValuePair<string, string>("client_assertion_type", Bam.UserAccounts.Oidc.TokenRequest.JwtBearerAssertionType),
                    new KeyValuePair<string, string>("client_assertion", assertion),
                };
                AccountReply reply = host.Send(TokenRequest(form, Proof(key, "POST", TokenUrl)));
                return reply;
            }
            finally
            {
                host.Dispose();
                DeleteQuietly(root);
            }
        })
        .TheTest
        .ShouldPass<AccountReply>((because, reply) =>
        {
            because.ItsTrue($"the sign-up's key doesn't authenticate the actor client ({reply.Status} {reply.Body})",
                reply.Status == HttpStatusCode.Unauthorized && JObject.Parse(reply.Body)["error"]?.ToString() == "invalid_client");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepConfiguredActorClientIdsOutOfSignUpOnASingleRegistryHost()
    {
        When.A<string>("composes one registry for accounts and the provider, in both orders, then signs up with the actor client's id, its upper-case form and a free handle (#158)", () => Path.Combine(Path.GetTempPath(), "oidc-single-" + Guid.NewGuid().ToString("N")), (root) =>
        {
            const string actor = "bambot";
            try
            {
                SingleRegistryOutcome after = SignUpOnSingleRegistry(Path.Combine(root, "after"), actor, providerFirst: false);
                SingleRegistryOutcome before = SignUpOnSingleRegistry(Path.Combine(root, "before"), actor, providerFirst: true);
                return new SingleRegistryPair(after, before);
            }
            finally
            {
                DeleteQuietly(root);
            }
        })
        .TheTest
        .ShouldPass<SingleRegistryPair>((because, pair) =>
        {
            foreach ((string order, SingleRegistryOutcome outcome) in new[] { ("provider after accounts", pair.After), ("provider before accounts", pair.Before) })
            {
                because.ItsTrue($"{order}: the actor client id is reserved, the public client's isn't ({string.Join(",", outcome.Reserved)})", outcome.Reserved.Contains("bambot") && !outcome.Reserved.Contains("sample"));
                because.ItsTrue($"{order}: signing up as the actor client is refused ({outcome.AsActor.Status} {outcome.AsActor.Body})", outcome.AsActor.Status == HttpStatusCode.BadRequest);
                because.ItsTrue($"{order}: so is its upper-case form ({outcome.Shouted.Status})", outcome.Shouted.Status == HttpStatusCode.BadRequest);
                because.ItsTrue($"{order}: no key set was registered under the actor's id", !outcome.ActorKeySetRegistered);
                because.ItsTrue($"{order}: a free handle still signs up ({outcome.Free.Status} {outcome.Free.Body})", outcome.Free.Status == HttpStatusCode.OK);
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnActorClientWhoseIdAPersonAlreadyHolds()
    {
        When.A<string>("on one registry, signs up as bambot before bambot is configured, restarts with it as an actor client, and separately serves bambot from a host-bound client store, then signs client assertions with the person's passkey (#158 review)", () => Path.Combine(Path.GetTempPath(), "oidc-held-" + Guid.NewGuid().ToString("N")), (root) =>
        {
            const string actor = "bambot";
            try
            {
                SyntheticAuthenticator early = new SyntheticAuthenticator();
                string first = Path.Combine(root, "first");
                AccountReply earlySignUp;
                using (AccountHost before = SingleRegistryHost(RealAccountStore(first), null, providerFirst: false))
                {
                    earlySignUp = before.SignUp(actor, "Mallory", early);
                }
                AccountReply afterRestart;
                using (AccountHost restarted = SingleRegistryHost(RealAccountStore(first), actor, providerFirst: false))
                {
                    afterRestart = ActorTokenReply(restarted, actor, early);
                }

                SyntheticAuthenticator bound = new SyntheticAuthenticator();
                AccountReply boundSignUp;
                AccountReply fromBoundStore;
                using (AccountHost hostStore = SingleRegistryHost(RealAccountStore(Path.Combine(root, "bound")), null, providerFirst: false, boundActor: actor))
                {
                    boundSignUp = hostStore.SignUp(actor, "Mallory", bound);
                    fromBoundStore = ActorTokenReply(hostStore, actor, bound);
                }
                return new HeldHandleOutcome(earlySignUp, afterRestart, boundSignUp, fromBoundStore);
            }
            finally
            {
                DeleteQuietly(root);
            }
        })
        .TheTest
        .ShouldPass<HeldHandleOutcome>((because, outcome) =>
        {
            because.ItsTrue($"with no actor client configured, bambot is an ordinary handle ({outcome.EarlySignUp.Status})", outcome.EarlySignUp.Status == HttpStatusCode.OK);
            because.ItsTrue($"after bambot is configured, the person's passkey doesn't authenticate it ({outcome.AfterRestart.Status} {outcome.AfterRestart.Body})", IsInvalidClient(outcome.AfterRestart));
            because.ItsTrue($"a client from a host-bound store isn't reserved, so the sign-up goes through ({outcome.BoundSignUp.Status})", outcome.BoundSignUp.Status == HttpStatusCode.OK);
            because.ItsTrue($"but the person's passkey doesn't authenticate it either ({outcome.FromBoundStore.Status} {outcome.FromBoundStore.Body})", IsInvalidClient(outcome.FromBoundStore));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepAnActorClientWorkingWhenAStrangerTakesItsIdOnATwoRegistryHost()
    {
        When.A<string>("on a host whose OpenID registry holds bambot's own key set and whose account registry holds people, authenticates bambot, lets a stranger sign up as bambot, then authenticates bambot again and tries the stranger's passkey (#181 round 2)", () => Path.Combine(Path.GetTempPath(), "oidc-split-" + Guid.NewGuid().ToString("N")), (root) =>
        {
            const string actor = "bambot";
            using ECDsa realKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            try
            {
                using AccountHost host = SplitHostWithActorKey(RealAccountStore(root), actor, realKey.ExportSubjectPublicKeyInfoPem());
                AccountReply before = ActorTokenReply(host, actor, realKey.ExportPkcs8PrivateKeyPem().PemToKey());
                SyntheticAuthenticator stranger = new SyntheticAuthenticator();
                AccountReply strangerSignUp = host.SignUp(actor, "Mallory", stranger);
                AccountReply strangerAsClient = ActorTokenReply(host, actor, stranger);
                AccountReply after = ActorTokenReply(host, actor, realKey.ExportPkcs8PrivateKeyPem().PemToKey());
                return new SplitActorOutcome(before, strangerSignUp, strangerAsClient, after);
            }
            finally
            {
                DeleteQuietly(root);
            }
        })
        .TheTest
        .ShouldPass<SplitActorOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the real client authenticates before the sign-up ({outcome.Before.Status} {outcome.Before.Body})", IsInvalidGrant(outcome.Before));
            because.ItsTrue($"a client from a host-bound store isn't reserved, so the stranger signs up ({outcome.StrangerSignUp.Status})", outcome.StrangerSignUp.Status == HttpStatusCode.OK);
            because.ItsTrue($"the stranger's passkey isn't the client's key ({outcome.StrangerAsClient.Status} {outcome.StrangerAsClient.Body})", IsInvalidClient(outcome.StrangerAsClient));
            because.ItsTrue($"and the real client still authenticates after it: the stranger can't lock it out ({outcome.After.Status} {outcome.After.Body})", IsInvalidGrant(outcome.After));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    // An authenticated client with a code nobody issued gets invalid_grant.
    private static bool IsInvalidGrant(AccountReply reply)
    {
        return reply.Status == HttpStatusCode.BadRequest && JObject.Parse(reply.Body)["error"]?.ToString() == "invalid_grant";
    }

    private static bool IsInvalidClient(AccountReply reply)
    {
        return reply.Status == HttpStatusCode.Unauthorized && JObject.Parse(reply.Body)["error"]?.ToString() == "invalid_client";
    }

    private static SingleRegistryOutcome SignUpOnSingleRegistry(string root, string actor, bool providerFirst)
    {
        ServiceRegistry store = RealAccountStore(root);
        using AccountHost host = SingleRegistryHost(store, actor, providerFirst);
        AccountReply asActor = host.SignUp(actor, "Mallory", new SyntheticAuthenticator());
        AccountReply shouted = host.SignUp(actor.ToUpperInvariant(), "Mallory", new SyntheticAuthenticator());
        AccountReply free = host.SignUp("mallory", "Mallory", new SyntheticAuthenticator());
        bool registered = store.Get<IPublicKeySetRegistrar>().Resolve(actor) is not null;
        return new SingleRegistryOutcome(host.Site.SignUp.ReservedHandles.ToList(), asActor, shouted, free, registered);
    }

    /// <summary>
    /// A host that passes one registry to both AddPasskeyAccounts and AddOidcProvider (#158).  The actor client, when named,
    /// is configured in the issuer options, or with <paramref name="boundActor"/> served from a host-bound client store instead.
    /// </summary>
    private static AccountHost SingleRegistryHost(ServiceRegistry store, string? actor, bool providerFirst, string? boundActor = null)
    {
        store.For<INamedKeyStorage>().UseSingleton(new MemoryNamedKeyStorage());
        OidcClientRecord sample = new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true };
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = actor is null
                ? new[] { sample }
                : new[] { sample, new OidcClientRecord { ClientId = actor, Name = actor, RedirectUris = new[] { Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient } },
            Resources = new[] { new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" } },
        };
        Action<IServiceCollection> addProvider = services =>
        {
            if (boundActor is not null)
            {
                services.AddSingleton<IOidcClientStore>(new ConfiguredOidcClients(new[] { sample, new OidcClientRecord { ClientId = boundActor, Name = boundActor, RedirectUris = new[] { Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient } }));
            }
            services.AddOidcProvider(store, options);
            services.AddSingleton<IConsentDecision>(new ApproveAll());
        };
        return new AccountHost(
            store: store,
            beforeAccounts: providerFirst ? addProvider : null,
            services: providerFirst ? null : (services, _) => addProvider(services),
            routes: app => app.MapOidc());
    }

    // A token request authenticated as the actor client with a passkey's key, carrying a code nobody issued: an
    // authenticated client gets invalid_grant, an unauthenticated one invalid_client.
    private static AccountReply ActorTokenReply(AccountHost host, string actor, SyntheticAuthenticator passkey)
    {
        return ActorTokenReply(host, actor, passkey.PrivateKey);
    }

    private static AccountReply ActorTokenReply(AccountHost host, string actor, Org.BouncyCastle.Crypto.AsymmetricKeyParameter signingKey)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Dictionary<string, object> claims = new Dictionary<string, object>
        {
            ["iss"] = actor,
            ["sub"] = actor,
            ["aud"] = TokenUrl,
            ["exp"] = DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
        };
        string assertion = Es256CompactJws.Sign(new Dictionary<string, object> { ["alg"] = Es256CompactJws.Algorithm, ["typ"] = "JWT" }, claims, signingKey);
        List<KeyValuePair<string, string>> form = new List<KeyValuePair<string, string>>
        {
            new KeyValuePair<string, string>("grant_type", "authorization_code"),
            new KeyValuePair<string, string>("code", "not-a-code"),
            new KeyValuePair<string, string>("redirect_uri", Redirect),
            new KeyValuePair<string, string>("code_verifier", Verifier),
            new KeyValuePair<string, string>("client_id", actor),
            new KeyValuePair<string, string>("client_assertion_type", Bam.UserAccounts.Oidc.TokenRequest.JwtBearerAssertionType),
            new KeyValuePair<string, string>("client_assertion", assertion),
        };
        return host.Send(TokenRequest(form, Proof(key, "POST", TokenUrl)));
    }

    /// <summary>
    /// The two-registry host with an actor client: the OpenID registry holds key custody and the actor's own key set, the
    /// account registry (<paramref name="store"/>) holds people, and the actor is served from a host-bound client store (#181).
    /// </summary>
    private static AccountHost SplitHostWithActorKey(ServiceRegistry store, string actor, string actorPem)
    {
        ServiceRegistry keys = new ServiceRegistry();
        keys.For<INamedKeyStorage>().UseSingleton(new MemoryNamedKeyStorage());
        keys.For<IPublicKeySetResolver>().UseSingleton(new OneActorKeySet(actor, actorPem));
        OidcClientRecord sample = new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true };
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = new[] { sample },
            Resources = new[] { new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" } },
        };
        return new AccountHost(
            store: store,
            services: (services, _) =>
            {
                services.AddSingleton<IOidcClientStore>(new ConfiguredOidcClients(new[] { sample, new OidcClientRecord { ClientId = actor, Name = actor, RedirectUris = new[] { Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient } }));
                services.AddOidcProvider(keys, options);
                services.AddSingleton<IConsentDecision>(new ApproveAll());
            },
            routes: app => app.MapOidc());
    }

    [UnitTest]
    public void RefuseToStartWithoutAPasskeyRepository()
    {
        When.A<string>("checks the provider's prerequisites with no passkey repository anywhere (bam.useraccounts#155)", () => "no repository", (_) =>
        {
            ServiceCollection services = new ServiceCollection();
            services.AddSingleton(new AccountSiteOptions { ProductName = "test" });
            services.AddSingleton(new OidcRegistry(new ServiceRegistry()));
            using ServiceProvider provider = services.BuildServiceProvider();
            try
            {
                OidcWebRegistration.VerifyPrerequisites(provider);
                return string.Empty;
            }
            catch (InvalidOperationException ex)
            {
                return ex.Message;
            }
        })
        .TheTest
        .ShouldPass<string>((because, message) =>
        {
            because.ItsTrue($"startup fails and names the passkey repository ({message})", message.Contains("IPasskeyCredentialRepository", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseMalformedTokenRequests()
    {
        When.A<string>("sends the token endpoint JSON, a repeated parameter, no proof, two proofs, and a code twice", () => "bob", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Bob", new SyntheticAuthenticator()).SessionCookie!;
            Dictionary<string, AccountReply> replies = new Dictionary<string, AccountReply>();
            HttpRequestMessage json = new HttpRequestMessage(HttpMethod.Post, OidcRoutes.Token) { Content = new StringContent("{\"grant_type\":\"authorization_code\"}", Encoding.UTF8, "application/json") };
            json.Headers.Add("DPoP", Proof(key, "POST", TokenUrl));
            replies["json"] = host.Send(json);
            List<KeyValuePair<string, string>> repeated = Form(CodeFor(host, cookie, key, "openid"));
            repeated.Add(new KeyValuePair<string, string>("client_id", "sample"));
            replies["repeated"] = host.Send(TokenRequest(repeated, Proof(key, "POST", TokenUrl)));
            replies["noProof"] = host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid")), null));
            HttpRequestMessage twice = TokenRequest(Form(CodeFor(host, cookie, key, "openid")), Proof(key, "POST", TokenUrl));
            twice.Headers.Add("DPoP", Proof(key, "POST", TokenUrl));
            replies["twoProofs"] = host.Send(twice);
            replies["wrongHtu"] = host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid")), Proof(key, "POST", "https://elsewhere.test/oauth/token")));
            string code = CodeFor(host, cookie, key, "openid");
            replies["first"] = host.Send(TokenRequest(Form(code), Proof(key, "POST", TokenUrl)));
            replies["again"] = host.Send(TokenRequest(Form(code), Proof(key, "POST", TokenUrl)));
            return replies;
        })
        .TheTest
        .ShouldPass<Dictionary<string, AccountReply>>((because, replies) =>
        {
            because.ItsTrue($"a JSON body is invalid_request ({Answer(replies["json"])})", Answer(replies["json"]) == "400 invalid_request");
            because.ItsTrue($"a repeated parameter is invalid_request ({Answer(replies["repeated"])})", Answer(replies["repeated"]) == "400 invalid_request");
            because.ItsTrue($"no proof is invalid_dpop_proof ({Answer(replies["noProof"])})", Answer(replies["noProof"]) == "400 invalid_dpop_proof");
            because.ItsTrue($"two proofs are invalid_dpop_proof ({Answer(replies["twoProofs"])})", Answer(replies["twoProofs"]) == "400 invalid_dpop_proof");
            because.ItsTrue($"a proof for another URL is invalid_dpop_proof ({Answer(replies["wrongHtu"])})", Answer(replies["wrongHtu"]) == "400 invalid_dpop_proof");
            because.ItsTrue($"a code works once ({replies["first"].Status})", replies["first"].Status == HttpStatusCode.OK);
            because.ItsTrue($"and the second time is invalid_grant ({Answer(replies["again"])})", Answer(replies["again"]) == "400 invalid_grant");
            because.ItsTrue("every refusal is uncached", replies.Values.All(reply => reply.CacheControl == "no-store"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseUserInfoWithoutAValidBoundToken()
    {
        When.A<string>("calls userinfo with no token, the Bearer scheme, an ID token, no proof, a proof from another key, a proof without ath, a token lacking openid, a token for another resource, and a token whose grant was revoked", () => "carol", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost();
            string cookie = host.SignUp(handle, "Carol", new SyntheticAuthenticator()).SessionCookie!;
            JObject tokens = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid")), Proof(key, "POST", TokenUrl))).Body);
            string access = tokens["access_token"]!.ToString();
            string id = tokens["id_token"]!.ToString();
            JObject noOpenId = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "profile")), Proof(key, "POST", TokenUrl))).Body);
            string narrow = noOpenId["access_token"]!.ToString();
            JObject forMcp = JObject.Parse(host.Send(TokenRequest(Form(CodeFor(host, cookie, key, "openid mcp:read", McpResource)), Proof(key, "POST", TokenUrl))).Body);
            string mcp = forMcp["access_token"]!.ToString();
            string reused = CodeFor(host, cookie, key, "openid");
            string revoked = JObject.Parse(host.Send(TokenRequest(Form(reused), Proof(key, "POST", TokenUrl))).Body)["access_token"]!.ToString();
            AccountReply beforeRevoke = host.Send(UserInfo(HttpMethod.Get, revoked, Proof(key, "GET", Resource, revoked)));
            host.Send(TokenRequest(Form(reused), Proof(key, "POST", TokenUrl)));
            Dictionary<string, AccountReply> replies = new Dictionary<string, AccountReply>
            {
                ["none"] = host.Send(new HttpRequestMessage(HttpMethod.Get, OidcRoutes.UserInfo)),
                ["bearer"] = host.Send(UserInfo(HttpMethod.Get, access, Proof(key, "GET", Resource, access), scheme: "Bearer")),
                ["idToken"] = host.Send(UserInfo(HttpMethod.Get, id, Proof(key, "GET", Resource, id))),
                ["noProof"] = host.Send(UserInfo(HttpMethod.Get, access, null)),
                ["otherKey"] = host.Send(UserInfo(HttpMethod.Get, access, Proof(other, "GET", Resource, access))),
                ["noAth"] = host.Send(UserInfo(HttpMethod.Get, access, Proof(key, "GET", Resource))),
                ["noOpenId"] = host.Send(UserInfo(HttpMethod.Get, narrow, Proof(key, "GET", Resource, narrow))),
                ["otherResource"] = host.Send(UserInfo(HttpMethod.Get, mcp, Proof(key, "GET", Resource, mcp))),
                ["beforeRevoke"] = beforeRevoke,
                ["revoked"] = host.Send(UserInfo(HttpMethod.Get, revoked, Proof(key, "GET", Resource, revoked))),
            };
            return replies;
        })
        .TheTest
        .ShouldPass<Dictionary<string, AccountReply>>((because, replies) =>
        {
            because.ItsTrue($"no token is 401 with a DPoP challenge ({replies["none"].Status} {replies["none"].WwwAuthenticate})",
                replies["none"].Status == HttpStatusCode.Unauthorized && replies["none"].WwwAuthenticate?.StartsWith("DPoP", StringComparison.Ordinal) == true);
            because.ItsTrue($"a token works before its code is reused ({replies["beforeRevoke"].Status})", replies["beforeRevoke"].Status == HttpStatusCode.OK);
            foreach (string name in new[] { "bearer", "idToken", "otherKey", "otherResource", "revoked" })
            {
                because.ItsTrue($"{name} is 401 invalid_token ({replies[name].Status} {replies[name].WwwAuthenticate})",
                    replies[name].Status == HttpStatusCode.Unauthorized && replies[name].WwwAuthenticate?.Contains("error=\"invalid_token\"", StringComparison.Ordinal) == true);
            }

            foreach (string name in new[] { "noProof", "noAth" })
            {
                because.ItsTrue($"{name} is 401 invalid_dpop_proof ({replies[name].Status} {replies[name].WwwAuthenticate})",
                    replies[name].Status == HttpStatusCode.Unauthorized && replies[name].WwwAuthenticate?.Contains("error=\"invalid_dpop_proof\"", StringComparison.Ordinal) == true);
            }

            because.ItsTrue($"a token without openid is 403 insufficient_scope ({replies["noOpenId"].Status} {replies["noOpenId"].WwwAuthenticate})",
                replies["noOpenId"].Status == HttpStatusCode.Forbidden && replies["noOpenId"].WwwAuthenticate?.Contains("insufficient_scope", StringComparison.Ordinal) == true);
            because.ItsTrue("no refusal carries claims", replies.Where(pair => pair.Key != "beforeRevoke").All(pair => !pair.Value.Body.Contains("\"sub\"", StringComparison.Ordinal)));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LimitTokenRequestsPerAddressAndCodesPerPerson()
    {
        When.A<string>("sets the OpenID limits to 2 per address and 1 code per person, then goes over each", () => "dave", (handle) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using AccountHost host = OidcHost(site =>
            {
                site.RateLimits.OidcPermitLimit = 2;
                site.RateLimits.OidcAuthorizePermitLimitPerPerson = 1;
            });
            string cookie = host.SignUp(handle, "Dave", new SyntheticAuthenticator()).SessionCookie!;
            string? code = Code(host.Get(Authorize(key), cookie).Location);
            AccountReply secondAuthorize = host.Get(Authorize(key), cookie);
            List<AccountReply> token = new List<AccountReply>();
            for (int i = 0; i < 3; i++)
            {
                token.Add(host.Send(TokenRequest(Form(code ?? "none"), Proof(key, "POST", TokenUrl))));
            }

            return new LimitOutcome(code, Params(secondAuthorize.Location), token);
        })
        .TheTest
        .ShouldPass<LimitOutcome>((because, outcome) =>
        {
            because.ItsTrue("the first authorization gets a code", outcome.FirstCode is not null);
            because.ItsTrue($"the second goes back with temporarily_unavailable and no code ({string.Join("&", outcome.Second.Select(pair => pair.Key + "=" + pair.Value))})",
                outcome.Second.TryGetValue("error", out StringValues error) && error == "temporarily_unavailable" && !outcome.Second.ContainsKey("code"));
            because.ItsTrue($"two token requests are answered ({outcome.Token[0].Status} {outcome.Token[1].Status})",
                outcome.Token[0].Status == HttpStatusCode.OK && outcome.Token[1].Status == HttpStatusCode.BadRequest);
            because.ItsTrue($"the third is 429 with Retry-After ({Answer(outcome.Token[2])} {outcome.Token[2].RetryAfter})",
                Answer(outcome.Token[2]) == "429 invalid_request" && outcome.Token[2].RetryAfter == "60");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PartitionClientAddressesSoIpv6CantRotate()
    {
        When.A<string>("partitions IPv4, IPv4-mapped IPv6, IPv6 in one /64 and in another, and no address (#148 review)", () => "addresses", (_) => new Dictionary<string, string>
        {
            ["v4"] = ClientAddressPartition.For(IPAddress.Parse("203.0.113.7")),
            ["mapped"] = ClientAddressPartition.For(IPAddress.Parse("::ffff:203.0.113.7")),
            ["a"] = ClientAddressPartition.For(IPAddress.Parse("2001:db8:1:2::1")),
            ["b"] = ClientAddressPartition.For(IPAddress.Parse("2001:db8:1:2:ffff:abcd:1234:5678")),
            ["other"] = ClientAddressPartition.For(IPAddress.Parse("2001:db8:1:3::1")),
            ["none"] = ClientAddressPartition.For(null),
        })
        .TheTest
        .ShouldPass<Dictionary<string, string>>((because, keys) =>
        {
            because.ItsTrue($"IPv4 is itself ({keys["v4"]})", keys["v4"] == "203.0.113.7");
            because.ItsTrue($"IPv4-mapped IPv6 is the IPv4 address ({keys["mapped"]})", keys["mapped"] == keys["v4"]);
            because.ItsTrue($"two addresses in one /64 share a partition ({keys["a"]} {keys["b"]})", keys["a"] == keys["b"] && keys["a"] == "2001:db8:1:2::/64");
            because.ItsTrue($"another /64 is its own ({keys["other"]})", keys["other"] != keys["a"]);
            because.ItsTrue($"no address is 'unknown' ({keys["none"]})", keys["none"] == "unknown");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AdvertiseTheUserInfoEndpoint()
    {
        When.A<string>("reads the discovery document", () => "/.well-known/openid-configuration", (path) =>
        {
            using AccountHost host = OidcHost();
            return host.Get(path);
        })
        .TheTest
        .ShouldPass<AccountReply>((because, reply) =>
        {
            JObject document = JObject.Parse(reply.Body);
            because.ItsTrue($"it names the userinfo endpoint ({document["userinfo_endpoint"]})", document["userinfo_endpoint"]?.ToString() == Resource);
            because.ItsTrue($"and the token endpoint ({document["token_endpoint"]})", document["token_endpoint"]?.ToString() == TokenUrl);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string CodeFor(AccountHost host, string cookie, ECDsa key, string scope, string resource = Resource)
    {
        AccountReply reply = host.Get(Authorize(key, scope, resource), cookie);
        return Code(reply.Location) ?? throw new InvalidOperationException($"no code: {reply.Status} {reply.Location}");
    }

    private static string? Code(string? location) => Params(location).TryGetValue("code", out StringValues code) ? code.ToString() : null;

    private static string Authorize(ECDsa key, string scope = "openid profile", string resource = Resource)
    {
        return OidcRoutes.Authorize + "?client_id=sample&redirect_uri=" + Uri.EscapeDataString(Redirect) + "&response_type=code&scope=" + Uri.EscapeDataString(scope) + "&state=s-1&nonce=n-1"
            + "&code_challenge=" + Challenge + "&code_challenge_method=S256&resource=" + Uri.EscapeDataString(resource) + "&dpop_jkt=" + Jkt(key);
    }

    private static List<KeyValuePair<string, string>> Form(string code) => new List<KeyValuePair<string, string>>
    {
        new KeyValuePair<string, string>("grant_type", "authorization_code"),
        new KeyValuePair<string, string>("code", code),
        new KeyValuePair<string, string>("redirect_uri", Redirect),
        new KeyValuePair<string, string>("code_verifier", Verifier),
        new KeyValuePair<string, string>("client_id", "sample"),
    };

    private static List<KeyValuePair<string, string>> RefreshForm(string refreshToken) => new List<KeyValuePair<string, string>>
    {
        new KeyValuePair<string, string>("grant_type", "refresh_token"),
        new KeyValuePair<string, string>("refresh_token", refreshToken),
        new KeyValuePair<string, string>("client_id", "sample"),
    };

    private static HttpRequestMessage RevokeRequest(string? token, string clientId)
    {
        List<KeyValuePair<string, string>> form = new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("client_id", clientId) };
        if (token is not null)
        {
            form.Add(new KeyValuePair<string, string>("token", token));
        }

        return new HttpRequestMessage(HttpMethod.Post, OidcRoutes.Revoke) { Content = new FormUrlEncodedContent(form) };
    }

    private static HttpRequestMessage TokenRequest(List<KeyValuePair<string, string>> form, string? proof)
    {
        HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, OidcRoutes.Token) { Content = new FormUrlEncodedContent(form) };
        if (proof is not null)
        {
            request.Headers.Add("DPoP", proof);
        }

        return request;
    }

    private static HttpRequestMessage UserInfo(HttpMethod method, string accessToken, string? proof, string scheme = "DPoP")
    {
        HttpRequestMessage request = new HttpRequestMessage(method, OidcRoutes.UserInfo);
        request.Headers.TryAddWithoutValidation("Authorization", scheme + " " + accessToken);
        if (proof is not null)
        {
            request.Headers.Add("DPoP", proof);
        }

        return request;
    }

    private static string Jkt(ECDsa key) => Jwk.FromPem(key.ExportSubjectPublicKeyInfoPem()).Thumbprint();

    private static string Proof(ECDsa key, string method, string htu, string? accessToken = null)
    {
        Dictionary<string, object> jwk = new Dictionary<string, object>();
        foreach (KeyValuePair<string, string> member in Jwk.FromPem(key.ExportSubjectPublicKeyInfoPem()).ToMembers())
        {
            jwk[member.Key] = member.Value;
        }

        Dictionary<string, object> claims = new Dictionary<string, object>
        {
            ["htm"] = method,
            ["htu"] = htu,
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
        };
        if (accessToken is not null)
        {
            claims["ath"] = Base64UrlTextEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        }

        Dictionary<string, object> header = new Dictionary<string, object> { ["typ"] = DpopProofVerifier.ProofType, ["alg"] = Es256CompactJws.Algorithm, ["jwk"] = jwk };
        return Es256CompactJws.Sign(header, claims, key.ExportPkcs8PrivateKeyPem().PemToKey());
    }

    private static string Answer(AccountReply reply)
    {
        string error = reply.MediaType == "application/json" ? JObject.Parse(reply.Body)["error"]?.ToString() ?? "-" : "-";
        return $"{(int)reply.Status} {error}";
    }

    private static Dictionary<string, StringValues> Params(string? location)
    {
        if (location is null || !location.Contains('?'))
        {
            return new Dictionary<string, StringValues>();
        }

        return QueryHelpers.ParseQuery(location.Substring(location.IndexOf('?'))).ToDictionary(pair => pair.Key, pair => pair.Value);
    }

    private static AccountHost OidcHost(Action<AccountSiteOptions>? configure = null)
    {
        INamedKeyStorage storage = new MemoryNamedKeyStorage();
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = new[] { new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true, AllowOfflineAccess = true } },
            Resources = new[]
            {
                new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" },
                new ProtectedResourceRecord { Resource = McpResource, Name = "bambot MCP", Scopes = new Dictionary<string, BamAccess> { ["mcp:read"] = BamAccess.Read } }
            }
        };
        return new AccountHost(
            configure: configure,
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) =>
            {
                services.AddOidcProvider(registry, options);
                services.AddSingleton<IConsentDecision>(new ApproveAll());
            },
            routes: app => app.MapOidc());
    }

    /// <summary>Removes a test's temporary folder; SQLite can hold a file a moment after its host is disposed, so a failure is left for the OS.</summary>
    private static void DeleteQuietly(string root)
    {
        try
        {
            System.Data.SQLite.SQLiteConnection.ClearAllPools();
            Directory.Delete(root, true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    /// <summary>The persistent account store a deployed site uses, where sign-up registers each passkey as a key set.</summary>
    private static ServiceRegistry RealAccountStore(string root)
    {
        string database = Path.Combine(root, "db");
        Directory.CreateDirectory(database);
        return PasskeyAccountStore.Create(new PasskeyAccountStoreOptions
        {
            ActorStores = new ServiceRegistry().AddPersistentActorStores(
                new ActorStoreOptions { DataRoot = Path.Combine(root, "accounts"), ServerName = "accounts-test" },
                new ActorAuthenticationOptions { Enabled = false }),
            AccountDatabase = new Bam.Data.SQLite.SQLiteDatabase(database, "accounts"),
            ServerName = "accounts-test",
        });
    }

    /// <summary>The host bam.sites composes: the OpenID registry holds only key custody, the account registry everything else (#155).</summary>
    private static AccountHost SplitHost(Bam.Data.Repositories.IRepository repository, string? actorClient = null, ServiceRegistry? store = null)
    {
        ServiceRegistry keys = new ServiceRegistry();
        keys.For<INamedKeyStorage>().UseSingleton(new MemoryNamedKeyStorage());
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = actorClient is null
                ? new[] { new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true, AllowOfflineAccess = true } }
                : new[]
                {
                    new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true, AllowOfflineAccess = true },
                    new OidcClientRecord { ClientId = actorClient, Name = actorClient, RedirectUris = new[] { Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient },
                },
            Resources = new[] { new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" } },
        };
        return new AccountHost(
            store: store,
            bind: store is null ? registry => registry.For<Bam.Data.Repositories.IRepository>().UseSingleton(repository) : null,
            services: (services, registry) =>
            {
                services.AddOidcProvider(keys, options);
                services.AddSingleton<IConsentDecision>(new ApproveAll());
            },
            routes: app => app.MapOidc());
    }

    private static JObject PayloadOf(string jwt)
    {
        string part = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        part = part.PadRight(part.Length + ((4 - (part.Length % 4)) % 4), '=');
        return JObject.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(part)));
    }

    private sealed class ApproveAll : IConsentDecision
    {
        public Task<ConsentAnswer> DecideAsync(string handle, AuthorizationRequest request) => Task.FromResult(ConsentAnswer.Approved);
    }

    private sealed record SingleRegistryOutcome(List<string> Reserved, AccountReply AsActor, AccountReply Shouted, AccountReply Free, bool ActorKeySetRegistered);

    private sealed record SplitActorOutcome(AccountReply Before, AccountReply StrangerSignUp, AccountReply StrangerAsClient, AccountReply After);

    /// <summary>One actor's key set, as an OpenID registry that keeps its own actor key sets has.</summary>
    private sealed class OneActorKeySet : IPublicKeySetResolver
    {
        private readonly string _handle;
        private readonly string _pem;

        public OneActorKeySet(string handle, string pem)
        {
            _handle = handle;
            _pem = pem;
        }

        public PublicKeySetData? ResolveByHandle(string keySetHandle) => keySetHandle == _handle ? new PublicKeySetData { KeySetHandle = _handle, PublicEccKey = _pem, PublicRsaKey = string.Empty } : null;

        public PublicKeySetData? ResolveByKeyMaterial(string publicKeyPem) => null;

        public IEnumerable<PublicKeySetData> FindKeyMaterialClaims(PublicKeySetData candidate) => Array.Empty<PublicKeySetData>();
    }

    private sealed record HeldHandleOutcome(AccountReply EarlySignUp, AccountReply AfterRestart, AccountReply BoundSignUp, AccountReply FromBoundStore);

    private sealed record SingleRegistryPair(SingleRegistryOutcome After, SingleRegistryOutcome Before);

    private sealed record RefreshOutcome(AccountReply Token, AccountReply Refreshed, AccountReply UserInfo, AccountReply Replay, AccountReply WithoutOffline);
    private sealed record RevokeRouteOutcome(AccountReply Revoked, AccountReply Refreshed, AccountReply UserInfo, AccountReply Unknown, List<AccountReply> Missing, AccountReply BadClient, string? Advertised);
    private sealed record ConnectedOutcome(AccountReply Anonymous, AccountReply Listed, AccountReply NoHeader, AccountReply ByBob, AccountReply Page, AccountReply Disconnected, AccountReply After, AccountReply Refreshed, bool ConsentGone);
    private sealed record SplitOutcome(AccountReply BadCode, AccountReply Token, string? Name, bool PersistedConsent);

    private sealed record FlowOutcome(AccountReply Token, AccountReply Get, AccountReply Post, AccountReply Email);

    private sealed record LimitOutcome(string? FirstCode, Dictionary<string, StringValues> Second, List<AccountReply> Token);
}
