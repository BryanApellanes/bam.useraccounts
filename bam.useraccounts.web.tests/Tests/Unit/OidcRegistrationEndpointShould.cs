using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json.Linq;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// <c>POST /oauth/register</c> end to end (bam.useraccounts#113): an MCP client registers itself, then signs a person in
/// with the id it got; bad metadata and bodies are refused with RFC 7591 errors; the daily limits hold; and nothing is
/// mapped or advertised until the owner opens registration for a resource.
/// </summary>
[UnitTestMenu("OIDC Registration Endpoint Should", Selector = "oidcregweb")]
public class OidcRegistrationEndpointShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";
    private const string UserInfo = "https://test.whoiam.is/oauth/userinfo";
    private const string Mcp = "https://test.bambot.net/mcp";
    private const string Loopback = "http://127.0.0.1:4321/callback";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    public OidcRegistrationEndpointShould(ServiceRegistry serviceRegistry) : base(serviceRegistry)
    {
    }

    [UnitTest]
    public void RegisterAnMcpClientAndSignAPersonInWithIt()
    {
        When.A<string>("registers a loopback client, reads discovery, then authorizes with it on another port and outside its limits",
            () => "{\"redirect_uris\":[\"" + Loopback + "\"],\"client_name\":\"Claude Desktop\",\"scope\":\"openid mcp:read\",\"logo_uri\":\"https://evil.example/logo.png\"}", (metadata) =>
        {
            using AccountHost host = Host(open: true);
            AccountReply discovery = host.Get(OidcRoutes.OpenIdConfiguration);
            AccountReply registered = host.PostRaw(OidcRoutes.Register, metadata, "application/json");
            string clientId = JObject.Parse(registered.Body).Value<string>("client_id")!;
            string cookie = host.SignUp("ivy", "Ivy", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply toConsent = host.Get(Authorize(clientId, "http://127.0.0.1:60123/callback", Mcp, "openid mcp:read"), cookie);
            AccountReply consentPage = host.Get(toConsent.Location!, cookie);
            AccountReply otherResource = host.Get(Authorize(clientId, Loopback, UserInfo, "openid"), cookie);
            AccountReply otherScope = host.Get(Authorize(clientId, Loopback, Mcp, "openid mcp:write"), cookie);
            AccountReply badRequest = host.Get(Authorize(clientId, Loopback, Mcp, "openid") + "&response_type=token", cookie);
            return new RegisteredOutcome(discovery, registered, JObject.Parse(registered.Body), toConsent, consentPage, otherResource, otherScope, badRequest);
        })
        .TheTest
        .ShouldPass<RegisteredOutcome>((because, outcome) =>
        {
            because.ItsTrue("discovery advertises the registration endpoint", outcome.Discovery.Body.Contains("\"registration_endpoint\":\"" + Issuer + OidcRoutes.Register + "\"", StringComparison.Ordinal));
            because.ItsTrue($"registration answers 201 ({outcome.Registered.Status}: {outcome.Registered.Body})", outcome.Registered.Status == HttpStatusCode.Created);
            because.ItsTrue("with no-store and any origin", outcome.Registered.CacheControl == "no-store" && outcome.Registered.AllowOrigin == "*");
            because.ItsTrue("describing a public, DPoP-bound client with what it registered",
                outcome.Body.Value<string>("token_endpoint_auth_method") == "none" && outcome.Body.Value<bool>("dpop_bound_access_tokens") && outcome.Body.Value<string>("scope") == "openid mcp:read"
                && outcome.Body.Value<string>("client_name") == "Claude Desktop" && outcome.Body["redirect_uris"]![0]!.Value<string>() == Loopback);
            because.ItsTrue("without the logo it was given, or any secret or management token",
                outcome.Body["logo_uri"] is null && outcome.Body["client_secret"] is null && outcome.Body["registration_access_token"] is null);
            because.ItsTrue($"the new client starts a sign-in from another loopback port ({outcome.ToConsent.Location})", outcome.ToConsent.Location!.StartsWith(OidcRoutes.Consent + "?", StringComparison.Ordinal));
            because.ItsTrue("and the consent page names it as not verified", outcome.ConsentPage.Body.Contains("Claude Desktop", StringComparison.Ordinal) && outcome.ConsentPage.Body.Contains("Not verified by Three Headz", StringComparison.Ordinal));
            because.ItsTrue($"a resource it may not use is shown here, not sent to the loopback ({outcome.OtherResource.Status} {outcome.OtherResource.Location})", NotSentToTheClient(outcome.OtherResource));
            because.ItsTrue($"so is a scope it didn't register ({outcome.OtherScope.Status} {outcome.OtherScope.Location})", NotSentToTheClient(outcome.OtherScope));
            because.ItsTrue($"and any other request error ({outcome.BadRequest.Status} {outcome.BadRequest.Location})", NotSentToTheClient(outcome.BadRequest));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseBadMetadataAndOddBodiesWithRegistrationErrors()
    {
        When.A<Dictionary<string, (string Body, string MediaType)>>("posts bad metadata, the wrong media type, non-objects, broken and oversized JSON", () => new Dictionary<string, (string Body, string MediaType)>
        {
            ["plain http redirect"] = ("{\"redirect_uris\":[\"http://app.example/cb\"]}", "application/json"),
            ["no redirect URIs"] = ("{\"client_name\":\"x\"}", "application/json"),
            ["a client secret"] = ("{\"redirect_uris\":[\"" + Loopback + "\"],\"token_endpoint_auth_method\":\"client_secret_post\"}", "application/json"),
            ["form encoded"] = ("redirect_uris=" + Uri.EscapeDataString(Loopback), "application/x-www-form-urlencoded"),
            ["an array"] = ("[\"" + Loopback + "\"]", "application/json"),
            ["broken JSON"] = ("{\"redirect_uris\":[", "application/json"),
            ["a string where a list goes"] = ("{\"redirect_uris\":\"" + Loopback + "\"}", "application/json"),
            ["a key twice"] = ("{\"redirect_uris\":[\"https://app.example/cb\"],\"redirect_uris\":[\"" + Loopback + "\"]}", "application/json"),
            ["too large"] = ("{\"redirect_uris\":[\"" + Loopback + "\"],\"client_name\":\"" + new string('a', OidcRegistrationEndpoint.MaxBodyBytes) + "\"}", "application/json")
        }, (rows) =>
        {
            using AccountHost host = Host(open: true);
            Dictionary<string, AccountReply> replies = rows.ToDictionary(row => row.Key, row => host.PostRaw(OidcRoutes.Register, row.Value.Body, row.Value.MediaType));
            // Chunked, with no Content-Length: only the read limit can stop it.
            replies["too large, chunked"] = host.PostRaw(OidcRoutes.Register, rows["too large"].Body, "application/json", chunked: true);
            return replies;
        })
        .TheTest
        .ShouldPass<Dictionary<string, AccountReply>>((because, replies) =>
        {
            List<string> notRefused = replies.Where(pair => pair.Value.Status != HttpStatusCode.BadRequest && pair.Value.Status != HttpStatusCode.RequestEntityTooLarge).Select(pair => $"{pair.Key}={pair.Value.Status}").ToList();
            because.ItsTrue($"every one is refused ({string.Join(", ", notRefused)})", notRefused.Count == 0);
            List<string> noBody = replies.Where(pair => !HasError(pair.Value)).Select(pair => pair.Key).ToList();
            because.ItsTrue($"each with error, error_description and no-store ({string.Join(", ", noBody)})", noBody.Count == 0);
            because.ItsTrue("a bad redirect URI is invalid_redirect_uri", Error(replies["plain http redirect"]) == ClientRegistrationPolicy.InvalidRedirectUri && Error(replies["no redirect URIs"]) == ClientRegistrationPolicy.InvalidRedirectUri);
            because.ItsTrue("a secret is invalid_client_metadata", Error(replies["a client secret"]) == ClientRegistrationPolicy.InvalidClientMetadata);
            because.ItsTrue($"an oversized body is 413 ({replies["too large"].Status})", replies["too large"].Status == HttpStatusCode.RequestEntityTooLarge);
            because.ItsTrue($"even sent chunked without a length ({replies["too large, chunked"].Status})", replies["too large, chunked"].Status == HttpStatusCode.RequestEntityTooLarge);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LimitRegistrationsPerAddressPerDay()
    {
        When.A<string>("registers three times from one address with a limit of two", () => "{\"redirect_uris\":[\"" + Loopback + "\"]}", (metadata) =>
        {
            using AccountHost host = Host(open: true, configure: site => site.RateLimits.OidcRegistrationsPerAddressPerDay = 2);
            return new List<AccountReply> { host.PostRaw(OidcRoutes.Register, metadata, "application/json"), host.PostRaw(OidcRoutes.Register, metadata, "application/json"), host.PostRaw(OidcRoutes.Register, metadata, "application/json") };
        })
        .TheTest
        .ShouldPass<List<AccountReply>>((because, replies) =>
        {
            because.ItsTrue($"the first two register ({replies[0].Status}, {replies[1].Status})", replies[0].Status == HttpStatusCode.Created && replies[1].Status == HttpStatusCode.Created);
            because.ItsTrue($"the third is refused for a day ({replies[2].Status}, Retry-After {replies[2].RetryAfter})", replies[2].Status == HttpStatusCode.TooManyRequests && replies[2].RetryAfter == "86400" && HasError(replies[2]));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void OfferNoRegistrationUntilItsOpenedAndAnswerThePreflightWhenItIs()
    {
        When.A<string>("asks a closed host and an open one for discovery, a registration and a preflight", () => "{\"redirect_uris\":[\"" + Loopback + "\"]}", (metadata) =>
        {
            using AccountHost closed = Host(open: false);
            using AccountHost open = Host(open: true);
            using HttpRequestMessage preflight = new HttpRequestMessage(HttpMethod.Options, OidcRoutes.Register);
            preflight.Headers.Add("Origin", "https://claude.example");
            preflight.Headers.Add("Access-Control-Request-Method", "POST");
            return new ClosedOutcome(closed.Get(OidcRoutes.OpenIdConfiguration), closed.PostRaw(OidcRoutes.Register, metadata, "application/json"), open.Send(preflight));
        })
        .TheTest
        .ShouldPass<ClosedOutcome>((because, outcome) =>
        {
            because.ItsTrue("a closed host doesn't advertise registration", outcome.Discovery.Status == HttpStatusCode.OK && !outcome.Discovery.Body.Contains("registration_endpoint", StringComparison.Ordinal));
            because.ItsTrue($"or register anyone ({outcome.Register.Status})", outcome.Register.Status != HttpStatusCode.Created && !outcome.Register.Body.Contains("client_id", StringComparison.Ordinal));
            because.ItsTrue($"an open host answers the preflight for any origin ({outcome.Preflight.Status}, {outcome.Preflight.AllowOrigin})", outcome.Preflight.Status == HttpStatusCode.NoContent && outcome.Preflight.AllowOrigin == "*");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShowARegisteredClientsSignInErrorsWhereOthersGoBack()
    {
        When.A<string>("asks with prompt=none for a registered https client, signed out and then without consent, and for the configured sample signed out",
            () => "{\"redirect_uris\":[\"https://app.example/cb\"],\"scope\":\"openid mcp:read\"}", (metadata) =>
        {
            using AccountHost host = Host(open: true);
            string clientId = JObject.Parse(host.PostRaw(OidcRoutes.Register, metadata, "application/json").Body).Value<string>("client_id")!;
            string silent = Authorize(clientId, "https://app.example/cb", Mcp, "openid mcp:read") + "&prompt=none";
            AccountReply signedOut = host.Get(silent);
            AccountReply configured = host.Get(Authorize("sample", "https://test.bamapps.net/samples/oidc/callback", UserInfo, "openid") + "&prompt=none");
            string cookie = host.SignUp("ivy", "Ivy", new SyntheticAuthenticator()).SessionCookie!;
            AccountReply noConsent = host.Get(silent, cookie);
            return new SilentOutcome(signedOut, noConsent, configured);
        })
        .TheTest
        .ShouldPass<SilentOutcome>((because, outcome) =>
        {
            because.ItsTrue($"signed out, the registered client's login_required is shown here ({outcome.SignedOut.Status} {outcome.SignedOut.Location})",
                outcome.SignedOut.Status == HttpStatusCode.BadRequest && outcome.SignedOut.Location is null && outcome.SignedOut.Body.Contains(AuthorizationErrors.LoginRequired, StringComparison.Ordinal));
            because.ItsTrue($"so is consent_required ({outcome.NoConsent.Status} {outcome.NoConsent.Location})",
                outcome.NoConsent.Status == HttpStatusCode.BadRequest && outcome.NoConsent.Location is null && outcome.NoConsent.Body.Contains(AuthorizationErrors.ConsentRequired, StringComparison.Ordinal));
            because.ItsTrue($"a configured client's error still goes back to it ({outcome.Configured.Location})",
                outcome.Configured.Location is not null && outcome.Configured.Location.StartsWith("https://test.bamapps.net/samples/oidc/callback?error=login_required", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SpendEveryonesDailyLimitOnlyOnAcceptedRegistrations()
    {
        When.A<string>("posts junk twice from one address, then registers from three others, with both limits at two",
            () => "{\"redirect_uris\":[\"" + Loopback + "\"]}", (metadata) =>
        {
            using AccountHost host = Host(open: true, configure: site =>
            {
                site.RateLimits.OidcRegistrationsPerAddressPerDay = 2;
                site.RateLimits.OidcRegistrationsPerDay = 2;
            }, before: app => app.Use((context, next) =>
            {
                // Each request says which address it comes from, so one host can stand in for several.
                if (System.Net.IPAddress.TryParse(context.Request.Headers["X-Test-Address"].ToString(), out System.Net.IPAddress? address))
                {
                    context.Connection.RemoteIpAddress = address;
                }
                return next(context);
            }));
            List<AccountReply> replies = new List<AccountReply>
            {
                From(host, "192.0.2.1", "{\"redirect_uris\":[\"http://app.example/cb\"]}"),
                From(host, "192.0.2.1", "not json"),
                From(host, "192.0.2.2", metadata),
                From(host, "192.0.2.3", metadata),
                From(host, "192.0.2.4", metadata)
            };
            return replies;
        })
        .TheTest
        .ShouldPass<List<AccountReply>>((because, replies) =>
        {
            because.ItsTrue($"the junk is refused ({replies[0].Status}, {replies[1].Status})", replies[0].Status == HttpStatusCode.BadRequest && replies[1].Status == HttpStatusCode.BadRequest);
            because.ItsTrue($"and doesn't count against everyone: two others register ({replies[2].Status}, {replies[3].Status})", replies[2].Status == HttpStatusCode.Created && replies[3].Status == HttpStatusCode.Created);
            because.ItsTrue($"and the day's third accepted registration is refused for a day ({replies[4].Status}, Retry-After {replies[4].RetryAfter})",
                replies[4].Status == HttpStatusCode.TooManyRequests && replies[4].RetryAfter == "86400" && HasError(replies[4]));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseToStartWhenRegistrationIsOpenButTheHostReplacedTheClientStore()
    {
        When.A<string>("starts an open host that binds its own IOidcClientStore first", () => Issuer, (issuer) =>
        {
            try
            {
                Host(open: true, beforeProvider: services => services.AddSingleton<IOidcClientStore>(new ConfiguredOidcClients(Array.Empty<OidcClientRecord>()))).Dispose();
                return "started";
            }
            catch (InvalidOperationException e)
            {
                return e.Message;
            }
        })
        .TheTest
        .ShouldPass<string>((because, message) =>
        {
            because.ItsTrue($"it refuses, naming the store ({message})", message.Contains("RegisteredOidcClients", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetARegisteredClientRevokeAndRefuseItOnceBlocked()
    {
        When.A<string>("a registered client calls /oauth/revoke, then is blocked and calls it again, beside an unknown client (bam.useraccounts#112 review)",
            () => "{\"redirect_uris\":[\"" + Loopback + "\"],\"client_name\":\"Claude Desktop\",\"scope\":\"openid mcp:read\"}", (metadata) =>
        {
            using AccountHost host = Host(open: true);
            string clientId = JObject.Parse(host.PostRaw(OidcRoutes.Register, metadata, "application/json").Body).Value<string>("client_id")!;
            AccountReply registered = host.Send(Revoke(clientId));
            AccountReply unknown = host.Send(Revoke("dyn_nobody"));
            host.Services.GetRequiredService<IDynamicClientStore>().SetBlocked(clientId, true);
            AccountReply blocked = host.Send(Revoke(clientId));
            return new RevokeClientOutcome(registered, unknown, blocked);
        })
        .TheTest
        .ShouldPass<RevokeClientOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the registered client is authenticated and answered 200 ({outcome.Registered.Status} {outcome.Registered.Body})", outcome.Registered.Status == HttpStatusCode.OK);
            because.ItsTrue($"an unknown client is refused ({outcome.Unknown.Status})", outcome.Unknown.Status == HttpStatusCode.Unauthorized);
            because.ItsTrue($"and so is the registered client once blocked ({outcome.Blocked.Status})", outcome.Blocked.Status == HttpStatusCode.Unauthorized);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static HttpRequestMessage Revoke(string clientId) => new HttpRequestMessage(HttpMethod.Post, OidcRoutes.Revoke)
    {
        Content = new FormUrlEncodedContent(new List<KeyValuePair<string, string>> { new KeyValuePair<string, string>("client_id", clientId), new KeyValuePair<string, string>("token", "not-a-token") }),
    };

    private static AccountReply From(AccountHost host, string address, string body)
    {
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, OidcRoutes.Register);
        request.Headers.Add("X-Test-Address", address);
        request.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        return host.Send(request);
    }

    private static bool NotSentToTheClient(AccountReply reply)
    {
        return reply.Location is null || !reply.Location.StartsWith("http://127.0.0.1", StringComparison.Ordinal);
    }

    private static string? Error(AccountReply reply)
    {
        try
        {
            return JObject.Parse(reply.Body).Value<string>("error");
        }
        catch (Newtonsoft.Json.JsonException)
        {
            return null;
        }
    }

    private static bool HasError(AccountReply reply)
    {
        try
        {
            JObject body = JObject.Parse(reply.Body);
            return !string.IsNullOrEmpty(body.Value<string>("error")) && !string.IsNullOrEmpty(body.Value<string>("error_description")) && reply.CacheControl == "no-store";
        }
        catch (Newtonsoft.Json.JsonException)
        {
            return false;
        }
    }

    private static string Authorize(string clientId, string redirectUri, string resource, string scope)
    {
        return OidcRoutes.Authorize + "?client_id=" + Uri.EscapeDataString(clientId) + "&redirect_uri=" + Uri.EscapeDataString(redirectUri) + "&response_type=code&scope=" + Uri.EscapeDataString(scope)
            + "&state=s-1&code_challenge=" + Challenge + "&code_challenge_method=S256&resource=" + Uri.EscapeDataString(resource);
    }

    private static AccountHost Host(bool open, Action<AccountSiteOptions>? configure = null, Action<WebApplication>? before = null, Action<IServiceCollection>? beforeProvider = null)
    {
        INamedKeyStorage storage = new MemoryNamedKeyStorage();
        OidcIssuerOptions options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            CreateSigningKeyIfMissing = true,
            Clients = new[] { new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { "https://test.bamapps.net/samples/oidc/callback" }, Verified = true } },
            Resources = new[]
            {
                new ProtectedResourceRecord { Resource = UserInfo, Name = "whoiam.is userinfo" },
                new ProtectedResourceRecord { Resource = Mcp, Name = "bambot MCP", Scopes = new Dictionary<string, BamAccess> { ["mcp:read"] = BamAccess.Read, ["mcp:write"] = BamAccess.Write } }
            },
            RegistrationResources = open ? new[] { Mcp } : Array.Empty<string>()
        };
        return new AccountHost(
            configure: configure,
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) =>
            {
                beforeProvider?.Invoke(services);
                services.AddOidcProvider(registry, options);
            },
            routes: app =>
            {
                before?.Invoke(app);
                app.MapOidc();
            });
    }

    private sealed record RegisteredOutcome(AccountReply Discovery, AccountReply Registered, JObject Body, AccountReply ToConsent, AccountReply ConsentPage, AccountReply OtherResource, AccountReply OtherScope, AccountReply BadRequest);

    private sealed record SilentOutcome(AccountReply SignedOut, AccountReply NoConsent, AccountReply Configured);

    private sealed record RevokeClientOutcome(AccountReply Registered, AccountReply Unknown, AccountReply Blocked);

    private sealed record ClosedOutcome(AccountReply Discovery, AccountReply Register, AccountReply Preflight);
}
