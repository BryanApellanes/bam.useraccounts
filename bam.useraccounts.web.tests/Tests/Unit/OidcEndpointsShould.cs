using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Web.Oidc;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Newtonsoft.Json.Linq;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("OIDC endpoints Should", Selector = "oidce")]
public class OidcEndpointsShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";

    public OidcEndpointsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void ServeTheDiscoveryDocumentAtBothWellKnownPaths()
    {
        When.A<MemoryNamedKeyStorage>("fetches both well-known documents and the JWKS from another origin", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            using AccountHost host = OidcHost(storage, create: true);
            using HttpClient client = new HttpClient { BaseAddress = new Uri(host.BaseUrl) };
            Fetched openid = Fetch(client, OidcRoutes.OpenIdConfiguration);
            Fetched oauth = Fetch(client, OidcRoutes.AuthorizationServerMetadata);
            Fetched jwks = Fetch(client, OidcRoutes.Jwks);
            string currentKid = new OidcSigningKeys(storage, new OidcIssuerOptions { Issuer = Issuer }).Current().Kid;
            return new MetadataOutcome(openid, oauth, jwks, currentKid);
        })
        .TheTest
        .ShouldPass<MetadataOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the OpenID document answers 200 JSON ({outcome.OpenId.Status} {outcome.OpenId.MediaType})",
                outcome.OpenId.Status == HttpStatusCode.OK && outcome.OpenId.MediaType == "application/json");
            JObject document = JObject.Parse(outcome.OpenId.Body);
            because.ItsTrue("it names the configured issuer and its JWKS", (string?)document["issuer"] == Issuer && (string?)document["jwks_uri"] == Issuer + OidcRoutes.Jwks);
            because.ItsTrue("the RFC 8414 path serves the same document", outcome.OAuth.Status == HttpStatusCode.OK && outcome.OAuth.Body == outcome.OpenId.Body);
            JObject keys = JObject.Parse(outcome.Jwks.Body);
            JArray list = (JArray)keys["keys"]!;
            because.ItsTrue($"the JWKS publishes the stored key ({outcome.Jwks.Body})",
                outcome.Jwks.Status == HttpStatusCode.OK && list.Count == 1 && (string?)list[0]["kid"] == outcome.CurrentKid && list[0]["d"] is null);
            because.ItsTrue($"all three may be read from any origin and cached ({outcome.OpenId.AllowOrigin} {outcome.OpenId.CacheControl} | {outcome.Jwks.AllowOrigin} {outcome.Jwks.CacheControl})",
                new[] { outcome.OpenId, outcome.OAuth, outcome.Jwks }.All(f => f.AllowOrigin == "*" && f.CacheControl == "public, max-age=300" && f.NoSniff));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseToStartWithoutASigningKey()
    {
        When.A<MemoryNamedKeyStorage>("starts with no key and creation off, then without a key store", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            string? noKey = StartFailure(() => OidcHost(storage, create: false));
            string? noStore = StartFailure(() => new AccountHost(
                services: (services, registry) => services.AddOidcProvider(registry, new OidcIssuerOptions { Issuer = Issuer }),
                routes: app => app.MapOidc()));
            return new StartOutcome(noKey, noStore);
        })
        .TheTest
        .ShouldPass<StartOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a missing key stops the host at start ({outcome.NoKey})",
                outcome.NoKey is not null && outcome.NoKey.Contains(OidcIssuerOptions.DefaultSigningKeyName, StringComparison.Ordinal));
            because.ItsTrue($"so does a missing key store ({outcome.NoStore})", outcome.NoStore is not null && outcome.NoStore.Contains("INamedKeyStorage", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AnswerUnavailableWhenTheKeyIsDamagedAfterStart()
    {
        When.A<MemoryNamedKeyStorage>("damages the stored key while the host runs", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            using AccountHost host = OidcHost(storage, create: true);
            using HttpClient client = new HttpClient { BaseAddress = new Uri(host.BaseUrl) };
            storage.SaveNamedKey(OidcIssuerOptions.DefaultSigningKeyName, System.Text.Encoding.UTF8.GetBytes("not a key"));
            return Fetch(client, OidcRoutes.Jwks);
        })
        .TheTest
        .ShouldPass<Fetched>((because, jwks) =>
        {
            because.ItsTrue($"the JWKS answers 503 and isn't cached ({jwks.Status} {jwks.CacheControl} {jwks.Body})",
                jwks.Status == HttpStatusCode.ServiceUnavailable && jwks.CacheControl == "no-store" && !jwks.Body.Contains("not a key", StringComparison.Ordinal));
            because.ItsTrue($"and a browser client can read why ({jwks.AllowOrigin})", jwks.AllowOrigin == "*" && jwks.NoSniff);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static AccountHost OidcHost(INamedKeyStorage storage, bool create)
    {
        return new AccountHost(
            bind: registry => registry.For<INamedKeyStorage>().UseSingleton(storage),
            services: (services, registry) => services.AddOidcProvider(registry, new OidcIssuerOptions { Issuer = Issuer, CreateSigningKeyIfMissing = create }),
            routes: app => app.MapOidc());
    }

    private static string? StartFailure(Func<AccountHost> start)
    {
        try
        {
            start().Dispose();
            return null;
        }
        catch (InvalidOperationException e)
        {
            return e.Message;
        }
    }

    private static Fetched Fetch(HttpClient client, string path)
    {
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Origin", "https://test.bamapps.net");
        using HttpResponseMessage response = client.SendAsync(request).GetAwaiter().GetResult();
        string body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        string? allowOrigin = response.Headers.TryGetValues("Access-Control-Allow-Origin", out IEnumerable<string>? origins) ? string.Join(",", origins) : null;
        bool noSniff = response.Headers.TryGetValues("X-Content-Type-Options", out IEnumerable<string>? sniff) && sniff.Contains("nosniff");
        return new Fetched(response.StatusCode, body, response.Content.Headers.ContentType?.MediaType, response.Headers.CacheControl?.ToString(), allowOrigin, noSniff);
    }

    private sealed record Fetched(HttpStatusCode Status, string Body, string? MediaType, string? CacheControl, string? AllowOrigin, bool NoSniff);

    private sealed record MetadataOutcome(Fetched OpenId, Fetched OAuth, Fetched Jwks, string CurrentKid);

    private sealed record StartOutcome(string? NoKey, string? NoStore);
}
