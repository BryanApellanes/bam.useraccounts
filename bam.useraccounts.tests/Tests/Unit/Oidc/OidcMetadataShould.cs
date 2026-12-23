using System.Security.Cryptography;
using System.Text;
using Bam.DependencyInjection;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC metadata Should", Selector = "oidcm")]
public class OidcMetadataShould : UnitTestMenuContainer
{
    private const string Issuer = "https://test.whoiam.is";

    public OidcMetadataShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void ThumbprintAKeyTheWayRfc9449Does()
    {
        // RFC 9449 §6.1: the example DPoP key and its jkt.
        When.A<string>("thumbprints the RFC 9449 example key", () => "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs", (x) =>
            OidcJwk.Thumbprint(x, "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"))
        .TheTest
        .ShouldPass<string>((because, thumbprint) =>
        {
            because.ItsTrue($"the thumbprint is the RFC's ({thumbprint})", thumbprint == "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DescribeOnlyThePublicHalfOfAP256Key()
    {
        When.A<ECDsa>("describes a P-256 key and tries a P-384 key", () => ECDsa.Create(ECCurve.NamedCurves.nistP256), (key) =>
        {
            using (key)
            {
                OidcJwk jwk = OidcJwk.For(key);
                ECParameters parameters = key.ExportParameters(false);
                string json = JsonConvert.SerializeObject(jwk);
                using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                bool refused = false;
                try
                {
                    OidcJwk.For(p384);
                }
                catch (ArgumentException)
                {
                    refused = true;
                }
                return new JwkOutcome(jwk, json, Base64UrlEncoder.Default.Encode(parameters.Q.X!), Base64UrlEncoder.Default.Encode(parameters.Q.Y!), refused);
            }
        })
        .TheTest
        .ShouldPass<JwkOutcome>((because, outcome) =>
        {
            because.ItsTrue($"x and y are the key's point, 43 base64url characters each ({outcome.Jwk.X.Length}, {outcome.Jwk.Y.Length})",
                outcome.Jwk.X == outcome.X && outcome.Jwk.Y == outcome.Y && outcome.Jwk.X.Length == 43 && outcome.Jwk.Y.Length == 43);
            because.ItsTrue("the kid is its thumbprint", outcome.Jwk.Kid == OidcJwk.Thumbprint(outcome.X, outcome.Y));
            JObject json = JObject.Parse(outcome.Json);
            because.ItsTrue($"the JSON is a signing JWK with no private member ({outcome.Json})",
                (string?)json["kty"] == "EC" && (string?)json["crv"] == "P-256" && (string?)json["alg"] == "ES256" && (string?)json["use"] == "sig" && json["d"] is null);
            because.ItsTrue("a P-384 key is refused", outcome.P384Refused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CreateAMissingKeyOnlyWhenAllowed()
    {
        When.A<MemoryNamedKeyStorage>("asks for a key with creation off, then on, then again", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            OidcSigningKeys strict = new OidcSigningKeys(storage, new OidcIssuerOptions { Issuer = Issuer });
            string? strictProblem = strict.EnsureCurrent();
            bool strictStored = storage.GetNamedKey(OidcIssuerOptions.DefaultSigningKeyName) is not null;
            OidcSigningKeys creating = new OidcSigningKeys(storage, new OidcIssuerOptions { Issuer = Issuer, CreateSigningKeyIfMissing = true });
            string? createdProblem = creating.EnsureCurrent();
            string first = creating.Current().Kid;
            string? againProblem = creating.EnsureCurrent();
            string second = strict.Current().Kid;
            string pem = Encoding.UTF8.GetString(storage.GetNamedKey(OidcIssuerOptions.DefaultSigningKeyName)!);
            return new CreationOutcome(strictProblem, strictStored, createdProblem, againProblem, first, second, pem);
        })
        .TheTest
        .ShouldPass<CreationOutcome>((because, outcome) =>
        {
            because.ItsTrue($"with creation off a missing key is reported and nothing is stored ({outcome.StrictProblem})",
                outcome.StrictProblem is not null && outcome.StrictProblem.Contains(OidcIssuerOptions.DefaultSigningKeyName, StringComparison.Ordinal) && !outcome.StrictStored);
            because.ItsTrue("with creation on a key is made", outcome.CreatedProblem is null);
            because.ItsTrue($"and kept: asking again doesn't replace it ({outcome.FirstKid} {outcome.SecondKid})", outcome.AgainProblem is null && outcome.FirstKid == outcome.SecondKid);
            because.ItsTrue("it's stored as a PKCS#8 PEM", outcome.Pem.StartsWith("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PublishThePreviousKeyAfterTheCurrentOne()
    {
        When.A<MemoryNamedKeyStorage>("publishes with a previous key, the same key twice, and a damaged previous key", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            OidcIssuerOptions options = new OidcIssuerOptions { Issuer = Issuer };
            OidcSigningKeys keys = new OidcSigningKeys(storage, options);
            string currentPem = NewPem();
            string previousPem = NewPem();
            storage.SaveNamedKey(options.SigningKeyName, Encoding.UTF8.GetBytes(currentPem));
            JwksDocument alone = keys.Jwks();
            storage.SaveNamedKey(options.PreviousSigningKeyName, Encoding.UTF8.GetBytes(previousPem));
            JwksDocument rotating = keys.Jwks();
            storage.SaveNamedKey(options.PreviousSigningKeyName, Encoding.UTF8.GetBytes(currentPem));
            JwksDocument same = keys.Jwks();
            storage.SaveNamedKey(options.PreviousSigningKeyName, Encoding.UTF8.GetBytes("not a key"));
            JwksDocument damagedPrevious = keys.Jwks();
            return new RotationOutcome(alone, rotating, same, damagedPrevious, Kid(currentPem), Kid(previousPem));
        })
        .TheTest
        .ShouldPass<RotationOutcome>((because, outcome) =>
        {
            because.ItsTrue("with no previous key only the current one is published", outcome.Alone.Keys.Count == 1 && outcome.Alone.Keys[0].Kid == outcome.CurrentKid);
            because.ItsTrue("during a rotation the current key comes first, then the previous one",
                outcome.Rotating.Keys.Count == 2 && outcome.Rotating.Keys[0].Kid == outcome.CurrentKid && outcome.Rotating.Keys[1].Kid == outcome.PreviousKid);
            because.ItsTrue("the same key under both names is published once", outcome.Same.Keys.Count == 1);
            because.ItsTrue("a damaged previous key is left out rather than failing the document", outcome.DamagedPrevious.Keys.Count == 1 && outcome.DamagedPrevious.Keys[0].Kid == outcome.CurrentKid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseACurrentKeyThatIsNotP256()
    {
        When.A<MemoryNamedKeyStorage>("stores a P-384 key, then text, as the current key", () => new MemoryNamedKeyStorage(), (storage) =>
        {
            OidcSigningKeys keys = new OidcSigningKeys(storage, new OidcIssuerOptions { Issuer = Issuer, CreateSigningKeyIfMissing = true });
            using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            storage.SaveNamedKey(OidcIssuerOptions.DefaultSigningKeyName, Encoding.UTF8.GetBytes(p384.ExportPkcs8PrivateKeyPem()));
            string? wrongCurve = keys.EnsureCurrent();
            storage.SaveNamedKey(OidcIssuerOptions.DefaultSigningKeyName, Encoding.UTF8.GetBytes("not a key"));
            string? notAKey = keys.EnsureCurrent();
            string stillStored = Encoding.UTF8.GetString(storage.GetNamedKey(OidcIssuerOptions.DefaultSigningKeyName)!);
            return new RefusalOutcome(wrongCurve, notAKey, stillStored);
        })
        .TheTest
        .ShouldPass<RefusalOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a P-384 key is refused ({outcome.WrongCurve})", outcome.WrongCurve is not null && outcome.WrongCurve.Contains("P-256", StringComparison.Ordinal));
            because.ItsTrue($"so is text ({outcome.NotAKey})", outcome.NotAKey is not null);
            because.ItsTrue("and a stored key is never overwritten, even with creation on", outcome.StillStored == "not a key");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AcceptOnlyAnHttpsHostAsTheIssuer()
    {
        When.A<string[]>("validates good and bad issuers", () => new[]
        {
            "http://test.whoiam.is", "https://test.whoiam.is/", "https://test.whoiam.is/oidc", "https://test.whoiam.is?x=1",
            "https://test.whoiam.is#f", "https://user@test.whoiam.is", "", " https://test.whoiam.is", "https://TEST.whoiam.is", "test.whoiam.is"
        }, (bad) =>
        {
            List<string> accepted = new List<string>();
            foreach (string issuer in bad)
            {
                if (Valid(new OidcIssuerOptions { Issuer = issuer }))
                {
                    accepted.Add(issuer);
                }
            }
            bool good = Valid(new OidcIssuerOptions { Issuer = Issuer }) && Valid(new OidcIssuerOptions { Issuer = "https://localhost:5001" });
            bool longAge = Valid(new OidcIssuerOptions { Issuer = Issuer, MetadataMaxAge = TimeSpan.FromDays(2) });
            bool negativeAge = Valid(new OidcIssuerOptions { Issuer = Issuer, MetadataMaxAge = TimeSpan.FromSeconds(-1) });
            bool blankKey = Valid(new OidcIssuerOptions { Issuer = Issuer, SigningKeyName = " " });
            return new IssuerOutcome(accepted, good, longAge || negativeAge || blankKey);
        })
        .TheTest
        .ShouldPass<IssuerOutcome>((because, outcome) =>
        {
            because.ItsTrue($"no bad issuer is accepted ({string.Join(", ", outcome.Accepted)})", outcome.Accepted.Count == 0);
            because.ItsTrue("an https host, with or without a port, is", outcome.GoodAccepted);
            because.ItsTrue("a cache age outside a day, or a blank key name, is refused", !outcome.BadSettingAccepted);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AdvertiseTheCodeFlowWithS256AndEs256Only()
    {
        When.A<OidcIssuerOptions>("composes the discovery document", () => new OidcIssuerOptions { Issuer = Issuer }, (options) =>
        {
            DiscoveryDocument document = DiscoveryDocument.Compose(options);
            return new DiscoveryOutcome(document, JObject.Parse(JsonConvert.SerializeObject(document)));
        })
        .TheTest
        .ShouldPass<DiscoveryOutcome>((because, outcome) =>
        {
            JObject json = outcome.Json;
            because.ItsTrue("the issuer and endpoints are under the issuer",
                (string?)json["issuer"] == Issuer && (string?)json["authorization_endpoint"] == Issuer + "/oauth/authorize"
                && (string?)json["token_endpoint"] == Issuer + "/oauth/token" && (string?)json["jwks_uri"] == Issuer + "/oauth/jwks");
            because.ItsTrue("only the code flow is offered", Only(json, "response_types_supported", "code") && Only(json, "response_modes_supported", "query"));
            because.ItsTrue("PKCE is S256 only (no plain)", Only(json, "code_challenge_methods_supported", "S256"));
            because.ItsTrue("tokens, DPoP and client assertions are ES256 only",
                Only(json, "id_token_signing_alg_values_supported", "ES256") && Only(json, "dpop_signing_alg_values_supported", "ES256") && Only(json, "token_endpoint_auth_signing_alg_values_supported", "ES256"));
            because.ItsTrue("no client secret method is offered",
                json["token_endpoint_auth_methods_supported"]!.Values<string>().All(method => method == "none" || method == "private_key_jwt"));
            because.ItsTrue("subjects are public and the iss response parameter is promised",
                Only(json, "subject_types_supported", "public") && (bool?)json["authorization_response_iss_parameter_supported"] == true);
            because.ItsTrue("openid is a supported scope", json["scopes_supported"]!.Values<string>().Contains("openid"));
            because.ItsTrue("endpoints not served yet are not advertised",
                json["userinfo_endpoint"] is null && json["registration_endpoint"] is null && json["introspection_endpoint"] is null && json["revocation_endpoint"] is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static bool Only(JObject json, string name, string value)
    {
        JToken? token = json[name];
        return token is JArray array && array.Count == 1 && (string?)array[0] == value;
    }

    private static bool Valid(OidcIssuerOptions options)
    {
        try
        {
            options.Validate();
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static string NewPem()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKeyPem();
    }

    private static string Kid(string pem)
    {
        using ECDsa key = ECDsa.Create();
        key.ImportFromPem(pem);
        return OidcJwk.For(key).Kid;
    }

    private sealed record JwkOutcome(OidcJwk Jwk, string Json, string X, string Y, bool P384Refused);

    private sealed record CreationOutcome(string? StrictProblem, bool StrictStored, string? CreatedProblem, string? AgainProblem, string FirstKid, string SecondKid, string Pem);

    private sealed record RotationOutcome(JwksDocument Alone, JwksDocument Rotating, JwksDocument Same, JwksDocument DamagedPrevious, string CurrentKid, string PreviousKid);

    private sealed record RefusalOutcome(string? WrongCurve, string? NotAKey, string StillStored);

    private sealed record IssuerOutcome(List<string> Accepted, bool GoodAccepted, bool BadSettingAccepted);

    private sealed record DiscoveryOutcome(DiscoveryDocument Document, JObject Json);
}
