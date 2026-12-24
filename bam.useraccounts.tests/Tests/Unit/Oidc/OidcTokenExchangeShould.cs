using System.Security.Cryptography;
using System.Text.Json;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC token exchange Should", Selector = "oidct")]
public class OidcTokenExchangeShould : UnitTestMenuContainer
{
    public OidcTokenExchangeShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void IssueKeyBoundTokensForAValidCode()
    {
        When.A<OidcTokenKit>("redeems a code with a DPoP proof (bam.useraccounts#111)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string code = kit.Code(tenant: "acme");
            TokenResult result = kit.Redeem(OidcTokenKit.Form(code), kit.Proof(clientKey));
            KeyBinding binding = KeyBinding.Of(clientKey.ExportSubjectPublicKeyInfoPem());
            CompactJws? access = result.Tokens is null ? null : kit.Keys.Verify(result.Tokens.AccessToken, OidcTokenIssuer.AccessTokenType);
            CompactJws? id = result.Tokens?.IdToken is null ? null : kit.Keys.Verify(result.Tokens.IdToken, "JWT");
            GrantRecord? grant = access?.PayloadString("sid") is string sid ? kit.Grants.FindAsync(sid).GetAwaiter().GetResult() : null;
            return new IssuedOutcome(result, binding, access, id, grant);
        })
        .TheTest
        .ShouldPass<IssuedOutcome>((because, outcome) =>
        {
            TokenSet? tokens = outcome.Result.Tokens;
            because.ItsTrue($"tokens are issued ({outcome.Result.Status} {outcome.Result.Error} {outcome.Result.ErrorDescription})", outcome.Result.Status == 200 && tokens is not null);
            because.ItsTrue("for 600 seconds with the granted scopes", tokens!.ExpiresIn == 600 && tokens.Scope == "openid profile email");
            CompactJws? access = outcome.Access;
            because.ItsTrue("the access token verifies with the issuer key", access is not null);
            because.ItsTrue("it's an at+jwt naming the key", access!.HeaderString("typ") == "at+jwt" && access.HeaderString("kid") is not null);
            because.ItsTrue("for the person, the client and the one resource",
                access.PayloadString("iss") == OidcTokenKit.Issuer && access.PayloadString("sub") == OidcTokenKit.Handle
                && access.PayloadString("client_id") == "sample" && access.PayloadString("aud") == OidcAuthorizationShould.Resource);
            because.ItsTrue("bound to the client key by cnf.jkt and kfp from one binding",
                access.Payload.GetProperty("cnf").GetProperty("jkt").GetString() == outcome.Binding.Jkt && access.PayloadString("kfp") == outcome.Binding.Kfp);
            because.ItsTrue("with the tenant and a 10-minute expiry",
                access.PayloadString("tid") == "acme" && Seconds(access.Payload, "exp") - Seconds(access.Payload, "iat") == 600);
            because.ItsTrue("naming a live grant bound to the same key", outcome.Grant is not null && outcome.Grant.Jkt == outcome.Binding.Jkt && outcome.Grant.LiveAt(OidcTokenKit.Now));
            CompactJws? id = outcome.Id;
            because.ItsTrue("the ID token verifies", id is not null);
            because.ItsTrue("for the client, with the nonce", id!.PayloadString("aud") == "sample" && id.PayloadString("nonce") == "n-1");
            because.ItsTrue("auth_time is the sign-in time", Seconds(id.Payload, "auth_time") == OidcTokenKit.Now.AddMinutes(-3).ToUnixTimeSeconds());
            because.ItsTrue("at_hash matches the access token", id.PayloadString("at_hash") == OidcTokenIssuer.AccessTokenHash(tokens.AccessToken));
            because.ItsTrue("amr is hwk", id.Payload.GetProperty("amr")[0].GetString() == "hwk");
            because.ItsTrue("name and email come with profile and email", id.PayloadString("name") == "Alice A" && id.PayloadString("email") == "alice@example.test");
            because.ItsTrue("and the email is marked unverified, since nothing verifies it yet (#148 review)",
                id.Payload.TryGetProperty("email_verified", out JsonElement verified) && verified.ValueKind == JsonValueKind.False);
            because.ItsTrue("and it lasts 5 minutes", Seconds(id.Payload, "exp") - Seconds(id.Payload, "iat") == 300);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEachKindOfBadRequest()
    {
        When.A<OidcTokenKit>("redeems codes with one thing wrong per case (bam.useraccounts#111)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string otherJkt = Jwk.FromPem(other.ExportSubjectPublicKeyInfoPem()).Thumbprint();
            Dictionary<string, string> results = new Dictionary<string, string>
            {
                ["no grant_type"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()) with { GrantType = null }, kit.Proof(key))),
                ["password grant"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()) with { GrantType = "password" }, kit.Proof(key))),
                ["no verifier"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()) with { CodeVerifier = null }, kit.Proof(key))),
                ["unknown client"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(), "nobody"), kit.Proof(key))),
                ["blocked client"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code("blocked"), "blocked"), kit.Proof(key))),
                ["public client with an assertion"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()) with { ClientAssertionType = TokenRequest.JwtBearerAssertionType, ClientAssertion = "a.b.c" }, kit.Proof(key))),
                ["no proof"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()), null)),
                ["proof for another URL"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.Proof(key, htu: "https://test.whoiam.is/oauth/other"))),
                ["stale proof"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.Proof(key, iat: OidcTokenKit.Now.AddMinutes(-2).ToUnixTimeSeconds()))),
                ["unknown code"] = Answer(kit.Redeem(OidcTokenKit.Form("not-a-code"), kit.Proof(key))),
                ["wrong verifier"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(), verifier: OidcTokenKit.Verifier.Replace('d', 'e')), kit.Proof(key))),
                ["other redirect"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(), redirect: OidcTokenKit.OtherRedirect), kit.Proof(key))),
                ["another client's code"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(), "other", OidcTokenKit.OtherRedirect), kit.Proof(key))),
                ["proof key isn't dpop_jkt"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(dpopJkt: otherJkt)), kit.Proof(key))),
            };
            string removed = kit.Code();
            kit.Credentials.Remove(OidcTokenKit.Handle, OidcTokenKit.CredentialId);
            results["passkey removed after authorize"] = Answer(kit.Redeem(OidcTokenKit.Form(removed), kit.Proof(key)));
            return results;
        })
        .TheTest
        .ShouldPass<Dictionary<string, string>>((because, results) =>
        {
            Expect(because, results, "no grant_type", "400 invalid_request");
            Expect(because, results, "password grant", "400 unsupported_grant_type");
            Expect(because, results, "no verifier", "400 invalid_request");
            Expect(because, results, "unknown client", "401 invalid_client");
            Expect(because, results, "blocked client", "401 invalid_client");
            Expect(because, results, "public client with an assertion", "401 invalid_client");
            Expect(because, results, "no proof", "400 invalid_dpop_proof");
            Expect(because, results, "proof for another URL", "400 invalid_dpop_proof");
            Expect(because, results, "stale proof", "400 invalid_dpop_proof");
            Expect(because, results, "unknown code", "400 invalid_grant");
            Expect(because, results, "wrong verifier", "400 invalid_grant");
            Expect(because, results, "other redirect", "400 invalid_grant");
            Expect(because, results, "another client's code", "400 invalid_grant");
            Expect(because, results, "proof key isn't dpop_jkt", "400 invalid_dpop_proof");
            Expect(because, results, "passkey removed after authorize", "400 invalid_grant");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeTheGrantWhenACodeIsReused()
    {
        When.A<OidcTokenKit>("redeems one code twice (RFC 6749 §4.1.2)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string code = kit.Code();
            TokenResult first = kit.Redeem(OidcTokenKit.Form(code), kit.Proof(key));
            string? sid = first.Tokens is null ? null : kit.Keys.Verify(first.Tokens.AccessToken, OidcTokenIssuer.AccessTokenType)?.PayloadString("sid");
            TokenResult second = kit.Redeem(OidcTokenKit.Form(code), kit.Proof(key));
            GrantRecord? grant = sid is null ? null : kit.Grants.FindAsync(sid).GetAwaiter().GetResult();
            return new ReuseOutcome(first.Status, Answer(second), grant?.RevokedAt is not null);
        })
        .TheTest
        .ShouldPass<ReuseOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the first redemption succeeds ({outcome.FirstStatus})", outcome.FirstStatus == 200);
            because.ItsTrue($"the second is invalid_grant ({outcome.Second})", outcome.Second == "400 invalid_grant");
            because.ItsTrue("and the grant from the first is revoked", outcome.GrantRevoked);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AnswerQuotaAndStoreFailuresWithRetry()
    {
        When.A<string>("redeems against a DPoP store that is over quota, full, or down", () => "statuses", (_) =>
        {
            Dictionary<string, TokenResult> results = new Dictionary<string, TokenResult>();
            foreach (NonceClaimResult forced in new[] { NonceClaimResult.KeyFull, NonceClaimResult.StoreFull, NonceClaimResult.Unavailable })
            {
                OidcTokenKit kit = new OidcTokenKit(forced);
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                results[forced.ToString()] = kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.Proof(key));
            }

            return results;
        })
        .TheTest
        .ShouldPass<Dictionary<string, TokenResult>>((because, results) =>
        {
            because.ItsTrue($"a key over its quota is 429 ({Answer(results["KeyFull"])})", Answer(results["KeyFull"]) == "429 invalid_request" && results["KeyFull"].RetryAfter is not null);
            because.ItsTrue($"a full store is 503 ({Answer(results["StoreFull"])})", Answer(results["StoreFull"]) == "503 temporarily_unavailable" && results["StoreFull"].RetryAfter is not null);
            because.ItsTrue($"a store that's down is 503 ({Answer(results["Unavailable"])})", Answer(results["Unavailable"]) == "503 temporarily_unavailable");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AuthenticateAnActorClientByItsRegisteredKey()
    {
        When.A<OidcTokenKit>("redeems as the bambot actor client with assertions (design A6, A4)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string jti = Guid.NewGuid().ToString("N");
            string replayed = kit.Assertion(kit.ActorKey, jti: jti);
            TokenResult good = kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), replayed), kit.Proof(kit.ActorKey));
            CompactJws? access = good.Tokens is null ? null : kit.Keys.Verify(good.Tokens.AccessToken, OidcTokenIssuer.AccessTokenType);
            Dictionary<string, string> refused = new Dictionary<string, string>
            {
                ["assertion replayed"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), replayed), kit.Proof(kit.ActorKey))),
                ["DPoP key isn't the actor key"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey)), kit.Proof(stranger))),
                ["assertion signed by another key"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(stranger)), kit.Proof(kit.ActorKey))),
                ["assertion for another audience"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey, audience: "https://elsewhere.example/token")), kit.Proof(kit.ActorKey))),
                ["assertion lives 10 minutes"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey, exp: OidcTokenKit.Now.AddMinutes(10).ToUnixTimeSeconds())), kit.Proof(kit.ActorKey))),
                ["assertion expired"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey, exp: OidcTokenKit.Now.AddSeconds(-1).ToUnixTimeSeconds())), kit.Proof(kit.ActorKey))),
                ["no assertion"] = Answer(kit.Redeem(OidcTokenKit.Form(kit.Code(OidcTokenKit.ActorHandle), OidcTokenKit.ActorHandle), kit.Proof(kit.ActorKey))),
                ["issued by another handle"] = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey, issuer: "mallory")), kit.Proof(kit.ActorKey))),
            };
            // An actor whose clock runs 20 s fast, signing a full 5-minute assertion, is inside the 30 s leeway (#144 r2).
            string skewed = Answer(kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey, exp: OidcTokenKit.Now.AddMinutes(5).AddSeconds(20).ToUnixTimeSeconds())), kit.Proof(kit.ActorKey)));
            OidcTokenKit unregistered = new OidcTokenKit(actorKeysRegistered: false);
            refused["actor with no registered key"] = Answer(unregistered.Redeem(OidcTokenKit.ActorForm(unregistered.Code(OidcTokenKit.ActorHandle), unregistered.Assertion(unregistered.ActorKey)), unregistered.Proof(unregistered.ActorKey)));
            return new ActorOutcome(good, access?.PayloadString("kfp"), PublicKeyFingerprint.Of(kit.ActorKey.ExportSubjectPublicKeyInfoPem()), refused,
                kit.AssertionNonces.Scopes.All(scope => scope == ClientAuthentication.AssertionScopePrefix + OidcTokenKit.ActorHandle), skewed);
        })
        .TheTest
        .ShouldPass<ActorOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a valid assertion with the actor's own DPoP key gets tokens ({Answer(outcome.Good)})", outcome.Good.Status == 200);
            because.ItsTrue("whose kfp is the actor's registered key", outcome.AccessKfp is not null && outcome.AccessKfp == outcome.ActorKfp);
            because.ItsTrue("assertion jtis are claimed under the client's scope", outcome.AssertionScoped);
            because.ItsTrue($"an assertion 20 s past 5 minutes is accepted within the clock leeway ({outcome.Skewed})", outcome.Skewed.StartsWith("200", StringComparison.Ordinal));
            foreach (KeyValuePair<string, string> refusal in outcome.Refused)
            {
                because.ItsTrue($"{refusal.Key} is 401 invalid_client ({refusal.Value})", refusal.Value == "401 invalid_client");
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void VerifyOnlyTokensItsOwnKeysSigned()
    {
        When.A<OidcTokenKit>("verifies tokens after a rotation and some it didn't sign", () => new OidcTokenKit(), (kit) =>
        {
            Dictionary<string, object> claims = new Dictionary<string, object> { ["sub"] = "alice" };
            string beforeRotation = kit.Keys.Sign("JWT", claims);
            byte[] old = kit.Storage.GetNamedKey(kit.Options.SigningKeyName)!;
            using ECDsa next = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            kit.Storage.SaveNamedKey(kit.Options.PreviousSigningKeyName, old);
            kit.Storage.SaveNamedKey(kit.Options.SigningKeyName, System.Text.Encoding.UTF8.GetBytes(next.ExportPkcs8PrivateKeyPem()));
            string afterRotation = kit.Keys.Sign("JWT", claims);
            bool previousVerifies = kit.Keys.Verify(beforeRotation, "JWT") is not null;
            string[] parts = afterRotation.Split('.');
            string tampered = parts[0] + "." + parts[1].Substring(0, parts[1].Length - 2) + "AA." + parts[2];
            using ECDsa stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string strangers = Es256CompactJws.Sign(
                new Dictionary<string, object> { ["alg"] = "ES256", ["typ"] = "JWT", ["kid"] = kit.Keys.Current().Kid },
                claims, Bam.Encryption.Pem.PemToKey(stranger.ExportPkcs8PrivateKeyPem()));
            kit.Storage.SaveNamedKey(kit.Options.PreviousSigningKeyName, System.Text.Encoding.UTF8.GetBytes(next.ExportPkcs8PrivateKeyPem()));
            bool afterPreviousDropped = kit.Keys.Verify(beforeRotation, "JWT") is not null;
            string accessShaped = kit.Keys.Sign(OidcTokenIssuer.AccessTokenType, claims);
            bool idAsAccess = kit.Keys.Verify(afterRotation, OidcTokenIssuer.AccessTokenType) is not null;
            bool accessAsId = kit.Keys.Verify(accessShaped, "JWT") is not null;
            bool accessAsAccess = kit.Keys.Verify(accessShaped, OidcTokenIssuer.AccessTokenType) is not null;
            return new VerifyOutcome(previousVerifies, kit.Keys.Verify(afterRotation, "JWT") is not null, kit.Keys.Verify(tampered, "JWT") is not null, kit.Keys.Verify(strangers, "JWT") is not null, afterPreviousDropped,
                kit.Keys.Verify("a.b", "JWT") is not null, idAsAccess, accessAsId, accessAsAccess);
        })
        .TheTest
        .ShouldPass<VerifyOutcome>((because, outcome) =>
        {
            because.ItsTrue("a token from the previous key still verifies during a rotation", outcome.Previous);
            because.ItsTrue("a token from the current key verifies", outcome.Current);
            because.ItsTrue("a changed payload doesn't", !outcome.Tampered);
            because.ItsTrue("a token naming the current kid but signed by another key doesn't", !outcome.Stranger);
            because.ItsTrue("a token from a key that's no longer stored doesn't", !outcome.Dropped);
            because.ItsTrue("malformed text doesn't", !outcome.Malformed);
            because.ItsTrue("an ID token (typ JWT) is refused where an access token is expected", !outcome.IdAsAccess);
            because.ItsTrue("an access token is refused where an ID token is expected", !outcome.AccessAsId);
            because.ItsTrue("and an access token verifies as one", outcome.AccessAsAccess);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReleaseNameEmailAndIdTokenOnlyForTheirScopes()
    {
        When.A<OidcTokenKit>("redeems codes granted openid only, and without openid (bam.useraccounts#144 review)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenResult openIdOnly = kit.Redeem(OidcTokenKit.Form(kit.Code(scopes: new[] { OidcScopes.OpenId })), kit.Proof(key));
            TokenResult profileOnly = kit.Redeem(OidcTokenKit.Form(kit.Code(scopes: new[] { OidcScopes.OpenId, OidcScopes.Profile })), kit.Proof(key));
            TokenResult noOpenId = kit.Redeem(OidcTokenKit.Form(kit.Code(scopes: new[] { "mcp:read" })), kit.Proof(key));
            CompactJws? bare = openIdOnly.Tokens?.IdToken is null ? null : kit.Keys.Verify(openIdOnly.Tokens.IdToken, "JWT");
            CompactJws? named = profileOnly.Tokens?.IdToken is null ? null : kit.Keys.Verify(profileOnly.Tokens.IdToken, "JWT");
            return new ScopeOutcome(openIdOnly.Status, bare?.PayloadString("name"), bare?.PayloadString("email"), named?.PayloadString("name"), named?.PayloadString("email"),
                noOpenId.Status, noOpenId.Tokens?.IdToken);
        })
        .TheTest
        .ShouldPass<ScopeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"openid alone gets tokens ({outcome.OpenIdOnlyStatus})", outcome.OpenIdOnlyStatus == 200);
            because.ItsTrue($"with no name or email ({outcome.BareName} {outcome.BareEmail})", outcome.BareName is null && outcome.BareEmail is null);
            because.ItsTrue($"profile adds the name but not the email ({outcome.ProfileName} {outcome.ProfileEmail})", outcome.ProfileName == "Alice A" && outcome.ProfileEmail is null);
            because.ItsTrue($"without openid there are tokens ({outcome.NoOpenIdStatus})", outcome.NoOpenIdStatus == 200);
            because.ItsTrue("but no ID token", outcome.NoOpenIdIdToken is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AnswerAssertionStoreFailures()
    {
        When.A<string>("redeems as the actor client against an assertion store that is over quota, full, down, or throwing (bam.useraccounts#144 review)", () => "stores", (_) =>
        {
            Dictionary<string, TokenResult> results = new Dictionary<string, TokenResult>();
            foreach (NonceClaimResult forced in new[] { NonceClaimResult.KeyFull, NonceClaimResult.StoreFull, NonceClaimResult.Unavailable })
            {
                OidcTokenKit kit = new OidcTokenKit(forcedAssertionClaim: forced);
                results[forced.ToString()] = kit.Redeem(OidcTokenKit.ActorForm(kit.Code(OidcTokenKit.ActorHandle), kit.Assertion(kit.ActorKey)), kit.Proof(kit.ActorKey));
            }

            OidcTokenKit throwing = new OidcTokenKit(assertionStoreThrows: true);
            results["Throws"] = throwing.Redeem(OidcTokenKit.ActorForm(throwing.Code(OidcTokenKit.ActorHandle), throwing.Assertion(throwing.ActorKey)), throwing.Proof(throwing.ActorKey));
            return results;
        })
        .TheTest
        .ShouldPass<Dictionary<string, TokenResult>>((because, results) =>
        {
            because.ItsTrue($"a client over its quota is 429 with Retry-After ({Answer(results["KeyFull"])})", Answer(results["KeyFull"]) == "429 invalid_request" && results["KeyFull"].RetryAfter is not null);
            because.ItsTrue($"a full store is 503 ({Answer(results["StoreFull"])})", Answer(results["StoreFull"]) == "503 temporarily_unavailable" && results["StoreFull"].RetryAfter is not null);
            because.ItsTrue($"a store that's down is 503 ({Answer(results["Unavailable"])})", Answer(results["Unavailable"]) == "503 temporarily_unavailable");
            because.ItsTrue($"a store that throws is 503 ({Answer(results["Throws"])})", Answer(results["Throws"]) == "503 temporarily_unavailable");
            because.ItsTrue("with the exception kept for the log", results["Throws"].StoreError is TimeoutException);
            because.ItsTrue("and never in the description", results["Throws"].ErrorDescription?.Contains("didn't answer", StringComparison.Ordinal) == false);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IssueNothingForACodeReportedReusedMidRedemption()
    {
        When.A<OidcTokenKit>("redeems a code whose reuse was reported before its grant was added (bam.useraccounts#144 review)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string code = kit.Code();
            // The other redemption got Reused and found no grant yet: what it leaves behind must stop this one.
            bool revokedAGrant = kit.Grants.RevokeByCodeAsync(AuthorizationCodes.Hash(code), OidcTokenKit.Now).GetAwaiter().GetResult();
            TokenResult result = kit.Redeem(OidcTokenKit.Form(code), kit.Proof(key));
            return new RaceOutcome(revokedAGrant, Answer(result), result.Tokens is null, kit.Grants.Count);
        })
        .TheTest
        .ShouldPass<RaceOutcome>((because, outcome) =>
        {
            because.ItsTrue("there was no grant to revoke yet", !outcome.RevokedAGrant);
            because.ItsTrue($"the redemption is invalid_grant ({outcome.Answer})", outcome.Answer == "400 invalid_grant");
            because.ItsTrue("with no tokens", outcome.NoTokens);
            because.ItsTrue($"and no grant kept ({outcome.Grants})", outcome.Grants == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Answer(TokenResult result) => result.Succeeded ? "200" : $"{result.Status} {result.Error}";

    private static long Seconds(JsonElement payload, string name) => payload.TryGetProperty(name, out JsonElement value) && value.TryGetInt64(out long seconds) ? seconds : -1;

    private static void Expect(Because because, Dictionary<string, string> results, string name, string expected)
    {
        because.ItsTrue($"{name}: {expected} ({results[name]})", results[name] == expected);
    }

    private sealed record IssuedOutcome(TokenResult Result, KeyBinding Binding, CompactJws? Access, CompactJws? Id, GrantRecord? Grant);

    private sealed record ScopeOutcome(int OpenIdOnlyStatus, string? BareName, string? BareEmail, string? ProfileName, string? ProfileEmail, int NoOpenIdStatus, string? NoOpenIdIdToken);

    private sealed record RaceOutcome(bool RevokedAGrant, string Answer, bool NoTokens, int Grants);

    private sealed record ReuseOutcome(int FirstStatus, string Second, bool GrantRevoked);

    private sealed record ActorOutcome(TokenResult Good, string? AccessKfp, string? ActorKfp, Dictionary<string, string> Refused, bool AssertionScoped, string Skewed);

    private sealed record VerifyOutcome(bool Previous, bool Current, bool Tampered, bool Stranger, bool Dropped, bool Malformed, bool IdAsAccess, bool AccessAsId, bool AccessAsAccess);
}
