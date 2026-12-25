using System.Security.Cryptography;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC refresh exchange Should", Selector = "oidcr")]
public class OidcRefreshExchangeShould : UnitTestMenuContainer
{
    public OidcRefreshExchangeShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void IssueNoRefreshTokenToAClientNotAllowedOfflineAccess()
    {
        When.A<string>("redeems a code carrying offline_access for a client without AllowOfflineAccess (bam.useraccounts#160)", () => "plain", (clientId) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string code = kit.Code(clientId, new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess }, redirect: OidcTokenKit.OtherRedirect);
            TokenResult result = kit.Redeem(OidcTokenKit.Form(code, clientId, OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            GrantRecord? grant = result.Tokens is null ? null : kit.Grants.FindAsync(kit.Keys.Verify(result.Tokens.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!).GetAwaiter().GetResult();
            return new NoOfflineOutcome(result, grant, kit.RefreshStore.Count);
        })
        .TheTest
        .ShouldPass<NoOfflineOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the sign-in succeeds ({outcome.Result.Status} {outcome.Result.Error})", outcome.Result.Tokens is not null);
            because.ItsTrue("with no refresh token", outcome.Result.Tokens!.RefreshToken is null && outcome.RefreshHeld == 0);
            because.ItsTrue($"and a grant without offline_access that lasts as long as an access token ({string.Join(" ", outcome.Grant!.Scopes)})",
                !outcome.Grant.Scopes.Contains(OidcScopes.OfflineAccess) && outcome.Grant.ExpiresAt == OidcTokenKit.Now + OidcTokenIssuer.AccessTokenLifetime);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseRefreshOnceAClientsOfflineAccessIsWithdrawn()
    {
        When.A<string>("the sample gets a refresh token, then its AllowOfflineAccess is turned off (bam.useraccounts#160)", () => "sample", (clientId) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet tokens = kit.RedeemOffline(key);
            TokenSet second = kit.RedeemOffline(key);
            string pending = kit.Code(scopes: new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess });
            kit.ClientStore.OfflineWithdrawn.Add(clientId);
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(tokens.RefreshToken!), kit.ProofNow(key));
            string firstSid = kit.Keys.Verify(tokens.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            bool firstEnded = !kit.Grants.FindAsync(firstSid).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            bool familyGone = kit.RefreshStore.FindAsync(RefreshTokens.Hash(tokens.RefreshToken!), kit.Clock.GetUtcNow()).GetAwaiter().GetResult().Outcome != RefreshTakeOutcome.Found;
            // Turning the flag back on revives nothing.
            kit.ClientStore.OfflineWithdrawn.Remove(clientId);
            TokenResult revived = kit.UseRefresh(OidcTokenKit.RefreshForm(tokens.RefreshToken!), kit.ProofNow(key));
            kit.ClientStore.OfflineWithdrawn.Add(clientId);
            TokenResult redeemed = kit.Redeem(OidcTokenKit.Form(pending), kit.ProofNow(key));
            // Another client presenting the token still counts as theft and ends the family, though the gate refuses too.
            kit.ClientStore.OfflineWithdrawn.Add("other");
            TokenResult stolen = kit.UseRefresh(OidcTokenKit.RefreshForm(second.RefreshToken!, "other"), kit.ProofNow(key));
            string sid = kit.Keys.Verify(second.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            bool secondEnded = !kit.Grants.FindAsync(sid).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            return new WithdrawnOutcome(refreshed, redeemed, stolen, secondEnded, firstEnded, familyGone, revived);
        })
        .TheTest
        .ShouldPass<WithdrawnOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the refresh is refused ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 400 && outcome.Refreshed.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and ends the grant and its refresh tokens", outcome.FirstEnded && outcome.FamilyGone);
            because.ItsTrue($"so turning the flag back on revives nothing ({outcome.Revived.Status} {outcome.Revived.Error})", outcome.Revived.Status == 400 && outcome.Revived.Tokens is null);
            because.ItsTrue("and a code issued before still signs in, without a refresh token", outcome.Redeemed.Tokens is not null && outcome.Redeemed.Tokens.RefreshToken is null);
            because.ItsTrue($"a token presented by another client still ends its grant ({outcome.Stolen.Status} {outcome.Stolen.Error})", outcome.Stolen.Status == 400 && outcome.SecondEnded);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AllowOfflineAccessForARegisteredClientThatRegisteredIt()
    {
        When.A<string>("maps registered clients with and without offline_access (bam.useraccounts#160)", () => "dyn", (_) =>
        {
            OidcClientRecord offline = new DynamicClientRecord { ClientId = "dyn_a", AllowedScopes = "openid offline_access mcp:read", RedirectUris = "http://127.0.0.1/cb" }.ToClient(offlineAccessAllowed: true);
            OidcClientRecord plain = new DynamicClientRecord { ClientId = "dyn_b", AllowedScopes = "openid mcp:read", RedirectUris = "http://127.0.0.1/cb" }.ToClient(offlineAccessAllowed: true);
            return new RegisteredOfflineOutcome(offline.AllowOfflineAccess, plain.AllowOfflineAccess);
        })
        .TheTest
        .ShouldPass<RegisteredOfflineOutcome>((because, outcome) =>
        {
            because.ItsTrue("a client that registered offline_access may hold refresh tokens", outcome.With);
            because.ItsTrue("one that didn't may not", !outcome.Without);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IssueARefreshTokenOnlyWithOfflineAccess()
    {
        When.A<OidcTokenKit>("redeems one code with offline_access and one without (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet without = kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.ProofNow(key)).Tokens!;
            TokenSet offline = kit.RedeemOffline(key);
            GrantRecord shortGrant = GrantOf(kit, without);
            GrantRecord longGrant = GrantOf(kit, offline);
            RefreshTake stored = kit.RefreshStore.TakeAsync(RefreshTokens.Hash(offline.RefreshToken!), OidcTokenKit.Now).GetAwaiter().GetResult();
            RefreshTake byToken = kit.RefreshStore.TakeAsync(offline.RefreshToken!, OidcTokenKit.Now).GetAwaiter().GetResult();
            return new IssueOutcome(without, offline, shortGrant, longGrant, stored, byToken, kit.RefreshStore.Count);
        })
        .TheTest
        .ShouldPass<IssueOutcome>((because, outcome) =>
        {
            because.ItsTrue("no refresh token without offline_access", outcome.Without.RefreshToken is null);
            because.ItsTrue("and that grant ends with its access token", outcome.ShortGrant.ExpiresAt == OidcTokenKit.Now + OidcTokenIssuer.AccessTokenLifetime);
            because.ItsTrue("a 43-character refresh token with offline_access", outcome.Offline.RefreshToken is { Length: 43 });
            because.ItsTrue("and that grant lives as long as the refresh token", outcome.LongGrant.ExpiresAt == OidcTokenKit.Now + RefreshTokens.Lifetime);
            because.ItsTrue("and keeps the sign-in time", outcome.LongGrant.AuthTime == OidcTokenKit.Now.AddMinutes(-3));
            because.ItsTrue("one token is stored, under its hash, bound to the grant and key",
                outcome.Count == 1 && outcome.Stored.Outcome == RefreshTakeOutcome.Taken
                && outcome.Stored.Record!.GrantId == outcome.LongGrant.GrantId && outcome.Stored.Record.Jkt == outcome.LongGrant.Jkt
                && outcome.Stored.Record.ExpiresAt == OidcTokenKit.Now + RefreshTokens.Lifetime);
            because.ItsTrue("the token itself isn't a key in the store", outcome.ByToken.Outcome == RefreshTakeOutcome.Invalid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RotateTheTokenAndSlideTheGrantOnEachUse()
    {
        When.A<OidcTokenKit>("refreshes twice, a day apart (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            kit.Clock.Advance(TimeSpan.FromDays(1));
            TokenResult second = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            kit.Clock.Advance(TimeSpan.FromDays(1));
            TokenResult third = kit.UseRefresh(OidcTokenKit.RefreshForm(second.Tokens!.RefreshToken!), kit.ProofNow(key));
            CompactJws? access = kit.Keys.Verify(third.Tokens?.AccessToken, OidcTokenIssuer.AccessTokenType);
            CompactJws? id = kit.Keys.Verify(third.Tokens?.IdToken, "JWT");
            return new RotateOutcome(first, second, third, access, id, GrantOf(kit, first), KeyBinding.Of(key.ExportSubjectPublicKeyInfoPem()));
        })
        .TheTest
        .ShouldPass<RotateOutcome>((because, outcome) =>
        {
            because.ItsTrue($"both refreshes succeed ({outcome.Second.Error} {outcome.Third.Error})", outcome.Second.Status == 200 && outcome.Third.Status == 200);
            because.ItsTrue("each gives a new refresh token",
                outcome.Second.Tokens!.RefreshToken is not null && outcome.Second.Tokens.RefreshToken != outcome.First.RefreshToken
                && outcome.Third.Tokens!.RefreshToken is not null && outcome.Third.Tokens.RefreshToken != outcome.Second.Tokens.RefreshToken);
            because.ItsTrue("the new access token is for the same grant, person, resource and key",
                outcome.Access is not null && outcome.Access.PayloadString("sid") == outcome.Grant.GrantId
                && outcome.Access.PayloadString("sub") == OidcTokenKit.Handle && outcome.Access.PayloadString("aud") == OidcAuthorizationShould.Resource
                && outcome.Access.Payload.GetProperty("cnf").GetProperty("jkt").GetString() == outcome.Binding.Jkt);
            because.ItsTrue("with the full granted scope", outcome.Third.Tokens!.Scope == "openid profile offline_access");
            because.ItsTrue("a new ID token keeps the real auth_time and carries no nonce",
                outcome.Id is not null && outcome.Id.Payload.GetProperty("auth_time").GetInt64() == OidcTokenKit.Now.AddMinutes(-3).ToUnixTimeSeconds()
                && !outcome.Id.Payload.TryGetProperty("nonce", out _));
            because.ItsTrue("the grant slides to 30 days after the last refresh", outcome.Grant.ExpiresAt == OidcTokenKit.Now.AddDays(2) + RefreshTokens.Lifetime);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeTheFamilyAndGrantWhenATokenIsReused()
    {
        When.A<OidcTokenKit>("rotates a token, then replays the old one (bam.useraccounts#112, RFC 9700 4.14.2)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            TokenResult rotated = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            TokenResult replay = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            TokenResult current = kit.UseRefresh(OidcTokenKit.RefreshForm(rotated.Tokens!.RefreshToken!), kit.ProofNow(key));
            return new ReuseOutcome(rotated, replay, current, GrantOf(kit, first));
        })
        .TheTest
        .ShouldPass<ReuseOutcome>((because, outcome) =>
        {
            because.ItsTrue("the first use rotates", outcome.Rotated.Status == 200);
            because.ItsTrue("the replay is refused", outcome.Replay.Status == 400 && outcome.Replay.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and so is the rotated token, since its family is revoked", outcome.Current.Status == 400 && outcome.Current.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and the grant is revoked, so its access tokens stop too", outcome.Grant.RevokedAt == OidcTokenKit.Now);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEachKindOfBadRefresh()
    {
        When.A<OidcTokenKit>("refreshes with one thing wrong per case (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Dictionary<string, string> results = new Dictionary<string, string>
            {
                ["code grant type"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!) with { GrantType = TokenRequest.AuthorizationCodeGrant }, kit.ProofNow(key))),
                ["no refresh_token"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm("x") with { RefreshToken = null }, kit.ProofNow(key))),
                ["no client_id"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!) with { ClientId = null }, kit.ProofNow(key))),
                ["unknown client"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!, "nobody"), kit.ProofNow(key))),
                ["no proof"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!), null)),
                ["proof for another URL"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!), kit.Proof(key, htu: "https://test.whoiam.is/oauth/other"))),
                ["unknown token"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm("not-a-token"), kit.ProofNow(key))),
                ["wider scope"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!, scope: "openid email"), kit.ProofNow(key))),
                ["blank scope"] = Answer(kit.UseRefresh(OidcTokenKit.RefreshForm(kit.RedeemOffline(key).RefreshToken!, scope: "   "), kit.ProofNow(key))),
            };
            return new BadOutcome(results);
        })
        .TheTest
        .ShouldPass<BadOutcome>((because, outcome) =>
        {
            Dictionary<string, string> r = outcome.Results;
            because.ItsTrue($"a code grant type isn't handled here ({r["code grant type"]})", r["code grant type"] == "400 unsupported_grant_type");
            because.ItsTrue($"refresh_token is required ({r["no refresh_token"]})", r["no refresh_token"] == "400 invalid_request");
            because.ItsTrue($"client_id is required ({r["no client_id"]})", r["no client_id"] == "400 invalid_request");
            because.ItsTrue($"an unknown client is refused ({r["unknown client"]})", r["unknown client"] == "401 invalid_client");
            because.ItsTrue($"a proof is required ({r["no proof"]})", r["no proof"] == "400 invalid_dpop_proof");
            because.ItsTrue($"the proof must be for the token endpoint ({r["proof for another URL"]})", r["proof for another URL"] == "400 invalid_dpop_proof");
            because.ItsTrue($"an unknown token is refused ({r["unknown token"]})", r["unknown token"] == "400 invalid_grant");
            because.ItsTrue($"a refresh can't widen the scope ({r["wider scope"]})", r["wider scope"] == "400 invalid_scope");
            because.ItsTrue($"a scope of only spaces is refused, not read as the granted scope ({r["blank scope"]})", r["blank scope"] == "400 invalid_scope");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeATokenPresentedByAnotherKeyOrClient()
    {
        When.A<OidcTokenKit>("presents refresh tokens with another key and as another client (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa thief = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet keyed = kit.RedeemOffline(key);
            TokenResult otherKey = kit.UseRefresh(OidcTokenKit.RefreshForm(keyed.RefreshToken!), kit.ProofNow(thief));
            bool keyRevokedAtOnce = GrantOf(kit, keyed).RevokedAt is not null;
            TokenResult afterOtherKey = kit.UseRefresh(OidcTokenKit.RefreshForm(keyed.RefreshToken!), kit.ProofNow(key));
            TokenSet clientBound = kit.RedeemOffline(key);
            TokenResult otherClient = kit.UseRefresh(OidcTokenKit.RefreshForm(clientBound.RefreshToken!, "other"), kit.ProofNow(key));
            bool clientRevokedAtOnce = GrantOf(kit, clientBound).RevokedAt is not null;
            TokenResult afterOtherClient = kit.UseRefresh(OidcTokenKit.RefreshForm(clientBound.RefreshToken!), kit.ProofNow(key));
            return new StolenOutcome(otherKey, afterOtherKey, keyRevokedAtOnce, otherClient, afterOtherClient, clientRevokedAtOnce);
        })
        .TheTest
        .ShouldPass<StolenOutcome>((because, outcome) =>
        {
            because.ItsTrue($"another key's proof is refused ({outcome.OtherKey.Status} {outcome.OtherKey.Error})", outcome.OtherKey.Status == 400 && outcome.OtherKey.Error == TokenErrors.InvalidDpopProof);
            because.ItsTrue("and the token is spent, so the rightful key can't use it either", outcome.AfterOtherKey.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and the grant is revoked at once, not only at the next use", outcome.KeyRevokedAtOnce);
            because.ItsTrue($"another client is refused ({outcome.OtherClient.Status} {outcome.OtherClient.Error})", outcome.OtherClient.Status == 400 && outcome.OtherClient.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and that grant ends at once too", outcome.ClientRevokedAtOnce && outcome.AfterOtherClient.Error == TokenErrors.InvalidGrant);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void StopRefreshingWhenTheGrantOrPasskeyEnds()
    {
        When.A<OidcTokenKit>("refreshes after expiry, revocation and passkey removal (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet revoked = kit.RedeemOffline(key);
            kit.Grants.RevokeAsync(GrantOf(kit, revoked).GrantId, OidcTokenKit.Now).GetAwaiter().GetResult();
            TokenResult afterRevoke = kit.UseRefresh(OidcTokenKit.RefreshForm(revoked.RefreshToken!), kit.ProofNow(key));

            TokenSet unheld = kit.RedeemOffline(key);
            kit.Credentials.Remove(OidcTokenKit.Handle, OidcTokenKit.CredentialId);
            TokenResult afterRemoval = kit.UseRefresh(OidcTokenKit.RefreshForm(unheld.RefreshToken!), kit.ProofNow(key));
            GrantRecord unheldGrant = GrantOf(kit, unheld);
            return new EndOutcome(afterRevoke, afterRemoval, unheldGrant);
        })
        .TheTest
        .ShouldPass<EndOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a revoked grant can't be refreshed ({outcome.AfterRevoke.Error})", outcome.AfterRevoke.Status == 400 && outcome.AfterRevoke.Error == TokenErrors.InvalidGrant);
            because.ItsTrue($"nor one whose passkey was removed ({outcome.AfterRemoval.Error} {outcome.AfterRemoval.ErrorDescription})", outcome.AfterRemoval.Status == 400 && outcome.AfterRemoval.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and that grant is revoked", outcome.UnheldGrant.RevokedAt is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetAnUnusedTokenExpireAfterThirtyDays()
    {
        When.A<OidcTokenKit>("waits past 30 days, then refreshes (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet early = kit.RedeemOffline(key);
            TokenSet late = kit.RedeemOffline(key);
            kit.Clock.Advance(RefreshTokens.Lifetime - TimeSpan.FromSeconds(1));
            TokenResult justInTime = kit.UseRefresh(OidcTokenKit.RefreshForm(early.RefreshToken!), kit.ProofNow(key));
            kit.Clock.Advance(TimeSpan.FromSeconds(1));
            TokenResult expired = kit.UseRefresh(OidcTokenKit.RefreshForm(late.RefreshToken!), kit.ProofNow(key));
            return new ExpiryOutcome(justInTime, expired);
        })
        .TheTest
        .ShouldPass<ExpiryOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a token works one second before 30 days ({outcome.JustInTime.Error})", outcome.JustInTime.Status == 200);
            because.ItsTrue($"and not at 30 days ({outcome.Expired.Error})", outcome.Expired.Status == 400 && outcome.Expired.Error == TokenErrors.InvalidGrant);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NarrowTheScopeWhenAsked()
    {
        When.A<OidcTokenKit>("refreshes asking for openid only, then with no scope (bam.useraccounts#112)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            TokenResult narrowed = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!, scope: "openid"), kit.ProofNow(key));
            TokenResult full = kit.UseRefresh(OidcTokenKit.RefreshForm(narrowed.Tokens!.RefreshToken!), kit.ProofNow(key));
            return new NarrowOutcome(narrowed, full, kit.Keys.Verify(narrowed.Tokens.AccessToken, OidcTokenIssuer.AccessTokenType));
        })
        .TheTest
        .ShouldPass<NarrowOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the narrowed refresh succeeds ({outcome.Narrowed.Error})", outcome.Narrowed.Status == 200);
            because.ItsTrue("with only openid in the answer and the token", outcome.Narrowed.Tokens!.Scope == "openid" && outcome.Access!.PayloadString("scope") == "openid");
            because.ItsTrue("and the grant itself keeps its scopes", outcome.Full.Status == 200 && outcome.Full.Tokens!.Scope == "openid profile offline_access");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefreshForAnActorClientOnlyWithItsAssertionAndKey()
    {
        When.A<OidcTokenKit>("an actor client refreshes with and without its assertion (bam.useraccounts#112, design A6)", () => new OidcTokenKit(), (kit) =>
        {
            string code = kit.Code(OidcTokenKit.ActorHandle, new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess });
            TokenResult issued = kit.Redeem(OidcTokenKit.ActorForm(code, kit.Assertion(kit.ActorKey)), kit.ProofNow(kit.ActorKey));
            TokenRequest form = OidcTokenKit.RefreshForm(issued.Tokens!.RefreshToken!, OidcTokenKit.ActorHandle);
            TokenResult noAssertion = kit.UseRefresh(form, kit.ProofNow(kit.ActorKey));
            TokenResult refreshed = kit.UseRefresh(form with { ClientAssertionType = TokenRequest.JwtBearerAssertionType, ClientAssertion = kit.Assertion(kit.ActorKey) }, kit.ProofNow(kit.ActorKey));
            return new ActorOutcome(issued, noAssertion, refreshed);
        })
        .TheTest
        .ShouldPass<ActorOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the actor gets a refresh token ({outcome.Issued.Error})", outcome.Issued.Tokens?.RefreshToken is not null);
            because.ItsTrue($"a refresh without its assertion is refused ({outcome.NoAssertion.Status} {outcome.NoAssertion.Error})", outcome.NoAssertion.Status == 401 && outcome.NoAssertion.Error == TokenErrors.InvalidClient);
            because.ItsTrue($"and one with it succeeds, since the token wasn't spent ({outcome.Refreshed.Error})", outcome.Refreshed.Status == 200 && outcome.Refreshed.Tokens!.RefreshToken is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnActorWhoseRegisteredKeyChanged()
    {
        When.A<OidcTokenKit>("an actor client rotates its registered key, then refreshes with the old one (bam.useraccounts#112, design A4)", () => new OidcTokenKit(), (kit) =>
        {
            string code = kit.Code(OidcTokenKit.ActorHandle, new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess });
            TokenResult issued = kit.Redeem(OidcTokenKit.ActorForm(code, kit.Assertion(kit.ActorKey)), kit.ProofNow(kit.ActorKey));
            using ECDsa rotated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            kit.KeySetResolver.EccPem = rotated.ExportSubjectPublicKeyInfoPem();
            TokenRequest form = OidcTokenKit.RefreshForm(issued.Tokens!.RefreshToken!, OidcTokenKit.ActorHandle) with
            {
                ClientAssertionType = TokenRequest.JwtBearerAssertionType,
                ClientAssertion = kit.Assertion(rotated),
            };
            return kit.UseRefresh(form, kit.ProofNow(kit.ActorKey));
        })
        .TheTest
        .ShouldPass<TokenResult>((because, result) =>
        {
            because.ItsTrue($"a token bound to the old key isn't refreshed ({result.Status} {result.Error})", result.Status == 401 && result.Error == TokenErrors.InvalidClient);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAJoinToARevokedFamily()
    {
        When.A<InMemoryRefreshTokenStore>("adds a rotated token after its family was revoked (bam.useraccounts#112)", () => new InMemoryRefreshTokenStore(), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            RefreshTokenRecord first = Record("h1", "fam", now);
            bool addedFirst = store.AddAsync(first, now).GetAwaiter().GetResult().Added;
            RefreshTake taken = store.TakeAsync("h1", now).GetAwaiter().GetResult();
            RefreshTake again = store.TakeAsync("h1", now).GetAwaiter().GetResult();
            store.RevokeFamilyAsync("fam", now).GetAwaiter().GetResult();
            bool addedRotated = store.AddAsync(Record("h2", "fam", now), now).GetAwaiter().GetResult().Added;
            bool addedOther = store.AddAsync(Record("h3", "other", now), now).GetAwaiter().GetResult().Added;
            store.RevokeGrantAsync("g-other", now).GetAwaiter().GetResult();
            RefreshTake otherAfterGrantRevoke = store.TakeAsync("h3", now).GetAwaiter().GetResult();
            return new StoreOutcome(addedFirst, taken, again, addedRotated, addedOther, otherAfterGrantRevoke);
        })
        .TheTest
        .ShouldPass<StoreOutcome>((because, outcome) =>
        {
            because.ItsTrue("the first token is added and taken once", outcome.AddedFirst && outcome.Taken.Outcome == RefreshTakeOutcome.Taken);
            because.ItsTrue("a second take is reuse", outcome.Again.Outcome == RefreshTakeOutcome.Reused);
            because.ItsTrue("a token can't join a revoked family", !outcome.AddedRotated);
            because.ItsTrue("other families are unaffected", outcome.AddedOther);
            because.ItsTrue("revoking a grant ends its tokens", outcome.OtherAfterGrantRevoke.Outcome == RefreshTakeOutcome.Invalid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ForgetATokenAtItsExpiry()
    {
        When.A<InMemoryRefreshTokenStore>("takes a token just before and at its expiry (bam.useraccounts#112)", () => new InMemoryRefreshTokenStore(), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            store.AddAsync(Record("early", "fam-early", now), now).GetAwaiter().GetResult();
            store.AddAsync(Record("late", "fam-late", now), now).GetAwaiter().GetResult();
            RefreshTake justBefore = store.TakeAsync("early", now + RefreshTokens.Lifetime - TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
            RefreshTake atExpiry = store.TakeAsync("late", now + RefreshTokens.Lifetime).GetAwaiter().GetResult();
            return new ExpiredTakeOutcome(justBefore, atExpiry, store.Count);
        })
        .TheTest
        .ShouldPass<ExpiredTakeOutcome>((because, outcome) =>
        {
            because.ItsTrue("a token is taken a second before its expiry", outcome.JustBefore.Outcome == RefreshTakeOutcome.Taken);
            because.ItsTrue("and is invalid at its expiry, whatever its grant says", outcome.AtExpiry.Outcome == RefreshTakeOutcome.Invalid);
            because.ItsTrue($"and expired tokens leave the store ({outcome.Left} held)", outcome.Left == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void TakeATokenOnceUnderConcurrentUse()
    {
        When.A<InMemoryRefreshTokenStore>("takes one token from 16 threads at once (bam.useraccounts#112)", () => new InMemoryRefreshTokenStore(), (store) =>
        {
            store.AddAsync(Record("h", "fam", OidcTokenKit.Now), OidcTokenKit.Now).GetAwaiter().GetResult();
            RefreshTake[] takes = Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => store.TakeAsync("h", OidcTokenKit.Now)))).GetAwaiter().GetResult();
            return takes.Count(take => take.Outcome == RefreshTakeOutcome.Taken);
        })
        .TheTest
        .ShouldPass<int>((because, taken) =>
        {
            because.ItsTrue($"exactly one take succeeds ({taken})", taken == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveTheTokenUsableWhenARefreshFailsBeforeItsCommit()
    {
        When.A<OidcTokenKit>("refreshes while the profile store throws once, then asks for a scope too many, retrying each time (#159 review)", () => new OidcTokenKit(), (kit) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            kit.People.FailNext = 1;
            string? thrown = null;
            try
            {
                kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            }
            catch (InvalidOperationException ex)
            {
                thrown = ex.Message;
            }

            TokenResult afterOutage = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            TokenResult wider = kit.UseRefresh(OidcTokenKit.RefreshForm(afterOutage.Tokens!.RefreshToken!, scope: "openid email"), kit.ProofNow(key));
            TokenResult afterScope = kit.UseRefresh(OidcTokenKit.RefreshForm(afterOutage.Tokens!.RefreshToken!), kit.ProofNow(key));
            GrantRecord grant = kit.Grants.FindAsync(kit.Keys.Verify(afterScope.Tokens!.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!).GetAwaiter().GetResult()!;
            return new RetryOutcome(thrown, afterOutage, wider, afterScope, grant.LiveAt(kit.Clock.GetUtcNow()));
        })
        .TheTest
        .ShouldPass<RetryOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the outage reaches the endpoint, which answers 503 ({outcome.Thrown})", outcome.Thrown is not null);
            because.ItsTrue($"the retry with the same token succeeds ({outcome.AfterOutage.Status} {outcome.AfterOutage.Error})", outcome.AfterOutage.Status == 200 && outcome.AfterOutage.Tokens!.RefreshToken is not null);
            because.ItsTrue($"a scope too many is refused ({outcome.Wider.Status} {outcome.Wider.Error})", outcome.Wider.Status == 400 && outcome.Wider.Error == TokenErrors.InvalidScope);
            because.ItsTrue($"and the retry without it succeeds ({outcome.AfterScope.Status} {outcome.AfterScope.Error})", outcome.AfterScope.Status == 200);
            because.ItsTrue("the grant is still live", outcome.GrantLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndAGrantWhoseFamilyReachesItsLimit()
    {
        When.A<InMemoryRefreshTokenStore>("fills a family to its limit of three, then replays a spent token (#159 review)", () => new InMemoryRefreshTokenStore(maxTokensPerFamily: 3), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            bool[] added = new[] { "h1", "h2", "h3" }.Select(hash => store.AddAsync(Record(hash, "fam", now), now).GetAwaiter().GetResult().Added).ToArray();
            store.TakeAsync("h1", now).GetAwaiter().GetResult();
            RefreshTake replay = store.FindAsync("h1", now).GetAwaiter().GetResult();
            RefreshRoom room = store.RoomAsync(Record("h3", "fam", now), now).GetAwaiter().GetResult().Room;
            bool addedFourth = store.AddAsync(Record("h4", "fam", now), now).GetAwaiter().GetResult().Added;
            RefreshTake afterLimit = store.FindAsync("h3", now).GetAwaiter().GetResult();
            bool other = store.AddAsync(Record("o1", "other", now), now).GetAwaiter().GetResult().Added;
            return new FamilyLimitOutcome(added.All(ok => ok), replay, room, addedFourth, afterLimit, other, store.Count);
        })
        .TheTest
        .ShouldPass<FamilyLimitOutcome>((because, outcome) =>
        {
            because.ItsTrue("three tokens fit", outcome.AddedThree);
            because.ItsTrue("a spent token is still known as reuse at the limit", outcome.Replay.Outcome == RefreshTakeOutcome.Reused);
            because.ItsTrue($"the full family is told to end its grant ({outcome.Room})", outcome.Room == RefreshRoom.OwnerFull);
            because.ItsTrue("a fourth isn't added", !outcome.AddedFourth);
            because.ItsTrue("and the family is revoked whole, not trimmed", outcome.AfterLimit.Outcome == RefreshTakeOutcome.Invalid);
            because.ItsTrue($"other families are unaffected, and the revoked one's records are gone ({outcome.Count})", outcome.Other && outcome.Count == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CountAPersonsTokensPerClient()
    {
        When.A<InMemoryRefreshTokenStore>("fills one person's limit of three with one client, then asks for room for each of that client's families and for another client (#159 review r2)", () => new InMemoryRefreshTokenStore(maxTokensPerOwner: 3), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            store.AddAsync(Record("a1", "big", now), now).GetAwaiter().GetResult();
            store.AddAsync(Record("a2", "big", now), now).GetAwaiter().GetResult();
            store.AddAsync(Record("b1", "small", now), now).GetAwaiter().GetResult();
            RefreshRoomResult otherClient = store.RoomAsync(Record("c1", "elsewhere", now) with { ClientId = "other" }, now).GetAwaiter().GetResult();
            RefreshRoomResult small = store.RoomAsync(Record("b1", "small", now), now).GetAwaiter().GetResult();
            RefreshTake bigAfter = store.FindAsync("a1", now).GetAwaiter().GetResult();
            return new OwnerOutcome(otherClient, small, bigAfter);
        })
        .TheTest
        .ShouldPass<OwnerOutcome>((because, outcome) =>
        {
            because.ItsTrue($"another client of the same person has room and sheds nothing ({outcome.OtherClient.Room}, {outcome.OtherClient.Shed.Count})", outcome.OtherClient.Room == RefreshRoom.Available && outcome.OtherClient.Shed.Count == 0);
            because.ItsTrue($"the lighter family gets room ({outcome.Small.Room})", outcome.Small.Room == RefreshRoom.Available);
            because.ItsTrue("by shedding the same client's largest family, whose grant the caller ends", outcome.Small.Shed.Count == 1 && outcome.Small.Shed[0].FamilyId == "big" && outcome.BigAfter.Outcome == RefreshTakeOutcome.Invalid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShedTheHeaviestHolderWhenTheStoreIsFull()
    {
        When.A<InMemoryRefreshTokenStore>("fills a store of four with three tokens of one holder and one of another, then asks for room for each (#159 review r2)", () => new InMemoryRefreshTokenStore(maxTokens: 4), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            foreach (string hash in new[] { "m1", "m2", "m3" })
            {
                store.AddAsync(Record(hash, "heavy", now) with { Handle = "mallory" }, now).GetAwaiter().GetResult();
            }

            store.AddAsync(Record("l1", "light", now), now).GetAwaiter().GetResult();
            RefreshRoomResult light = store.RoomAsync(Record("l1", "light", now), now).GetAwaiter().GetResult();
            RefreshTake heavyAfter = store.FindAsync("m1", now).GetAwaiter().GetResult();
            InMemoryRefreshTokenStore second = new InMemoryRefreshTokenStore(maxTokens: 2);
            second.AddAsync(Record("x1", "own", now), now).GetAwaiter().GetResult();
            second.AddAsync(Record("x2", "own", now), now).GetAwaiter().GetResult();
            RefreshRoomResult heaviestAsks = second.RoomAsync(Record("x2", "own", now), now).GetAwaiter().GetResult();
            return new ShedOutcome(light, heavyAfter, heaviestAsks, store.Count);
        })
        .TheTest
        .ShouldPass<ShedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a light holder's refresh still gets room in a full store ({outcome.Light.Room})", outcome.Light.Room == RefreshRoom.Available);
            because.ItsTrue("because the heaviest holder's family is shed, and named for its grant to end", outcome.Light.Shed.Count == 1 && outcome.Light.Shed[0].Handle == "mallory" && outcome.HeavyAfter.Outcome == RefreshTakeOutcome.Invalid);
            because.ItsTrue($"leaving the light holder's token ({outcome.Count} held)", outcome.Count == 1);
            because.ItsTrue($"when the heaviest holder is the one asking, its own grant ends ({outcome.HeaviestAsks.Room})", outcome.HeaviestAsks.Room == RefreshRoom.OwnerFull && outcome.HeaviestAsks.Shed.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetALightPersonRefreshWhenTheStoreIsFull()
    {
        When.A<string>("refreshes while another holder fills the store (#159 review r2)", () => "full", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(refreshStore: new InMemoryRefreshTokenStore(maxTokens: 3));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            DateTimeOffset now = kit.Clock.GetUtcNow();
            kit.RefreshStore.AddAsync(Record("m1", "heavy", now) with { Handle = "mallory", GrantId = "g-mallory" }, now).GetAwaiter().GetResult();
            kit.RefreshStore.AddAsync(Record("m2", "heavy", now) with { Handle = "mallory", GrantId = "g-mallory" }, now).GetAwaiter().GetResult();
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            RefreshTake heavy = kit.RefreshStore.FindAsync("m2", now).GetAwaiter().GetResult();
            return new LightOutcome(refreshed, heavy);
        })
        .TheTest
        .ShouldPass<LightOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the light person's refresh succeeds ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 200);
            because.ItsTrue("and the heavy holder's family is the one shed", outcome.Heavy.Outcome == RefreshTakeOutcome.Invalid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheGrantWhenARotatedTokenCantBeStored()
    {
        When.A<string>("refreshes where the store refuses the rotated token after the room check passed (#159 review r2)", () => "refused", (_) =>
        {
            RefusingAddStore? refusing = null;
            OidcTokenKit kit = new OidcTokenKit(wrapRefreshStore: inner => refusing = new RefusingAddStore(inner));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string grantId = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            refusing!.Refuse = true;
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            GrantRecord grant = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!;
            return new EndedOutcome(refreshed, grant.LiveAt(kit.Clock.GetUtcNow()));
        })
        .TheTest
        .ShouldPass<EndedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the refresh is refused ({outcome.Result.Status} {outcome.Result.Error})", outcome.Result.Status == 400 && outcome.Result.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and the just-extended grant isn't left live without a token", !outcome.GrantLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReplaceOnlyTheSameClientsGrantAtThePersonLimit()
    {
        When.A<string>("redeems offline_access codes for one person with a limit of one grant, at one client and then another (#159 review r2)", () => "person limit", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(maxGrantsPerPerson: 1);
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string firstGrant = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            string otherCode = kit.Code("other", new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess }, redirect: OidcTokenKit.OtherRedirect);
            TokenResult other = kit.Redeem(OidcTokenKit.Form(otherCode, "other", OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            bool firstLiveAfterOther = kit.Grants.FindAsync(firstGrant).GetAwaiter().GetResult()?.LiveAt(kit.Clock.GetUtcNow()) == true;
            TokenSet second = kit.RedeemOffline(key);
            bool firstGoneAfterSame = kit.Grants.FindAsync(firstGrant).GetAwaiter().GetResult() is null && kit.RefreshStore.Count == 1;
            TokenResult oldRefresh = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            TokenResult newRefresh = kit.UseRefresh(OidcTokenKit.RefreshForm(second.RefreshToken!), kit.ProofNow(key));
            return new PersonGrantOutcome(other, firstLiveAfterOther, firstGoneAfterSame, oldRefresh, newRefresh);
        })
        .TheTest
        .ShouldPass<PersonGrantOutcome>((because, outcome) =>
        {
            because.ItsTrue($"another client's grant is refused, telling it to sign in again, not made by dropping the first, which is within its share ({outcome.Other.Status} {outcome.Other.Error})", outcome.Other.Status == 400 && outcome.Other.Error == TokenErrors.InvalidGrant && outcome.Other.RetryAfter is null);
            because.ItsTrue("and the first client's grant stays live", outcome.FirstLiveAfterOther);
            because.ItsTrue("a new grant to the same client replaces its oldest, and drops its refresh tokens", outcome.FirstGoneAfterSame);
            because.ItsTrue($"whose refresh token no longer works ({outcome.OldRefresh.Status} {outcome.OldRefresh.Error})", outcome.OldRefresh.Status == 400);
            because.ItsTrue($"while the new one does ({outcome.NewRefresh.Status} {outcome.NewRefresh.Error})", outcome.NewRefresh.Status == 200);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheOldGrantWhenANewSignInShedsItsFamily()
    {
        When.A<string>("signs in twice to one client with a per-person-and-client limit of one token (#159 review r2)", () => "owner limit", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(refreshStore: new InMemoryRefreshTokenStore(maxTokensPerOwner: 1));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string firstGrant = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            TokenSet second = kit.RedeemOffline(key);
            string secondGrant = kit.Keys.Verify(second.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            DateTimeOffset now = kit.Clock.GetUtcNow();
            return new TwoGrantsOutcome(second.RefreshToken is not null, kit.Grants.FindAsync(firstGrant).GetAwaiter().GetResult()!.LiveAt(now), kit.Grants.FindAsync(secondGrant).GetAwaiter().GetResult()!.LiveAt(now));
        })
        .TheTest
        .ShouldPass<TwoGrantsOutcome>((because, outcome) =>
        {
            because.ItsTrue("the second sign-in gets a refresh token", outcome.SecondHasToken);
            because.ItsTrue("the first grant, whose family was shed, is ended rather than left live without tokens", !outcome.FirstLive);
            because.ItsTrue("and the second is live", outcome.SecondLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheGrantOfAFamilyShedByARefresh()
    {
        When.A<string>("refreshes one grant while the same person and client's other, larger family fills their limit (#159 review r2)", () => "shed at refresh", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(refreshStore: new InMemoryRefreshTokenStore(maxTokensPerOwner: 3));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string firstGrant = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            TokenSet second = kit.RedeemOffline(key);
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(second.RefreshToken!), kit.ProofNow(key));
            bool firstLive = kit.Grants.FindAsync(firstGrant).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            return new ShedAtRefreshOutcome(refreshed, firstLive);
        })
        .TheTest
        .ShouldPass<ShedAtRefreshOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the lighter family's refresh succeeds ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 200);
            because.ItsTrue("and the larger family's grant, which was shed, is ended", !outcome.FirstLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndAGrantShedWhenTheRotatedTokenIsStored()
    {
        When.A<string>("refreshes where storing the rotated token sheds another grant's family, as a concurrent fill between the room check and the add would (#159 review r2)", () => "shed at add", (_) =>
        {
            ShedOnAddStore? shedding = null;
            OidcTokenKit kit = new OidcTokenKit(wrapRefreshStore: inner => shedding = new ShedOnAddStore(inner));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet victim = kit.RedeemOffline(key);
            string victimGrant = kit.Keys.Verify(victim.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            TokenSet mine = kit.RedeemOffline(key);
            shedding!.ShedNext = Record("x", "victim-family", kit.Clock.GetUtcNow()) with { GrantId = victimGrant };
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(mine.RefreshToken!), kit.ProofNow(key));
            bool victimLive = kit.Grants.FindAsync(victimGrant).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            return new ShedAtRefreshOutcome(refreshed, victimLive);
        })
        .TheTest
        .ShouldPass<ShedAtRefreshOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the refresh succeeds ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 200);
            because.ItsTrue("and the grant whose family the add shed is ended", !outcome.FirstLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndANewGrantWhoseRefreshTokenCantBeStored()
    {
        When.A<string>("signs in with offline_access while the store refuses the token, then signs in to another client with a limit of one grant (#159 review r2)", () => "mint refused", (_) =>
        {
            RefusingAddStore? refusing = null;
            OidcTokenKit kit = new OidcTokenKit(wrapRefreshStore: inner => refusing = new RefusingAddStore(inner), maxGrantsPerPerson: 1);
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            refusing!.Refuse = true;
            string code = kit.Code(scopes: new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess });
            TokenResult refused = kit.Redeem(OidcTokenKit.Form(code), kit.ProofNow(key));
            refusing.Refuse = false;
            string otherCode = kit.Code("other", new[] { OidcScopes.OpenId }, redirect: OidcTokenKit.OtherRedirect);
            TokenResult other = kit.Redeem(OidcTokenKit.Form(otherCode, "other", OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            return new MintRefusedOutcome(refused, other);
        })
        .TheTest
        .ShouldPass<MintRefusedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the sign-in is told to start again, not to retry a spent code ({outcome.Refused.Status} {outcome.Refused.Error})", outcome.Refused.Status == 400 && outcome.Refused.Error == TokenErrors.InvalidGrant && outcome.Refused.RetryAfter is null);
            because.ItsTrue($"and leaves no live grant behind: the next sign-in, to another client, has room ({outcome.Other.Status} {outcome.Other.Error})", outcome.Other.Status == 200);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MakeTheClientOverItsShareGiveWay()
    {
        When.A<string>("fills a person's limit of four grants with one grant to client other and three to client sample, then signs in to a third client (#159 review r3)", () => "fair share", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(maxGrantsPerPerson: 4);
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string otherCode = kit.Code("other", new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess }, redirect: OidcTokenKit.OtherRedirect);
            TokenResult other = kit.Redeem(OidcTokenKit.Form(otherCode, "other", OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            TokenSet heavyOldest = kit.RedeemOffline(key);
            string heavyOldestGrant = kit.Keys.Verify(heavyOldest.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            kit.RedeemOffline(key);
            kit.RedeemOffline(key);
            string thirdCode = kit.Code("third", new[] { OidcScopes.OpenId }, redirect: OidcTokenKit.ThirdRedirect);
            TokenResult third = kit.Redeem(OidcTokenKit.Form(thirdCode, "third", OidcTokenKit.ThirdRedirect), kit.ProofNow(key));
            bool heavyOldestGone = kit.Grants.FindAsync(heavyOldestGrant).GetAwaiter().GetResult() is null;
            TokenResult otherRefresh = kit.UseRefresh(OidcTokenKit.RefreshForm(other.Tokens!.RefreshToken!, "other"), kit.ProofNow(key));
            return new FairShareOutcome(third, heavyOldestGone, otherRefresh);
        })
        .TheTest
        .ShouldPass<FairShareOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the third client's sign-in succeeds ({outcome.Third.Status} {outcome.Third.Error})", outcome.Third.Status == 200);
            because.ItsTrue("by dropping the oldest grant of the client holding more than its share", outcome.HeavyOldestGone);
            because.ItsTrue($"while the client within its share keeps a live grant that refreshes ({outcome.OtherRefresh.Status} {outcome.OtherRefresh.Error})", outcome.OtherRefresh.Status == 200);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepTheQueuesBoundedByWhatIsHeld()
    {
        When.A<string>("extends one grant a thousand times, and adds then revokes five hundred token families (#159 review r3)", () => "queues", (_) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            InMemoryGrantStore grants = new InMemoryGrantStore();
            grants.AddAsync(Grant("g", now), now).GetAwaiter().GetResult();
            for (int i = 1; i <= 1000; i++)
            {
                DateTimeOffset at = now.AddSeconds(i);
                grants.ExtendAsync("g", at + RefreshTokens.Lifetime, at).GetAwaiter().GetResult();
            }

            int grantQueue = grants.QueuedCount;
            InMemoryRefreshTokenStore tokens = new InMemoryRefreshTokenStore();
            for (int i = 0; i < 500; i++)
            {
                tokens.AddAsync(Record("h" + i, "f" + i, now), now).GetAwaiter().GetResult();
                tokens.RevokeFamilyAsync("f" + i, now).GetAwaiter().GetResult();
            }

            bool grantStillLive = grants.FindAsync("g").GetAwaiter().GetResult()?.LiveAt(now + RefreshTokens.Lifetime) == true;
            int queuedInWindow = tokens.QueuedCount;
            bool joinInWindow = tokens.AddAsync(Record("late", "f0", now), now + InMemoryRefreshTokenStore.RevokedFamilyMemory - TimeSpan.FromSeconds(1)).GetAwaiter().GetResult().Added;
            DateTimeOffset after = now + InMemoryRefreshTokenStore.RevokedFamilyMemory;
            tokens.FindAsync("nothing", after).GetAwaiter().GetResult();
            return new QueueOutcome(grantQueue, grantStillLive, queuedInWindow, tokens.Count, joinInWindow, tokens.QueuedCount);
        })
        .TheTest
        .ShouldPass<QueueOutcome>((because, outcome) =>
        {
            because.ItsTrue($"an extended grant keeps one queue entry ({outcome.GrantQueue})", outcome.GrantQueue == 1);
            because.ItsTrue("and still lives to its latest expiry", outcome.GrantStillLive);
            because.ItsTrue($"revoked families' token entries are compacted away ({outcome.TokenQueue} queued: 500 recently revoked ids plus at most 64 stale, {outcome.TokensHeld} held)", outcome.TokensHeld == 0 && outcome.TokenQueue <= 500 + 64 + 1);
            because.ItsTrue("a family revoked a moment ago still can't be joined", !outcome.JoinInWindow);
            because.ItsTrue($"and revoked ids are forgotten after the in-flight window ({outcome.QueuedAfter} queued)", outcome.QueuedAfter <= 64);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CountEveryGrantAfterMakingRoom()
    {
        When.A<string>("adds three grants for one person with a limit of one, and with a limit of two revokes both then adds three (#159 review r4)", () => "counted", (_) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            InMemoryGrantStore one = new InMemoryGrantStore(maxGrantsPerPerson: 1);
            foreach (string id in new[] { "a", "b", "c" })
            {
                one.AddAsync(Grant(id, now), now).GetAwaiter().GetResult();
            }

            InMemoryGrantStore two = new InMemoryGrantStore(maxGrantsPerPerson: 2);
            two.AddAsync(Grant("r1", now), now).GetAwaiter().GetResult();
            two.AddAsync(Grant("r2", now), now).GetAwaiter().GetResult();
            two.RevokeAsync("r1", now).GetAwaiter().GetResult();
            two.RevokeAsync("r2", now).GetAwaiter().GetResult();
            foreach (string id in new[] { "n1", "n2", "n3" })
            {
                two.AddAsync(Grant(id, now), now).GetAwaiter().GetResult();
            }

            int liveOne = new[] { "a", "b", "c" }.Count(id => one.FindAsync(id).GetAwaiter().GetResult()?.LiveAt(now) == true);
            int liveTwo = new[] { "n1", "n2", "n3" }.Count(id => two.FindAsync(id).GetAwaiter().GetResult()?.LiveAt(now) == true);
            return new CountedOutcome(liveOne, one.Count, liveTwo, two.Count);
        })
        .TheTest
        .ShouldPass<CountedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a limit of one leaves one live grant ({outcome.LiveOne} live, {outcome.HeldOne} held)", outcome.LiveOne == 1 && outcome.HeldOne == 1);
            because.ItsTrue($"after every grant was revoked, new ones are still counted ({outcome.LiveTwo} live, {outcome.HeldTwo} held)", outcome.LiveTwo == 2 && outcome.HeldTwo == 2);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BoundGrantsPerPersonAndKeepExtendedOnes()
    {
        When.A<string>("adds three grants for one person with a limit of two, and extends one past its first expiry (#159 review)", () => "grants", (_) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            InMemoryGrantStore store = new InMemoryGrantStore(maxGrantsPerPerson: 2);
            store.AddAsync(Grant("g1", now), now).GetAwaiter().GetResult();
            store.AddAsync(Grant("g2", now), now).GetAwaiter().GetResult();
            store.AddAsync(Grant("g3", now) with { Handle = "bob" }, now).GetAwaiter().GetResult();
            store.AddAsync(Grant("g4", now), now).GetAwaiter().GetResult();
            bool oldestGone = store.FindAsync("g1").GetAwaiter().GetResult() is null;
            bool othersKept = store.FindAsync("g2").GetAwaiter().GetResult() is not null && store.FindAsync("g3").GetAwaiter().GetResult() is not null;
            store.ExtendAsync("g2", now.AddMinutes(30), now).GetAwaiter().GetResult();
            DateTimeOffset later = now.AddMinutes(15);
            store.AddAsync(Grant("g5", later) with { Handle = "carol" }, later).GetAwaiter().GetResult();
            bool extendedKept = store.FindAsync("g2").GetAwaiter().GetResult() is not null;
            bool expiredGone = store.FindAsync("g4").GetAwaiter().GetResult() is null && store.FindAsync("g3").GetAwaiter().GetResult() is null;
            DateTimeOffset afterExtension = now.AddMinutes(31);
            store.AddAsync(Grant("g6", afterExtension) with { Handle = "dave" }, afterExtension).GetAwaiter().GetResult();
            bool extendedGoneLater = store.FindAsync("g2").GetAwaiter().GetResult() is null;
            return new GrantLimitOutcome(oldestGone, othersKept, extendedKept, expiredGone, extendedGoneLater);
        })
        .TheTest
        .ShouldPass<GrantLimitOutcome>((because, outcome) =>
        {
            because.ItsTrue("a third grant for one person drops their oldest", outcome.OldestGone);
            because.ItsTrue("and keeps the rest, and other people's", outcome.OthersKept);
            because.ItsTrue("an extended grant isn't dropped at its first expiry", outcome.ExtendedKept);
            because.ItsTrue("grants past their expiry are dropped through the queue", outcome.ExpiredGone);
            because.ItsTrue("and an extended grant is dropped once its new expiry passes", outcome.ExtendedGoneLater);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheGrantWhenARefreshFindsItsFamilyFull()
    {
        When.A<string>("refreshes a grant whose family already holds its limit of one token (#159 review)", () => "family full", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit(refreshStore: new InMemoryRefreshTokenStore(maxTokensPerFamily: 1));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string grantId = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            GrantRecord grant = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!;
            return new EndedOutcome(refreshed, grant.LiveAt(kit.Clock.GetUtcNow()));
        })
        .TheTest
        .ShouldPass<EndedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the refresh is refused ({outcome.Result.Status} {outcome.Result.Error})", outcome.Result.Status == 400 && outcome.Result.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and the grant is ended whole, not left live without tokens", !outcome.GrantLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void TreatASpendBetweenLookupAndTakeAsReuse()
    {
        When.A<string>("refreshes while another refresh spends the same token between the lookup and the take (#159 review)", () => "race", (_) =>
        {
            RacingRefreshStore? racing = null;
            OidcTokenKit kit = new OidcTokenKit(wrapRefreshStore: inner => racing = new RacingRefreshStore(inner));
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet first = kit.RedeemOffline(key);
            string grantId = kit.Keys.Verify(first.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;
            racing!.Armed = true;
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(first.RefreshToken!), kit.ProofNow(key));
            GrantRecord grant = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!;
            return new EndedOutcome(refreshed, grant.LiveAt(kit.Clock.GetUtcNow()));
        })
        .TheTest
        .ShouldPass<EndedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the refresh is refused ({outcome.Result.Status} {outcome.Result.Error})", outcome.Result.Status == 400 && outcome.Result.Error == TokenErrors.InvalidGrant);
            because.ItsTrue("and two spends of one token end the grant", !outcome.GrantLive);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NeverExtendARevokedGrant()
    {
        When.A<InMemoryGrantStore>("extends live, revoked and unknown grants (bam.useraccounts#112)", () => new InMemoryGrantStore(), (store) =>
        {
            DateTimeOffset now = OidcTokenKit.Now;
            store.AddAsync(Grant("live", now), now).GetAwaiter().GetResult();
            store.AddAsync(Grant("revoked", now), now).GetAwaiter().GetResult();
            bool revokedFound = store.RevokeAsync("revoked", now).GetAwaiter().GetResult();
            bool unknownFound = store.RevokeAsync("nobody", now).GetAwaiter().GetResult();
            GrantRecord? live = store.ExtendAsync("live", now.AddDays(30), now).GetAwaiter().GetResult();
            GrantRecord? earlier = store.ExtendAsync("live", now.AddDays(1), now).GetAwaiter().GetResult();
            GrantRecord? revoked = store.ExtendAsync("revoked", now.AddDays(30), now).GetAwaiter().GetResult();
            GrantRecord? unknown = store.ExtendAsync("nobody", now.AddDays(30), now).GetAwaiter().GetResult();
            return new ExtendOutcome(revokedFound, unknownFound, live, earlier, revoked, unknown);
        })
        .TheTest
        .ShouldPass<ExtendOutcome>((because, outcome) =>
        {
            because.ItsTrue("revoking finds a held grant and not an unknown one", outcome.RevokedFound && !outcome.UnknownFound);
            because.ItsTrue("a live grant is extended", outcome.Live?.ExpiresAt == OidcTokenKit.Now.AddDays(30));
            because.ItsTrue("an earlier expiry doesn't shorten it", outcome.Earlier?.ExpiresAt == OidcTokenKit.Now.AddDays(30));
            because.ItsTrue("a revoked or unknown grant isn't extended", outcome.Revoked is null && outcome.Unknown is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static GrantRecord GrantOf(OidcTokenKit kit, TokenSet tokens)
    {
        CompactJws access = kit.Keys.Verify(tokens.AccessToken, OidcTokenIssuer.AccessTokenType) ?? throw new InvalidOperationException("access token doesn't verify");
        return kit.Grants.FindAsync(access.PayloadString("sid")!).GetAwaiter().GetResult() ?? throw new InvalidOperationException("no grant");
    }

    private static string Answer(TokenResult result) => $"{result.Status} {result.Error}";

    private static RefreshTokenRecord Record(string hash, string family, DateTimeOffset now) => new RefreshTokenRecord
    {
        TokenHash = hash,
        FamilyId = family,
        GrantId = "g-" + family,
        Handle = OidcTokenKit.Handle,
        ClientId = "sample",
        Jkt = "jkt",
        IssuedAt = now,
        ExpiresAt = now + RefreshTokens.Lifetime,
    };

    private static GrantRecord Grant(string id, DateTimeOffset now) => new GrantRecord
    {
        GrantId = id,
        Handle = OidcTokenKit.Handle,
        ClientId = "sample",
        Resource = OidcAuthorizationShould.Resource,
        Scopes = new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess },
        Jkt = "jkt",
        CredentialId = OidcTokenKit.CredentialId,
        CodeHash = "code-" + id,
        Created = now,
        ExpiresAt = now.AddMinutes(10),
        AuthTime = now,
    };

    private sealed record RetryOutcome(string? Thrown, TokenResult AfterOutage, TokenResult Wider, TokenResult AfterScope, bool GrantLive);

    private sealed record FamilyLimitOutcome(bool AddedThree, RefreshTake Replay, RefreshRoom Room, bool AddedFourth, RefreshTake AfterLimit, bool Other, int Count);

    private sealed record OwnerOutcome(RefreshRoomResult OtherClient, RefreshRoomResult Small, RefreshTake BigAfter);

    private sealed record ShedOutcome(RefreshRoomResult Light, RefreshTake HeavyAfter, RefreshRoomResult HeaviestAsks, int Count);

    private sealed record LightOutcome(TokenResult Refreshed, RefreshTake Heavy);

    private sealed record PersonGrantOutcome(TokenResult Other, bool FirstLiveAfterOther, bool FirstGoneAfterSame, TokenResult OldRefresh, TokenResult NewRefresh);

    private sealed record ShedAtRefreshOutcome(TokenResult Refreshed, bool FirstLive);

    private sealed record MintRefusedOutcome(TokenResult Refused, TokenResult Other);

    private sealed record FairShareOutcome(TokenResult Third, bool HeavyOldestGone, TokenResult OtherRefresh);

    private sealed record QueueOutcome(int GrantQueue, bool GrantStillLive, int TokenQueue, int TokensHeld, bool JoinInWindow, int QueuedAfter);

    private sealed record CountedOutcome(int LiveOne, int HeldOne, int LiveTwo, int HeldTwo);

    private sealed record TwoGrantsOutcome(bool SecondHasToken, bool FirstLive, bool SecondLive);

    private sealed record GrantLimitOutcome(bool OldestGone, bool OthersKept, bool ExtendedKept, bool ExpiredGone, bool ExtendedGoneLater);

    private sealed record EndedOutcome(TokenResult Result, bool GrantLive);

    private sealed record IssueOutcome(TokenSet Without, TokenSet Offline, GrantRecord ShortGrant, GrantRecord LongGrant, RefreshTake Stored, RefreshTake ByToken, int Count);

    private sealed record RotateOutcome(TokenSet First, TokenResult Second, TokenResult Third, CompactJws? Access, CompactJws? Id, GrantRecord Grant, KeyBinding Binding);

    private sealed record ReuseOutcome(TokenResult Rotated, TokenResult Replay, TokenResult Current, GrantRecord Grant);

    private sealed record BadOutcome(Dictionary<string, string> Results);

    private sealed record StolenOutcome(TokenResult OtherKey, TokenResult AfterOtherKey, bool KeyRevokedAtOnce, TokenResult OtherClient, TokenResult AfterOtherClient, bool ClientRevokedAtOnce);

    private sealed record EndOutcome(TokenResult AfterRevoke, TokenResult AfterRemoval, GrantRecord UnheldGrant);

    private sealed record ExpiryOutcome(TokenResult JustInTime, TokenResult Expired);

    private sealed record NarrowOutcome(TokenResult Narrowed, TokenResult Full, CompactJws? Access);

    private sealed record ActorOutcome(TokenResult Issued, TokenResult NoAssertion, TokenResult Refreshed);

    private sealed record ExpiredTakeOutcome(RefreshTake JustBefore, RefreshTake AtExpiry, int Left);

    private sealed record StoreOutcome(bool AddedFirst, RefreshTake Taken, RefreshTake Again, bool AddedRotated, bool AddedOther, RefreshTake OtherAfterGrantRevoke);

    private sealed record ExtendOutcome(bool RevokedFound, bool UnknownFound, GrantRecord? Live, GrantRecord? Earlier, GrantRecord? Revoked, GrantRecord? Unknown);

    private sealed record NoOfflineOutcome(TokenResult Result, GrantRecord? Grant, int RefreshHeld);

    private sealed record WithdrawnOutcome(TokenResult Refreshed, TokenResult Redeemed, TokenResult Stolen, bool SecondEnded, bool FirstEnded, bool FamilyGone, TokenResult Revived);

    private sealed record RegisteredOfflineOutcome(bool With, bool Without);
}
