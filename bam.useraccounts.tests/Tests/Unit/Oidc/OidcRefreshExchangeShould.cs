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
            because.ItsTrue($"a blank scope means the granted scope ({r["blank scope"]})", r["blank scope"] == "400 invalid_scope");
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
            bool addedFirst = store.AddAsync(first, now).GetAwaiter().GetResult();
            RefreshTake taken = store.TakeAsync("h1", now).GetAwaiter().GetResult();
            RefreshTake again = store.TakeAsync("h1", now).GetAwaiter().GetResult();
            store.RevokeFamilyAsync("fam", now).GetAwaiter().GetResult();
            bool addedRotated = store.AddAsync(Record("h2", "fam", now), now).GetAwaiter().GetResult();
            bool addedOther = store.AddAsync(Record("h3", "other", now), now).GetAwaiter().GetResult();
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
            return new ExpiredTakeOutcome(justBefore, atExpiry);
        })
        .TheTest
        .ShouldPass<ExpiredTakeOutcome>((because, outcome) =>
        {
            because.ItsTrue("a token is taken a second before its expiry", outcome.JustBefore.Outcome == RefreshTakeOutcome.Taken);
            because.ItsTrue("and is invalid at its expiry, whatever its grant says", outcome.AtExpiry.Outcome == RefreshTakeOutcome.Invalid);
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
    };

    private sealed record IssueOutcome(TokenSet Without, TokenSet Offline, GrantRecord ShortGrant, GrantRecord LongGrant, RefreshTake Stored, RefreshTake ByToken, int Count);

    private sealed record RotateOutcome(TokenSet First, TokenResult Second, TokenResult Third, CompactJws? Access, CompactJws? Id, GrantRecord Grant, KeyBinding Binding);

    private sealed record ReuseOutcome(TokenResult Rotated, TokenResult Replay, TokenResult Current, GrantRecord Grant);

    private sealed record BadOutcome(Dictionary<string, string> Results);

    private sealed record StolenOutcome(TokenResult OtherKey, TokenResult AfterOtherKey, bool KeyRevokedAtOnce, TokenResult OtherClient, TokenResult AfterOtherClient, bool ClientRevokedAtOnce);

    private sealed record EndOutcome(TokenResult AfterRevoke, TokenResult AfterRemoval, GrantRecord UnheldGrant);

    private sealed record ExpiryOutcome(TokenResult JustInTime, TokenResult Expired);

    private sealed record NarrowOutcome(TokenResult Narrowed, TokenResult Full, CompactJws? Access);

    private sealed record ActorOutcome(TokenResult Issued, TokenResult NoAssertion, TokenResult Refreshed);

    private sealed record ExpiredTakeOutcome(RefreshTake JustBefore, RefreshTake AtExpiry);

    private sealed record StoreOutcome(bool AddedFirst, RefreshTake Taken, RefreshTake Again, bool AddedRotated, bool AddedOther, RefreshTake OtherAfterGrantRevoke);

    private sealed record ExtendOutcome(bool RevokedFound, bool UnknownFound, GrantRecord? Live, GrantRecord? Earlier, GrantRecord? Revoked, GrantRecord? Unknown);
}
