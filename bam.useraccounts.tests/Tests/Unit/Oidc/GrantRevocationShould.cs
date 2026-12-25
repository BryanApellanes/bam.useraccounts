using System.Security.Cryptography;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC grant revocation Should", Selector = "oidcrv")]
public class GrantRevocationShould : UnitTestMenuContainer
{
    public GrantRevocationShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void RevokeTheGrantBehindARefreshToken()
    {
        When.A<string>("revokes a refresh token as the client it was issued to (RFC 7009; bam.useraccounts#112)", () => "refresh", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet tokens = kit.RedeemOffline(key);
            string grantId = GrantOf(kit, tokens);
            bool revoked = Revocation(kit).RevokeTokenAsync(tokens.RefreshToken!, "refresh_token", "sample").GetAwaiter().GetResult();
            GrantRecord grant = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!;
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(tokens.RefreshToken!), kit.ProofNow(key));
            return new RevokedOutcome(revoked, grant.LiveAt(kit.Clock.GetUtcNow()), grant.RevokedBy, refreshed);
        })
        .TheTest
        .ShouldPass<RevokedOutcome>((because, outcome) =>
        {
            because.ItsTrue("the grant is revoked", outcome.Revoked && !outcome.Live);
            because.ItsTrue($"by the client ({outcome.By})", outcome.By == GrantRevokers.Client);
            because.ItsTrue($"and the refresh token no longer works ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 400 && outcome.Refreshed.Error == TokenErrors.InvalidGrant);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeTheGrantBehindAnAccessToken()
    {
        When.A<string>("revokes an access token, with and without the hint (RFC 7009)", () => "access", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet hinted = kit.RedeemOffline(key);
            TokenSet unhinted = kit.RedeemOffline(key);
            GrantRevocation revocation = Revocation(kit);
            bool first = revocation.RevokeTokenAsync(hinted.AccessToken, "access_token", "sample").GetAwaiter().GetResult();
            bool second = revocation.RevokeTokenAsync(unhinted.AccessToken, null, "sample").GetAwaiter().GetResult();
            DateTimeOffset now = kit.Clock.GetUtcNow();
            bool bothEnded = !kit.Grants.FindAsync(GrantOf(kit, hinted)).GetAwaiter().GetResult()!.LiveAt(now) && !kit.Grants.FindAsync(GrantOf(kit, unhinted)).GetAwaiter().GetResult()!.LiveAt(now);
            int refreshLeft = kit.RefreshStore.Count;
            return new AccessOutcome(first, second, bothEnded, refreshLeft);
        })
        .TheTest
        .ShouldPass<AccessOutcome>((because, outcome) =>
        {
            because.ItsTrue("an access token revokes its grant with the hint", outcome.First);
            because.ItsTrue("and without it", outcome.Second);
            because.ItsTrue("both grants are ended", outcome.BothEnded);
            because.ItsTrue($"and their refresh tokens are gone ({outcome.RefreshLeft} held)", outcome.RefreshLeft == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAnExpiredAccessToken()
    {
        When.A<string>("revokes with an offline_access grant's access token 20 days after it expired (bam.useraccounts#112 review)", () => "expired", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet tokens = kit.RedeemOffline(key);
            string grantId = GrantOf(kit, tokens);
            kit.Clock.Advance(TimeSpan.FromDays(20));
            bool liveBefore = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            bool hinted = Revocation(kit).RevokeTokenAsync(tokens.AccessToken, "access_token", "sample").GetAwaiter().GetResult();
            bool unhinted = Revocation(kit).RevokeTokenAsync(tokens.AccessToken, null, "sample").GetAwaiter().GetResult();
            bool liveAfter = kit.Grants.FindAsync(grantId).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            return new ExpiredOutcome(liveBefore, hinted, unhinted, liveAfter);
        })
        .TheTest
        .ShouldPass<ExpiredOutcome>((because, outcome) =>
        {
            because.ItsTrue("the 30-day grant is live when the stale token arrives", outcome.LiveBefore);
            because.ItsTrue("the expired access token revokes nothing, with or without the hint", !outcome.Hinted && !outcome.Unhinted);
            because.ItsTrue("and the grant stays live", outcome.LiveAfter);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAnotherClientsOrAnUnknownToken()
    {
        When.A<string>("revokes a token as another client, then an unknown token and a used-up grant's token (RFC 7009 §2.2)", () => "ignored", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet tokens = kit.RedeemOffline(key);
            GrantRevocation revocation = Revocation(kit);
            bool foreignRefresh = revocation.RevokeTokenAsync(tokens.RefreshToken!, null, "other").GetAwaiter().GetResult();
            bool foreignAccess = revocation.RevokeTokenAsync(tokens.AccessToken, "access_token", "other").GetAwaiter().GetResult();
            bool unknown = revocation.RevokeTokenAsync("not-a-token", null, "sample").GetAwaiter().GetResult();
            bool stillLive = kit.Grants.FindAsync(GrantOf(kit, tokens)).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            revocation.RevokeTokenAsync(tokens.RefreshToken!, null, "sample").GetAwaiter().GetResult();
            bool again = revocation.RevokeTokenAsync(tokens.AccessToken, null, "sample").GetAwaiter().GetResult();
            return new IgnoredOutcome(foreignRefresh, foreignAccess, unknown, stillLive, again);
        })
        .TheTest
        .ShouldPass<IgnoredOutcome>((because, outcome) =>
        {
            because.ItsTrue("another client can't revoke a refresh token", !outcome.ForeignRefresh);
            because.ItsTrue("or an access token", !outcome.ForeignAccess);
            because.ItsTrue("an unknown token changes nothing", !outcome.Unknown);
            because.ItsTrue("and the grant stays live", outcome.StillLive);
            because.ItsTrue("revoking an ended grant again reports nothing revoked", !outcome.Again);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DisconnectTheWholeAppForOnlyItsOwnerAndForgetTheConsent()
    {
        When.A<string>("alice signs in to the sample twice, to it for another resource and to another app; bob disconnects the sample, then alice does (bam.useraccounts#112 reviews)", () => "disconnect", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            InMemoryConsentStore consent = new InMemoryConsentStore();
            GrantRevocation revocation = new GrantRevocation(kit.Grants, kit.RefreshStore, consent, kit.Keys, kit.Clock);
            KitClients clients = new KitClients();
            TokenSet older = kit.RedeemOffline(key);
            kit.Clock.Advance(TimeSpan.FromSeconds(1));
            TokenSet newer = kit.RedeemOffline(key);
            kit.Clock.Advance(TimeSpan.FromSeconds(1));
            string otherCode = kit.Code("other", new[] { OidcScopes.OpenId }, redirect: OidcTokenKit.OtherRedirect);
            kit.Redeem(OidcTokenKit.Form(otherCode, "other", OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            GrantRecord grant = kit.Grants.FindAsync(GrantOf(kit, older)).GetAwaiter().GetResult()!;
            GrantRecord otherResource = grant with { GrantId = "alice-mcp", Resource = "https://test.bambot.net/mcp", CodeHash = "h-mcp", Created = kit.Clock.GetUtcNow() };
            GrantRecord bobs = grant with { GrantId = "bob-sample", Handle = "bob", CodeHash = "h-bob" };
            kit.Grants.AddAsync(otherResource, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            kit.Grants.AddAsync(bobs, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            consent.Approve(OidcTokenKit.Handle, grant.ClientId, grant.Resource, grant.Scopes, OidcTokenKit.Now.UtcDateTime);
            kit.Clock.Advance(TimeSpan.FromSeconds(1));
            string sampleApp = ConnectedApp.IdOf(grant.ClientId, grant.Resource);
            List<ConnectedApp> listed = revocation.AppsAsync(OidcTokenKit.Handle, clients).GetAwaiter().GetResult().ToList();
            DisconnectOutcome byBob = revocation.DisconnectAsync("bob", sampleApp).GetAwaiter().GetResult();
            bool aliceLiveAfterBob = kit.Grants.FindAsync(grant.GrantId).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            bool consentAfterBob = consent.Find(OidcTokenKit.Handle, grant.ClientId, grant.Resource) is not null;
            DisconnectOutcome byAlice = revocation.DisconnectAsync(OidcTokenKit.Handle, sampleApp).GetAwaiter().GetResult();
            DisconnectOutcome again = revocation.DisconnectAsync(OidcTokenKit.Handle, sampleApp).GetAwaiter().GetResult();
            DisconnectOutcome garbage = revocation.DisconnectAsync(OidcTokenKit.Handle, "not an id").GetAwaiter().GetResult();
            DateTimeOffset now = kit.Clock.GetUtcNow();
            GrantRecord olderAfter = kit.Grants.FindAsync(GrantOf(kit, older)).GetAwaiter().GetResult()!;
            bool newerLive = kit.Grants.FindAsync(GrantOf(kit, newer)).GetAwaiter().GetResult()!.LiveAt(now);
            TokenResult newerRefresh = kit.UseRefresh(OidcTokenKit.RefreshForm(newer.RefreshToken!), kit.ProofNow(key));
            List<string> left = revocation.AppsAsync(OidcTokenKit.Handle, clients).GetAwaiter().GetResult().Select(app => app.ClientId).ToList();
            bool consentGone = consent.Find(OidcTokenKit.Handle, grant.ClientId, grant.Resource) is null;
            bool otherResourceLive = kit.Grants.FindAsync("alice-mcp").GetAwaiter().GetResult()!.LiveAt(now);
            bool bobsLive = kit.Grants.FindAsync("bob-sample").GetAwaiter().GetResult()!.LiveAt(now);
            return new DisconnectTestOutcome(listed, sampleApp, byBob, aliceLiveAfterBob && consentAfterBob, byAlice, again, garbage, olderAfter.RevokedBy, newerLive, newerRefresh, left, consentGone, otherResourceLive, bobsLive);
        })
        .TheTest
        .ShouldPass<DisconnectTestOutcome>((because, outcome) =>
        {
            because.ItsTrue($"two sign-ins to the sample list as one app, earliest first, named by client and resource ({string.Join(", ", outcome.Listed.Select(app => app.ClientId + "x" + app.Grants))})",
                outcome.Listed.Count == 3 && outcome.Listed[0].ClientId == "sample" && outcome.Listed[0].Grants == 2 && outcome.Listed[0].Id == outcome.SampleApp && outcome.Listed[0].Approved
                && outcome.Listed[1].ClientId == "other" && outcome.Listed[2].ClientId == "sample" && outcome.Listed[2].Grants == 1 && !outcome.Listed[2].Approved);
            because.ItsTrue("named from the client store, staying connected", outcome.Listed[0].Name == "Sample app" && outcome.Listed[0].Verified && outcome.Listed[0].StaysConnected && !outcome.Listed[1].StaysConnected);
            because.ItsTrue($"bob's disconnect ends only his own grant ({outcome.ByBob})", outcome.ByBob == DisconnectOutcome.Disconnected && !outcome.BobsLive && outcome.AliceUntouchedByBob);
            because.ItsTrue($"alice's disconnects the app ({outcome.ByAlice}, by {outcome.By})", outcome.ByAlice == DisconnectOutcome.Disconnected && outcome.By == GrantRevokers.Person);
            because.ItsTrue("the second sign-in ends too", !outcome.NewerLive);
            because.ItsTrue($"so its refresh token no longer works ({outcome.NewerRefresh.Status} {outcome.NewerRefresh.Error})", outcome.NewerRefresh.Status == 400);
            because.ItsTrue($"a second disconnect finds nothing, nor does a malformed id ({outcome.Again}, {outcome.Garbage})", outcome.Again == DisconnectOutcome.NotFound && outcome.Garbage == DisconnectOutcome.NotFound);
            because.ItsTrue("the same client for another resource is another app and stays connected", outcome.OtherResourceLive);
            because.ItsTrue($"the other apps are left ({string.Join(", ", outcome.Left)})", outcome.Left.SequenceEqual(new[] { "other", "sample" }));
            because.ItsTrue("and the consent is forgotten, so connecting again asks again", outcome.ConsentGone);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ListAndDisconnectAnApprovedAppWithNoLiveGrant()
    {
        When.A<string>("alice approves the sample, its 10-minute grant ends, then she looks and disconnects (bam.useraccounts#112 review, #132)", () => "approved", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            InMemoryConsentStore consent = new InMemoryConsentStore();
            GrantRevocation revocation = new GrantRevocation(kit.Grants, kit.RefreshStore, consent, kit.Keys, kit.Clock);
            TokenResult signedIn = kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.Proof(key));
            GrantRecord grant = kit.Grants.FindAsync(GrantOf(kit, signedIn.Tokens!)).GetAwaiter().GetResult()!;
            consent.Approve(OidcTokenKit.Handle, grant.ClientId, grant.Resource, grant.Scopes, OidcTokenKit.Now.UtcDateTime);
            kit.Clock.Advance(TimeSpan.FromMinutes(11));
            List<ConnectedApp> listed = revocation.AppsAsync(OidcTokenKit.Handle, new KitClients()).GetAwaiter().GetResult().ToList();
            DisconnectOutcome disconnected = revocation.DisconnectAsync(OidcTokenKit.Handle, listed.Count == 1 ? listed[0].Id : "none").GetAwaiter().GetResult();
            bool consentGone = consent.Find(OidcTokenKit.Handle, grant.ClientId, grant.Resource) is null;
            int left = revocation.AppsAsync(OidcTokenKit.Handle, new KitClients()).GetAwaiter().GetResult().Count;
            return new ApprovedOutcome(listed, disconnected, consentGone, left);
        })
        .TheTest
        .ShouldPass<ApprovedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the approved app is still listed, with no live sign-in ({string.Join(", ", outcome.Listed.Select(app => app.ClientId + " approved=" + app.Approved + " grants=" + app.Grants))})",
                outcome.Listed.Count == 1 && outcome.Listed[0].Approved && outcome.Listed[0].Grants == 0 && outcome.Listed[0].Expires is null && !outcome.Listed[0].StaysConnected);
            because.ItsTrue($"it can be disconnected ({outcome.Disconnected})", outcome.Disconnected == DisconnectOutcome.Disconnected);
            because.ItsTrue("which forgets the approval, so the app is asked again", outcome.ConsentGone);
            because.ItsTrue($"and the list is empty ({outcome.Left})", outcome.Left == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DisconnectAnAppWhoseEarliestGrantHasEnded()
    {
        When.A<string>("alice signs in to the sample without offline_access, then with it, and disconnects 11 minutes later (bam.useraccounts#112 review)", () => "short-then-long", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            GrantRevocation revocation = Revocation(kit);
            TokenResult shortGrant = kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.Proof(key));
            kit.Clock.Advance(TimeSpan.FromSeconds(1));
            TokenSet longGrant = kit.RedeemOffline(key);
            kit.Clock.Advance(TimeSpan.FromMinutes(11));
            List<ConnectedApp> listed = revocation.AppsAsync(OidcTokenKit.Handle, new KitClients()).GetAwaiter().GetResult().ToList();
            DisconnectOutcome disconnected = revocation.DisconnectAsync(OidcTokenKit.Handle, listed[0].Id).GetAwaiter().GetResult();
            TokenResult refreshed = kit.UseRefresh(OidcTokenKit.RefreshForm(longGrant.RefreshToken!), kit.ProofNow(key));
            return new ShortLongOutcome(shortGrant.Tokens is not null, listed.Count, disconnected, refreshed);
        })
        .TheTest
        .ShouldPass<ShortLongOutcome>((because, outcome) =>
        {
            because.ItsTrue($"both sign-ins worked and list as one app ({outcome.Listed})", outcome.ShortIssued && outcome.Listed == 1);
            because.ItsTrue($"the disconnect succeeds though the earliest grant has ended ({outcome.Disconnected})", outcome.Disconnected == DisconnectOutcome.Disconnected);
            because.ItsTrue($"and the long grant's refresh token no longer works ({outcome.Refreshed.Status} {outcome.Refreshed.Error})", outcome.Refreshed.Status == 400 && outcome.Refreshed.Error == TokenErrors.InvalidGrant);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseACodeIssuedBeforeADisconnect()
    {
        When.A<string>("alice is issued a code, disconnects the sample, then the code is redeemed; then a fresh code (bam.useraccounts#112 review)", () => "cutoff", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            InMemoryConsentStore consent = new InMemoryConsentStore();
            GrantRevocation revocation = new GrantRevocation(kit.Grants, kit.RefreshStore, consent, kit.Keys, kit.Clock);
            consent.Approve(OidcTokenKit.Handle, "sample", OidcAuthorizationShould.Resource, new[] { OidcScopes.OpenId }, OidcTokenKit.Now.UtcDateTime);
            string early = kit.Code();
            kit.Clock.Advance(TimeSpan.FromSeconds(5));
            DisconnectOutcome disconnected = revocation.DisconnectAsync(OidcTokenKit.Handle, ConnectedApp.IdOf("sample", OidcAuthorizationShould.Resource)).GetAwaiter().GetResult();
            kit.Clock.Advance(TimeSpan.FromSeconds(5));
            TokenResult late = kit.Redeem(OidcTokenKit.Form(early), kit.ProofNow(key));
            int liveAfterLate = revocation.ConnectedAsync(OidcTokenKit.Handle).GetAwaiter().GetResult().Count;
            TokenResult fresh = kit.Redeem(OidcTokenKit.Form(kit.Code()), kit.ProofNow(key));
            return new CutoffOutcome(disconnected, late, liveAfterLate, fresh, kit.Grants.CutoffCount);
        })
        .TheTest
        .ShouldPass<CutoffOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the approval alone is enough to disconnect ({outcome.Disconnected})", outcome.Disconnected == DisconnectOutcome.Disconnected);
            because.ItsTrue($"the earlier code is refused ({outcome.Late.Status} {outcome.Late.Error})", outcome.Late.Status == 400 && outcome.Late.Error == TokenErrors.InvalidGrant && outcome.Late.Tokens is null);
            because.ItsTrue($"and leaves no live grant ({outcome.LiveAfterLate})", outcome.LiveAfterLate == 0);
            because.ItsTrue($"a code issued after the disconnect still works ({outcome.Fresh.Status})", outcome.Fresh.Tokens is not null);
            because.ItsTrue($"the cutoff is remembered ({outcome.Cutoffs})", outcome.Cutoffs == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseACodeIssuedBeforeARevocation()
    {
        When.A<string>("alice is issued a code, the owner revokes her grants, then the code is redeemed (bam.useraccounts#112 review)", () => "owner-cutoff", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            GrantRevocation revocation = Revocation(kit);
            kit.RedeemOffline(key);
            string early = kit.Code();
            kit.Clock.Advance(TimeSpan.FromSeconds(5));
            int revoked = revocation.RevokePersonAsync(OidcTokenKit.Handle, GrantRevokers.Owner).GetAwaiter().GetResult();
            TokenResult late = kit.Redeem(OidcTokenKit.Form(early), kit.ProofNow(key));
            DateTimeOffset cutAt = OidcTokenKit.Now + TimeSpan.FromSeconds(5);
            // Store calls prune: just inside the memory the cutoff is still held, just past it it's gone.
            kit.Clock.Advance(cutAt + IGrantStore.RevokedCodeMemory - TimeSpan.FromSeconds(1) - kit.Clock.GetUtcNow());
            kit.Grants.ForPersonAsync(OidcTokenKit.Handle, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            int heldInside = kit.Grants.CutoffCount;
            kit.Clock.Advance(TimeSpan.FromSeconds(2));
            kit.Grants.ForPersonAsync(OidcTokenKit.Handle, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            int heldAfter = kit.Grants.CutoffCount;
            return new OwnerCutoffOutcome(revoked, late, heldInside, heldAfter);
        })
        .TheTest
        .ShouldPass<OwnerCutoffOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the owner revoked the grant ({outcome.Revoked})", outcome.Revoked == 1);
            because.ItsTrue($"the code issued before it is refused ({outcome.Late.Status} {outcome.Late.Error})", outcome.Late.Status == 400 && outcome.Late.Tokens is null);
            because.ItsTrue($"the cutoff is held for RevokedCodeMemory ({outcome.HeldInside})", outcome.HeldInside == 1);
            because.ItsTrue($"and forgotten after it ({outcome.HeldAfter})", outcome.HeldAfter == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RecordNothingForAnAppThePersonNeverHad()
    {
        When.A<string>("alice disconnects made-up apps she never approved or connected (bam.useraccounts#112 review)", () => "made-up", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            GrantRevocation revocation = Revocation(kit);
            List<DisconnectOutcome> outcomes = new List<DisconnectOutcome>();
            for (int i = 0; i < 5; i++)
            {
                outcomes.Add(revocation.DisconnectAsync(OidcTokenKit.Handle, ConnectedApp.IdOf("made-up-" + i, "https://x.example/" + i)).GetAwaiter().GetResult());
            }

            return new MadeUpOutcome(outcomes, kit.Grants.CutoffCount);
        })
        .TheTest
        .ShouldPass<MadeUpOutcome>((because, outcome) =>
        {
            because.ItsTrue($"each is not found ({string.Join(", ", outcome.Outcomes)})", outcome.Outcomes.All(result => result == DisconnectOutcome.NotFound));
            because.ItsTrue($"and no cutoff is recorded ({outcome.Cutoffs})", outcome.Cutoffs == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ListAnAppOnceThoughTheStoreHoldsTwoApprovals()
    {
        When.A<string>("the consent store returns two rows for alice and the sample, as a persisted store may (bam.useraccounts#112 review)", () => "duplicates", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            DuplicateConsentStore consent = new DuplicateConsentStore();
            GrantRevocation revocation = new GrantRevocation(kit.Grants, kit.RefreshStore, consent, kit.Keys, kit.Clock);
            List<ConnectedApp> listed = revocation.AppsAsync(OidcTokenKit.Handle, new KitClients()).GetAwaiter().GetResult().ToList();
            return listed;
        })
        .TheTest
        .ShouldPass<List<ConnectedApp>>((because, listed) =>
        {
            because.ItsTrue($"one row ({listed.Count})", listed.Count == 1 && listed[0].Approved && listed[0].Grants == 0);
            because.ItsTrue($"with both rows' scopes and the earlier day ({string.Join(" ", listed[0].Scopes)}, {listed[0].Connected:u})",
                listed[0].Scopes.Contains(OidcScopes.OpenId) && listed[0].Scopes.Contains(OidcScopes.Profile) && listed[0].Connected == new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAGrantWhoseCodeIssueTimeIsUnknownAfterACutoff()
    {
        When.A<string>("a grant with no code issue time arrives after a cutoff, as from a store that dropped it (bam.useraccounts#112 review)", () => "unknown-issue", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            DateTimeOffset now = kit.Clock.GetUtcNow();
            kit.Grants.CutOffAsync(OidcTokenKit.Handle, "sample", OidcAuthorizationShould.Resource, now).GetAwaiter().GetResult();
            GrantRecord grant = new GrantRecord
            {
                GrantId = "g-unknown", Handle = OidcTokenKit.Handle, ClientId = "sample", Resource = OidcAuthorizationShould.Resource, Scopes = new[] { OidcScopes.OpenId },
                Jkt = "jkt", CredentialId = OidcTokenKit.CredentialId, CodeHash = "h-unknown", Created = now + TimeSpan.FromSeconds(5), AuthTime = now, ExpiresAt = now + TimeSpan.FromMinutes(10),
            };
            return kit.Grants.AddAsync(grant, now + TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        })
        .TheTest
        .ShouldPass<GrantAddResult>((because, added) =>
        {
            because.ItsTrue($"it is refused: an unknown issue time fails closed ({added.Outcome})", added.Outcome == GrantAddOutcome.CutOff);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetAFailedDisconnectBeRetried()
    {
        When.A<string>("the consent store fails once while alice disconnects, and she tries again (bam.useraccounts#112 review)", () => "retry", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            FailOnceConsentStore consent = new FailOnceConsentStore();
            GrantRevocation revocation = new GrantRevocation(kit.Grants, kit.RefreshStore, consent, kit.Keys, kit.Clock);
            TokenSet tokens = kit.RedeemOffline(key);
            GrantRecord grant = kit.Grants.FindAsync(GrantOf(kit, tokens)).GetAwaiter().GetResult()!;
            consent.Approve(OidcTokenKit.Handle, grant.ClientId, grant.Resource, grant.Scopes, OidcTokenKit.Now.UtcDateTime);
            string app = ConnectedApp.IdOf(grant.ClientId, grant.Resource);
            bool threw = false;
            try
            {
                revocation.DisconnectAsync(OidcTokenKit.Handle, app).GetAwaiter().GetResult();
            }
            catch (InvalidOperationException)
            {
                threw = true;
            }

            int listedAfterFailure = revocation.AppsAsync(OidcTokenKit.Handle, new KitClients()).GetAwaiter().GetResult().Count;
            DisconnectOutcome retried = revocation.DisconnectAsync(OidcTokenKit.Handle, app).GetAwaiter().GetResult();
            bool consentGone = consent.Find(OidcTokenKit.Handle, grant.ClientId, grant.Resource) is null;
            bool live = kit.Grants.FindAsync(grant.GrantId).GetAwaiter().GetResult()!.LiveAt(kit.Clock.GetUtcNow());
            return new RetryOutcome(threw, listedAfterFailure, retried, consentGone, live);
        })
        .TheTest
        .ShouldPass<RetryOutcome>((because, outcome) =>
        {
            because.ItsTrue("the first disconnect fails", outcome.Threw);
            because.ItsTrue($"and leaves the app listed, so the person can try again ({outcome.ListedAfterFailure})", outcome.ListedAfterFailure == 1);
            because.ItsTrue($"the retry disconnects ({outcome.Retried})", outcome.Retried == DisconnectOutcome.Disconnected);
            because.ItsTrue("forgetting the consent and ending the grant", outcome.ConsentGone && !outcome.Live);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RecordTheProviderWhenAReusedCodeEndsAGrant()
    {
        When.A<string>("redeems a code, then reports it reused (bam.useraccounts#112 review)", () => "reuse", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string code = kit.Code();
            TokenResult redeemed = kit.Redeem(OidcTokenKit.Form(code), kit.Proof(key));
            bool revoked = kit.Grants.RevokeByCodeAsync(AuthorizationCodes.Hash(code), OidcTokenKit.Now).GetAwaiter().GetResult();
            GrantRecord grant = kit.Grants.FindAsync(GrantOf(kit, redeemed.Tokens!)).GetAwaiter().GetResult()!;
            return new ReuseOutcome(revoked, grant.RevokedAt is not null, grant.RevokedBy);
        })
        .TheTest
        .ShouldPass<ReuseOutcome>((because, outcome) =>
        {
            because.ItsTrue("the reused code's grant is revoked", outcome.Revoked && outcome.HasRevokedAt);
            because.ItsTrue($"by the provider ({outcome.By})", outcome.By == GrantRevokers.Provider);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RevokeEveryGrantOfAPersonOrAClient()
    {
        When.A<string>("the owner revokes all of alice's grants, then all of another client's (bam.useraccounts#112)", () => "owner", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            GrantRevocation revocation = Revocation(kit);
            kit.RedeemOffline(key);
            kit.RedeemOffline(key);
            string otherCode = kit.Code("other", new[] { OidcScopes.OpenId, OidcScopes.OfflineAccess }, redirect: OidcTokenKit.OtherRedirect);
            kit.Redeem(OidcTokenKit.Form(otherCode, "other", OidcTokenKit.OtherRedirect), kit.ProofNow(key));
            int byClient = revocation.RevokeClientAsync("other", GrantRevokers.Owner).GetAwaiter().GetResult();
            int sampleLeft = revocation.ConnectedAsync(OidcTokenKit.Handle).GetAwaiter().GetResult().Count;
            int byPerson = revocation.RevokePersonAsync(OidcTokenKit.Handle, GrantRevokers.Owner).GetAwaiter().GetResult();
            int left = revocation.ConnectedAsync(OidcTokenKit.Handle).GetAwaiter().GetResult().Count;
            return new OwnerOutcome(byClient, sampleLeft, byPerson, left, kit.RefreshStore.Count);
        })
        .TheTest
        .ShouldPass<OwnerOutcome>((because, outcome) =>
        {
            because.ItsTrue($"revoking a client ends only its grant ({outcome.ByClient}, {outcome.SampleLeft} left)", outcome.ByClient == 1 && outcome.SampleLeft == 2);
            because.ItsTrue($"revoking the person ends the rest ({outcome.ByPerson}, {outcome.Left} left)", outcome.ByPerson == 2 && outcome.Left == 0);
            because.ItsTrue($"and no refresh token survives ({outcome.RefreshLeft} held)", outcome.RefreshLeft == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static GrantRevocation Revocation(OidcTokenKit kit) => new GrantRevocation(kit.Grants, kit.RefreshStore, new InMemoryConsentStore(), kit.Keys, kit.Clock);

    private static string GrantOf(OidcTokenKit kit, TokenSet tokens) => kit.Keys.Verify(tokens.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;

    private sealed record RevokedOutcome(bool Revoked, bool Live, string? By, TokenResult Refreshed);

    private sealed record ExpiredOutcome(bool LiveBefore, bool Hinted, bool Unhinted, bool LiveAfter);

    private sealed record AccessOutcome(bool First, bool Second, bool BothEnded, int RefreshLeft);

    private sealed record IgnoredOutcome(bool ForeignRefresh, bool ForeignAccess, bool Unknown, bool StillLive, bool Again);

    private sealed record DisconnectTestOutcome(List<ConnectedApp> Listed, string SampleApp, DisconnectOutcome ByBob, bool AliceUntouchedByBob, DisconnectOutcome ByAlice, DisconnectOutcome Again, DisconnectOutcome Garbage, string? By, bool NewerLive, TokenResult NewerRefresh, List<string> Left, bool ConsentGone, bool OtherResourceLive, bool BobsLive);

    private sealed record ApprovedOutcome(List<ConnectedApp> Listed, DisconnectOutcome Disconnected, bool ConsentGone, int Left);

    private sealed record ShortLongOutcome(bool ShortIssued, int Listed, DisconnectOutcome Disconnected, TokenResult Refreshed);

    private sealed record CutoffOutcome(DisconnectOutcome Disconnected, TokenResult Late, int LiveAfterLate, TokenResult Fresh, int Cutoffs);

    private sealed record OwnerCutoffOutcome(int Revoked, TokenResult Late, int HeldInside, int HeldAfter);

    private sealed record MadeUpOutcome(List<DisconnectOutcome> Outcomes, int Cutoffs);

    /// <summary>A consent store holding two rows for one app, as a persisted store with no unique key may.</summary>
    private sealed class DuplicateConsentStore : IConsentStore
    {
        public ConsentRecord? Find(string handle, string clientId, string resource) => ListFor(handle).FirstOrDefault(record => record.ClientId == clientId && record.Resource == resource);

        public ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc, string? returnTarget = null) => throw new NotSupportedException();

        public bool Remove(string handle, string clientId, string resource) => false;

        public IReadOnlyList<ConsentRecord> ListFor(string handle) => new List<ConsentRecord>
        {
            new ConsentRecord { Handle = handle, ClientId = "sample", Resource = OidcAuthorizationShould.Resource, Scopes = OidcScopes.Profile, GrantedUtc = new DateTime(2026, 12, 20, 0, 0, 0, DateTimeKind.Utc) },
            new ConsentRecord { Handle = handle, ClientId = "sample", Resource = OidcAuthorizationShould.Resource, Scopes = OidcScopes.OpenId, GrantedUtc = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc) },
        };
    }

    private sealed record RetryOutcome(bool Threw, int ListedAfterFailure, DisconnectOutcome Retried, bool ConsentGone, bool Live);

    /// <summary>A consent store whose first <c>Remove</c> fails, as a store outage would.</summary>
    private sealed class FailOnceConsentStore : IConsentStore
    {
        private readonly InMemoryConsentStore _inner = new InMemoryConsentStore();
        private bool _failed;

        public ConsentRecord? Find(string handle, string clientId, string resource) => _inner.Find(handle, clientId, resource);

        public ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc, string? returnTarget = null) => _inner.Approve(handle, clientId, resource, scopes, grantedUtc, returnTarget);

        public bool Remove(string handle, string clientId, string resource)
        {
            if (!_failed)
            {
                _failed = true;
                throw new InvalidOperationException("The consent store is unavailable.");
            }

            return _inner.Remove(handle, clientId, resource);
        }

        public IReadOnlyList<ConsentRecord> ListFor(string handle) => _inner.ListFor(handle);
    }

    private sealed record ReuseOutcome(bool Revoked, bool HasRevokedAt, string? By);

    /// <summary>Names the kit's two clients, as a configured client store would.</summary>
    private sealed class KitClients : IOidcClientStore
    {
        public Task<OidcClientRecord?> FindAsync(string clientId) => Task.FromResult<OidcClientRecord?>(clientId == "sample" ? new OidcClientRecord { ClientId = "sample", Name = "Sample app", RedirectUris = new[] { OidcAuthorizationShould.Redirect }, Verified = true } : null);
    }

    private sealed record OwnerOutcome(int ByClient, int SampleLeft, int ByPerson, int Left, int RefreshLeft);
}
