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
        When.A<string>("alice signs in to the sample twice and to another app once; bob tries to disconnect the sample, then alice does (bam.useraccounts#112 review)", () => "disconnect", (_) =>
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
            // Alice's grant to the sample for another resource is another app; bob's own grant to the sample is his.
            GrantRecord otherResource = grant with { GrantId = "alice-mcp", Resource = "https://test.bambot.net/mcp", CodeHash = "h-mcp", Created = kit.Clock.GetUtcNow() };
            GrantRecord bobs = grant with { GrantId = "bob-sample", Handle = "bob", CodeHash = "h-bob" };
            kit.Grants.AddAsync(otherResource, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            kit.Grants.AddAsync(bobs, kit.Clock.GetUtcNow()).GetAwaiter().GetResult();
            consent.Approve(OidcTokenKit.Handle, grant.ClientId, grant.Resource, grant.Scopes, kit.Clock.GetUtcNow().UtcDateTime);
            List<ConnectedApp> listed = revocation.AppsAsync(OidcTokenKit.Handle, clients).GetAwaiter().GetResult().ToList();
            DisconnectOutcome byBob = revocation.DisconnectAsync("bob", grant.GrantId).GetAwaiter().GetResult();
            DisconnectOutcome byAlice = revocation.DisconnectAsync(OidcTokenKit.Handle, grant.GrantId).GetAwaiter().GetResult();
            DisconnectOutcome again = revocation.DisconnectAsync(OidcTokenKit.Handle, GrantOf(kit, newer)).GetAwaiter().GetResult();
            DateTimeOffset now = kit.Clock.GetUtcNow();
            GrantRecord olderAfter = kit.Grants.FindAsync(GrantOf(kit, older)).GetAwaiter().GetResult()!;
            bool newerLive = kit.Grants.FindAsync(GrantOf(kit, newer)).GetAwaiter().GetResult()!.LiveAt(now);
            TokenResult newerRefresh = kit.UseRefresh(OidcTokenKit.RefreshForm(newer.RefreshToken!), kit.ProofNow(key));
            List<string> left = revocation.AppsAsync(OidcTokenKit.Handle, clients).GetAwaiter().GetResult().Select(app => app.ClientId).ToList();
            bool consentGone = consent.Find(OidcTokenKit.Handle, grant.ClientId, grant.Resource) is null;
            bool otherResourceLive = kit.Grants.FindAsync("alice-mcp").GetAwaiter().GetResult()!.LiveAt(now);
            bool bobsLive = kit.Grants.FindAsync("bob-sample").GetAwaiter().GetResult()!.LiveAt(now);
            return new DisconnectTestOutcome(listed, GrantOf(kit, older), byBob, byAlice, again, olderAfter.RevokedBy, newerLive, newerRefresh, left, consentGone, otherResourceLive, bobsLive);
        })
        .TheTest
        .ShouldPass<DisconnectTestOutcome>((because, outcome) =>
        {
            because.ItsTrue($"two sign-ins to the sample list as one app, earliest first ({string.Join(", ", outcome.Listed.Select(app => app.ClientId + "x" + app.Grants))})",
                outcome.Listed.Count == 3 && outcome.Listed[0].ClientId == "sample" && outcome.Listed[0].Grants == 2 && outcome.Listed[0].GrantId == outcome.Older && outcome.Listed[1].ClientId == "other"
                && outcome.Listed[2].ClientId == "sample" && outcome.Listed[2].Grants == 1);
            because.ItsTrue("named from the client store, staying connected", outcome.Listed[0].Name == "Sample app" && outcome.Listed[0].Verified && outcome.Listed[0].StaysConnected && !outcome.Listed[1].StaysConnected);
            because.ItsTrue($"another person can't disconnect it, even holding a grant to the same app ({outcome.ByBob})", outcome.ByBob == DisconnectOutcome.NotFound && outcome.BobsLive);
            because.ItsTrue("the same client for another resource is another app and stays connected", outcome.OtherResourceLive);
            because.ItsTrue($"the person can ({outcome.ByAlice}, by {outcome.By})", outcome.ByAlice == DisconnectOutcome.Disconnected && outcome.By == GrantRevokers.Person);
            because.ItsTrue("the second sign-in ends too", !outcome.NewerLive);
            because.ItsTrue($"so its refresh token no longer works ({outcome.NewerRefresh.Status} {outcome.NewerRefresh.Error})", outcome.NewerRefresh.Status == 400);
            because.ItsTrue($"a second disconnect finds nothing ({outcome.Again})", outcome.Again == DisconnectOutcome.NotFound);
            because.ItsTrue($"the other apps are left ({string.Join(", ", outcome.Left)})", outcome.Left.SequenceEqual(new[] { "other", "sample" }));
            because.ItsTrue("and the consent is forgotten, so connecting again asks again", outcome.ConsentGone);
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

    private static GrantRevocation Revocation(OidcTokenKit kit) => new GrantRevocation(kit.Grants, kit.RefreshStore, null, kit.Keys, kit.Clock);

    private static string GrantOf(OidcTokenKit kit, TokenSet tokens) => kit.Keys.Verify(tokens.AccessToken, OidcTokenIssuer.AccessTokenType)!.PayloadString("sid")!;

    private sealed record RevokedOutcome(bool Revoked, bool Live, string? By, TokenResult Refreshed);

    private sealed record AccessOutcome(bool First, bool Second, bool BothEnded, int RefreshLeft);

    private sealed record IgnoredOutcome(bool ForeignRefresh, bool ForeignAccess, bool Unknown, bool StillLive, bool Again);

    private sealed record DisconnectTestOutcome(List<ConnectedApp> Listed, string Older, DisconnectOutcome ByBob, DisconnectOutcome ByAlice, DisconnectOutcome Again, string? By, bool NewerLive, TokenResult NewerRefresh, List<string> Left, bool ConsentGone, bool OtherResourceLive, bool BobsLive);

    private sealed record ReuseOutcome(bool Revoked, bool HasRevokedAt, string? By);

    /// <summary>Names the kit's two clients, as a configured client store would.</summary>
    private sealed class KitClients : IOidcClientStore
    {
        public Task<OidcClientRecord?> FindAsync(string clientId) => Task.FromResult<OidcClientRecord?>(clientId == "sample" ? new OidcClientRecord { ClientId = "sample", Name = "Sample app", RedirectUris = new[] { OidcAuthorizationShould.Redirect }, Verified = true } : null);
    }

    private sealed record OwnerOutcome(int ByClient, int SampleLeft, int ByPerson, int Left, int RefreshLeft);
}
