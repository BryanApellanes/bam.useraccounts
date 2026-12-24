using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

/// <summary>The token endpoint's own DPoP and client-assertion jti store (bam.useraccounts#111, #148 review).</summary>
[UnitTestMenu("In-memory DPoP nonce store Should", Selector = "dpopns")]
public class InMemoryDpopNonceStoreShould : UnitTestMenuContainer
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    public InMemoryDpopNonceStoreShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void RefuseALiveJtiAndTakeItBackOnceExpired()
    {
        When.A<InMemoryDpopNonceStore>("claims a jti, claims it again while live, then again after it expires", () => new InMemoryDpopNonceStore(), (store) =>
        {
            NonceClaimResult first = store.TryClaim("dpop:a", "j1", Now.AddSeconds(60), Now);
            NonceClaimResult live = store.TryClaim("dpop:a", "j1", Now.AddSeconds(60), Now.AddSeconds(59));
            NonceClaimResult otherScope = store.TryClaim("dpop:b", "j1", Now.AddSeconds(300), Now);
            NonceClaimResult expired = store.TryClaim("dpop:a", "j1", Now.AddSeconds(200), Now.AddSeconds(60));
            NonceClaimResult liveAgain = store.TryClaim("dpop:a", "j1", Now.AddSeconds(200), Now.AddSeconds(61));
            return new ReuseOutcome(first, live, otherScope, expired, liveAgain, store.Count);
        })
        .TheTest
        .ShouldPass<ReuseOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the first claim succeeds ({outcome.First})", outcome.First == NonceClaimResult.Claimed);
            because.ItsTrue($"the same jti while live is AlreadyUsed ({outcome.Live})", outcome.Live == NonceClaimResult.AlreadyUsed);
            because.ItsTrue($"the same jti in another scope is its own ({outcome.OtherScope})", outcome.OtherScope == NonceClaimResult.Claimed);
            because.ItsTrue($"once expired it can be claimed again ({outcome.Expired})", outcome.Expired == NonceClaimResult.Claimed);
            because.ItsTrue($"and is then live under its new expiry ({outcome.LiveAgain})", outcome.LiveAgain == NonceClaimResult.AlreadyUsed);
            because.ItsTrue($"with no stale copy left behind ({outcome.Count})", outcome.Count == 2);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BoundEachScopeAndReleaseItAsEntriesExpire()
    {
        When.A<InMemoryDpopNonceStore>("fills one scope of three, tries a fourth, then tries again after the first expires", () => new InMemoryDpopNonceStore(maxEntries: 100, maxPerScope: 3), (store) =>
        {
            List<NonceClaimResult> filling = new List<NonceClaimResult>();
            for (int i = 0; i < 3; i++)
            {
                filling.Add(store.TryClaim("dpop:k", "j" + i, Now.AddSeconds(10 + i), Now));
            }

            NonceClaimResult over = store.TryClaim("dpop:k", "j3", Now.AddSeconds(60), Now);
            NonceClaimResult otherScope = store.TryClaim("dpop:other", "j3", Now.AddSeconds(60), Now);
            NonceClaimResult afterOneExpired = store.TryClaim("dpop:k", "j4", Now.AddSeconds(60), Now.AddSeconds(10));
            NonceClaimResult fullAgain = store.TryClaim("dpop:k", "j5", Now.AddSeconds(60), Now.AddSeconds(10));
            NonceClaimResult afterAllExpired = store.TryClaim("dpop:k", "j6", Now.AddSeconds(120), Now.AddSeconds(61));
            return new ScopeOutcome(filling, over, otherScope, afterOneExpired, fullAgain, afterAllExpired, store.Count);
        })
        .TheTest
        .ShouldPass<ScopeOutcome>((because, outcome) =>
        {
            because.ItsTrue("three claims fill the scope", outcome.Filling.All(result => result == NonceClaimResult.Claimed));
            because.ItsTrue($"the fourth is KeyFull ({outcome.Over})", outcome.Over == NonceClaimResult.KeyFull);
            because.ItsTrue($"another scope isn't affected ({outcome.OtherScope})", outcome.OtherScope == NonceClaimResult.Claimed);
            because.ItsTrue($"when one entry expires the scope has room for one ({outcome.AfterOneExpired})", outcome.AfterOneExpired == NonceClaimResult.Claimed);
            because.ItsTrue($"and then it's full again ({outcome.FullAgain})", outcome.FullAgain == NonceClaimResult.KeyFull);
            because.ItsTrue($"once everything expires the scope is released ({outcome.AfterAllExpired})", outcome.AfterAllExpired == NonceClaimResult.Claimed);
            because.ItsTrue($"and only that claim is held ({outcome.Count})", outcome.Count == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BoundTheWholeStoreAndFreeItAsEntriesExpire()
    {
        When.A<InMemoryDpopNonceStore>("fills a store of five across five scopes, tries a sixth, then tries again after the oldest expires", () => new InMemoryDpopNonceStore(maxEntries: 5, maxPerScope: 100), (store) =>
        {
            for (int i = 0; i < 5; i++)
            {
                store.TryClaim("dpop:" + i, "j", Now.AddSeconds(10 + i), Now);
            }

            NonceClaimResult full = store.TryClaim("dpop:new", "j", Now.AddSeconds(60), Now);
            NonceClaimResult stillFull = store.TryClaim("dpop:new", "j", Now.AddSeconds(60), Now.AddSeconds(9));
            NonceClaimResult afterOldest = store.TryClaim("dpop:new", "j", Now.AddSeconds(60), Now.AddSeconds(10));
            NonceClaimResult fullAgain = store.TryClaim("dpop:newer", "j", Now.AddSeconds(60), Now.AddSeconds(10));
            return new StoreOutcome(full, stillFull, afterOldest, fullAgain, store.Count);
        })
        .TheTest
        .ShouldPass<StoreOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a sixth claim is StoreFull ({outcome.Full})", outcome.Full == NonceClaimResult.StoreFull);
            because.ItsTrue($"and still is before anything expires ({outcome.StillFull})", outcome.StillFull == NonceClaimResult.StoreFull);
            because.ItsTrue($"once the oldest expires there's room ({outcome.AfterOldest})", outcome.AfterOldest == NonceClaimResult.Claimed);
            because.ItsTrue($"for exactly one ({outcome.FullAgain})", outcome.FullAgain == NonceClaimResult.StoreFull);
            because.ItsTrue($"so it holds five ({outcome.Count})", outcome.Count == 5);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record ReuseOutcome(NonceClaimResult First, NonceClaimResult Live, NonceClaimResult OtherScope, NonceClaimResult Expired, NonceClaimResult LiveAgain, int Count);

    private sealed record ScopeOutcome(List<NonceClaimResult> Filling, NonceClaimResult Over, NonceClaimResult OtherScope, NonceClaimResult AfterOneExpired, NonceClaimResult FullAgain, NonceClaimResult AfterAllExpired, int Count);

    private sealed record StoreOutcome(NonceClaimResult Full, NonceClaimResult StillFull, NonceClaimResult AfterOldest, NonceClaimResult FullAgain, int Count);
}
