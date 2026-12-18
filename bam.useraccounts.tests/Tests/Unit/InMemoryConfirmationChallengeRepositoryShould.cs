using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts;

namespace Bam.UserAccounts.Tests.Unit;

[UnitTestMenu("InMemoryConfirmationChallengeRepository Should", Selector = "imccr")]
public class InMemoryConfirmationChallengeRepositoryShould : UnitTestMenuContainer
{
    public InMemoryConfirmationChallengeRepositoryShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    private static void SetupDefaults(TestCaseRegistry reg)
    {
        reg.For<IConfirmationChallengeRepository>().Use(new InMemoryConfirmationChallengeRepository());
    }

    private static ConfirmationChallenge NewChallenge(string personHandle, byte[] challengeBytes)
    {
        return new ConfirmationChallenge
        {
            PersonHandle = personHandle,
            ChallengeBytes = challengeBytes,
            ExpiresUtc = DateTime.UtcNow.AddMinutes(10)
        };
    }

    [UnitTest]
    public void TakeReturnsSavedChallengeAndRemovesIt()
    {
        After.Setup(SetupDefaults)
        .When<IConfirmationChallengeRepository>("saves then takes twice", (repository) =>
        {
            repository.Save(NewChallenge("person-abc", new byte[] { 1, 2, 3 }));
            ConfirmationChallenge? first = repository.Take("person-abc");
            ConfirmationChallenge? second = repository.Take("person-abc");
            return new TakeTwiceOutcome(first, second);
        })
        .TheTest
        .ShouldPass<TakeTwiceOutcome>((because, outcome) =>
        {
            because.ItsTrue("first take returns the challenge", outcome.First != null && outcome.First.ChallengeBytes.SequenceEqual(new byte[] { 1, 2, 3 }));
            because.ItsTrue("second take returns null - challenge was removed", outcome.Second == null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SaveReplacesPriorPendingChallenge()
    {
        After.Setup(SetupDefaults)
        .When<IConfirmationChallengeRepository>("saves two challenges for the same handle", (repository) =>
        {
            repository.Save(NewChallenge("person-abc", new byte[] { 1, 1, 1 }));
            repository.Save(NewChallenge("person-abc", new byte[] { 2, 2, 2 }));
            return repository.Take("person-abc");
        })
        .TheTest
        .ShouldPass<ConfirmationChallenge>((because, challenge) =>
        {
            because.ItsTrue("the latest challenge wins", challenge.ChallengeBytes.SequenceEqual(new byte[] { 2, 2, 2 }));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IsolateChallengesPerHandle()
    {
        After.Setup(SetupDefaults)
        .When<IConfirmationChallengeRepository>("saves challenges for two handles and takes one", (repository) =>
        {
            repository.Save(NewChallenge("person-abc", new byte[] { 1, 1, 1 }));
            repository.Save(NewChallenge("person-xyz", new byte[] { 2, 2, 2 }));
            repository.Take("person-abc");
            return new TakeTwiceOutcome(repository.Take("person-xyz"), repository.Take("person-abc"));
        })
        .TheTest
        .ShouldPass<TakeTwiceOutcome>((because, outcome) =>
        {
            because.ItsTrue("the other handle's challenge is still pending", outcome.First != null && outcome.First.ChallengeBytes.SequenceEqual(new byte[] { 2, 2, 2 }));
            because.ItsTrue("the taken handle has nothing pending", outcome.Second == null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DropExpiredChallengesOnSave()
    {
        When.A<string>("saves 50 challenges that expire, moves the clock past them, then saves one more",
            "expiry",
            _ =>
            {
                DateTime now = new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
                InMemoryConfirmationChallengeRepository repository = new InMemoryConfirmationChallengeRepository(1000, () => now);
                for (int i = 0; i < 50; i++)
                {
                    repository.Save(Expiring("ceremony-" + i, now.AddMinutes(5)));
                }
                int before = repository.Count;
                now = now.AddMinutes(6);
                repository.Save(Expiring("live", now.AddMinutes(5)));
                return new ExpiryOutcome(before, repository.Count, repository.Take("ceremony-0"), repository.Take("live"));
            })
        .TheTest
        .ShouldPass<ExpiryOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"all 50 were pending before ({outcome.Before})", outcome.Before == 50);
            because.ItsTrue($"after the next Save only the live one remains ({outcome.After})", outcome.After == 1);
            because.ItsTrue("an expired ceremony finds nothing", outcome.Expired == null);
            because.ItsTrue("the live challenge is still taken", outcome.Live != null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EvictTheOldestAtCapacity()
    {
        When.A<string>("saves 5 live challenges into a store of 3",
            "capacity",
            _ =>
            {
                DateTime now = new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
                InMemoryConfirmationChallengeRepository repository = new InMemoryConfirmationChallengeRepository(3, () => now);
                for (int i = 0; i < 5; i++)
                {
                    repository.Save(Expiring("ceremony-" + i, now.AddMinutes(5)));
                }
                int count = repository.Count;
                string[] taken = Enumerable.Range(0, 5).Select(i => repository.Take("ceremony-" + i) == null ? "-" : i.ToString()).ToArray();
                return new CapacityOutcome(count, taken);
            })
        .TheTest
        .ShouldPass<CapacityOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the store holds its capacity ({outcome.Count})", outcome.Count == 3);
            because.ItsTrue($"the two oldest were evicted and the newest three remain ({string.Join(",", outcome.Taken)})",
                outcome.Taken.SequenceEqual(new[] { "-", "-", "2", "3", "4" }));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RenewAReSavedHandleWithoutCountingItTwice()
    {
        When.A<string>("saves a and b into a store of 3, saves a again below capacity, then saves c and d",
            "renew",
            _ =>
            {
                DateTime now = new DateTime(2026, 12, 18, 12, 0, 0, DateTimeKind.Utc);
                InMemoryConfirmationChallengeRepository repository = new InMemoryConfirmationChallengeRepository(3, () => now);
                repository.Save(Expiring("a", now.AddMinutes(5)));
                repository.Save(Expiring("b", now.AddMinutes(5)));
                repository.Save(Expiring("a", now.AddMinutes(5)));
                int afterResave = repository.Count;
                repository.Save(Expiring("c", now.AddMinutes(5)));
                repository.Save(Expiring("d", now.AddMinutes(5)));
                string[] taken = new[] { "a", "b", "c", "d" }.Select(h => repository.Take(h) == null ? "-" : h).ToArray();
                return new RenewOutcome(afterResave, taken);
            })
        .TheTest
        .ShouldPass<RenewOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"re-saving a handle doesn't add an entry ({outcome.AfterResave})", outcome.AfterResave == 2);
            because.ItsTrue($"the re-saved handle counts as newest, so b is the one evicted, not the live a ({string.Join(",", outcome.Taken)})",
                outcome.Taken.SequenceEqual(new[] { "a", "-", "c", "d" }));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RemoveByTheSavedKeyWhenTheHandleChangesAfterSave()
    {
        When.A<string>("saves a challenge, changes its PersonHandle, then takes the original handle twice",
            "mutable handle",
            _ =>
            {
                InMemoryConfirmationChallengeRepository repository = new InMemoryConfirmationChallengeRepository();
                ConfirmationChallenge challenge = Expiring("original", DateTime.UtcNow.AddMinutes(5));
                repository.Save(challenge);
                challenge.PersonHandle = "changed";
                ConfirmationChallenge? first = repository.Take("original");
                int countAfterTake = repository.Count;
                ConfirmationChallenge? second = repository.Take("original");
                return new MutableHandleOutcome(first, countAfterTake, second);
            })
        .TheTest
        .ShouldPass<MutableHandleOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the first take finds the challenge", outcome.First != null);
            because.ItsTrue($"and leaves nothing behind ({outcome.CountAfterTake})", outcome.CountAfterTake == 0);
            because.ItsTrue("the second take finds nothing", outcome.Second == null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAZeroCapacity()
    {
        When.A<int>("builds a store with capacity 0",
            0,
            capacity =>
            {
                try
                {
                    new InMemoryConfirmationChallengeRepository(capacity, () => DateTime.UtcNow);
                    return false;
                }
                catch (ArgumentOutOfRangeException)
                {
                    return true;
                }
            })
        .TheTest
        .ShouldPass<bool>((because, _, refused) =>
        {
            because.ItsTrue("capacity 0 is refused", refused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static ConfirmationChallenge Expiring(string handle, DateTime expiresUtc)
    {
        return new ConfirmationChallenge { PersonHandle = handle, ChallengeBytes = new byte[] { 1 }, ExpiresUtc = expiresUtc };
    }

    private sealed record TakeTwiceOutcome(ConfirmationChallenge? First, ConfirmationChallenge? Second);
    private sealed record ExpiryOutcome(int Before, int After, ConfirmationChallenge? Expired, ConfirmationChallenge? Live);
    private sealed record CapacityOutcome(int Count, string[] Taken);
    private sealed record RenewOutcome(int AfterResave, string[] Taken);
    private sealed record MutableHandleOutcome(ConfirmationChallenge? First, int CountAfterTake, ConfirmationChallenge? Second);
}
