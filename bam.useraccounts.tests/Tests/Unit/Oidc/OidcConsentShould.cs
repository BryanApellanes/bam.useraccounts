using Bam.Data.Repositories;
using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

/// <summary>Stored consent (bam.sites#193, design A11): the stores, and the decision authorize asks.</summary>
[UnitTestMenu("OIDC consent Should", Selector = "oidcc")]
public class OidcConsentShould : UnitTestMenuContainer
{
    public OidcConsentShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void KeepConsentPerPersonClientAndResourceAndAddScopesToIt()
    {
        foreach (string kind in new[] { "in memory", "persisted" })
        {
            When.A<IConsentStore>($"approves, widens, lists and removes consent {kind}", () => kind == "in memory" ? new InMemoryConsentStore() : new PersistedConsentStore(FakeRepository(new List<ConsentRecord>())), (store) =>
            {
                DateTime first = new DateTime(2026, 12, 23, 10, 0, 0, DateTimeKind.Utc);
                store.Approve("alice", "sample", "https://r.example/", new[] { "openid" }, first);
                ConsentRecord widened = store.Approve("alice", "sample", "https://r.example/", new[] { "profile", "openid" }, first.AddMinutes(5));
                store.Approve("alice", "other", "https://r.example/", new[] { "openid" }, first.AddMinutes(1));
                store.Approve("bob", "sample", "https://r.example/", new[] { "openid" }, first);
                ConsentRecord? found = store.Find("alice", "sample", "https://r.example/");
                ConsentRecord? otherResource = store.Find("alice", "sample", "https://elsewhere.example/");
                ConsentRecord? wrongCase = store.Find("Alice", "sample", "https://r.example/");
                List<string> listed = store.ListFor("alice").Select(record => record.ClientId).ToList();
                bool removed = store.Remove("alice", "sample", "https://r.example/");
                bool removedAgain = store.Remove("alice", "sample", "https://r.example/");
                ConsentRecord? afterRemove = store.Find("alice", "sample", "https://r.example/");
                ConsentRecord? bobsStays = store.Find("bob", "sample", "https://r.example/");
                return new StoreOutcome(widened.Scopes, found?.Scopes, otherResource, wrongCase, listed, removed, removedAgain, afterRemove, bobsStays);
            })
            .TheTest
            .ShouldPass<StoreOutcome>((because, outcome) =>
            {
                because.ItsTrue($"{kind}: a second approval adds its scopes to the first ({outcome.Widened}, found {outcome.Found})", outcome.Widened == "openid profile" && outcome.Found == "openid profile");
                because.ItsTrue($"{kind}: consent is per resource and the handle matches exactly", outcome.OtherResource is null && outcome.WrongCase is null);
                because.ItsTrue($"{kind}: a person's consents list newest first ({string.Join(",", outcome.Listed)})", outcome.Listed.SequenceEqual(new[] { "sample", "other" }));
                because.ItsTrue($"{kind}: removing it means asking again, and leaves other people's consent alone",
                    outcome.Removed && !outcome.RemovedAgain && outcome.AfterRemove is null && outcome.BobsStays is not null);
            })
            .SoBeHappy()
            .UnlessItFailed();
        }
    }

    [UnitTest]
    public void ShowOnlyVerifiedStaticClientsWithoutTheNotVerifiedLabel()
    {
        When.A<OidcClientRecord>("checks each mix of verified and origin", () => OidcAuthorizationShould.Client(), client => new[]
            {
                client.ShownAsVerified,
                (client with { Verified = false }).ShownAsVerified,
                (client with { Origin = OidcClientOrigin.Dynamic }).ShownAsVerified,
                (client with { Verified = false, Origin = OidcClientOrigin.Dynamic }).ShownAsVerified
            }.ToList())
        .TheTest
        .ShouldPass<List<bool>>((because, shown) =>
        {
            because.ItsTrue($"only the verified static client goes without the label ({string.Join(", ", shown)})", shown.SequenceEqual(new[] { true, false, false, false }));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ApproveOnlyWhatThePersonApprovedForThisClientAndResource()
    {
        When.A<InMemoryConsentStore>("asks the decision about requests for approved, wider and other scopes, clients and people", () => new InMemoryConsentStore(), (store) =>
        {
            store.Approve("alice", "sample", OidcAuthorizationShould.Resource, new[] { "openid", "profile" }, DateTime.UtcNow);
            StoredConsentDecision decision = new StoredConsentDecision(store);
            OidcClientRecord sample = OidcAuthorizationShould.Client();
            ProtectedResourceRecord resource = OidcAuthorizationShould.Options().Resources[0];
            AuthorizationRequest Request(OidcClientRecord client, params string[] scopes) => new AuthorizationRequest
            {
                Client = client, RedirectUri = OidcAuthorizationShould.Redirect, CodeChallenge = OidcAuthorizationShould.Challenge, Scopes = scopes, Resource = resource
            };
            return new Dictionary<string, ConsentAnswer>
            {
                ["the approved scopes"] = decision.DecideAsync("alice", Request(sample, "openid", "profile")).GetAwaiter().GetResult(),
                ["fewer scopes"] = decision.DecideAsync("alice", Request(sample, "openid")).GetAwaiter().GetResult(),
                ["one more scope"] = decision.DecideAsync("alice", Request(sample, "openid", "profile", "email")).GetAwaiter().GetResult(),
                ["another client"] = decision.DecideAsync("alice", Request(sample with { ClientId = "other" }, "openid")).GetAwaiter().GetResult(),
                ["another person"] = decision.DecideAsync("bob", Request(sample, "openid")).GetAwaiter().GetResult()
            };
        })
        .TheTest
        .ShouldPass<Dictionary<string, ConsentAnswer>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => (pair.Value == ConsentAnswer.Approved) != (pair.Key == "the approved scopes" || pair.Key == "fewer scopes"))
                .Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only scopes already approved for this client, resource and person skip the question ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    // Answers one-key queries the way the repository does; Create and Delete change the list.
    private static IRepository FakeRepository(List<ConsentRecord> rows)
    {
        IRepository backing = Substitute.For<IRepository>();
        backing.Query<ConsentRecord>(Arg.Any<Dictionary<string, object>>())
            .Returns(callInfo =>
            {
                KeyValuePair<string, object> key = callInfo.Arg<Dictionary<string, object>>().Single();
                if (key.Key != nameof(ConsentRecord.Handle))
                {
                    throw new ArgumentException("unexpected query property " + key.Key);
                }
                return rows.Where(row => string.Equals(row.Handle, (string)key.Value, StringComparison.OrdinalIgnoreCase)).ToList();
            });
        backing.Create(Arg.Any<ConsentRecord>()).Returns(callInfo =>
        {
            rows.Add(callInfo.Arg<ConsentRecord>());
            return callInfo.Arg<ConsentRecord>();
        });
        backing.Delete(typeof(ConsentRecord), Arg.Any<object>()).Returns(callInfo => rows.Remove((ConsentRecord)callInfo.ArgAt<object>(1)));
        return backing;
    }

    private sealed record StoreOutcome(string Widened, string? Found, ConsentRecord? OtherResource, ConsentRecord? WrongCase, List<string> Listed, bool Removed, bool RemovedAgain, ConsentRecord? AfterRemove, ConsentRecord? BobsStays);
}
