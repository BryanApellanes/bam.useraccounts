using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Microsoft.AspNetCore.DataProtection;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>The fresh-sign-in ticket on its own (bam.useraccounts#124, #130 reviews): its time bounds, its binding to one request, and the values it refuses.</summary>
[UnitTestMenu("FreshSignInTickets Should", Selector = "fresh")]
public class FreshSignInTicketsShould : UnitTestMenuContainer
{
    public FreshSignInTicketsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry)
    {
    }

    [UnitTest]
    public void HonourATicketOnlyWithinItsLifetimeAndNotFromTheFuture()
    {
        When.A<ManualClock>("issues a ticket, then checks it at the edges of its lifetime and from a clock set back", () => new ManualClock(), (clock) =>
        {
            EphemeralDataProtectionProvider protection = new EphemeralDataProtectionProvider();
            FreshSignInTickets tickets = new FreshSignInTickets(protection, clock);
            DateTimeOffset issued = clock.GetUtcNow();
            Dictionary<string, IReadOnlyList<string>> query = Query(tickets.Issue(Request()));
            Dictionary<string, bool> answers = new Dictionary<string, bool>
            {
                ["signed in the same second it was issued"] = tickets.SignedInFreshFor(query, issued),
                ["signed in a second before it was issued"] = tickets.SignedInFreshFor(query, issued.AddSeconds(-1))
            };
            clock.Advance(FreshSignInTickets.Lifetime);
            answers["at exactly its lifetime"] = tickets.SignedInFreshFor(query, issued);
            clock.Advance(TimeSpan.FromSeconds(1));
            answers["a second past its lifetime"] = tickets.SignedInFreshFor(query, issued);
            FreshSignInTickets earlier = new FreshSignInTickets(protection, new FixedClock(issued.AddSeconds(-5)));
            answers["read by a clock five seconds behind its issuer"] = earlier.SignedInFreshFor(query, issued);
            return answers;
        })
        .TheTest
        .ShouldPass<Dictionary<string, bool>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => pair.Value != (pair.Key.StartsWith("signed in the same second", StringComparison.Ordinal) || pair.Key.StartsWith("at exactly", StringComparison.Ordinal)))
                .Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only a sign-in at or after the ticket, within its lifetime and not before it was issued, passes ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BindATicketToItsRequestInAnyParameterOrderAndRefuseOddValues()
    {
        When.A<ManualClock>("issues a ticket and presents it with the parameters reordered, changed, repeated, oversized and from another key ring", () => new ManualClock(), (clock) =>
        {
            FreshSignInTickets tickets = new FreshSignInTickets(new EphemeralDataProtectionProvider(), clock);
            DateTimeOffset now = clock.GetUtcNow();
            string ticket = tickets.Issue(Request());
            Dictionary<string, IReadOnlyList<string>> reordered = Request().Reverse().ToDictionary(pair => pair.Key, pair => pair.Value);
            reordered[FreshSignInTickets.Parameter] = new[] { ticket };
            Dictionary<string, IReadOnlyList<string>> changed = Query(ticket);
            changed["state"] = new[] { "s-2" };
            Dictionary<string, IReadOnlyList<string>> extra = Query(ticket);
            extra["prompt"] = new[] { "login" };
            Dictionary<string, IReadOnlyList<string>> twice = Query(ticket);
            twice[FreshSignInTickets.Parameter] = new[] { ticket, ticket };
            Dictionary<string, IReadOnlyList<string>> oversized = Query(ticket + new string('A', 1024));
            FreshSignInTickets otherHost = new FreshSignInTickets(new EphemeralDataProtectionProvider(), clock);
            return new Dictionary<string, bool>
            {
                ["the same request"] = tickets.SignedInFreshFor(Query(ticket), now),
                ["the same request, parameters reordered"] = tickets.SignedInFreshFor(reordered, now),
                ["a different state"] = tickets.SignedInFreshFor(changed, now),
                ["an added parameter"] = tickets.SignedInFreshFor(extra, now),
                ["the ticket twice"] = tickets.SignedInFreshFor(twice, now),
                ["an oversized ticket"] = tickets.SignedInFreshFor(oversized, now),
                ["no ticket"] = tickets.SignedInFreshFor(Request(), now),
                ["another host's key ring"] = otherHost.SignedInFreshFor(Query(ticket), now)
            };
        })
        .TheTest
        .ShouldPass<Dictionary<string, bool>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => pair.Value != pair.Key.StartsWith("the same request", StringComparison.Ordinal)).Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only the same request, in any order, passes ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static Dictionary<string, IReadOnlyList<string>> Request()
    {
        return new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            ["client_id"] = new[] { "sample" },
            ["state"] = new[] { "s-1" },
            ["max_age"] = new[] { "0" },
            ["scope"] = new[] { "openid profile" }
        };
    }

    private static Dictionary<string, IReadOnlyList<string>> Query(string ticket)
    {
        Dictionary<string, IReadOnlyList<string>> query = Request();
        query[FreshSignInTickets.Parameter] = new[] { ticket };
        return query;
    }

    private sealed class FixedClock : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow()
        {
            return _now;
        }
    }
}
