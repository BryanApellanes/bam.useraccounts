using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Oidc;
using Microsoft.AspNetCore.DataProtection;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>The consent-given ticket on its own (bam.useraccounts#134, #162 reviews): its time bounds, its binding to one request and one person, and the values it refuses.</summary>
[UnitTestMenu("ConsentGivenTickets Should", Selector = "consentgiven")]
public class ConsentGivenTicketsShould : UnitTestMenuContainer
{
    public ConsentGivenTicketsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry)
    {
    }

    [UnitTest]
    public void HonourATicketOnlyWithinItsLifetimeAndNotFromTheFuture()
    {
        When.A<ManualClock>("issues a ticket, then checks it at the edges of its lifetime and from a clock set back", () => new ManualClock(), (clock) =>
        {
            EphemeralDataProtectionProvider protection = new EphemeralDataProtectionProvider();
            ConsentGivenTickets tickets = new ConsentGivenTickets(protection, clock);
            DateTimeOffset issued = clock.GetUtcNow();
            Dictionary<string, IReadOnlyList<string>> query = Query(tickets.Issue(Request(), "ivy"));
            Dictionary<string, bool> answers = new Dictionary<string, bool>
            {
                ["honoured the second it was issued"] = tickets.GivenFor(query, "ivy")
            };
            clock.Advance(ConsentGivenTickets.Lifetime);
            answers["honoured at exactly its lifetime"] = tickets.GivenFor(query, "ivy");
            clock.Advance(TimeSpan.FromSeconds(1));
            answers["a second past its lifetime"] = tickets.GivenFor(query, "ivy");
            ConsentGivenTickets earlier = new ConsentGivenTickets(protection, new FixedClock(issued.AddSeconds(-5)));
            answers["read by a clock five seconds behind its issuer"] = earlier.GivenFor(query, "ivy");
            return answers;
        })
        .TheTest
        .ShouldPass<Dictionary<string, bool>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => pair.Value != pair.Key.StartsWith("honoured", StringComparison.Ordinal)).Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only a check within the ticket's lifetime, and not before it was issued, passes ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BindATicketToItsRequestAndPersonAndRefuseOddValues()
    {
        When.A<ManualClock>("issues a ticket and presents it reordered, changed, for someone else, repeated, oversized, as the other ticket and from another key ring", () => new ManualClock(), (clock) =>
        {
            EphemeralDataProtectionProvider protection = new EphemeralDataProtectionProvider();
            ConsentGivenTickets tickets = new ConsentGivenTickets(protection, clock);
            string ticket = tickets.Issue(Request(), "ivy");
            Dictionary<string, IReadOnlyList<string>> reordered = Request().Reverse().ToDictionary(pair => pair.Key, pair => pair.Value);
            reordered[ConsentGivenTickets.Parameter] = new[] { ticket };
            Dictionary<string, IReadOnlyList<string>> changed = Query(ticket);
            changed["state"] = new[] { "s-2" };
            Dictionary<string, IReadOnlyList<string>> withFresh = Query(ticket);
            withFresh[FreshSignInTickets.Parameter] = new[] { "anything" };
            Dictionary<string, IReadOnlyList<string>> twice = Query(ticket);
            twice[ConsentGivenTickets.Parameter] = new[] { ticket, ticket };
            Dictionary<string, IReadOnlyList<string>> oversized = Query(ticket + new string('A', 2048));
            string freshTicket = new FreshSignInTickets(protection, clock).Issue(Request());
            ConsentGivenTickets otherHost = new ConsentGivenTickets(new EphemeralDataProtectionProvider(), clock);
            return new Dictionary<string, bool>
            {
                ["the same request"] = tickets.GivenFor(Query(ticket), "ivy"),
                ["the same request, parameters reordered"] = tickets.GivenFor(reordered, "ivy"),
                ["the same request, with a fresh-sign-in ticket added"] = tickets.GivenFor(withFresh, "ivy"),
                ["a different state"] = tickets.GivenFor(changed, "ivy"),
                ["another person"] = tickets.GivenFor(Query(ticket), "jun"),
                ["no person"] = tickets.GivenFor(Query(ticket), ""),
                ["the ticket twice"] = tickets.GivenFor(twice, "ivy"),
                ["an oversized ticket"] = tickets.GivenFor(oversized, "ivy"),
                ["no ticket"] = tickets.GivenFor(Request(), "ivy"),
                ["a fresh-sign-in ticket in its place"] = tickets.GivenFor(Query(freshTicket), "ivy"),
                ["another host's key ring"] = otherHost.GivenFor(Query(ticket), "ivy")
            };
        })
        .TheTest
        .ShouldPass<Dictionary<string, bool>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => pair.Value != pair.Key.StartsWith("the same request", StringComparison.Ordinal)).Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only the same request by the same person, in any order, passes ({string.Join(", ", wrong)})", wrong.Count == 0);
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
            ["prompt"] = new[] { "consent" },
            ["scope"] = new[] { "openid profile" }
        };
    }

    private static Dictionary<string, IReadOnlyList<string>> Query(string ticket)
    {
        Dictionary<string, IReadOnlyList<string>> query = Request();
        query[ConsentGivenTickets.Parameter] = new[] { ticket };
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
