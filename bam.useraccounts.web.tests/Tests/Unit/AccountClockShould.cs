using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Tests.TestClasses;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>One clock for the account template's ASP.NET and bam sides, whatever the host registers first (bam.useraccounts#141).</summary>
[UnitTestMenu("AccountClock Should", Selector = "aclk")]
public class AccountClockShould : UnitTestMenuContainer
{
    public AccountClockShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void ReplaceTheFrameworksDefaultClockWithTheRegistrys()
    {
        When.A<ManualClock>("registers the template's clock after ASP.NET's AddAuthentication added TimeProvider.System, with a clock in the registry", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            ServiceCollection services = new ServiceCollection();
            services.AddAuthentication();
            AccountClock.Register(services, registry);
            using ServiceProvider provider = services.BuildServiceProvider();
            return new ClockOutcome(clock, provider.GetService<TimeProvider>(), Problems(provider, registry));
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the services serve the registry's clock ({outcome.Served?.GetType().Name})", ReferenceEquals(outcome.Served, outcome.Bound));
            because.ItsTrue($"and startup finds nothing wrong ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReplaceTheDefaultWhenAKeyedClockWasRegisteredAfterIt()
    {
        When.A<ManualClock>("registers the template's clock after AddAuthentication and then a keyed clock of the host's", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            ServiceCollection services = new ServiceCollection();
            services.AddAuthentication();
            ManualClock audit = new ManualClock();
            services.AddKeyedSingleton<TimeProvider>("audit", audit);
            AccountClock.Register(services, registry);
            using ServiceProvider provider = services.BuildServiceProvider();
            return new ClockOutcome(clock, provider.GetService<TimeProvider>(), Problems(provider, registry)) { HostsOwn = audit, Keyed = provider.GetKeyedService<TimeProvider>("audit") };
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the services serve the registry's clock ({outcome.Served?.GetType().Name})", ReferenceEquals(outcome.Served, outcome.Bound));
            because.ItsTrue("the keyed clock is left alone", ReferenceEquals(outcome.Keyed, outcome.HostsOwn));
            because.ItsTrue($"and startup finds nothing wrong ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void FollowARegistryClockBoundAfterRegistration()
    {
        When.A<ManualClock>("registers the template's clock after AddAuthentication, then binds the registry's clock (as a module configuring the registry later would)", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            ServiceCollection services = new ServiceCollection();
            services.AddAuthentication();
            AccountClock.Register(services, registry);
            registry.For<TimeProvider>().UseSingleton(clock);
            using ServiceProvider provider = services.BuildServiceProvider();
            return new ClockOutcome(clock, provider.GetService<TimeProvider>(), Problems(provider, registry));
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the services serve the registry's clock ({outcome.Served?.GetType().Name})", ReferenceEquals(outcome.Served, outcome.Bound));
            because.ItsTrue($"and startup finds nothing wrong ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseTheSplitAtBothStartupChecks()
    {
        When.A<ManualClock>("runs the account template's and the OpenID provider's startup checks on services that hold a different clock from the registry's", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            ServiceCollection services = new ServiceCollection();
            services.AddSingleton<TimeProvider>(new ManualClock());
            services.AddSingleton(new AccountRegistry(registry));
            services.AddSingleton(new Bam.UserAccounts.Web.Oidc.OidcRegistry(registry));
            using ServiceProvider provider = services.BuildServiceProvider();
            return new StartupOutcome(Refusal(() => AccountWebRegistration.VerifyPrerequisites(provider)), Refusal(() => Bam.UserAccounts.Web.Oidc.OidcWebRegistration.VerifyPrerequisites(provider)));
        })
        .TheTest
        .ShouldPass<StartupOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the account template's check names the split ({outcome.Accounts})", outcome.Accounts.Contains("binds a TimeProvider", StringComparison.Ordinal));
            because.ItsTrue($"and so does the OpenID provider's ({outcome.Oidc})", outcome.Oidc.Contains("binds a TimeProvider", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAHostsOwnClockThatDiffersFromTheRegistrys()
    {
        When.A<ManualClock>("registers the template's clock after the host put a different clock of its own in the services", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            ServiceCollection services = new ServiceCollection();
            ManualClock hosts = new ManualClock();
            services.AddSingleton<TimeProvider>(hosts);
            AccountClock.Register(services, registry);
            using ServiceProvider provider = services.BuildServiceProvider();
            return new ClockOutcome(clock, provider.GetService<TimeProvider>(), Problems(provider, registry)) { HostsOwn = hosts };
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue("the host's own clock is kept, not silently replaced", ReferenceEquals(outcome.Served, outcome.HostsOwn));
            because.ItsTrue($"and startup names the split ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 1 && outcome.Problems[0].Contains("TimeProvider", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AcceptTheSameClockInBothPlaces()
    {
        When.A<ManualClock>("registers the template's clock after the host put the registry's own instance in the services", () => new ManualClock(), clock =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            ServiceCollection services = new ServiceCollection();
            services.AddSingleton<TimeProvider>(clock);
            AccountClock.Register(services, registry);
            using ServiceProvider provider = services.BuildServiceProvider();
            return new ClockOutcome(clock, provider.GetService<TimeProvider>(), Problems(provider, registry));
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue("it's served", ReferenceEquals(outcome.Served, outcome.Bound));
            because.ItsTrue($"and startup finds nothing wrong ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveTheServicesAloneWhenTheRegistryBindsNoClock()
    {
        When.A<ManualClock>("registers the template's clock with no clock in the registry, after the host put its own in the services, and again with nothing at all", () => new ManualClock(), hosts =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            ServiceCollection withOwn = new ServiceCollection();
            withOwn.AddSingleton<TimeProvider>(hosts);
            AccountClock.Register(withOwn, registry);
            using ServiceProvider ownProvider = withOwn.BuildServiceProvider();
            ServiceCollection bare = new ServiceCollection();
            AccountClock.Register(bare, registry);
            using ServiceProvider bareProvider = bare.BuildServiceProvider();
            List<string> problems = Problems(ownProvider, registry);
            return new ClockOutcome(hosts, ownProvider.GetService<TimeProvider>(), problems) { Bare = bareProvider.GetService<TimeProvider>() };
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue("a host's own services clock is kept", ReferenceEquals(outcome.Served, outcome.Bound));
            because.ItsTrue("with nothing anywhere, the system clock is served", ReferenceEquals(outcome.Bare, TimeProvider.System));
            because.ItsTrue($"and there's no split to report ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NotReportASplitWhenTheRegistryMakesANewClockEachTime()
    {
        When.A<ManualClock>("checks a registry that binds TimeProvider to a type, so each Get makes a new clock", () => new ManualClock(), _ =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<TimeProvider>().Use<ManualClock>();
            ServiceCollection services = new ServiceCollection();
            AccountClock.Register(services, registry);
            using ServiceProvider provider = services.BuildServiceProvider();
            bool fresh = !ReferenceEquals(registry.Get<TimeProvider>(), registry.Get<TimeProvider>());
            return new ClockOutcome(registry.Get<TimeProvider>(), provider.GetService<TimeProvider>(), Problems(provider, registry)) { FreshEachTime = fresh };
        })
        .TheTest
        .ShouldPass<ClockOutcome>((because, outcome) =>
        {
            because.ItsTrue("the registry really does make a new one each time", outcome.FreshEachTime);
            because.ItsTrue("the services serve a clock of the registry's type", outcome.Served is ManualClock);
            because.ItsTrue($"and no split is reported for instances that can't match ({string.Join(" ", outcome.Problems)})", outcome.Problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static List<string> Problems(IServiceProvider provider, ServiceRegistry registry)
    {
        List<string> problems = new List<string>();
        AccountClock.Check(provider, registry, problems);
        return problems;
    }

    private static string Refusal(Action check)
    {
        try
        {
            check();
            return string.Empty;
        }
        catch (InvalidOperationException refused)
        {
            return refused.Message;
        }
    }

    private sealed record StartupOutcome(string Accounts, string Oidc);

    private sealed record ClockOutcome(TimeProvider Bound, TimeProvider? Served, List<string> Problems)
    {
        public TimeProvider? HostsOwn { get; init; }
        public TimeProvider? Bare { get; init; }
        public TimeProvider? Keyed { get; init; }
        public bool FreshEachTime { get; init; }
    }
}
