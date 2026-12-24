using Bam.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Keeps the account template's ASP.NET side (sessions, the manage page, the OpenID provider) on the same clock as its bam
/// side (passkeys, device linking, recovery), which reads the registry's <see cref="TimeProvider"/> (bam.useraccounts#141).
/// </summary>
internal static class AccountClock
{
    /// <summary>
    /// Registers the registry's clock, else the system clock, as the services' <see cref="TimeProvider"/>.  Every unkeyed
    /// registration of the framework's default <see cref="TimeProvider.System"/> instance (ASP.NET's <c>AddAuthentication</c>
    /// adds one) is removed first: it carries no choice of the host's, and the registry-or-system factory serves the same
    /// clock when the registry binds none, including a registry clock bound after this call.  A clock the host registered
    /// itself is kept, as are keyed clocks, and <see cref="Check"/> refuses an unkeyed one at startup if it differs from the
    /// registry's.
    /// </summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="registry">The host's bam registry.</param>
    public static void Register(IServiceCollection services, ServiceRegistry registry)
    {
        for (int index = services.Count - 1; index >= 0; index--)
        {
            ServiceDescriptor descriptor = services[index];
            if (descriptor.ServiceType == typeof(TimeProvider) && !descriptor.IsKeyedService && ReferenceEquals(descriptor.ImplementationInstance, TimeProvider.System))
            {
                services.RemoveAt(index);
            }
        }
        services.TryAddSingleton<TimeProvider>(_ => registry.Contains<TimeProvider>() ? registry.Get<TimeProvider>() : TimeProvider.System);
    }

    /// <summary>Adds a problem when the registry binds a clock and the services resolve a different one.</summary>
    /// <param name="services">The host's built service provider.</param>
    /// <param name="registry">The host's bam registry.</param>
    /// <param name="problems">The problems found so far.</param>
    public static void Check(IServiceProvider services, ServiceRegistry registry, List<string> problems)
    {
        if (!registry.Contains<TimeProvider>())
        {
            return;
        }
        TimeProvider bound = registry.Get<TimeProvider>();
        if (!ReferenceEquals(bound, registry.Get<TimeProvider>()))
        {
            // The registry makes a new clock per request, so there's no one instance to compare against.
            return;
        }
        TimeProvider? served = services.GetService<TimeProvider>();
        if (!ReferenceEquals(served, bound))
        {
            problems.Add("The ServiceRegistry binds a TimeProvider but the ASP.NET services resolve a different one, so sessions and the manage page would keep different time from passkeys and device linking; register the same instance in both, or only in the registry.");
        }
    }
}
