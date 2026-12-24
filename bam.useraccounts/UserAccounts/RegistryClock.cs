using Bam.DependencyInjection;

namespace Bam.UserAccounts;

/// <summary>
/// The clock account services read: the registry's <see cref="TimeProvider"/> when the host binds one,
/// else the system clock (bam.useraccounts#131, #136).
/// </summary>
internal static class RegistryClock
{
    /// <summary>Returns the registry's clock, or <see cref="TimeProvider.System"/> when it binds none.</summary>
    /// <param name="registry">The host registry.</param>
    /// <returns>The clock.</returns>
    public static TimeProvider From(ServiceRegistry registry)
    {
        return registry.Contains<TimeProvider>() ? registry.Get<TimeProvider>() : TimeProvider.System;
    }

    /// <summary>
    /// A factory for one <see cref="PersistedConfirmationChallengeRepository"/> per registration, built on first use
    /// over the registry's store and clock: challenge custody is shared state and must stay a singleton.
    /// </summary>
    /// <returns>The factory.</returns>
    public static Func<ServiceRegistry, PersistedConfirmationChallengeRepository> SingleChallengeRepository()
    {
        PersistedConfirmationChallengeRepository? built = null;
        object gate = new object();
        return reg =>
        {
            lock (gate)
            {
                return built ??= new PersistedConfirmationChallengeRepository(reg.Get<Bam.Data.Repositories.IRepository>(), From(reg));
            }
        };
    }
}
