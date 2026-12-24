using Bam.Data;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Server.Dao.Repository;
using Bam.Protocol.Profile;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Builds the persistent accounts registry a host passes to <c>AddPasskeyAccounts</c> (bam.useraccounts#44):
/// the account, profile and registration services over the host's actor stores and account database. Every
/// host with passkey accounts (lumberjack.live, the bam.sites accounts module) composes it the same way.
/// </summary>
public static class PasskeyAccountStore
{
    /// <summary>
    /// Adds the account services to <see cref="PasskeyAccountStoreOptions.ActorStores"/>, creates the
    /// session schema in <see cref="PasskeyAccountStoreOptions.AccountDatabase"/> if missing, and returns
    /// the registry.
    /// </summary>
    /// <param name="options">The actor stores, account database, and optional server name, notifier and product name.</param>
    /// <returns>The actor-stores registry, now holding the account services.</returns>
    /// <exception cref="ArgumentException">An option is missing, the actor stores aren't a dedicated persistent registry
    /// with admission off, the registry was bridged into actor authentication (<see cref="ActorStoresClaim"/>), or the
    /// server name differs from their issuer.</exception>
    public static ServiceRegistry Create(PasskeyAccountStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ServiceRegistry registry = options.ActorStores
            ?? throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores is required: build it with AddPersistentActorStores over the accounts root.", nameof(options));
        IDatabase database = options.AccountDatabase
            ?? throw new ArgumentException("PasskeyAccountStoreOptions.AccountDatabase is required.", nameof(options));
        if (!registry.Contains<IProfileRepository>() || !registry.Contains<IKeyManager>() || !registry.Contains<IActor>())
        {
            throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores binds no profile repository, key manager or issuer; build it with AddPersistentActorStores.", nameof(options));
        }
        // Only a dedicated registry from AddPersistentActorStores with admission off leaves the plain device-key
        // confirmation here. Admission on binds a recording confirmation and in-memory stores a refusing one; replacing
        // either would break actor confirmation or lose the accounts on restart, so both are refused (bam.useraccounts#45).
        // A registry already used for accounts binds the passkey confirmation, which can't resolve here, so it is refused too.
        if (!registry.TryGet<IAccountConfirmation>(out IAccountConfirmation confirmation) || confirmation.GetType() != typeof(DeviceKeyAccountConfirmation))
        {
            throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores must be a registry of its own, built with AddPersistentActorStores, AdmitConfirmedActors = false and actor authentication off, and not already used for accounts; never the registry bridged into actor authentication.", nameof(options));
        }
        // A registry bridged into the host's actor authentication shares its key sets and confirmation with the actor
        // endpoints; the bridge claims it, so it is refused here whatever its admission setting (bam.useraccounts#46).
        if (ActorStoresClaim.ClaimedUse(registry) == ActorStoresUse.ActorAuthentication)
        {
            throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores is the registry bridged into actor authentication (services.AddActorAuthentication(actorStores)); build a separate one with AddPersistentActorStores for accounts.", nameof(options));
        }
        // The issuer the stores were built with names the server, so account records and certificates agree.
        string serverName = registry.Get<IActor>().Handle;
        if (string.IsNullOrWhiteSpace(serverName))
        {
            throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores has an issuer with no handle.", nameof(options));
        }
        if (!string.IsNullOrEmpty(options.ServerName) && !string.Equals(options.ServerName, serverName, StringComparison.Ordinal))
        {
            throw new ArgumentException($"PasskeyAccountStoreOptions.ServerName '{options.ServerName}' differs from the issuer '{serverName}' the actor stores were built with.", nameof(options));
        }

        ServerSessionSchemaRepository sessions = new ServerSessionSchemaRepository { Database = database };
        sessions.Initialize();

        // Claimed once the database is ready and before anything is bound, so a failed Initialize leaves the registry
        // unclaimed, and the actor-authentication bridge refuses it from here on.
        ActorStoresClaim.Claim(registry, ActorStoresUse.PasskeyAccounts);

        IRegistrationNotifier notifier = options.Notifier
            ?? new RegistrationLog(string.IsNullOrWhiteSpace(options.ProductName) ? serverName : options.ProductName.Trim());
        // Built explicitly so it reads the registry's clock and never depends on reflection's constructor order (bam.useraccounts#136).
        registry.For<IAccountConfirmation>().Use<PasskeyAccountConfirmation>(reg => PasskeysServiceRegistration.Confirmation(reg));
        registry.For<IServerIdentity>().UseSingleton(new ServerIdentity(serverName));
        registry.For<IAccountRepository>().UseSingleton(new SessionSchemaAccountRepository(sessions));
        registry.For<IProfileManager>().Use<ProfileManager>();
        registry.For<IAccountManager>().Use<AccountManager>();
        registry.For<IRegistrationValidator>().Use<DefaultRegistrationValidator>();
        registry.For<IRegistrationNotifier>().UseSingleton(notifier);
        registry.For<IRoleGroupMapper>().Use<RoleGroupMapper>();
        registry.For<IUserAccountService>().Use<UserAccountService>();
        return registry;
    }
}
