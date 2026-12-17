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
    /// <param name="options">The actor stores, account database, server name and optional notifier.</param>
    /// <returns>The actor-stores registry, now holding the account services.</returns>
    /// <exception cref="ArgumentException">An option is missing, or the actor stores aren't persistent ones.</exception>
    public static ServiceRegistry Create(PasskeyAccountStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ServiceRegistry registry = options.ActorStores
            ?? throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores is required: build it with AddPersistentActorStores over the accounts root.", nameof(options));
        IDatabase database = options.AccountDatabase
            ?? throw new ArgumentException("PasskeyAccountStoreOptions.AccountDatabase is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.ServerName))
        {
            throw new ArgumentException("PasskeyAccountStoreOptions.ServerName is required: the name the actor stores were created with.", nameof(options));
        }
        if (!registry.Contains<IProfileRepository>() || !registry.Contains<IKeyManager>())
        {
            // Without them the accounts would live only as long as the process.
            throw new ArgumentException("PasskeyAccountStoreOptions.ActorStores binds no profile repository or key manager; build it with AddPersistentActorStores.", nameof(options));
        }

        string serverName = options.ServerName.Trim();
        ServerSessionSchemaRepository sessions = new ServerSessionSchemaRepository { Database = database };
        sessions.Initialize();

        IRegistrationNotifier notifier = options.Notifier
            ?? new RegistrationLog(string.IsNullOrWhiteSpace(options.ProductName) ? serverName : options.ProductName.Trim());
        registry.For<IAccountConfirmation>().Use<PasskeyAccountConfirmation>();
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
