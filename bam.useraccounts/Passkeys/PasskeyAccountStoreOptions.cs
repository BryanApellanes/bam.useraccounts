using Bam.Data;
using Bam.DependencyInjection;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// What <see cref="PasskeyAccountStore.Create"/> needs to build a host's persistent accounts registry.
/// </summary>
public sealed class PasskeyAccountStoreOptions
{
    /// <summary>
    /// The host's persistent actor stores: a registry the host built with <c>AddPersistentActorStores</c>
    /// (bam.protocol.aspnetcore) over its accounts root, so profiles and keys survive a restart. The host
    /// builds it so this library takes no ASP.NET Core dependency; the store adds the account services to it.
    /// </summary>
    public ServiceRegistry? ActorStores { get; set; }

    /// <summary>The database the accounts and their sessions are kept in; its schema is created if missing.</summary>
    public IDatabase? AccountDatabase { get; set; }

    /// <summary>The server's identity: the name the host's actor stores were created with.</summary>
    public string ServerName { get; set; } = string.Empty;

    /// <summary>Told about sign-ups and confirmations; <see cref="RegistrationLog"/> when not set.</summary>
    public IRegistrationNotifier? Notifier { get; set; }

    /// <summary>The product name the default <see cref="RegistrationLog"/> writes; the server name when blank.</summary>
    public string ProductName { get; set; } = string.Empty;
}
