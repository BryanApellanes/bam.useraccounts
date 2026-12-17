using Bam.Data;
using Bam.DependencyInjection;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// What <see cref="PasskeyAccountStore.Create"/> needs to build a host's persistent accounts registry.
/// </summary>
public sealed class PasskeyAccountStoreOptions
{
    /// <summary>
    /// A registry of the accounts' own: built by the host with <c>AddPersistentActorStores</c> (bam.protocol.aspnetcore)
    /// over its accounts root, with <c>AdmitConfirmedActors = false</c> and actor authentication off. It is never the
    /// registry the host bridges into actor authentication, so people and actors never share a confirmation or admission
    /// record. The host owns those two settings, which lumberjack.live fixed at false; <see cref="PasskeyAccountStore.Create"/>
    /// refuses a registry built otherwise. The host builds it so this library takes no ASP.NET Core dependency, and passes
    /// an absolute accounts root, since a relative one resolves against the working directory.
    /// </summary>
    public ServiceRegistry? ActorStores { get; set; }

    /// <summary>The database the accounts and their sessions are kept in; its schema is created if missing.</summary>
    public IDatabase? AccountDatabase { get; set; }

    /// <summary>
    /// Optional: the name the actor stores were created with. When set it must equal their issuer's handle exactly;
    /// when blank the issuer's handle is used.
    /// </summary>
    public string ServerName { get; set; } = string.Empty;

    /// <summary>Told about sign-ups and confirmations; <see cref="RegistrationLog"/> when not set.</summary>
    public IRegistrationNotifier? Notifier { get; set; }

    /// <summary>The product name the default <see cref="RegistrationLog"/> writes; the server name when blank.</summary>
    public string ProductName { get; set; } = string.Empty;
}
