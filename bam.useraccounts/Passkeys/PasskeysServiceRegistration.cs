using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Data;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Registers the passkey ceremony and its collaborators.
/// </summary>
public static class PasskeysServiceRegistration
{
    /// <summary>
    /// Registers passkeys: the validated <see cref="PasskeyOptions"/>, the registration and
    /// assertion verifiers, <see cref="IPasskeyCeremony"/> (<see cref="PasskeyCeremony"/>), the
    /// <see cref="IChallengeSignatureVerifier"/>-shaped <see cref="PasskeyChallengeSignatureVerifier"/>
    /// and the <see cref="IAccountConfirmation"/>-shaped <see cref="PasskeyAccountConfirmation"/>.
    /// The two adapters are always bound under their concrete types, and under
    /// <see cref="IAccountConfirmation"/> / <see cref="IChallengeSignatureVerifier"/> only when the
    /// host has not bound those interfaces: a passkey-only host gets <c>UserAccountService</c> on
    /// passkeys purely by registration, while a host that ran
    /// <see cref="UserAccountsServiceRegistration.AddDeviceKeyAccountConfirmation"/> first keeps the
    /// device-key bindings and reaches the passkey path through the concrete types.
    /// <para>
    /// Singleton custody is bound only when the host has not bound it: an existing
    /// <see cref="IConfirmationChallengeRepository"/>, <see cref="IPasskeyCredentialRepository"/> or
    /// <see cref="IDetachedSignatureVerifier"/> binding is respected; otherwise
    /// <see cref="PersistedConfirmationChallengeRepository"/>, <see cref="PersistedPasskeyCredentialRepository"/>
    /// and <see cref="DetachedSignatureVerifier"/> are bound as singletons.  Recovery custody
    /// (<see cref="IKeySetRecoveryRepository"/>) is likewise respected, else
    /// <see cref="PersistedKeySetRecoveryRepository"/> when the registry has an <c>IRepository</c>,
    /// else <see cref="InMemoryKeySetRecoveryRepository"/> with a warning.  The persisted credential
    /// repository is constructed at registration, so the host registry must already provide
    /// <c>IRepository</c> unless it binds its own credential custody.  The persisted challenge and
    /// recovery stores are built on first use, one each, over the registry's <c>IRepository</c> and
    /// clock, so a missing <c>IRepository</c> surfaces when they are first resolved.  The registry
    /// must provide <c>IPublicKeySetRegistrar</c>, <c>IProfileRepository</c> and
    /// <c>ICertificateManager</c> by the time the ceremony and confirmation are resolved.  The
    /// ceremony, the confirmation, the handover, the recovery and the stores read the registry's
    /// <see cref="TimeProvider"/> when it binds one, else the system clock (bam.useraccounts#136).
    /// </para>
    /// </summary>
    /// <param name="registry">The host registry.</param>
    /// <param name="options">The relying-party policy; validated here.</param>
    /// <returns>The registry.</returns>
    /// <exception cref="ArgumentException">The options are invalid (see <see cref="PasskeyOptions.Validate"/>).</exception>
    public static ServiceRegistry AddPasskeys(this ServiceRegistry registry, PasskeyOptions options)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        registry.For<PasskeyOptions>().UseSingleton(options);
        if (!registry.Contains<IDetachedSignatureVerifier>())
        {
            registry.For<IDetachedSignatureVerifier>().UseSingleton<DetachedSignatureVerifier>();
        }
        if (!registry.Contains<IConfirmationChallengeRepository>())
        {
            registry.For<IConfirmationChallengeRepository>().Use<PersistedConfirmationChallengeRepository>(RegistryClock.SingleChallengeRepository());
        }
        if (!registry.Contains<IPasskeyCredentialRepository>())
        {
            registry.For<IPasskeyCredentialRepository>().UseSingleton<PersistedPasskeyCredentialRepository>();
        }
        if (!registry.Contains<IKeySetRecoveryRepository>())
        {
            if (registry.Contains<Bam.Data.Repositories.IRepository>())
            {
                PersistedKeySetRecoveryRepository? recoveries = null;
                object recoveriesGate = new object();
                // One instance, built on first use over the registry's store and clock.
                registry.For<IKeySetRecoveryRepository>().Use<PersistedKeySetRecoveryRepository>(reg =>
                {
                    lock (recoveriesGate)
                    {
                        return recoveries ??= new PersistedKeySetRecoveryRepository(reg.Get<Bam.Data.Repositories.IRepository>(), Clock(reg));
                    }
                });
            }
            else
            {
                // A host that brought its own custody and no store: recoveries then live in memory. A
                // restart loses a waiting recovery and the removed-key records with it. The key set
                // doesn't move, but if the recovery had already removed the lost passkey, nothing is
                // left to recover the key set from without an operator (bam.useraccounts#29). The host
                // should bind durable custody.
                Bam.Logging.Log.Warn("AddPasskeys: no IRepository and no IKeySetRecoveryRepository bound; lost-device recoveries are kept in memory, which suits a single-process host only: a restart loses them and the removed-key records, which can leave a key set recoverable only by an operator, and another instance can neither see nor cancel them.");
                registry.For<IKeySetRecoveryRepository>().UseSingleton(new InMemoryKeySetRecoveryRepository());
            }
        }

        registry
            .For<PasskeyRegistrationVerifier>().Use<PasskeyRegistrationVerifier>()
            .For<PasskeyAssertionVerifier>().Use<PasskeyAssertionVerifier>()
            .For<PasskeyCeremony>().Use<PasskeyCeremony>(reg => Ceremony(reg))
            .For<IPasskeyCeremony>().Use<PasskeyCeremony>(reg => Ceremony(reg))
            .For<PasskeyChallengeSignatureVerifier>().Use<PasskeyChallengeSignatureVerifier>()
            .For<PasskeyAccountConfirmation>().Use<PasskeyAccountConfirmation>(reg => Confirmation(reg));
        if (!registry.Contains<IChallengeSignatureVerifier>())
        {
            registry.For<IChallengeSignatureVerifier>().Use<PasskeyChallengeSignatureVerifier>();
        }
        if (!registry.Contains<IAccountConfirmation>())
        {
            registry.For<IAccountConfirmation>().Use<PasskeyAccountConfirmation>(reg => Confirmation(reg));
        }

        // The handover and the recovery are always bound; each is available only once its rotation
        // proofs are trusted (AddPasskeyKeySetRotation).
        registry.For<IKeySetRecovery>().Use<KeySetRecovery>(reg => new KeySetRecovery(
            reg.Get<IPasskeyCredentialRepository>(),
            reg.Get<IKeySetRecoveryRepository>(),
            reg.Get<IPublicKeySetRegistrar>(),
            reg.Contains<KeySetRotationProofs>() ? reg.Get<KeySetRotationProofs>() : null,
            reg.Get<IConfirmationChallengeRepository>(),
            () => reg.Get<PasskeyCeremony>(),
            reg.Get<PasskeyOptions>(),
            Clock(reg),
            DeviceLinkRevocation.From(reg)));
        registry.For<IKeySetHandover>().Use<KeySetHandover>(reg => new KeySetHandover(
            reg.Get<IPasskeyCredentialRepository>(),
            reg.Get<IPublicKeySetRegistrar>(),
            reg.Contains<KeySetRotationProofs>() ? reg.Get<KeySetRotationProofs>() : null,
            reg.Get<IConfirmationChallengeRepository>(),
            reg.Get<PasskeyOptions>(),
            reg.Get<IKeySetRecovery>(),
            Clock(reg),
            DeviceLinkRevocation.From(reg)));
        if (registry.Contains<KeySetRotationProofs>())
        {
            registry.AddPasskeyKeySetRotation();
        }

        return registry;
    }

    /// <summary>
    /// Trusts <see cref="PasskeyKeySetRotationProof"/> for key-set rotation (bam.useraccounts#20)
    /// and <see cref="PasskeyRecoveryRotationProof"/> for lost-device recovery (bam.protocol#85):
    /// adds them to the host's <see cref="KeySetRotationProofs"/>, which makes
    /// <see cref="IKeySetHandover"/> and <see cref="IKeySetRecovery"/> available.  Recovery uses the
    /// registry's <see cref="TimeProvider"/> when it has one, else the system clock.  <see cref="AddPasskeys"/> calls this when the proof
    /// list is already registered (the profile repository registration, for example
    /// <c>AddEncryptedProfileRepository</c>, registers it); a host that registers the profile
    /// repository after <see cref="AddPasskeys"/> calls this itself afterwards.  Calling it twice
    /// adds each proof once.
    /// </summary>
    /// <param name="registry">The host registry, with <see cref="AddPasskeys"/> applied.</param>
    /// <returns>The registry.</returns>
    /// <exception cref="InvalidOperationException">The registry has no <see cref="KeySetRotationProofs"/>, or <see cref="AddPasskeys"/> has not run.</exception>
    public static ServiceRegistry AddPasskeyKeySetRotation(this ServiceRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        if (!registry.Contains<KeySetRotationProofs>() || !registry.Contains<IPasskeyCredentialRepository>() || !registry.Contains<PasskeyCeremony>())
        {
            throw new InvalidOperationException("AddPasskeyKeySetRotation needs AddPasskeys and a registered KeySetRotationProofs (the profile repository registration).");
        }
        KeySetRotationProofs proofs = registry.Get<KeySetRotationProofs>();
        if (!proofs.All.Any(proof => proof is PasskeyKeySetRotationProof))
        {
            // The ceremony is resolved per rotation: it depends on the registrar, which depends on this list.
            proofs.Add(new PasskeyKeySetRotationProof(registry.Get<IPasskeyCredentialRepository>(), () => registry.Get<PasskeyCeremony>()));
        }
        if (!proofs.All.Any(proof => proof is PasskeyRecoveryRotationProof) && registry.Contains<IKeySetRecoveryRepository>())
        {
            // Resolved per use, as KeySetRecovery resolves them, so the two always read the same
            // custody and clock whatever the host binds after this.
            proofs.Add(new PasskeyRecoveryRotationProof(() => registry.Get<IKeySetRecoveryRepository>(), () => registry.Get<IPasskeyCredentialRepository>(),
                () => registry.Get<PasskeyAssertionVerifier>(), () => Clock(registry), () => registry.Get<PasskeyOptions>()));
        }
        return registry;
    }

    /// <summary>
    /// Registers device linking (threeheadz-tracker#77): <see cref="IDeviceLinking"/>
    /// (<see cref="DeviceLinking"/>) with the given limits, <see cref="DeviceLinkCode"/>, and,
    /// unless the host bound them, <see cref="IDeviceLinkNotice"/> (<see cref="LogDeviceLinkNotice"/>)
    /// and <see cref="IDeviceLinkRepository"/>: <see cref="PersistedDeviceLinkRepository"/> when the
    /// registry has an <c>IRepository</c>, else <see cref="InMemoryDeviceLinkRepository"/>.  Needs
    /// <see cref="AddPasskeys"/> and an <see cref="IPasskeyInventory"/> (the sign-up registration).
    /// </summary>
    /// <param name="registry">The host registry.</param>
    /// <param name="options">The limits; validated here.</param>
    /// <returns>The registry.</returns>
    public static ServiceRegistry AddDeviceLinking(this ServiceRegistry registry, DeviceLinkOptions options)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        registry.For<DeviceLinkOptions>().UseSingleton(options);
        registry.For<DeviceLinkCode>().UseSingleton(new DeviceLinkCode());
        if (!registry.Contains<IDeviceLinkNotice>())
        {
            registry.For<IDeviceLinkNotice>().UseSingleton(new LogDeviceLinkNotice());
        }
        if (!registry.Contains<IDeviceLinkRepository>())
        {
            if (registry.Contains<Bam.Data.Repositories.IRepository>())
            {
                registry.For<IDeviceLinkRepository>().UseSingleton<PersistedDeviceLinkRepository>();
            }
            else
            {
                registry.For<IDeviceLinkRepository>().UseSingleton(new InMemoryDeviceLinkRepository());
            }
        }
        DeviceLinking? linking = null;
        object gate = new object();
        DeviceLinking Build(ServiceRegistry reg)
        {
            lock (gate)
            {
                return linking ??= new DeviceLinking(reg.Get<IDeviceLinkRepository>(), reg.Get<IPasskeyCeremony>(), reg.Get<IPasskeyInventory>(),
                    reg.Get<IDeviceLinkNotice>(), reg.Get<DeviceLinkCode>(), reg.Get<DeviceLinkOptions>(), Clock(reg));
            }
        }
        // One instance, built on first use: it holds the per-session wrong-code counts.  The pairing mailbox's link checks
        // (bam.useraccounts#213) are the same instance, so they share its lock and counts.
        registry.For<IDeviceLinking>().Use<DeviceLinking>(Build);
        registry.For<IDeviceLinkAccess>().Use<DeviceLinking>(Build);
        return registry;
    }

    private static TimeProvider Clock(ServiceRegistry registry)
    {
        return RegistryClock.From(registry);
    }

    // Built explicitly so the ceremony and the confirmation read the registry's clock (bam.useraccounts#136).
    private static PasskeyCeremony Ceremony(ServiceRegistry reg)
    {
        return new PasskeyCeremony(reg.Get<PasskeyOptions>(), reg.Get<IConfirmationChallengeRepository>(), reg.Get<IPasskeyCredentialRepository>(),
            reg.Get<PasskeyRegistrationVerifier>(), reg.Get<PasskeyAssertionVerifier>(), reg.Get<IPublicKeySetRegistrar>(), Clock(reg));
    }

    internal static PasskeyAccountConfirmation Confirmation(ServiceRegistry reg)
    {
        return new PasskeyAccountConfirmation(reg.Get<PasskeyOptions>(), reg.Get<ICertificateManager>(), reg.Get<IProfileRepository>(),
            reg.Get<PasskeyChallengeSignatureVerifier>(), reg.Get<IConfirmationChallengeRepository>(), Clock(reg));
    }
}
