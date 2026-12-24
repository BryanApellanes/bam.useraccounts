using Bam.Data.Repositories;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Data;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

[UnitTestMenu("PasskeysServiceRegistration Should", Selector = "pksr")]
public class PasskeysServiceRegistrationShould : UnitTestMenuContainer
{
    public PasskeysServiceRegistrationShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    private static ServiceRegistry HostRegistry()
    {
        ServiceRegistry registry = new ServiceRegistry();
        registry.For<IRepository>().Use(Substitute.For<IRepository>());
        registry.For<IProfileRepository>().Use(Substitute.For<IProfileRepository>());
        registry.For<ICertificateManager>().Use(Substitute.For<ICertificateManager>());
        registry.For<IPublicKeySetRegistrar>().Use(Substitute.For<IPublicKeySetRegistrar>());
        return registry;
    }

    [UnitTest]
    public void ResolveTheCeremonyAndAdapters()
    {
        After.Setup(reg => reg.For<ServiceRegistry>().Use(HostRegistry().AddPasskeys(PasskeyFixture.DefaultOptions())))
        .When<ServiceRegistry>("resolves everything AddPasskeys registers", (registry, reg) =>
        {
            return new ResolutionOutcome(
                registry.Get<IPasskeyCeremony>(),
                registry.Get<PasskeyAccountConfirmation>(),
                registry.Get<PasskeyChallengeSignatureVerifier>(),
                registry.Get<IDetachedSignatureVerifier>(),
                registry.Get<IConfirmationChallengeRepository>(),
                registry.Get<IPasskeyCredentialRepository>(),
                ReferenceEquals(registry.Get<IPasskeyCredentialRepository>(), registry.Get<IPasskeyCredentialRepository>()),
                ReferenceEquals(registry.Get<IConfirmationChallengeRepository>(), registry.Get<IConfirmationChallengeRepository>()),
                ReferenceEquals(registry.Get<PasskeyOptions>(), registry.Get<PasskeyOptions>()),
                registry.Get<IAccountConfirmation>(),
                registry.Get<IChallengeSignatureVerifier>(),
                ReferenceEquals(registry.Get<IKeySetRecoveryRepository>(), registry.Get<IKeySetRecoveryRepository>()));
        })
        .TheTest
        .ShouldPass<ResolutionOutcome>((because, outcome) =>
        {
            because.ItsTrue("IPasskeyCeremony resolves to PasskeyCeremony", outcome.Ceremony is PasskeyCeremony);
            because.ItsTrue("PasskeyAccountConfirmation resolves", outcome.Confirmation is not null);
            because.ItsTrue("PasskeyChallengeSignatureVerifier resolves", outcome.ChallengeVerifier is not null);
            because.ItsTrue("IDetachedSignatureVerifier defaults to DetachedSignatureVerifier", outcome.SignatureVerifier is DetachedSignatureVerifier);
            because.ItsTrue("challenge custody defaults to the persisted repository", outcome.Challenges is PersistedConfirmationChallengeRepository);
            because.ItsTrue("credential custody defaults to the persisted repository", outcome.Credentials is PersistedPasskeyCredentialRepository);
            because.ItsTrue("credential custody is a singleton", outcome.SameCredentials);
            because.ItsTrue("challenge custody is a singleton", outcome.SameChallenges);
            because.ItsTrue("and so is recovery custody, built on first use", outcome.SameRecoveries);
            because.ItsTrue("options are a singleton", outcome.SameOptions);
            because.ItsTrue("IAccountConfirmation resolves to the passkey confirmation on a passkey-only host", outcome.AccountConfirmation is PasskeyAccountConfirmation);
            because.ItsTrue("IChallengeSignatureVerifier resolves to the passkey verifier on a passkey-only host", outcome.InterfaceChallengeVerifier is PasskeyChallengeSignatureVerifier);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BuildTheCeremonyOnTheRegistrysClock()
    {
        When.A<ManualClock>("binds a clock a day ahead in the registry, resolves the ceremony AddPasskeys registers, and completes a sign-up just inside and one just past the lifetime", () => new ManualClock(), (clock) =>
        {
            clock.Advance(TimeSpan.FromDays(1));
            ServiceRegistry registry = HostRegistry();
            registry.For<TimeProvider>().UseSingleton(clock);
            registry.For<IConfirmationChallengeRepository>().UseSingleton(new InMemoryConfirmationChallengeRepository(InMemoryConfirmationChallengeRepository.DefaultCapacity, () => clock.GetUtcNow().UtcDateTime));
            registry.For<IPasskeyCredentialRepository>().UseSingleton(new InMemoryPasskeyCredentialRepository());
            registry.AddPasskeys(PasskeyFixture.DefaultOptions());
            PasskeyCeremony ceremony = registry.Get<PasskeyCeremony>();
            TimeSpan lifetime = registry.Get<PasskeyOptions>().ChallengeLifetime;
            SyntheticAuthenticator inside = new SyntheticAuthenticator();
            SyntheticAuthenticator past = new SyntheticAuthenticator();
            PasskeyCreationOptions insideCreation = ceremony.BeginRegistration("ivy", "Ivy");
            PasskeyCreationOptions pastCreation = ceremony.BeginRegistration("pat", "Pat");
            clock.Advance(lifetime - TimeSpan.FromSeconds(1));
            PasskeyRegistrationResult inTime = ceremony.CompleteRegistration("ivy", inside.Register(Base64UrlEncoder.Default.Decode(insideCreation.Challenge)) with { CeremonyId = insideCreation.CeremonyId });
            clock.Advance(TimeSpan.FromSeconds(2));
            PasskeyRegistrationResult late = ceremony.CompleteRegistration("pat", past.Register(Base64UrlEncoder.Default.Decode(pastCreation.Challenge)) with { CeremonyId = pastCreation.CeremonyId });
            return new RegistryClockOutcome(inTime.Failure, late.Failure);
        })
        .TheTest
        .ShouldPass<RegistryClockOutcome>((because, outcome) =>
        {
            // The registrar is a stub, so the sign-up inside the lifetime may stop later; what matters is that it isn't expired.
            because.ItsTrue($"a sign-up just inside the lifetime on the registry's clock is not expired ({outcome.InTime})", outcome.InTime != PasskeyVerificationFailure.ChallengeExpired);
            because.ItsTrue($"one just past it is ({outcome.Late})", outcome.Late == PasskeyVerificationFailure.ChallengeExpired);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BuildTheConfirmationAndStoresOnTheRegistrysClock()
    {
        When.A<ManualClock>("binds a clock a day ahead and a list-backed store, then reads the challenge AddPasskeys' confirmation issues and lets the clock pass a stored challenge", () => new ManualClock(), (clock) =>
        {
            clock.Advance(TimeSpan.FromDays(1));
            List<ConfirmationChallengeData> rows = new List<ConfirmationChallengeData>();
            ServiceRegistry registry = HostRegistry();
            registry.For<IRepository>().Use(PersistedConfirmationChallengeRepositoryShould.CreateBackingRepository(rows));
            registry.For<TimeProvider>().UseSingleton(clock);
            registry.AddPasskeys(PasskeyFixture.DefaultOptions());
            TimeSpan lifetime = registry.Get<PasskeyOptions>().ChallengeLifetime;
            DateTime issuedAt = clock.GetUtcNow().UtcDateTime;
            ConfirmationChallenge issued = registry.Get<IAccountConfirmation>().CreateChallenge("cleo");
            IConfirmationChallengeRepository store = registry.Get<IConfirmationChallengeRepository>();
            store.Save(new ConfirmationChallenge { PersonHandle = "short", ChallengeBytes = new byte[] { 1 }, ExpiresUtc = issuedAt.AddMinutes(1) });
            clock.Advance(TimeSpan.FromMinutes(2));
            store.Save(new ConfirmationChallenge { PersonHandle = "trigger", ChallengeBytes = new byte[] { 2 }, ExpiresUtc = issuedAt.AddMinutes(30) });
            return new RegisteredClockOutcome(issued.ExpiresUtc == issuedAt.Add(lifetime), rows.All(row => row.PersonHandle != "short"), rows.Any(row => row.PersonHandle == "trigger"));
        })
        .TheTest
        .ShouldPass<RegisteredClockOutcome>((because, outcome) =>
        {
            because.ItsTrue("the registered confirmation stamps its challenge from the registry's clock", outcome.StampedFromClock);
            // On the system clock the short challenge, a day in the future, would still be held.
            because.ItsTrue("the registered challenge store reaps once the registry's clock passes a challenge", outcome.ShortReaped);
            because.ItsTrue("and keeps the one still live", outcome.TriggerKept);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RespectHostBindingsAndCoexistWithDeviceKeys()
    {
        After.Setup(reg =>
        {
            ServiceRegistry registry = HostRegistry();
            registry.AddDeviceKeyAccountConfirmation();
            registry.For<IPasskeyCredentialRepository>().Use(new InMemoryPasskeyCredentialRepository());
            registry.For<IConfirmationChallengeRepository>().Use(new InMemoryConfirmationChallengeRepository());
            registry.AddPasskeys(PasskeyFixture.DefaultOptions());
            reg.For<ServiceRegistry>().Use(registry);
        })
        .When<ServiceRegistry>("resolves with host custody and the device-key path registered", (registry, reg) =>
        {
            return new CoexistenceOutcome(
                registry.Get<IPasskeyCredentialRepository>(),
                registry.Get<IConfirmationChallengeRepository>(),
                registry.Get<IAccountConfirmation>(),
                registry.Get<IChallengeSignatureVerifier>(),
                registry.Get<PasskeyAccountConfirmation>(),
                Throws(() => HostRegistry().AddPasskeys(new PasskeyOptions { RpId = "Bad Host", RpName = "x" })));
        })
        .TheTest
        .ShouldPass<CoexistenceOutcome>((because, outcome) =>
        {
            because.ItsTrue("host credential custody is kept", outcome.Credentials is InMemoryPasskeyCredentialRepository);
            because.ItsTrue("host challenge custody is kept", outcome.Challenges is InMemoryConfirmationChallengeRepository);
            because.ItsTrue("IAccountConfirmation is still the device-key path", outcome.AccountConfirmation is DeviceKeyAccountConfirmation);
            because.ItsTrue("IChallengeSignatureVerifier is still the RSA path", outcome.ChallengeVerifier is RsaChallengeSignatureVerifier);
            because.ItsTrue("the passkey confirmation resolves beside it", outcome.PasskeyConfirmation is not null);
            because.ItsTrue("invalid options are refused at registration", outcome.InvalidOptionsThrow);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private sealed record ResolutionOutcome(IPasskeyCeremony Ceremony, PasskeyAccountConfirmation Confirmation, PasskeyChallengeSignatureVerifier ChallengeVerifier,
        IDetachedSignatureVerifier SignatureVerifier, IConfirmationChallengeRepository Challenges, IPasskeyCredentialRepository Credentials,
        bool SameCredentials, bool SameChallenges, bool SameOptions, IAccountConfirmation AccountConfirmation, IChallengeSignatureVerifier InterfaceChallengeVerifier, bool SameRecoveries);

    private sealed record CoexistenceOutcome(IPasskeyCredentialRepository Credentials, IConfirmationChallengeRepository Challenges, IAccountConfirmation AccountConfirmation,
        IChallengeSignatureVerifier ChallengeVerifier, PasskeyAccountConfirmation PasskeyConfirmation, bool InvalidOptionsThrow);

    private sealed record RegistryClockOutcome(PasskeyVerificationFailure InTime, PasskeyVerificationFailure Late);

    private sealed record RegisteredClockOutcome(bool StampedFromClock, bool ShortReaped, bool TriggerKept);
}
