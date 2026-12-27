using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins bam.useraccounts#201 at the ceremony: adding a passkey for a session saves the new credential only while the
/// session's own passkey is still held, checked in the same step as the save.
/// </summary>
[UnitTestMenu("SessionPasskeyHeld Should", Selector = "sphd")]
public class SessionPasskeyHeldShould : UnitTestMenuContainer
{
    private const string Handle = PasskeyFixture.Handle;
    private const string Other = "someone-else";

    public SessionPasskeyHeldShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void SaveANewPasskeyOnlyWhileTheSessionsPasskeyIsHeld()
    {
        When.A<PasskeyFixture>("begins adding a passkey, removes the session's passkey, completes; then completes others for a held passkey and for another person's", new PasskeyFixture(), (fixture) =>
        {
            SyntheticAuthenticator session = new SyntheticAuthenticator();
            SyntheticAuthenticator spare = new SyntheticAuthenticator();
            SyntheticAuthenticator theirs = new SyntheticAuthenticator();
            fixture.Register(session);
            fixture.RegisterAdditional(spare);
            fixture.Register(theirs, Other);

            SyntheticAuthenticator refusedNew = new SyntheticAuthenticator();
            PasskeyCreationOptions begun = fixture.Ceremony.BeginAdditionalRegistration(Handle, "Jane Doe");
            fixture.Credentials.Remove(Handle, session.CredentialIdBase64Url);
            PasskeyRegistrationResult afterRemoval = Complete(fixture, begun, refusedNew, session.CredentialIdBase64Url);

            SyntheticAuthenticator othersNew = new SyntheticAuthenticator();
            PasskeyRegistrationResult withOthers = Complete(fixture, fixture.Ceremony.BeginAdditionalRegistration(Handle, "Jane Doe"), othersNew, theirs.CredentialIdBase64Url);

            SyntheticAuthenticator heldNew = new SyntheticAuthenticator();
            PasskeyRegistrationResult withHeld = Complete(fixture, fixture.Ceremony.BeginAdditionalRegistration(Handle, "Jane Doe"), heldNew, spare.CredentialIdBase64Url);
            return new HeldOutcome(afterRemoval, fixture.Credentials.FindByCredentialId(refusedNew.CredentialIdBase64Url) is not null,
                withOthers, fixture.Credentials.FindByCredentialId(othersNew.CredentialIdBase64Url) is not null,
                withHeld, fixture.Credentials.FindByCredentialId(heldNew.CredentialIdBase64Url) is not null);
        })
        .TheTest
        .ShouldPass<HeldOutcome>((because, outcome) =>
        {
            because.ItsTrue($"after the session's passkey is removed, completing is refused ({outcome.AfterRemoval.Failure})",
                !outcome.AfterRemoval.Success && outcome.AfterRemoval.Failure == PasskeyVerificationFailure.SessionCredentialNotHeld);
            because.ItsFalse("and nothing is saved", outcome.AfterRemovalSaved);
            because.ItsTrue($"another person's passkey doesn't count as the session's ({outcome.WithOthers.Failure})",
                !outcome.WithOthers.Success && outcome.WithOthers.Failure == PasskeyVerificationFailure.SessionCredentialNotHeld);
            because.ItsFalse("and saves nothing either", outcome.WithOthersSaved);
            because.ItsTrue($"a session whose passkey is held adds one ({outcome.WithHeld.Failure})", outcome.WithHeld.Success);
            because.ItsTrue("and it is saved", outcome.WithHeldSaved);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CheckTheSessionsPasskeyInTheSameStepAsTheSave()
    {
        When.A<PasskeyFixture>("holds the removal lock, starts a completion on another thread, waits until it blocks, removes the session's passkey, then releases the lock", new PasskeyFixture(), (fixture) =>
        {
            SyntheticAuthenticator session = new SyntheticAuthenticator();
            SyntheticAuthenticator spare = new SyntheticAuthenticator();
            fixture.Register(session);
            fixture.RegisterAdditional(spare);
            SyntheticAuthenticator added = new SyntheticAuthenticator();
            PasskeyCreationOptions begun = fixture.Ceremony.BeginAdditionalRegistration(Handle, "Jane Doe");
            PasskeyRegistrationResponse response = added.Register(Base64UrlEncoder.Default.Decode(begun.Challenge)) with { CeremonyId = begun.CeremonyId };
            PasskeyRegistrationResult? result = null;
            Thread completion = new Thread(() => result = fixture.Ceremony.CompleteAdditionalRegistration(Handle, response, session.CredentialIdBase64Url));
            bool blocked;
            // The completion has verified the response and waits for the lock every passkey removal takes; the
            // session's passkey goes while it waits, as a removal that got the lock first would remove it.
            lock (PasskeyInventory.RemovalLock)
            {
                completion.Start();
                blocked = WaitUntilBlocked(completion);
                fixture.Credentials.Remove(Handle, session.CredentialIdBase64Url);
            }
            bool finished = completion.Join(TimeSpan.FromSeconds(30));
            return new LockedOutcome(blocked, finished, result, fixture.Credentials.FindByCredentialId(added.CredentialIdBase64Url) is not null);
        })
        .TheTest
        .ShouldPass<LockedOutcome>((because, outcome) =>
        {
            because.ItsTrue("the completion waits for the removal lock before it saves", outcome.Blocked);
            because.ItsTrue("and finishes once the lock is released", outcome.Finished);
            because.ItsTrue($"it finds the session's passkey gone ({outcome.Result?.Failure})",
                outcome.Result is not null && !outcome.Result.Success && outcome.Result.Failure == PasskeyVerificationFailure.SessionCredentialNotHeld);
            because.ItsFalse("and saves nothing", outcome.Saved);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    // As KeySetHandoverShould waits for a thread to block on the removal lock.
    private static bool WaitUntilBlocked(Thread thread)
    {
        for (int attempt = 0; attempt < 1000; attempt++)
        {
            if ((thread.ThreadState & ThreadState.WaitSleepJoin) != 0)
            {
                return true;
            }
            Thread.Sleep(5);
        }
        return false;
    }

    private static PasskeyRegistrationResult Complete(PasskeyFixture fixture, PasskeyCreationOptions begun, SyntheticAuthenticator authenticator, string sessionCredentialId)
    {
        byte[] challenge = Base64UrlEncoder.Default.Decode(begun.Challenge);
        return fixture.Ceremony.CompleteAdditionalRegistration(Handle, authenticator.Register(challenge) with { CeremonyId = begun.CeremonyId }, sessionCredentialId);
    }

    private sealed record LockedOutcome(bool Blocked, bool Finished, PasskeyRegistrationResult? Result, bool Saved);

    private sealed record HeldOutcome(PasskeyRegistrationResult AfterRemoval, bool AfterRemovalSaved, PasskeyRegistrationResult WithOthers, bool WithOthersSaved,
        PasskeyRegistrationResult WithHeld, bool WithHeldSaved);
}
