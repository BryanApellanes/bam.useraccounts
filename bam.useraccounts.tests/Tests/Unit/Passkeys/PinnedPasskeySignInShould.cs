using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Covers signing in with one pinned passkey and no account store (bam.useraccounts#43): the pinned credential
/// verifies; any other credential, a wrong RP id, a replayed challenge and a counter rollback are refused.
/// </summary>
[UnitTestMenu("Pinned passkey sign-in Should", Selector = "pps")]
public class PinnedPasskeySignInShould : UnitTestMenuContainer
{
    private const string RpId = "whoiam.is";
    private const string Origin = "https://whoiam.is";
    private static readonly string OwnerHandle = Base64UrlEncoder.Default.Encode(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });

    public PinnedPasskeySignInShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void AcceptOnlyThePinnedCredential()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in with the pinned passkey, another passkey, a wrong RP id and a replayed response", (pinned, reg) =>
        {
            PinnedPasskeySignIn signIn = SignIn(pinned, new InMemoryPasskeyCounterStore());
            pinned.SignCount = 1;
            PasskeySignInResult first = Complete(signIn, pinned);

            SyntheticAuthenticator other = new SyntheticAuthenticator(origin: Origin, rpId: RpId);
            PasskeySignInResult otherCredential = Complete(signIn, other);

            SyntheticAuthenticator otherKeySameId = new SyntheticAuthenticator(origin: Origin, rpId: RpId) { CredentialId = pinned.CredentialId, SignCount = 9 };
            PasskeySignInResult forgedKey = Complete(signIn, otherKeySameId);

            pinned.SignCount = 2;
            PasskeySignInResult wrongRpId = Complete(signIn, pinned, rpId: "airroamer.co");

            pinned.SignCount = 3;
            PasskeyRequestOptions begun = signIn.Begin();
            PasskeyAssertionResponse response = pinned.Assert(Decode(begun.Challenge), ceremonyId: begun.CeremonyId);
            PasskeySignInResult once = signIn.Complete(response);
            PasskeySignInResult replayed = signIn.Complete(response);

            PasskeySignInResult noCeremony = signIn.Complete(pinned.Assert(Decode(signIn.Begin().Challenge), ceremonyId: "not-issued"));
            return new AcceptOutcome(first.Success, first.Message, first.PersonHandle, first.KeyFingerprint, begun.AllowCredentials.Select(c => c.Id).ToArray(), begun.RpId,
                otherCredential.Failure, forgedKey.Failure, wrongRpId.Failure, once.Success, replayed.Failure, noCeremony.Failure);
        })
        .TheTest
        .ShouldPass<AcceptOutcome>((because, outcome) =>
        {
            because.ItsTrue("the pinned passkey signs in", outcome.Signed, outcome.Message);
            because.ItsTrue($"as the pinned name ({outcome.Handle})", outcome.Handle == "owner");
            because.ItsTrue("with the key's fingerprint", !string.IsNullOrEmpty(outcome.Fingerprint));
            because.ItsTrue("the challenge allows only the pinned credential, at the pinned RP id", outcome.Allowed.Length == 1 && outcome.RpId == RpId);
            because.ItsTrue("another passkey is refused", outcome.OtherCredential == PasskeyVerificationFailure.UnknownCredential);
            because.ItsTrue("another key presenting the pinned credential id is refused on its signature", outcome.ForgedKey == PasskeyVerificationFailure.InvalidSignature);
            because.ItsTrue("an assertion for another RP id is refused", outcome.WrongRpId == PasskeyVerificationFailure.RpIdMismatch);
            because.ItsTrue("a fresh response signs in once", outcome.Once);
            because.ItsTrue("replaying it finds no pending challenge", outcome.Replayed == PasskeyVerificationFailure.NoPendingChallenge);
            because.ItsTrue("a ceremony id that was never issued is refused", outcome.NoCeremony == PasskeyVerificationFailure.NoPendingChallenge);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MatchThePinnedUserHandle()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in returning the pinned user handle, another user handle, and none", (pinned, reg) =>
        {
            PinnedPasskeySignIn signIn = SignIn(pinned, new InMemoryPasskeyCounterStore());
            pinned.SignCount = 1;
            PasskeySignInResult matching = Complete(signIn, pinned, userHandle: OwnerHandle);
            pinned.SignCount = 2;
            PasskeySignInResult other = Complete(signIn, pinned, userHandle: Base64UrlEncoder.Default.Encode(new byte[] { 9, 9, 9, 9 }));
            pinned.SignCount = 3;
            PasskeySignInResult none = Complete(signIn, pinned);
            return new HandleOutcome(matching.Success, matching.Message, other.Failure, none.Success);
        })
        .TheTest
        .ShouldPass<HandleOutcome>((because, outcome) =>
        {
            because.ItsTrue("an assertion returning the pinned user handle signs in, as a discoverable passkey does", outcome.Matching, outcome.MatchingMessage);
            because.ItsTrue($"an assertion returning another user handle is refused ({outcome.Other})", outcome.Other == PasskeyVerificationFailure.UnknownCredential);
            because.ItsTrue("an assertion returning no user handle signs in", outcome.None);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseACounterRollback()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in with counters 5, 5, 3 and 6, and with a passkey that always reports 0", (pinned, reg) =>
        {
            InMemoryPasskeyCounterStore counters = new InMemoryPasskeyCounterStore();
            PinnedPasskeySignIn signIn = SignIn(pinned, counters);
            pinned.SignCount = 5;
            PasskeySignInResult five = Complete(signIn, pinned);
            PasskeySignInResult fiveAgain = Complete(signIn, pinned);
            pinned.SignCount = 3;
            PasskeySignInResult three = Complete(signIn, pinned);
            pinned.SignCount = 6;
            PasskeySignInResult six = Complete(signIn, pinned);
            long stored = counters.Read(pinned.CredentialIdBase64Url);

            SyntheticAuthenticator synced = new SyntheticAuthenticator(origin: Origin, rpId: RpId) { SignCount = 0 };
            PinnedPasskeySignIn syncedSignIn = SignIn(synced, new InMemoryPasskeyCounterStore());
            PasskeySignInResult zero = Complete(syncedSignIn, synced);
            PasskeySignInResult zeroAgain = Complete(syncedSignIn, synced);
            return new CounterOutcome(five.Success, fiveAgain.Failure, three.Failure, six.Success, stored, zero.Success && zeroAgain.Success);
        })
        .TheTest
        .ShouldPass<CounterOutcome>((because, outcome) =>
        {
            because.ItsTrue("counter 5 signs in", outcome.Five);
            because.ItsTrue("the same counter again is refused", outcome.FiveAgain == PasskeyVerificationFailure.SignCountRegressed);
            because.ItsTrue("a lower counter is refused", outcome.Three == PasskeyVerificationFailure.SignCountRegressed);
            because.ItsTrue("a higher counter signs in", outcome.Six);
            because.ItsTrue($"and is stored ({outcome.Stored})", outcome.Stored == 6);
            because.ItsTrue("a passkey that always reports 0 keeps signing in", outcome.ZeroAccepted);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepTheCounterInAFileAcrossRestarts()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in at counter 7, restarts with a new store on the same directory, then replays 7 and corrupts the file", (pinned, reg) =>
        {
            DirectoryInfo directory = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-pinned-counter-" + Guid.NewGuid().ToString("N")));
            try
            {
                pinned.SignCount = 7;
                PasskeySignInResult seven = Complete(SignIn(pinned, new FilePasskeyCounterStore(directory)), pinned);
                FilePasskeyCounterStore restarted = new FilePasskeyCounterStore(directory);
                long read = restarted.Read(pinned.CredentialIdBase64Url);
                PasskeySignInResult replayedCounter = Complete(SignIn(pinned, restarted), pinned);
                string[] files = directory.GetFiles("*.counter").Select(file => file.Name).ToArray();
                string[] leftovers = directory.GetFiles("*.tmp").Select(file => file.Name).ToArray();
                string counterFile = directory.GetFiles("*.counter").Single().FullName;

                File.WriteAllText(counterFile, string.Empty);
                pinned.SignCount = 8;
                PasskeySignInResult emptied = Complete(SignIn(pinned, new FilePasskeyCounterStore(directory)), pinned);
                File.WriteAllText(counterFile, "not a number");
                pinned.SignCount = 9;
                PasskeySignInResult corrupt = Complete(SignIn(pinned, new FilePasskeyCounterStore(directory)), pinned);
                return new FileOutcome(seven.Success, read, replayedCounter.Failure, files, leftovers, emptied.Failure, corrupt.Failure);
            }
            finally
            {
                directory.Delete(true);
            }
        })
        .TheTest
        .ShouldPass<FileOutcome>((because, outcome) =>
        {
            because.ItsTrue("counter 7 signs in", outcome.Seven);
            because.ItsTrue($"a new store on the same directory reads it back ({outcome.Read})", outcome.Read == 7);
            because.ItsTrue("so counter 7 again is refused after the restart", outcome.ReplayedCounter == PasskeyVerificationFailure.SignCountRegressed);
            because.ItsTrue($"the file is named for a hash of the credential id, not the id ({string.Join(",", outcome.Files)})",
                outcome.Files.Length == 1 && outcome.Files[0].Length == 64 + ".counter".Length && outcome.Files[0].EndsWith(".counter"));
            because.ItsTrue($"no temporary file is left behind ({string.Join(",", outcome.Leftovers)})", outcome.Leftovers.Length == 0);
            because.ItsTrue($"an emptied counter file fails the next sign-in closed instead of reading as 0 ({outcome.Emptied})", outcome.Emptied == PasskeyVerificationFailure.CounterUnavailable);
            because.ItsTrue($"a counter file that doesn't parse fails the sign-in closed ({outcome.Corrupt})", outcome.Corrupt == PasskeyVerificationFailure.CounterUnavailable);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void FailClosedWhenTheCounterFileCannotBeWritten()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in while the counter path can't be written, then while another writer holds the lock", (pinned, reg) =>
        {
            DirectoryInfo directory = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-pinned-counter-" + Guid.NewGuid().ToString("N")));
            try
            {
                FilePasskeyCounterStore store = new FilePasskeyCounterStore(directory);
                pinned.SignCount = 1;
                bool first = Complete(SignIn(pinned, store), pinned).Success;
                string counterFile = directory.GetFiles("*.counter").Single().FullName;
                string lockFile = directory.GetFiles("*.lock").Single().FullName;

                // A directory where the counter file belongs: it reads as missing, and the write must fail closed.
                File.Delete(counterFile);
                Directory.CreateDirectory(counterFile);
                pinned.SignCount = 2;
                PasskeySignInResult unwritable = Complete(SignIn(pinned, store), pinned);
                Directory.Delete(counterFile);

                bool whileHeldThrows;
                PasskeyVerificationFailure signInWhileHeld;
                using (FileStream held = new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    try
                    {
                        store.TryAdvance(pinned.CredentialIdBase64Url, 0, 3);
                        whileHeldThrows = false;
                    }
                    catch (IOException)
                    {
                        whileHeldThrows = true;
                    }
                    pinned.SignCount = 3;
                    signInWhileHeld = Complete(SignIn(pinned, store), pinned).Failure;
                }
                bool afterRelease = store.TryAdvance(pinned.CredentialIdBase64Url, 0, 3);
                long stored = store.Read(pinned.CredentialIdBase64Url);
                string[] leftovers = directory.GetFiles("*.tmp").Select(file => file.Name).ToArray();
                return new WriteFailureOutcome(first, unwritable.Failure, whileHeldThrows, signInWhileHeld, afterRelease, stored, leftovers);
            }
            finally
            {
                directory.Delete(true);
            }
        })
        .TheTest
        .ShouldPass<WriteFailureOutcome>((because, outcome) =>
        {
            because.ItsTrue("counter 1 signs in and creates the counter and lock files", outcome.First);
            because.ItsTrue($"a counter that can't be written fails the sign-in closed ({outcome.Unwritable})", outcome.Unwritable == PasskeyVerificationFailure.CounterUnavailable);
            because.ItsTrue("TryAdvance throws while another writer holds the lock file, rather than reporting a moved counter", outcome.WhileHeldThrows);
            because.ItsTrue($"so a sign-in then fails as CounterUnavailable, not SignCountRegressed ({outcome.SignInWhileHeld})", outcome.SignInWhileHeld == PasskeyVerificationFailure.CounterUnavailable);
            because.ItsTrue("and advances once the lock is released", outcome.AfterRelease);
            because.ItsTrue($"so the stored counter is the advanced one ({outcome.Stored})", outcome.Stored == 3);
            because.ItsTrue($"no temporary file is left behind ({string.Join(",", outcome.Leftovers)})", outcome.Leftovers.Length == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void TimeTheChallengeOnTheHostsClock()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("on a clock a day ahead, answers one challenge just inside its lifetime and another just past it", (pinned, reg) =>
        {
            ManualClock clock = new ManualClock();
            clock.Advance(TimeSpan.FromDays(1));
            PasskeyOptions options = Options();
            InMemoryConfirmationChallengeRepository challenges = new InMemoryConfirmationChallengeRepository(InMemoryConfirmationChallengeRepository.DefaultCapacity, () => clock.GetUtcNow().UtcDateTime);
            PinnedPasskeySignIn signIn = new PinnedPasskeySignIn(options, Pin(pinned), challenges, new InMemoryPasskeyCounterStore(), new DetachedSignatureVerifier(), clock);
            PasskeyRequestOptions first = signIn.Begin();
            PasskeyRequestOptions second = signIn.Begin();
            clock.Advance(options.ChallengeLifetime - TimeSpan.FromSeconds(1));
            PasskeySignInResult inTime = signIn.Complete(pinned.Assert(Decode(first.Challenge), ceremonyId: first.CeremonyId));
            clock.Advance(TimeSpan.FromSeconds(2));
            PasskeySignInResult late = signIn.Complete(pinned.Assert(Decode(second.Challenge), ceremonyId: second.CeremonyId));
            return new PinnedClockOutcome(inTime.Success, inTime.Failure, late.Failure);
        })
        .TheTest
        .ShouldPass<PinnedClockOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a response just inside the lifetime on the host's clock signs in ({outcome.InTimeFailure})", outcome.InTime);
            because.ItsTrue($"one just past it is refused as expired ({outcome.Late})", outcome.Late == PasskeyVerificationFailure.ChallengeExpired);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnExpiredChallenge()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("answers a challenge that expired before the response arrived, then retries it", (pinned, reg) =>
        {
            InMemoryConfirmationChallengeRepository challenges = new InMemoryConfirmationChallengeRepository();
            PinnedPasskeySignIn signIn = new PinnedPasskeySignIn(Options(), Pin(pinned), challenges, new InMemoryPasskeyCounterStore(), new DetachedSignatureVerifier());
            PasskeyRequestOptions begun = signIn.Begin();
            ConfirmationChallenge issued = challenges.Take("pinned-assertion:" + begun.CeremonyId)!;
            issued.ExpiresUtc = DateTime.UtcNow.AddMinutes(-1);
            challenges.Save(issued);

            PasskeyAssertionResponse response = pinned.Assert(Decode(begun.Challenge), ceremonyId: begun.CeremonyId);
            PasskeySignInResult expired = signIn.Complete(response);
            PasskeySignInResult retried = signIn.Complete(response);
            return new ExpiryOutcome(expired.Success, expired.Failure, retried.Failure);
        })
        .TheTest
        .ShouldPass<ExpiryOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a valid assertion for an expired challenge is refused as expired ({outcome.Expired})", !outcome.Signed && outcome.Expired == PasskeyVerificationFailure.ChallengeExpired);
            because.ItsTrue($"and the challenge was used up, so a retry finds none ({outcome.Retried})", outcome.Retried == PasskeyVerificationFailure.NoPendingChallenge);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LookUpOnlyCeremonyIdsOfTheShapeItIssues()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("completes with malformed ceremony ids, then with an issued one (bam.useraccounts#175)", (pinned, reg) =>
        {
            CountingChallengeRepository challenges = new CountingChallengeRepository();
            PinnedPasskeySignIn signIn = new PinnedPasskeySignIn(Options(), Pin(pinned), challenges, new InMemoryPasskeyCounterStore(), new DetachedSignatureVerifier());
            PasskeyRequestOptions begun = signIn.Begin();
            byte[] challenge = Decode(begun.Challenge);
            string issuedId = begun.CeremonyId!;
            Dictionary<string, PasskeyVerificationFailure?> malformed = new Dictionary<string, PasskeyVerificationFailure?>(StringComparer.Ordinal);
            foreach (string id in new[] { "not-issued", issuedId + "A", issuedId[..21], issuedId[..21] + "=", issuedId[..21] + "+", issuedId[..21] + ":", new string(' ', 22) })
            {
                malformed[id] = signIn.Complete(pinned.Assert(challenge, ceremonyId: id)).Failure;
            }

            int takesAfterMalformed = challenges.Takes.Count;
            pinned.SignCount = 1;
            PasskeySignInResult issued = signIn.Complete(pinned.Assert(challenge, ceremonyId: begun.CeremonyId));
            return new ShapeOutcome(malformed, takesAfterMalformed, challenges.Takes.ToArray(), begun.CeremonyId, issued.Success, issued.Message);
        })
        .TheTest
        .ShouldPass<ShapeOutcome>((because, outcome) =>
        {
            List<string> accepted = outcome.Malformed.Where(pair => pair.Value != PasskeyVerificationFailure.NoPendingChallenge).Select(pair => pair.Key).ToList();
            because.ItsTrue($"each malformed id is refused as naming no pending sign-in (otherwise: {string.Join(", ", accepted)})", accepted.Count == 0);
            because.ItsTrue($"and none of them reached the challenge store ({outcome.TakesAfterMalformed} takes)", outcome.TakesAfterMalformed == 0);
            because.ItsTrue($"an issued id is looked up once, under its prefix ({string.Join(", ", outcome.Takes)})", outcome.Takes.Length == 1 && outcome.Takes[0] == "pinned-assertion:" + outcome.CeremonyId);
            because.ItsTrue("and signs in", outcome.Signed, outcome.Message);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAPinnedCredentialThatDoesNotFit()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("builds the sign-in with broken pinned credentials", (pinned, reg) =>
        {
            return new ValidationOutcome(
                !Throws(pinned, credential => { }),
                Throws(pinned, credential => credential.RpId = "airroamer.co"),
                Throws(pinned, credential => credential.Name = " "),
                Throws(pinned, credential => credential.CredentialId = "not base64url!"),
                Throws(pinned, credential => credential.UserHandle = " "),
                Throws(pinned, credential => credential.UserHandle = "not base64url!"),
                Throws(pinned, credential => credential.PublicKeyPem = "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----"),
                Throws(pinned, credential => credential.Algorithm = (Bam.Encryption.Cose.CoseAlgorithm)(-1)));
        })
        .TheTest
        .ShouldPass<ValidationOutcome>((because, outcome) =>
        {
            because.ItsTrue("a complete pinned credential is accepted", outcome.Valid);
            because.ItsTrue("an RP id other than the options' is refused", outcome.WrongRpId);
            because.ItsTrue("a blank name is refused", outcome.BlankName);
            because.ItsTrue("a credential id that isn't base64url is refused", outcome.BadCredentialId);
            because.ItsTrue("a blank user handle is refused", outcome.BlankUserHandle);
            because.ItsTrue("a user handle that isn't base64url is refused", outcome.BadUserHandle);
            because.ItsTrue("a key that doesn't parse is refused", outcome.BadKey);
            because.ItsTrue("an unsupported algorithm is refused", outcome.BadAlgorithm);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    /// <summary>
    /// An in-memory challenge store that records every handle asked for, so a test can show a malformed id never
    /// reaches it.
    /// </summary>
    private sealed class CountingChallengeRepository : IConfirmationChallengeRepository
    {
        private readonly InMemoryConfirmationChallengeRepository _inner = new InMemoryConfirmationChallengeRepository();

        public List<string> Takes { get; } = new List<string>();

        public void Save(ConfirmationChallenge challenge) => _inner.Save(challenge);

        public ConfirmationChallenge? Take(string personHandle)
        {
            Takes.Add(personHandle);
            return _inner.Take(personHandle);
        }
    }

    private static PasskeyOptions Options()
    {
        PasskeyOptions options = PasskeyFixture.DefaultOptions();
        options.RpId = RpId;
        options.RpName = "whoiam";
        options.AllowedOrigins = new List<string> { Origin };
        return options;
    }

    private static PinnedPasskeyCredential Pin(SyntheticAuthenticator authenticator) => new PinnedPasskeyCredential
    {
        Name = "owner",
        CredentialId = authenticator.CredentialIdBase64Url,
        UserHandle = OwnerHandle,
        PublicKeyPem = authenticator.PublicKeyPem,
        Algorithm = authenticator.Algorithm,
        RpId = RpId
    };

    private static PinnedPasskeySignIn SignIn(SyntheticAuthenticator authenticator, IPasskeyCounterStore counters) =>
        new PinnedPasskeySignIn(Options(), Pin(authenticator), new InMemoryConfirmationChallengeRepository(), counters, new DetachedSignatureVerifier());

    private static PasskeySignInResult Complete(PinnedPasskeySignIn signIn, SyntheticAuthenticator authenticator, string? rpId = null, string? userHandle = null)
    {
        PasskeyRequestOptions begun = signIn.Begin();
        return signIn.Complete(authenticator.Assert(Decode(begun.Challenge), ceremonyId: begun.CeremonyId, userHandle: userHandle, rpId: rpId));
    }

    private static byte[] Decode(string base64Url) => Base64UrlEncoder.Default.Decode(base64Url);

    private static bool Throws(SyntheticAuthenticator authenticator, Action<PinnedPasskeyCredential> mutate)
    {
        PinnedPasskeyCredential credential = Pin(authenticator);
        mutate(credential);
        try
        {
            new PinnedPasskeySignIn(Options(), credential, new InMemoryConfirmationChallengeRepository(), new InMemoryPasskeyCounterStore(), new DetachedSignatureVerifier());
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private sealed record ShapeOutcome(Dictionary<string, PasskeyVerificationFailure?> Malformed, int TakesAfterMalformed, string[] Takes, string CeremonyId, bool Signed, string? Message);

    private sealed record AcceptOutcome(bool Signed, string? Message, string? Handle, string? Fingerprint, string[] Allowed, string RpId,
        PasskeyVerificationFailure OtherCredential, PasskeyVerificationFailure ForgedKey, PasskeyVerificationFailure WrongRpId, bool Once, PasskeyVerificationFailure Replayed, PasskeyVerificationFailure NoCeremony);

    private sealed record HandleOutcome(bool Matching, string? MatchingMessage, PasskeyVerificationFailure Other, bool None);

    private sealed record CounterOutcome(bool Five, PasskeyVerificationFailure FiveAgain, PasskeyVerificationFailure Three, bool Six, long Stored, bool ZeroAccepted);

    private sealed record FileOutcome(bool Seven, long Read, PasskeyVerificationFailure ReplayedCounter, string[] Files, string[] Leftovers, PasskeyVerificationFailure Emptied, PasskeyVerificationFailure Corrupt);

    private sealed record WriteFailureOutcome(bool First, PasskeyVerificationFailure Unwritable, bool WhileHeldThrows, PasskeyVerificationFailure SignInWhileHeld, bool AfterRelease, long Stored, string[] Leftovers);

    private sealed record PinnedClockOutcome(bool InTime, PasskeyVerificationFailure InTimeFailure, PasskeyVerificationFailure Late);

    private sealed record ExpiryOutcome(bool Signed, PasskeyVerificationFailure Expired, PasskeyVerificationFailure Retried);

    private sealed record ValidationOutcome(bool Valid, bool WrongRpId, bool BlankName, bool BadCredentialId, bool BlankUserHandle, bool BadUserHandle, bool BadKey, bool BadAlgorithm);
}
