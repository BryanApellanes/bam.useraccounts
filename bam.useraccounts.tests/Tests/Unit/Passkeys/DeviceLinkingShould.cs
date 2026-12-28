using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins device linking (bam.useraccounts#70, threeheadz-tracker#77): a device that isn't signed in
/// opens a link, a signed-in person approves it with a user-verified passkey, and the device makes
/// its own passkey for that account.  Runs over the real passkey ceremony.
/// </summary>
[UnitTestMenu("DeviceLinking Should", Selector = "dlnk")]
public class DeviceLinkingShould : UnitTestMenuContainer
{
    private const string Handle = LinkFixture.Handle;

    public DeviceLinkingShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LinkANewDeviceToTheApproversAccount()
    {
        When.A<LinkFixture>("opens a link, approves it with a user-verified passkey, then claims and finishes it", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("  Pixel\u0007 8  ", "Android phone");
            DeviceLinkPreview preview = fixture.Linking.Preview(Handle, opened.UserCode!.ToLowerInvariant(), LinkFixture.Session);
            DeviceLinkApprovalStart start = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            byte[] challenge = Base64UrlEncoder.Default.Decode(start.Options!.Challenge);
            DeviceLinkDecision approved = fixture.Linking.CompleteApproval(Handle, start.LinkId, LinkFixture.Next(fixture.Approver).Assert(challenge, start.Options.CeremonyId));
            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            SyntheticAuthenticator phone = new SyntheticAuthenticator();
            DeviceLinkFinished finished = fixture.Linking.Finish(opened.LinkId, opened.LinkSecret, phone.Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)), null);
            PasskeySignInResult phoneSignsIn = fixture.Passkeys.SignIn(LinkFixture.Next(phone));
            DeviceLinkFinished again = fixture.Finish(opened, new SyntheticAuthenticator());
            DeviceLinkClaim claimAfter = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            DeviceLinkRecord stored = fixture.Links.Find(opened.LinkId!)!;
            return new LinkOutcome(opened, preview, start, approved, claim, finished, phoneSignsIn, again, claimAfter, stored,
                fixture.Notice.Linked.ToList(), fixture.Linking.LinkedBy(Handle).Count, fixture.Approver.CredentialIdBase64Url);
        })
        .TheTest
        .ShouldPass<LinkOutcome>((because, outcome) =>
        {
            because.ItsTrue("the code reads XXXX-XXXX in the Crockford alphabet", outcome.Opened.UserCode!.Length == 9 && outcome.Opened.UserCode[4] == '-'
                && outcome.Opened.UserCode.Replace("-", string.Empty).All(c => DeviceLinkCode.Alphabet.Contains(c)));
            because.ItsTrue("the secret is 32 bytes, and only its hash is stored", Base64UrlEncoder.Default.Decode(outcome.Opened.LinkSecret!).Length == 32
                && outcome.Stored.SecretHash == DeviceLinkCode.Hash(outcome.Opened.LinkSecret!) && outcome.Stored.CodeHash != outcome.Opened.UserCode);
            because.ItsTrue("the code lives ten minutes and asks for a claim every five seconds", outcome.Opened.ExpiresIn == TimeSpan.FromMinutes(10) && outcome.Opened.Interval == TimeSpan.FromSeconds(5));
            because.ItsTrue("the preview shows the device's cleaned name and platform, whatever the case of the code", outcome.Preview.Success
                && outcome.Preview.DeviceName == "Pixel 8" && outcome.Preview.Platform == "Android phone");
            because.ItsTrue("the approval asks for the person's own passkeys with user verification", outcome.Start.Success && outcome.Start.Options!.UserVerification == "required"
                && outcome.Start.Options.AllowCredentials.Any(credential => credential.Id == outcome.ApproverCredential) && !string.IsNullOrEmpty(outcome.Start.Options.CeremonyId));
            because.ItsTrue("the approval is recorded", outcome.Approved.Success);
            because.ItsTrue("the claim offers creation options for the approver's account, excluding the approver's passkey", outcome.Claim.Success
                && outcome.Claim.Options!.User.Name == Handle && outcome.Claim.Options.ExcludeCredentials.Any(credential => credential.Id == outcome.ApproverCredential));
            because.ItsTrue("the new device's passkey is added to that account", outcome.Finished.Success && outcome.Finished.PersonHandle == Handle && outcome.Finished.CredentialId is not null);
            because.ItsTrue("the new device can sign in with it", outcome.PhoneSignsIn.Success && outcome.PhoneSignsIn.PersonHandle == Handle);
            because.ItsTrue("a link finishes once", outcome.Again.Refusal == DeviceLinkRefusal.Used && outcome.ClaimAfter.Refusal == DeviceLinkRefusal.Used);
            because.ItsTrue("the link is consumed and records the passkey", outcome.Stored.CurrentState() == DeviceLinkState.Consumed && outcome.Stored.LinkedCredentialId == outcome.Finished.CredentialId
                && outcome.Stored.ApprovedHandle == Handle);
            because.ItsTrue("the account is told", outcome.Notices.Count == 1 && outcome.Notices[0] == Handle + "|Pixel 8|" + outcome.Finished.CredentialId);
            because.ItsTrue("the account's linked devices list it", outcome.LinkedCount == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void FinishTheClaimsOwnCeremonyWhateverElseRegisters()
    {
        When.A<LinkFixture>("claims an approved link, then the person starts adding a passkey of their own, and the device finishes naming that other ceremony (bam.useraccounts#23)", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("Pixel 8", "Android phone");
            fixture.Approve(opened.UserCode!, fixture.Approver);
            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            string? recorded = fixture.Links.Find(opened.LinkId!)!.RegistrationCeremonyId;
            PasskeyCreationOptions own = fixture.Passkeys.Ceremony.BeginAdditionalRegistration(Handle, "Jane Doe");
            SyntheticAuthenticator phone = new SyntheticAuthenticator();
            DeviceLinkFinished finished = fixture.Linking.Finish(opened.LinkId, opened.LinkSecret,
                phone.Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)) with { CeremonyId = own.CeremonyId }, null);
            SyntheticAuthenticator laptop = new SyntheticAuthenticator();
            PasskeyRegistrationResult ownAdded = fixture.Passkeys.Ceremony.CompleteAdditionalRegistration(Handle,
                laptop.Register(Base64UrlEncoder.Default.Decode(own.Challenge)) with { CeremonyId = own.CeremonyId });
            return new OwnCeremonyOutcome(claim.Options.CeremonyId, recorded, own.CeremonyId, finished, ownAdded);
        })
        .TheTest
        .ShouldPass<OwnCeremonyOutcome>((because, outcome) =>
        {
            because.ItsTrue("the link records the ceremony its claim began", !string.IsNullOrEmpty(outcome.ClaimCeremonyId) && outcome.RecordedCeremonyId == outcome.ClaimCeremonyId);
            because.ItsTrue("the person's own add-a-passkey is a different ceremony", outcome.OwnCeremonyId != outcome.ClaimCeremonyId);
            because.ItsTrue($"the device's passkey is added from the claim's ceremony, whatever ceremony it names ({outcome.Finished.Refusal})", outcome.Finished.Success);
            because.ItsTrue("and the person's own ceremony still completes", outcome.OwnAdded.Success, outcome.OwnAdded.Message);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepAClaimsCeremonyAgainstAStaleCopy()
    {
        When.A<string>("writes a copy from before the claim, then one from a later claim, over a claimed link", "record", (_) =>
        {
            DeviceLinkRecord stored = new DeviceLinkRecord { LinkId = "r", State = nameof(DeviceLinkState.Approved), RegistrationCeremonyId = "claimed" };
            bool staleTaken = stored.AdvanceFrom(new DeviceLinkRecord { LinkId = "r", State = nameof(DeviceLinkState.Approved), WrongSecrets = 1 });
            string? afterStale = stored.RegistrationCeremonyId;
            int wrongSecrets = stored.WrongSecrets;
            bool laterTaken = stored.AdvanceFrom(new DeviceLinkRecord { LinkId = "r", State = nameof(DeviceLinkState.Approved), WrongSecrets = 1, RegistrationCeremonyId = "reclaimed" });
            return new StaleCeremonyOutcome(staleTaken, afterStale, wrongSecrets, laterTaken, stored.RegistrationCeremonyId);
        })
        .TheTest
        .ShouldPass<StaleCeremonyOutcome>((because, outcome) =>
        {
            because.ItsTrue("a stale copy's other changes are still taken", outcome.StaleTaken && outcome.WrongSecrets == 1);
            because.ItsTrue($"but it doesn't clear the claim's ceremony ({outcome.AfterStale})", outcome.AfterStale == "claimed");
            because.ItsTrue($"a later claim's ceremony replaces it ({outcome.AfterLater})", outcome.LaterTaken && outcome.AfterLater == "reclaimed");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseApprovalsThatDontProveThePerson()
    {
        When.A<LinkFixture>("tries to approve with no user verification, another person's passkey, the wrong ceremony, and no begin", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", "Android phone");
            // The approver's own passkey, but the authenticator reports no user verification.
            fixture.Approver.UserVerified = false;
            DeviceLinkDecision withoutUv = fixture.Approve(opened.UserCode!, fixture.Approver);
            DeviceLinkState afterNoUv = fixture.StateOf(opened);
            fixture.Approver.UserVerified = true;

            SyntheticAuthenticator other = new SyntheticAuthenticator();
            fixture.Passkeys.Register(other, LinkFixture.Other);
            DeviceLinkDecision othersPasskey = fixture.Approve(opened.UserCode!, other);

            DeviceLinkApprovalStart first = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            PasskeyRequestOptions unrelated = fixture.Passkeys.Ceremony.BeginAssertion(Handle);
            DeviceLinkDecision wrongCeremony = fixture.Linking.CompleteApproval(Handle, first.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(unrelated.Challenge), unrelated.CeremonyId));

            DeviceLinkDecision noBegin = fixture.Linking.CompleteApproval(Handle, opened.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(unrelated.Challenge), unrelated.CeremonyId));

            DeviceLinkApprovalStart byHandle = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision otherSession = fixture.Linking.CompleteApproval(LinkFixture.Other, byHandle.LinkId,
                LinkFixture.Next(other).Assert(Base64UrlEncoder.Default.Decode(byHandle.Options!.Challenge), byHandle.Options.CeremonyId));

            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            DeviceLinkDecision stillApprovable = fixture.Approve(opened.UserCode!, fixture.Approver);
            return new ApprovalOutcome(withoutUv, afterNoUv, othersPasskey, wrongCeremony, noBegin, otherSession, claim, stillApprovable);
        })
        .TheTest
        .ShouldPass<ApprovalOutcome>((because, outcome) =>
        {
            because.ItsTrue("an assertion without user verification is refused, and the link stays pending", outcome.WithoutUv.Refusal == DeviceLinkRefusal.ApprovalRefused
                && outcome.AfterNoUv == DeviceLinkState.Pending);
            because.ItsTrue("another person's passkey can't approve", outcome.OthersPasskey.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue("an assertion for another ceremony can't approve", outcome.WrongCeremony.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue("an approval nobody began is refused", outcome.NoBegin.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue("another session can't complete this person's approval", outcome.OtherSession.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue("none of them approved the link", outcome.Claim.Refusal == DeviceLinkRefusal.Pending);
            because.ItsTrue("the person can still approve it properly", outcome.StillApprovable.Success);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ApproveWithTheAssertionRealClientsSendAndOnlyThat()
    {
        When.A<LinkFixture>("approves with an assertion that names no ceremony, then tries one naming another ceremony, one signed for another ceremony, a second complete, and another person (bam.useraccounts#185)", new LinkFixture(), (fixture) =>
        {
            // The platform's assertion JSON, as bam.maui and passkeys.js send it: no ceremony id.
            DeviceLinkOpened plain = fixture.Linking.Open("Phone", "Android phone");
            DeviceLinkApprovalStart plainStart = fixture.Linking.BeginApproval(Handle, plain.UserCode, LinkFixture.Session);
            DeviceLinkDecision plainApproval = fixture.Linking.CompleteApproval(Handle, plainStart.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(plainStart.Options!.Challenge)));

            DeviceLinkOpened opened = fixture.Linking.Open("Tablet", "Android tablet");
            PasskeyRequestOptions unrelated = fixture.Passkeys.Ceremony.BeginAssertion(Handle);

            // Signed for this approval's challenge, but naming another live ceremony.
            DeviceLinkApprovalStart named = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision namesAnother = fixture.Linking.CompleteApproval(Handle, named.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(named.Options!.Challenge), unrelated.CeremonyId));
            // That attempt used the begin up: the right assertion for it no longer approves.
            DeviceLinkDecision afterOneAttempt = fixture.Linking.CompleteApproval(Handle, named.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(named.Options.Challenge)));

            // Signed for a sign-in ceremony's challenge, naming no ceremony: the link's own ceremony is used, and its challenge doesn't match.
            DeviceLinkApprovalStart signed = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision signedForAnother = fixture.Linking.CompleteApproval(Handle, signed.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(unrelated.Challenge)));

            // Begun by the approver, completed by someone else with their own passkey or the approver's.
            SyntheticAuthenticator other = new SyntheticAuthenticator();
            fixture.Passkeys.Register(other, LinkFixture.Other);
            DeviceLinkApprovalStart theirs = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision otherPerson = fixture.Linking.CompleteApproval(LinkFixture.Other, theirs.LinkId,
                LinkFixture.Next(other).Assert(Base64UrlEncoder.Default.Decode(theirs.Options!.Challenge)));
            DeviceLinkApprovalStart again = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision otherPersonApproversKey = fixture.Linking.CompleteApproval(LinkFixture.Other, again.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(again.Options!.Challenge)));

            DeviceLinkState stillPending = fixture.StateOf(opened);
            DeviceLinkDecision properly = fixture.Approve(opened.UserCode!, fixture.Approver);
            return new RealClientOutcome(plainApproval, fixture.StateOf(plain), namesAnother, afterOneAttempt, signedForAnother, otherPerson, otherPersonApproversKey, stillPending, properly);
        })
        .TheTest
        .ShouldPass<RealClientOutcome>((because, outcome) =>
        {
            because.ItsTrue($"an assertion with no ceremony id approves ({outcome.Plain.Refusal})", outcome.Plain.Success && outcome.PlainState == DeviceLinkState.Approved);
            because.ItsTrue($"one naming another ceremony is refused ({outcome.NamesAnother.Refusal})", outcome.NamesAnother.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue($"after one attempt the begin is used up ({outcome.AfterOneAttempt.Refusal})", outcome.AfterOneAttempt.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue($"one signed for another ceremony's challenge is refused ({outcome.SignedForAnother.Refusal})", outcome.SignedForAnother.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue($"another person can't complete it with their passkey ({outcome.OtherPerson.Refusal})", outcome.OtherPerson.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue($"or with the approver's ({outcome.OtherPersonApproversKey.Refusal})", outcome.OtherPersonApproversKey.Refusal == DeviceLinkRefusal.ApprovalRefused);
            because.ItsTrue($"none of them approved the link ({outcome.StillPending})", outcome.StillPending == DeviceLinkState.Pending);
            because.ItsTrue($"and the approver still can ({outcome.Properly.Refusal})", outcome.Properly.Success);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ExpireLinksThatWaitTooLong()
    {
        When.A<LinkFixture>("lets one link pass its lifetime and another pass its claim window", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened stale = fixture.Linking.Open("Old phone", null);
            fixture.Clock.Advance(TimeSpan.FromMinutes(11));
            DeviceLinkPreview stalePreview = fixture.Linking.Preview(Handle, stale.UserCode, LinkFixture.Session);
            DeviceLinkClaim staleClaim = fixture.Linking.Claim(stale.LinkId, stale.LinkSecret);
            DeviceLinkState staleState = fixture.StateOf(stale);

            DeviceLinkOpened late = fixture.Linking.Open("Late phone", null);
            DeviceLinkDecision approved = fixture.Approve(late.UserCode!, fixture.Approver);
            fixture.Clock.Advance(TimeSpan.FromMinutes(6));
            DeviceLinkFinished lateFinish = fixture.Finish(late, new SyntheticAuthenticator());
            DeviceLinkState lateState = fixture.StateOf(late);
            return new ExpiryOutcome(stalePreview, staleClaim, staleState, approved, lateFinish, lateState);
        })
        .TheTest
        .ShouldPass<ExpiryOutcome>((because, outcome) =>
        {
            because.ItsTrue("a code past its lifetime can't be previewed", !outcome.StalePreview.Success);
            because.ItsTrue("and its device is told it expired", outcome.StaleClaim.Refusal == DeviceLinkRefusal.Expired && outcome.StaleState == DeviceLinkState.Expired);
            because.ItsTrue("an approved link not finished in the claim window expires", outcome.Approved.Success
                && outcome.LateFinish.Refusal == DeviceLinkRefusal.Expired && outcome.LateState == DeviceLinkState.Expired);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAWrongSecretAndLockTheLinkAfterFive()
    {
        When.A<LinkFixture>("claims with a wrong secret, then four more", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null);
            DeviceLinkDecision approved = fixture.Approve(opened.UserCode!, fixture.Approver);
            string wrong = new DeviceLinkCode().NewSecret();
            DeviceLinkClaim first = fixture.Linking.Claim(opened.LinkId, wrong);
            DeviceLinkState afterOne = fixture.StateOf(opened);
            DeviceLinkFinished wrongFinish = fixture.Linking.Finish(opened.LinkId, wrong, new SyntheticAuthenticator().Register(new byte[32]), null);
            DeviceLinkClaim stillGood = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            for (int i = 0; i < 3; i++)
            {
                fixture.Linking.Claim(opened.LinkId, wrong);
            }
            DeviceLinkClaim locked = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            DeviceLinkClaim unknown = fixture.Linking.Claim("no-such-link", opened.LinkSecret);
            return new SecretOutcome(approved, first, afterOne, wrongFinish, stillGood, locked, fixture.StateOf(opened), unknown);
        })
        .TheTest
        .ShouldPass<SecretOutcome>((because, outcome) =>
        {
            because.ItsTrue("a wrong secret gets the same answer as an unknown link", outcome.First.Refusal == DeviceLinkRefusal.CodeInvalid && outcome.Unknown.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("and changes nothing about the link", outcome.Approved.Success && outcome.AfterOne == DeviceLinkState.Approved && outcome.StillGood.Success);
            because.ItsTrue("finish with a wrong secret adds nothing", outcome.WrongFinish.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("five wrong secrets lock the link, even for the right one", outcome.Locked.Refusal == DeviceLinkRefusal.Locked && outcome.FinalState == DeviceLinkState.Locked);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LockASessionOutAfterFiveWrongCodes()
    {
        When.A<LinkFixture>("enters five wrong codes in one session", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null);
            List<DeviceLinkRefusal> wrongs = new List<DeviceLinkRefusal>();
            for (int i = 0; i < 5; i++)
            {
                wrongs.Add(fixture.Linking.Preview(Handle, "ZZZZ-ZZZ" + i, LinkFixture.Session).Refusal);
            }
            DeviceLinkPreview lockedOut = fixture.Linking.Preview(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkApprovalStart lockedBegin = fixture.Linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkPreview otherSession = fixture.Linking.Preview(Handle, opened.UserCode, "person-abc|session-2");
            DeviceLinkPreview malformed = fixture.Linking.Preview(Handle, "U", "person-abc|session-3");
            fixture.Clock.Advance(TimeSpan.FromMinutes(16));
            DeviceLinkOpened later = fixture.Linking.Open("Phone", null);
            DeviceLinkPreview afterLockout = fixture.Linking.Preview(Handle, later.UserCode, LinkFixture.Session);
            return new SessionOutcome(wrongs, lockedOut, lockedBegin, otherSession, malformed, afterLockout);
        })
        .TheTest
        .ShouldPass<SessionOutcome>((because, outcome) =>
        {
            because.ItsTrue("each wrong code is refused as invalid", outcome.Wrongs.Take(5).All(refusal => refusal == DeviceLinkRefusal.CodeInvalid));
            because.ItsTrue("the sixth try is locked out, even with the right code", outcome.LockedOut.Refusal == DeviceLinkRefusal.Locked && outcome.LockedBegin.Refusal == DeviceLinkRefusal.Locked);
            because.ItsTrue("another session isn't locked", outcome.OtherSession.Success);
            because.ItsTrue("a code that can't be one is refused", outcome.Malformed.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("after fifteen minutes the session can link again", outcome.AfterLockout.Success);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndALinkThatIsDenied()
    {
        When.A<LinkFixture>("denies a link, then tries to approve and claim it", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null);
            DeviceLinkPreview preview = fixture.Linking.Preview(Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkDecision denied = fixture.Linking.Deny(Handle, preview.LinkId);
            DeviceLinkDecision deniedTwice = fixture.Linking.Deny(Handle, preview.LinkId);
            DeviceLinkDecision approveAfter = fixture.Approve(opened.UserCode!, fixture.Approver);
            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            return new DenyOutcome(denied, deniedTwice, approveAfter, claim, fixture.StateOf(opened));
        })
        .TheTest
        .ShouldPass<DenyOutcome>((because, outcome) =>
        {
            because.ItsTrue("the link is denied", outcome.Denied.Success && outcome.State == DeviceLinkState.Denied);
            because.ItsTrue("a denied link can't be denied again", outcome.DeniedTwice.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("its code no longer names a pending link", outcome.ApproveAfter.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("its device is told", outcome.Claim.Refusal == DeviceLinkRefusal.Denied);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void NeverCreateAnAccount()
    {
        When.A<LinkFixture>("finishes a link nobody approved, and one whose registration fails", new LinkFixture(), (fixture) =>
        {
            int before = fixture.Passkeys.Credentials.FindByHandle(Handle).Count;
            DeviceLinkOpened unapproved = fixture.Linking.Open("Phone", null);
            SyntheticAuthenticator phone = new SyntheticAuthenticator();
            PasskeyCreationOptions signUp = fixture.Passkeys.Ceremony.BeginRegistration("new-person", "New");
            DeviceLinkFinished notApproved = fixture.Linking.Finish(unapproved.LinkId, unapproved.LinkSecret, phone.Register(Base64UrlEncoder.Default.Decode(signUp.Challenge)), null);

            DeviceLinkOpened approved = fixture.Linking.Open("Phone", null);
            fixture.Approve(approved.UserCode!, fixture.Approver);
            fixture.Linking.Claim(approved.LinkId, approved.LinkSecret);
            DeviceLinkFinished badRegistration = fixture.Linking.Finish(approved.LinkId, approved.LinkSecret, phone.Register(new byte[32]), null);
            DeviceLinkFinished retry = fixture.Finish(approved, phone);
            int after = fixture.Passkeys.Credentials.FindByHandle(Handle).Count;
            bool noNewPerson = fixture.Passkeys.Credentials.FindByHandle("new-person").Count == 0;
            return new NoSignUpOutcome(notApproved, badRegistration, retry, before, after, noNewPerson, fixture.Notice.Linked.Count);
        })
        .TheTest
        .ShouldPass<NoSignUpOutcome>((because, outcome) =>
        {
            because.ItsTrue("a link nobody approved can't finish", outcome.NotApproved.Refusal == DeviceLinkRefusal.Pending);
            because.ItsTrue("a registration that fails adds nothing", outcome.BadRegistration.Refusal == DeviceLinkRefusal.RegistrationFailed && outcome.Before == outcome.After);
            because.ItsTrue("and uses the link up", outcome.Retry.Refusal == DeviceLinkRefusal.Used);
            because.ItsTrue("no account is created", outcome.NoNewPerson);
            because.ItsTrue("nothing is announced", outcome.Notices == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RemoveAnAccountsLinksForDeletion()
    {
        When.A<LinkFixture>("links a device, then removes the account's links twice, in memory and in a store", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened mine = fixture.Linking.Open("Phone", null);
            fixture.Approve(mine.UserCode!, fixture.Approver);
            fixture.Finish(mine, new SyntheticAuthenticator());
            DeviceLinkOpened theirs = fixture.Linking.Open("Their phone", null);
            SyntheticAuthenticator other = new SyntheticAuthenticator();
            fixture.Passkeys.Register(other, LinkFixture.Other);
            fixture.Approve(theirs.UserCode!, other, LinkFixture.Other, "someone-else|session");
            int removed = fixture.Links.RemoveFor(Handle);
            int again = fixture.Links.RemoveFor(Handle);
            int nobody = fixture.Links.RemoveFor(string.Empty);

            List<DeviceLinkRecord> rows = new List<DeviceLinkRecord>
            {
                new DeviceLinkRecord { LinkId = "a", ApprovedHandle = Handle },
                new DeviceLinkRecord { LinkId = "b", ApprovedHandle = LinkFixture.Other }
            };
            Bam.Data.Repositories.IRepository backing = Substitute.For<Bam.Data.Repositories.IRepository>();
            backing.Query<DeviceLinkRecord>(Arg.Any<Dictionary<string, object>>()).Returns(callInfo =>
            {
                Dictionary<string, object> query = callInfo.Arg<Dictionary<string, object>>();
                KeyValuePair<string, object> pair = query.Single();
                return rows.Where(row => Equals(typeof(DeviceLinkRecord).GetProperty(pair.Key)!.GetValue(row), pair.Value)).ToList();
            });
            backing.Delete(typeof(DeviceLinkRecord), Arg.Any<object>()).Returns(callInfo =>
            {
                rows.Remove((DeviceLinkRecord)callInfo.ArgAt<object>(1));
                return true;
            });
            PersistedDeviceLinkRepository persisted = new PersistedDeviceLinkRepository(backing);
            int storeRemoved = persisted.RemoveFor(Handle);
            int storeAgain = persisted.RemoveFor(Handle);
            return new RemovalOutcome(removed, again, nobody, fixture.Linking.LinkedBy(Handle).Count, fixture.Linking.LinkedBy(LinkFixture.Other).Count,
                storeRemoved, storeAgain, rows.Select(row => row.LinkId).ToList());
        })
        .TheTest
        .ShouldPass<RemovalOutcome>((because, outcome) =>
        {
            because.ItsTrue("the account's link is removed", outcome.Removed == 1 && outcome.MineLeft == 0);
            because.ItsTrue("removing again is a success with nothing to do", outcome.Again == 0 && outcome.Nobody == 0);
            because.ItsTrue("another account's links stay", outcome.TheirsLeft == 1);
            because.ItsTrue("the store removes only the account's rows, once", outcome.StoreRemoved == 1 && outcome.StoreAgain == 0 && outcome.StoreLeft.SequenceEqual(new[] { "b" }));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetOnlyTheApproverTakeAnApprovalBack()
    {
        When.A<LinkFixture>("approves links, then denies one as the approver and one as someone else, and approves one twice", new LinkFixture(), (fixture) =>
        {
            SyntheticAuthenticator other = new SyntheticAuthenticator();
            fixture.Passkeys.Register(other, LinkFixture.Other);

            DeviceLinkOpened mistake = fixture.Linking.Open("Phone", null);
            fixture.Approve(mistake.UserCode!, fixture.Approver);
            DeviceLinkDecision revoked = fixture.Linking.Deny(Handle, mistake.LinkId);
            DeviceLinkClaim claimAfterRevoke = fixture.Linking.Claim(mistake.LinkId, mistake.LinkSecret);
            DeviceLinkFinished finishAfterRevoke = fixture.Linking.Finish(mistake.LinkId, mistake.LinkSecret, new SyntheticAuthenticator().Register(new byte[32]), null);

            DeviceLinkOpened kept = fixture.Linking.Open("Phone", null);
            fixture.Approve(kept.UserCode!, fixture.Approver);
            DeviceLinkDecision othersDeny = fixture.Linking.Deny(LinkFixture.Other, kept.LinkId);
            DeviceLinkState keptState = fixture.StateOf(kept);

            DeviceLinkOpened twice = fixture.Linking.Open("Phone", null);
            DeviceLinkApprovalStart start = fixture.Linking.BeginApproval(Handle, twice.UserCode, LinkFixture.Session);
            PasskeyAssertionResponse assertion = LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(start.Options!.Challenge), start.Options.CeremonyId);
            DeviceLinkDecision first = fixture.Linking.CompleteApproval(Handle, start.LinkId, assertion);
            DeviceLinkDecision second = fixture.Linking.CompleteApproval(Handle, start.LinkId, assertion);
            return new RevokeOutcome(revoked, fixture.StateOf(mistake), claimAfterRevoke, finishAfterRevoke, othersDeny, keptState, first, second, fixture.Notice.Linked.Count);
        })
        .TheTest
        .ShouldPass<RevokeOutcome>((because, outcome) =>
        {
            because.ItsTrue("the approver's deny ends an approved link", outcome.Revoked.Success && outcome.RevokedState == DeviceLinkState.Denied);
            because.ItsTrue("so its device can't claim or finish", outcome.ClaimAfterRevoke.Refusal == DeviceLinkRefusal.Denied && outcome.FinishAfterRevoke.Refusal == DeviceLinkRefusal.Denied
                && outcome.Notices == 0);
            because.ItsTrue("someone else's deny is refused as no link, and the approval stands", outcome.OthersDeny.Refusal == DeviceLinkRefusal.CodeInvalid && outcome.KeptState == DeviceLinkState.Approved);
            because.ItsTrue("a second approval of an approved link is refused, not answered as success", outcome.First.Success && outcome.Second.Refusal == DeviceLinkRefusal.ApprovalRefused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void OnlyMoveALinkForward()
    {
        When.A<string>("writes stale copies over stored links", "repository", (_) =>
        {
            InMemoryDeviceLinkRepository links = new InMemoryDeviceLinkRepository();
            links.Add(new DeviceLinkRecord { LinkId = "a", State = nameof(DeviceLinkState.Consumed), LinkedCredentialId = "cred-1" });
            links.Add(new DeviceLinkRecord { LinkId = "b", State = nameof(DeviceLinkState.Approved) });
            links.Add(new DeviceLinkRecord { LinkId = "c", State = nameof(DeviceLinkState.Pending) });
            bool consumedToApproved = links.Update(new DeviceLinkRecord { LinkId = "a", State = nameof(DeviceLinkState.Approved), LinkedCredentialId = "cred-1" });
            bool secondPasskey = links.Update(new DeviceLinkRecord { LinkId = "a", State = nameof(DeviceLinkState.Consumed), LinkedCredentialId = "cred-2" });
            bool approvedToPending = links.Update(new DeviceLinkRecord { LinkId = "b", State = nameof(DeviceLinkState.Pending) });
            bool approvedToConsumed = links.Update(new DeviceLinkRecord { LinkId = "b", State = nameof(DeviceLinkState.Consumed) });
            bool pendingToDenied = links.Update(new DeviceLinkRecord { LinkId = "c", State = nameof(DeviceLinkState.Denied) });
            bool deniedToApproved = links.Update(new DeviceLinkRecord { LinkId = "c", State = nameof(DeviceLinkState.Approved), ApprovedHandle = "thief" });

            // A link another instance ended while this one held an approved copy: finish registers nothing.
            LinkFixture fixture = new LinkFixture();
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null);
            fixture.Approve(opened.UserCode!, fixture.Approver);
            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            RacingRepository racing = new RacingRepository(fixture.Links, DeviceLinkState.Denied);
            DeviceLinking elsewhere = new DeviceLinking(racing, fixture.Passkeys.Ceremony, fixture.Inventory, fixture.Notice, new DeviceLinkCode(), fixture.Options, fixture.Clock);
            int before = fixture.Passkeys.Credentials.FindByHandle(Handle).Count;
            DeviceLinkFinished lost = elsewhere.Finish(opened.LinkId, opened.LinkSecret, new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)), null);
            // Another instance finished it first: a second Consumed, same state, different end.
            LinkFixture twice = new LinkFixture();
            DeviceLinkOpened second = twice.Linking.Open("Phone", null);
            twice.Approve(second.UserCode!, twice.Approver);
            DeviceLinkClaim secondClaim = twice.Linking.Claim(second.LinkId, second.LinkSecret);
            DeviceLinking otherInstance = new DeviceLinking(new RacingRepository(twice.Links, DeviceLinkState.Consumed), twice.Passkeys.Ceremony, twice.Inventory, twice.Notice,
                new DeviceLinkCode(), twice.Options, twice.Clock);
            int twiceBefore = twice.Passkeys.Credentials.FindByHandle(Handle).Count;
            DeviceLinkFinished doubleFinish = otherInstance.Finish(second.LinkId, second.LinkSecret,
                new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(secondClaim.Options!.Challenge)), null);
            int doubleAdded = twice.Passkeys.Credentials.FindByHandle(Handle).Count - twiceBefore;

            // A deny whose write loses to a finish elsewhere reports the finish, not success.
            LinkFixture denyRace = new LinkFixture();
            DeviceLinkOpened third = denyRace.Linking.Open("Phone", null);
            denyRace.Approve(third.UserCode!, denyRace.Approver);
            DeviceLinking denier = new DeviceLinking(new RacingRepository(denyRace.Links, DeviceLinkState.Consumed), denyRace.Passkeys.Ceremony, denyRace.Inventory, denyRace.Notice,
                new DeviceLinkCode(), denyRace.Options, denyRace.Clock);
            DeviceLinkDecision lateDeny = denier.Deny(Handle, third.LinkId);
            DeviceLinkState afterLateDeny = denyRace.StateOf(third);

            DeviceLinkRecord token = new DeviceLinkRecord { LinkId = "t", State = nameof(DeviceLinkState.Consumed), EndToken = "mine" };
            bool sameEndOtherToken = token.AdvanceFrom(new DeviceLinkRecord { LinkId = "t", State = nameof(DeviceLinkState.Consumed), EndToken = "theirs", LinkedCredentialId = "x" });
            bool sameEndSameToken = token.AdvanceFrom(new DeviceLinkRecord { LinkId = "t", State = nameof(DeviceLinkState.Consumed), EndToken = "mine", LinkedCredentialId = "x" });
            return new ForwardOutcome(consumedToApproved, secondPasskey, approvedToPending, approvedToConsumed, pendingToDenied, deniedToApproved,
                links.Find("a")!.CurrentState(), links.Find("a")!.LinkedCredentialId, links.Find("c")!.ApprovedHandle, lost,
                fixture.Passkeys.Credentials.FindByHandle(Handle).Count - before, fixture.StateOf(opened), doubleFinish, doubleAdded, lateDeny, afterLateDeny,
                sameEndOtherToken, sameEndSameToken);
        })
        .TheTest
        .ShouldPass<ForwardOutcome>((because, outcome) =>
        {
            because.ItsFalse("a consumed link doesn't go back to approved", outcome.ConsumedToApproved);
            because.ItsFalse("a link's passkey is set once", outcome.SecondPasskey);
            because.ItsFalse("an approved link doesn't go back to pending", outcome.ApprovedToPending);
            because.ItsTrue("forward moves are stored", outcome.ApprovedToConsumed && outcome.PendingToDenied);
            because.ItsFalse("a denied link can't be approved afterwards", outcome.DeniedToApproved);
            because.ItsTrue("refused writes change nothing", outcome.AState == DeviceLinkState.Consumed && outcome.ALinked == "cred-1" && outcome.CApprover is null);
            because.ItsTrue("finish on a link ended elsewhere registers nothing", outcome.Lost.Refusal == DeviceLinkRefusal.Denied && outcome.Added == 0
                && outcome.LostState == DeviceLinkState.Denied);
            because.ItsTrue("a second finish of a link finished elsewhere is refused as used and adds no passkey", outcome.DoubleFinish.Refusal == DeviceLinkRefusal.Used
                && outcome.DoubleAdded == 0);
            because.ItsTrue("a deny that loses to a finish elsewhere reports it, and the link stays consumed", outcome.LateDeny.Refusal == DeviceLinkRefusal.Used
                && outcome.AfterLateDeny == DeviceLinkState.Consumed);
            because.ItsFalse("an ended link refuses a write from another ending", outcome.SameEndOtherToken);
            because.ItsTrue("and takes one from its own", outcome.SameEndSameToken);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PruneLinksNobodyApproved()
    {
        When.A<LinkFixture>("leaves links unapproved, links one device, then opens a link a day later", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened abandoned = fixture.Linking.Open("Phone", null);
            DeviceLinkOpened denied = fixture.Linking.Open("Phone", null);
            fixture.Linking.Deny(Handle, fixture.Linking.Preview(Handle, denied.UserCode, LinkFixture.Session).LinkId);
            DeviceLinkOpened linked = fixture.Linking.Open("Phone", null);
            fixture.Approve(linked.UserCode!, fixture.Approver);
            fixture.Finish(linked, new SyntheticAuthenticator());
            fixture.Clock.Advance(TimeSpan.FromHours(23));
            fixture.Linking.Open("Phone", null);
            bool keptWithinADay = fixture.Links.Find(abandoned.LinkId!) is not null;
            fixture.Clock.Advance(TimeSpan.FromHours(2));
            DeviceLinkOpened later = fixture.Linking.Open("Phone", null);
            return new PruneOutcome(keptWithinADay, fixture.Links.Find(abandoned.LinkId!) is null, fixture.Links.Find(denied.LinkId!) is null,
                fixture.Links.Find(linked.LinkId!) is not null, fixture.Links.Find(later.LinkId!) is not null, fixture.Linking.LinkedBy(Handle).Count);
        })
        .TheTest
        .ShouldPass<PruneOutcome>((because, outcome) =>
        {
            because.ItsTrue("an unapproved link is kept for a day after its code expires", outcome.KeptWithinADay);
            because.ItsTrue("then links nobody approved are removed, pending or denied", outcome.AbandonedGone && outcome.DeniedGone);
            because.ItsTrue("a linked device's record stays, and so does the new link", outcome.LinkedKept && outcome.LaterKept && outcome.LinkedCount == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAClaimItCannotRecord()
    {
        When.A<LinkFixture>("claims a link another instance denies, and one another instance finishes, as the claim is recorded", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened denied = fixture.Linking.Open("Phone", null);
            fixture.Approve(denied.UserCode!, fixture.Approver);
            DeviceLinking racingDeny = new DeviceLinking(new ClaimRaceRepository(fixture.Links, DeviceLinkState.Denied), fixture.Passkeys.Ceremony, fixture.Inventory,
                fixture.Notice, new DeviceLinkCode(), fixture.Options, fixture.Clock);
            DeviceLinkClaim deniedClaim = racingDeny.Claim(denied.LinkId, denied.LinkSecret);

            DeviceLinkOpened finished = fixture.Linking.Open("Tablet", null);
            fixture.Approve(finished.UserCode!, fixture.Approver);
            DeviceLinking racingFinish = new DeviceLinking(new ClaimRaceRepository(fixture.Links, DeviceLinkState.Consumed), fixture.Passkeys.Ceremony, fixture.Inventory,
                fixture.Notice, new DeviceLinkCode(), fixture.Options, fixture.Clock);
            DeviceLinkClaim finishedClaim = racingFinish.Claim(finished.LinkId, finished.LinkSecret);

            DeviceLinkOpened recorded = fixture.Linking.Open("Laptop", null);
            fixture.Approve(recorded.UserCode!, fixture.Approver);
            DeviceLinkClaim recordedClaim = fixture.Linking.Claim(recorded.LinkId, recorded.LinkSecret);
            return new UnrecordedClaimOutcome(deniedClaim, fixture.StateOf(denied), finishedClaim, fixture.StateOf(finished), recordedClaim,
                fixture.Links.Find(recorded.LinkId!)!.RegistrationCeremonyId);
        })
        .TheTest
        .ShouldPass<UnrecordedClaimOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a claim on a link denied elsewhere is refused as denied, with no options ({outcome.Denied.Refusal})",
                outcome.Denied.Refusal == DeviceLinkRefusal.Denied && outcome.Denied.Options is null && outcome.DeniedState == DeviceLinkState.Denied);
            because.ItsTrue($"a claim on a link finished elsewhere is refused as used, with no options ({outcome.Finished.Refusal})",
                outcome.Finished.Refusal == DeviceLinkRefusal.Used && outcome.Finished.Options is null && outcome.FinishedState == DeviceLinkState.Consumed);
            because.ItsTrue("a claim that is recorded still gets its options, and the link names that ceremony",
                outcome.Recorded.Refusal == DeviceLinkRefusal.None && outcome.Recorded.Options is not null && outcome.RecordedCeremony == outcome.Recorded.Options.CeremonyId);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CleanTheNameAndPlatformANewDeviceSends()
    {
        When.A<LinkFixture>("opens a link whose name and platform carry bidi, isolate, zero-width and control characters and run long", new LinkFixture(), (fixture) =>
        {
            string rlo = ((char)0x202E).ToString();
            string lre = ((char)0x202A).ToString();
            string isolate = ((char)0x2066).ToString();
            string zeroWidth = ((char)0x200B).ToString();
            string bell = ((char)0x0007).ToString();
            DeviceLinkOpened opened = fixture.Linking.Open(rlo + "Pixel" + isolate + " 8" + zeroWidth + bell + " " + new string('x', 80), lre + "Android" + bell + new string('y', 50));
            DeviceLinkPreview preview = fixture.Linking.Preview(LinkFixture.Handle, opened.UserCode, LinkFixture.Session);
            DeviceLinkRecord stored = fixture.Links.Find(opened.LinkId!)!;
            return new OpenedNameOutcome(preview.DeviceName, preview.Platform, stored.DeviceName, stored.Platform);
        })
        .TheTest
        .ShouldPass<OpenedNameOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the preview's name has no control or format character and is cut to {DeviceLinking.MaxDeviceNameLength} ({outcome.Name})",
                outcome.Name is not null && outcome.Name.StartsWith("Pixel 8 xx", StringComparison.Ordinal) && outcome.Name.Length == DeviceLinking.MaxDeviceNameLength && Clean(outcome.Name));
            because.ItsTrue($"the platform likewise, cut to {DeviceLinking.MaxPlatformLength} ({outcome.Platform})",
                outcome.Platform is not null && outcome.Platform.StartsWith("Androidyy", StringComparison.Ordinal) && outcome.Platform.Length == DeviceLinking.MaxPlatformLength && Clean(outcome.Platform));
            because.ItsTrue("what is stored is what the preview shows", outcome.StoredName == outcome.Name && outcome.StoredPlatform == outcome.Platform);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static bool Clean(string text)
    {
        return !text.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format);
    }

    [UnitTest]
    public void CleanThePasskeyNameTheDeviceChooses()
    {
        When.A<LinkFixture>("finishes with a name full of bidi and control characters, and one with none left", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened disguised = fixture.Linking.Open("Pixel 8", null);
            fixture.Approve(disguised.UserCode!, fixture.Approver);
            DeviceLinkClaim claim = fixture.Linking.Claim(disguised.LinkId, disguised.LinkSecret);
            DeviceLinkFinished first = fixture.Linking.Finish(disguised.LinkId, disguised.LinkSecret,
                new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)), "\u202Eenoh\u200BP \u0007ym" + new string('x', 80));

            DeviceLinkOpened blank = fixture.Linking.Open("Pixel 8", null);
            fixture.Approve(blank.UserCode!, fixture.Approver);
            DeviceLinkClaim blankClaim = fixture.Linking.Claim(blank.LinkId, blank.LinkSecret);
            DeviceLinkFinished second = fixture.Linking.Finish(blank.LinkId, blank.LinkSecret,
                new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(blankClaim.Options!.Challenge)), "\u202E\u200B");
            List<string> names = fixture.Inventory.ReceivedCalls().Where(call => call.GetMethodInfo().Name == nameof(IPasskeyInventory.Rename))
                .Select(call => (string)call.GetArguments()[2]!).ToList();
            return new NameOutcome(first, second, names);
        })
        .TheTest
        .ShouldPass<NameOutcome>((because, outcome) =>
        {
            because.ItsTrue("both finish", outcome.First.Success && outcome.Second.Success && outcome.Names.Count == 2);
            because.ItsTrue($"control and format characters are dropped and the name is cut to 48 ({outcome.Names[0]})", outcome.Names[0].StartsWith("enohP ymxx", StringComparison.Ordinal)
                && outcome.Names[0].Length == DeviceLinking.MaxDeviceNameLength && !outcome.Names[0].Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format));
            because.ItsTrue("a name with nothing left falls back to the device name", outcome.Names[1] == "Pixel 8");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record UnrecordedClaimOutcome(DeviceLinkClaim Denied, DeviceLinkState DeniedState, DeviceLinkClaim Finished, DeviceLinkState FinishedState,
        DeviceLinkClaim Recorded, string? RecordedCeremony);

    private sealed record OpenedNameOutcome(string? Name, string? Platform, string? StoredName, string? StoredPlatform);

    // Another instance ends the link just before this one records a claim's ceremony, so the store refuses the claim.
    private sealed class ClaimRaceRepository : IDeviceLinkRepository
    {
        private readonly InMemoryDeviceLinkRepository _inner;
        private readonly DeviceLinkState _endsAs;

        public ClaimRaceRepository(InMemoryDeviceLinkRepository inner, DeviceLinkState endsAs)
        {
            _inner = inner;
            _endsAs = endsAs;
        }

        public void Add(DeviceLinkRecord record) => _inner.Add(record);

        public DeviceLinkRecord? Find(string linkId) => _inner.Find(linkId);

        public DeviceLinkRecord? FindPendingByCode(string codeHash) => _inner.FindPendingByCode(codeHash);

        public IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle) => _inner.FindApprovedBy(personHandle);

        public int RemoveFor(string personHandle) => _inner.RemoveFor(personHandle);

        public int Prune(DateTime expiredBefore) => _inner.Prune(expiredBefore);

        public bool Update(DeviceLinkRecord record)
        {
            if (record.CurrentState() == DeviceLinkState.Approved && !string.IsNullOrEmpty(record.RegistrationCeremonyId))
            {
                DeviceLinkRecord ended = _inner.Find(record.LinkId)!;
                ended.State = _endsAs.ToString();
                ended.EndedUtc = DateTime.UtcNow;
                ended.EndToken = "the-other-instance";
                ended.LinkedCredentialId = _endsAs == DeviceLinkState.Consumed ? "their-passkey" : null;
                _inner.Update(ended);
            }
            return _inner.Update(record);
        }
    }

    // Stands in for another instance: it ends the link itself (with its own end) just before this instance's
    // first write that ends it.
    private sealed class RacingRepository : IDeviceLinkRepository
    {
        private readonly InMemoryDeviceLinkRepository _inner;
        private readonly DeviceLinkState _endsAs;
        private bool _raced;

        public RacingRepository(InMemoryDeviceLinkRepository inner, DeviceLinkState endsAs)
        {
            _inner = inner;
            _endsAs = endsAs;
        }

        public void Add(DeviceLinkRecord record) => _inner.Add(record);

        public DeviceLinkRecord? Find(string linkId) => _inner.Find(linkId);

        public DeviceLinkRecord? FindPendingByCode(string codeHash) => _inner.FindPendingByCode(codeHash);

        public IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle) => _inner.FindApprovedBy(personHandle);

        public int RemoveFor(string personHandle) => _inner.RemoveFor(personHandle);

        public int Prune(DateTime expiredBefore) => _inner.Prune(expiredBefore);

        public bool Update(DeviceLinkRecord record)
        {
            if (!_raced && record.CurrentState() is DeviceLinkState.Consumed or DeviceLinkState.Denied)
            {
                _raced = true;
                DeviceLinkRecord ended = _inner.Find(record.LinkId)!;
                ended.State = _endsAs.ToString();
                ended.EndedUtc = DateTime.UtcNow;
                ended.EndToken = "the-other-instance";
                ended.LinkedCredentialId = _endsAs == DeviceLinkState.Consumed ? "their-passkey" : null;
                _inner.Update(ended);
            }
            return _inner.Update(record);
        }
    }

    [UnitTest]
    public void RegisterLinkingOnlyWhenAsked()
    {
        When.A<string>("registers device linking with its limits", "registry", (_) =>
        {
            ServiceRegistry registry = new ServiceRegistry();
            registry.For<IPasskeyCeremony>().UseSingleton(Substitute.For<IPasskeyCeremony>());
            registry.For<IPasskeyInventory>().UseSingleton(Substitute.For<IPasskeyInventory>());
            registry.AddDeviceLinking(new DeviceLinkOptions { Enabled = true });
            IDeviceLinking first = registry.Get<IDeviceLinking>();
            IDeviceLinking second = registry.Get<IDeviceLinking>();
            bool refusesBadLimits;
            try
            {
                new ServiceRegistry().AddDeviceLinking(new DeviceLinkOptions { Lifetime = TimeSpan.Zero });
                refusesBadLimits = false;
            }
            catch (InvalidOperationException)
            {
                refusesBadLimits = true;
            }
            return new RegistrationOutcome(first is DeviceLinking && ReferenceEquals(first, second) && ReferenceEquals(first, registry.Get<IDeviceLinkAccess>()), registry.Get<IDeviceLinkRepository>() is InMemoryDeviceLinkRepository,
                registry.Get<IDeviceLinkNotice>() is LogDeviceLinkNotice, refusesBadLimits, new DeviceLinkOptions().Enabled);
        })
        .TheTest
        .ShouldPass<RegistrationOutcome>((because, outcome) =>
        {
            because.ItsTrue("one linking instance serves every request and the pairing mailbox, so the lockout counts hold", outcome.OneInstance);
            because.ItsTrue("custody is in memory when there's no store", outcome.InMemory);
            because.ItsTrue("finished links are logged by default", outcome.LogNotice);
            because.ItsTrue("bad limits are refused at registration", outcome.RefusesBadLimits);
            because.ItsFalse("linking is off unless a host turns it on", outcome.OnByDefault);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record StaleCeremonyOutcome(bool StaleTaken, string? AfterStale, int WrongSecrets, bool LaterTaken, string? AfterLater);

    private sealed record RealClientOutcome(DeviceLinkDecision Plain, DeviceLinkState PlainState, DeviceLinkDecision NamesAnother, DeviceLinkDecision AfterOneAttempt,
        DeviceLinkDecision SignedForAnother, DeviceLinkDecision OtherPerson, DeviceLinkDecision OtherPersonApproversKey, DeviceLinkState StillPending, DeviceLinkDecision Properly);

    private sealed record OwnCeremonyOutcome(string? ClaimCeremonyId, string? RecordedCeremonyId, string? OwnCeremonyId, DeviceLinkFinished Finished, PasskeyRegistrationResult OwnAdded);

    private sealed record LinkOutcome(DeviceLinkOpened Opened, DeviceLinkPreview Preview, DeviceLinkApprovalStart Start, DeviceLinkDecision Approved, DeviceLinkClaim Claim,
        DeviceLinkFinished Finished, PasskeySignInResult PhoneSignsIn, DeviceLinkFinished Again, DeviceLinkClaim ClaimAfter, DeviceLinkRecord Stored, List<string> Notices,
        int LinkedCount, string ApproverCredential);

    private sealed record ApprovalOutcome(DeviceLinkDecision WithoutUv, DeviceLinkState AfterNoUv, DeviceLinkDecision OthersPasskey, DeviceLinkDecision WrongCeremony,
        DeviceLinkDecision NoBegin, DeviceLinkDecision OtherSession, DeviceLinkClaim Claim, DeviceLinkDecision StillApprovable);

    private sealed record ExpiryOutcome(DeviceLinkPreview StalePreview, DeviceLinkClaim StaleClaim, DeviceLinkState StaleState, DeviceLinkDecision Approved,
        DeviceLinkFinished LateFinish, DeviceLinkState LateState);

    private sealed record SecretOutcome(DeviceLinkDecision Approved, DeviceLinkClaim First, DeviceLinkState AfterOne, DeviceLinkFinished WrongFinish, DeviceLinkClaim StillGood,
        DeviceLinkClaim Locked, DeviceLinkState FinalState, DeviceLinkClaim Unknown);

    private sealed record SessionOutcome(List<DeviceLinkRefusal> Wrongs, DeviceLinkPreview LockedOut, DeviceLinkApprovalStart LockedBegin, DeviceLinkPreview OtherSession,
        DeviceLinkPreview Malformed, DeviceLinkPreview AfterLockout);

    private sealed record DenyOutcome(DeviceLinkDecision Denied, DeviceLinkDecision DeniedTwice, DeviceLinkDecision ApproveAfter, DeviceLinkClaim Claim, DeviceLinkState State);

    private sealed record NoSignUpOutcome(DeviceLinkFinished NotApproved, DeviceLinkFinished BadRegistration, DeviceLinkFinished Retry, int Before, int After, bool NoNewPerson, int Notices);

    private sealed record RevokeOutcome(DeviceLinkDecision Revoked, DeviceLinkState RevokedState, DeviceLinkClaim ClaimAfterRevoke, DeviceLinkFinished FinishAfterRevoke,
        DeviceLinkDecision OthersDeny, DeviceLinkState KeptState, DeviceLinkDecision First, DeviceLinkDecision Second, int Notices);

    private sealed record ForwardOutcome(bool ConsumedToApproved, bool SecondPasskey, bool ApprovedToPending, bool ApprovedToConsumed, bool PendingToDenied, bool DeniedToApproved,
        DeviceLinkState AState, string? ALinked, string? CApprover, DeviceLinkFinished Lost, int Added, DeviceLinkState LostState, DeviceLinkFinished DoubleFinish,
        int DoubleAdded, DeviceLinkDecision LateDeny, DeviceLinkState AfterLateDeny, bool SameEndOtherToken, bool SameEndSameToken);

    private sealed record PruneOutcome(bool KeptWithinADay, bool AbandonedGone, bool DeniedGone, bool LinkedKept, bool LaterKept, int LinkedCount);

    private sealed record NameOutcome(DeviceLinkFinished First, DeviceLinkFinished Second, List<string> Names);

    private sealed record RemovalOutcome(int Removed, int Again, int Nobody, int MineLeft, int TheirsLeft, int StoreRemoved, int StoreAgain, List<string> StoreLeft);

    private sealed record RegistrationOutcome(bool OneInstance, bool InMemory, bool LogNotice, bool RefusesBadLimits, bool OnByDefault);
}
