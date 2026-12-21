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
            return new RegistrationOutcome(first is DeviceLinking && ReferenceEquals(first, second), registry.Get<IDeviceLinkRepository>() is InMemoryDeviceLinkRepository,
                registry.Get<IDeviceLinkNotice>() is LogDeviceLinkNotice, refusesBadLimits, new DeviceLinkOptions().Enabled);
        })
        .TheTest
        .ShouldPass<RegistrationOutcome>((because, outcome) =>
        {
            because.ItsTrue("one linking instance serves every request, so the lockout counts hold", outcome.OneInstance);
            because.ItsTrue("custody is in memory when there's no store", outcome.InMemory);
            because.ItsTrue("finished links are logged by default", outcome.LogNotice);
            because.ItsTrue("bad limits are refused at registration", outcome.RefusesBadLimits);
            because.ItsFalse("linking is off unless a host turns it on", outcome.OnByDefault);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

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

    private sealed record RemovalOutcome(int Removed, int Again, int Nobody, int MineLeft, int TheirsLeft, int StoreRemoved, int StoreAgain, List<string> StoreLeft);

    private sealed record RegistrationOutcome(bool OneInstance, bool InMemory, bool LogNotice, bool RefusesBadLimits, bool OnByDefault);
}
