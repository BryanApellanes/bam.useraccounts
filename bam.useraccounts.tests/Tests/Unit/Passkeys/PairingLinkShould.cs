using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins the link side of relay device pairing (bam.useraccounts#213, design bam.maui#117): a link's purpose, the
/// approval's pairing flag, the pairing marks on the link (Added, Paired, Denied, ends), and the passkey a pairing link
/// gives only after its pairing is confirmed.  Runs over the real passkey ceremony.
/// </summary>
[UnitTestMenu("PairingLink Should", Selector = "plnk")]
public class PairingLinkShould : UnitTestMenuContainer
{
    private const string Handle = LinkFixture.Handle;

    public PairingLinkShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void OpenAPairingLinkOnlyWhilePairingIsOn()
    {
        When.A<LinkFixture>("opens a pairing link with pairing off, then on, and an ordinary link, and reads old rows", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened off = fixture.Linking.Open("Phone", "Android phone", DeviceLinkPurpose.Pair);
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened pair = fixture.Linking.Open("Phone", "Android phone", DeviceLinkPurpose.Pair);
            DeviceLinkPreview preview = fixture.Linking.Preview(Handle, pair.UserCode, LinkFixture.Session);
            DeviceLinkOpened passkey = fixture.Linking.Open("Laptop", "Chrome on Windows");
            DeviceLinkPreview passkeyPreview = fixture.Linking.Preview(Handle, passkey.UserCode, LinkFixture.Session);
            DeviceLinkPurpose blank = new DeviceLinkRecord { Purpose = string.Empty }.CurrentPurpose();
            DeviceLinkRecord junk = new DeviceLinkRecord { Purpose = "pair" };
            return new OpenOutcome(off, pair, fixture.Links.Find(pair.LinkId!)!.Purpose, preview, passkey, passkeyPreview, blank, junk);
        })
        .TheTest
        .ShouldPass<OpenOutcome>((because, outcome) =>
        {
            because.ItsTrue("with pairing off a pairing link isn't opened: " + outcome.Off.Refusal, outcome.Off.Refusal == DeviceLinkRefusal.PairingDisabled && outcome.Off.LinkId is null);
            because.ItsTrue("with it on, the link is opened as a pairing and says so", outcome.Pair.Success && outcome.Pair.Purpose == DeviceLinkPurpose.Pair && outcome.StoredPurpose == "Pair");
            because.ItsTrue("and its preview says it's a pairing", outcome.Preview.Success && outcome.Preview.Purpose == DeviceLinkPurpose.Pair);
            because.ItsTrue("an ordinary link is a passkey link, as before", outcome.Passkey.Success && outcome.Passkey.Purpose == DeviceLinkPurpose.Passkey
                && outcome.PasskeyPreview.Purpose == DeviceLinkPurpose.Passkey);
            because.ItsTrue("a row from before purposes reads as a passkey link", outcome.Blank == DeviceLinkPurpose.Passkey);
            because.ItsTrue("a purpose this version doesn't know isn't readable, so it is never approved or claimed", !outcome.Junk.PurposeReadable()
                && new DeviceLinkRecord { Purpose = string.Empty }.PurposeReadable() && new DeviceLinkRecord { Purpose = "Passkey" }.PurposeReadable());
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnApprovalWhosePairingFlagDoesntMatchThePurpose()
    {
        When.A<LinkFixture>("approves a pairing link without the flag, an ordinary link with it, and changes the flag between begin and complete", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened pair = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            List<DeviceLinkRefusal> unflagged = new List<DeviceLinkRefusal>();
            for (int i = 0; i < 6; i++)
            {
                unflagged.Add(fixture.Linking.BeginApproval(Handle, pair.UserCode, LinkFixture.Session, pairing: false).Refusal);
            }
            DeviceLinkOpened passkey = fixture.Linking.Open("Laptop", null);
            DeviceLinkApprovalStart flagged = fixture.Linking.BeginApproval(Handle, passkey.UserCode, LinkFixture.Session, pairing: true);

            DeviceLinkApprovalStart begun = fixture.Linking.BeginApproval(Handle, pair.UserCode, LinkFixture.Session, pairing: true);
            byte[] challenge = Base64UrlEncoder.Default.Decode(begun.Options!.Challenge);
            DeviceLinkDecision switched = fixture.Linking.CompleteApproval(Handle, begun.LinkId, LinkFixture.Next(fixture.Approver).Assert(challenge), pairing: false);
            DeviceLinkState afterSwitch = fixture.StateOf(pair);
            DeviceLinkDecision approved = fixture.Approve(pair.UserCode!, fixture.Approver, pairing: true);
            DeviceLinkDecision ordinary = fixture.Approve(passkey.UserCode!, fixture.Approver);
            return new FlagOutcome(unflagged, flagged, begun, switched, afterSwitch, approved, fixture.StateOf(pair), ordinary);
        })
        .TheTest
        .ShouldPass<FlagOutcome>((because, outcome) =>
        {
            because.ItsTrue("a pairing link approved without the flag is refused before any passkey prompt", outcome.Unflagged.All(refusal => refusal == DeviceLinkRefusal.PurposeMismatch));
            because.ItsTrue("and that isn't a wrong code: six of them don't lock the session out", outcome.Begun.Success);
            because.ItsTrue("an ordinary link approved with the flag is refused", outcome.Flagged.Refusal == DeviceLinkRefusal.PurposeMismatch && outcome.Flagged.Options is null);
            because.ItsTrue("a flag changed between begin and complete is refused, and the link stays pending", outcome.Switched.Refusal == DeviceLinkRefusal.PurposeMismatch
                && outcome.AfterSwitch == DeviceLinkState.Pending);
            because.ItsTrue("with the right flag each link is approved", outcome.Approved.Success && outcome.PairState == DeviceLinkState.Approved && outcome.Ordinary.Success);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void GiveAPairingLinksPasskeyOnlyAfterThePairingIsConfirmed()
    {
        When.A<LinkFixture>("reads before approval, then claims, confirms early, writes Added, confirms twice, claims, and waits out the claim window", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            PairingAccess beforeApproval = fixture.Linking.RequesterWindow(opened.LinkId, opened.LinkSecret);
            DeviceLinkClaim pendingClaim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            fixture.Approve(opened.UserCode!, fixture.Approver, pairing: true);
            DeviceLinkClaim approvedClaim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            PairingAccess early = fixture.Linking.MarkPaired(opened.LinkId, opened.LinkSecret);
            DeviceLinkClaim afterEarly = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            fixture.Clock.Advance(TimeSpan.FromMinutes(7));
            PairingAccess added = fixture.Linking.MarkAdded(Handle, opened.LinkId);
            PairingAccess addedAgain = fixture.Linking.MarkAdded(Handle, opened.LinkId);
            PairingAccess paired = fixture.Linking.MarkPaired(opened.LinkId, opened.LinkSecret);
            PairingAccess pairedAgain = fixture.Linking.MarkPaired(opened.LinkId, opened.LinkSecret);
            DeviceLinkClaim claim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            fixture.Clock.Advance(TimeSpan.FromMinutes(6));
            DeviceLinkClaim lateClaim = fixture.Linking.Claim(opened.LinkId, opened.LinkSecret);
            PairingAccess afterWindow = fixture.Linking.RequesterWindow(opened.LinkId, opened.LinkSecret);
            return new ConfirmOutcome(beforeApproval, pendingClaim, approvedClaim, early, afterEarly, added, addedAgain, paired, pairedAgain, claim, lateClaim, afterWindow);
        })
        .TheTest
        .ShouldPass<ConfirmOutcome>((because, outcome) =>
        {
            because.ItsTrue("before approval the new device reads an open pairing with no window", outcome.BeforeApproval.Success
                && outcome.BeforeApproval.State!.Phase == PairingPhase.Open && outcome.BeforeApproval.WindowEndsUtc is null);
            because.ItsTrue("a claim before the pairing is confirmed answers NotPaired, approved or not: " + outcome.PendingClaim.Refusal + ", " + outcome.ApprovedClaim.Refusal,
                outcome.PendingClaim.Refusal == DeviceLinkRefusal.NotPaired && outcome.ApprovedClaim.Refusal == DeviceLinkRefusal.NotPaired);
            because.ItsTrue("a confirmation before Added is refused, and the claim still answers NotPaired", outcome.Early.Refusal == DeviceLinkRefusal.PairingOutOfOrder
                && outcome.AfterEarly.Refusal == DeviceLinkRefusal.NotPaired);
            because.ItsTrue("Added is recorded once, after the passkey claim window would have passed", outcome.Added.Success && outcome.Added.State!.AddedUtc is not null
                && outcome.AddedAgain.State!.AddedUtc == outcome.Added.State.AddedUtc);
            because.ItsTrue("the confirmation pairs, and a repeated one succeeds", outcome.Paired.Success && outcome.Paired.State!.Phase == PairingPhase.Paired
                && outcome.PairedAgain.Success && outcome.PairedAgain.State!.Phase == PairingPhase.Paired);
            because.ItsTrue("then the passkey can be claimed", outcome.Claim.Success && outcome.Claim.Options is not null);
            because.ItsTrue("its claim window counts from the confirmation: " + outcome.LateClaim.Refusal, outcome.LateClaim.Refusal == DeviceLinkRefusal.Expired);
            because.ItsTrue("and the pairing still reads as paired after it", outcome.AfterWindow.State!.Phase == PairingPhase.Paired);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepAnUnconfirmedPairingForItsWindowAndGraceOnly()
    {
        When.A<LinkFixture>("reads past the claim window, writes Added in the grace, then waits past the grace", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened opened = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Approve(opened.UserCode!, fixture.Approver, pairing: true);
            fixture.Clock.Advance(TimeSpan.FromMinutes(6));
            PairingAccess pastClaimWindow = fixture.Linking.RequesterWindow(opened.LinkId, opened.LinkSecret);
            fixture.Clock.Advance(TimeSpan.FromMinutes(6));
            PairingAccess inGrace = fixture.Linking.MarkAdded(Handle, opened.LinkId);
            fixture.Clock.Advance(TimeSpan.FromMinutes(4));
            PairingAccess lateConfirm = fixture.Linking.MarkPaired(opened.LinkId, opened.LinkSecret);
            PairingAccess pastGrace = fixture.Linking.RequesterWindow(opened.LinkId, opened.LinkSecret);
            DeviceLinkState state = fixture.StateOf(opened);

            DeviceLinkOpened other = fixture.Linking.Open("Tablet", null, DeviceLinkPurpose.Pair);
            fixture.Approve(other.UserCode!, fixture.Approver, pairing: true);
            fixture.Clock.Advance(TimeSpan.FromMinutes(16));
            PairingAccess lateAdded = fixture.Linking.MarkAdded(Handle, other.LinkId);
            return new WindowOutcome(pastClaimWindow, inGrace, lateConfirm, pastGrace, state, lateAdded, fixture.Links.Find(other.LinkId!)!.AddedUtc is not null);
        })
        .TheTest
        .ShouldPass<WindowOutcome>((because, outcome) =>
        {
            because.ItsTrue("an approved pairing isn't expired at the passkey claim window", outcome.PastClaimWindow.Success && outcome.PastClaimWindow.State!.Phase == PairingPhase.Open
                && outcome.PastClaimWindow.GraceEndsUtc == outcome.PastClaimWindow.WindowEndsUtc!.Value.AddMinutes(5)
                && outcome.PastClaimWindow.WindowEndsUtc == outcome.PastClaimWindow.ApprovedUtc!.Value.AddMinutes(10));
            because.ItsTrue("Added is accepted in the grace after the window", outcome.InGrace.Success && outcome.InGrace.State!.AddedUtc is not null);
            because.ItsTrue("a confirmation past the grace is refused as too late: " + outcome.LateConfirm.Refusal, outcome.LateConfirm.Refusal == DeviceLinkRefusal.PairingWindowClosed);
            because.ItsTrue("past the grace the pairing reads as expired, still after Added", outcome.PastGrace.Success && outcome.PastGrace.State!.Phase == PairingPhase.Ended
                && outcome.PastGrace.State.EndReason == PairingEndReason.Expired && outcome.PastGrace.State.EndedBy == PairingSide.Link
                && outcome.PastGrace.State.AddedUtc is not null && outcome.State == DeviceLinkState.Expired);
            because.ItsTrue("and Added past the grace is refused as too late, not recorded: " + outcome.LateAdded.Refusal, outcome.LateAdded.Refusal == DeviceLinkRefusal.PairingWindowClosed
                && !outcome.LateAddedStored);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetEachSideEndThePairingOnlyWithItsOwnReasons()
    {
        When.A<LinkFixture>("ends with another side's reasons, ends from the approver before and after Added, and from the new device after Added", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened first = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Approve(first.UserCode!, fixture.Approver, pairing: true);
            PairingAccess requesterWrongCodes = fixture.Linking.EndPairing(PairingSide.Requester, first.LinkId, first.LinkSecret, PairingEndReason.WrongCodes);
            PairingAccess approverNotAdded = fixture.Linking.EndPairing(PairingSide.Approver, first.LinkId, Handle, PairingEndReason.NotAdded);
            PairingAccess linkReason = fixture.Linking.EndPairing(PairingSide.Requester, first.LinkId, first.LinkSecret, PairingEndReason.Locked);
            PairingAccess linkSide = fixture.Linking.EndPairing(PairingSide.Link, first.LinkId, first.LinkSecret, PairingEndReason.Cancelled);
            PairingAccess wrongCodes = fixture.Linking.EndPairing(PairingSide.Approver, first.LinkId, Handle, PairingEndReason.WrongCodes);
            PairingAccess seenByNewDevice = fixture.Linking.RequesterWindow(first.LinkId, first.LinkSecret);
            PairingAccess endedAgain = fixture.Linking.EndPairing(PairingSide.Requester, first.LinkId, first.LinkSecret, PairingEndReason.Cancelled);
            DeviceLinkClaim claim = fixture.Linking.Claim(first.LinkId, first.LinkSecret);

            DeviceLinkOpened second = fixture.Linking.Open("Tablet", null, DeviceLinkPurpose.Pair);
            fixture.Approve(second.UserCode!, fixture.Approver, pairing: true);
            fixture.Linking.MarkAdded(Handle, second.LinkId);
            PairingAccess approverAfterAdded = fixture.Linking.EndPairing(PairingSide.Approver, second.LinkId, Handle, PairingEndReason.Cancelled);
            PairingAccess notAdded = fixture.Linking.EndPairing(PairingSide.Requester, second.LinkId, second.LinkSecret, PairingEndReason.NotAdded);
            PairingAccess seenByApprover = fixture.Linking.ApproverWindow(Handle, second.LinkId);
            return new EndOutcome(new List<PairingAccess> { requesterWrongCodes, approverNotAdded, linkReason, linkSide }, wrongCodes, seenByNewDevice, endedAgain, claim,
                approverAfterAdded, notAdded, seenByApprover);
        })
        .TheTest
        .ShouldPass<EndOutcome>((because, outcome) =>
        {
            because.ItsTrue("another side's reason, the server's own reasons and the server's side are refused", outcome.Refused.All(access => access.Refusal == DeviceLinkRefusal.Invalid));
            because.ItsTrue("the approver ends before Added", outcome.WrongCodes.Success && outcome.WrongCodes.State!.Phase == PairingPhase.Ended);
            because.ItsTrue("the new device reads the reason and the side", outcome.SeenByNewDevice.State == new PairingState(PairingPhase.Ended, PairingEndReason.WrongCodes, PairingSide.Approver, null, null));
            because.ItsTrue("a second end answers the first as it is", outcome.EndedAgain.Success && outcome.EndedAgain.State!.EndReason == PairingEndReason.WrongCodes);
            because.ItsTrue("an ended pairing gives no passkey: " + outcome.Claim.Refusal, outcome.Claim.Refusal == DeviceLinkRefusal.Expired);
            because.ItsTrue("the approver can't end after Added", outcome.ApproverAfterAdded.Refusal == DeviceLinkRefusal.PairingAlreadyAdded);
            because.ItsTrue("the new device's \"no\" after Added ends it, and the approver reads it as after Added", outcome.NotAdded.Success
                && outcome.SeenByApprover.State!.EndReason == PairingEndReason.NotAdded && outcome.SeenByApprover.State.EndedBy == PairingSide.Requester
                && outcome.SeenByApprover.State.AddedUtc is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void WithholdThePasskeyWhenDeniedAfterAddedWithoutEndingThePairing()
    {
        When.A<LinkFixture>("denies before Added, between Added and Paired, after Paired, and after finish", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened early = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Approve(early.UserCode!, fixture.Approver, pairing: true);
            DeviceLinkDecision earlyDeny = fixture.Linking.Deny(Handle, early.LinkId);
            PairingAccess earlyState = fixture.Linking.RequesterWindow(early.LinkId, early.LinkSecret);

            DeviceLinkOpened added = fixture.Linking.Open("Tablet", null, DeviceLinkPurpose.Pair);
            fixture.Approve(added.UserCode!, fixture.Approver, pairing: true);
            fixture.Linking.MarkAdded(Handle, added.LinkId);
            DeviceLinkDecision addedDeny = fixture.Linking.Deny(Handle, added.LinkId);
            DeviceLinkDecision addedDenyAgain = fixture.Linking.Deny(Handle, added.LinkId);
            PairingAccess addedState = fixture.Linking.RequesterWindow(added.LinkId, added.LinkSecret);
            PairingAccess confirm = fixture.Linking.MarkPaired(added.LinkId, added.LinkSecret);
            DeviceLinkClaim addedClaim = fixture.Linking.Claim(added.LinkId, added.LinkSecret);

            DeviceLinkOpened paired = fixture.Linking.Open("Watch", null, DeviceLinkPurpose.Pair);
            fixture.Approve(paired.UserCode!, fixture.Approver, pairing: true);
            fixture.Linking.MarkAdded(Handle, paired.LinkId);
            fixture.Linking.MarkPaired(paired.LinkId, paired.LinkSecret);
            DeviceLinkDecision pairedDeny = fixture.Linking.Deny(Handle, paired.LinkId);
            DeviceLinkFinished pairedFinish = fixture.Finish(paired, new SyntheticAuthenticator());
            PairingAccess pairedState = fixture.Linking.RequesterWindow(paired.LinkId, paired.LinkSecret);

            DeviceLinkOpened finished = fixture.Linking.Open("Laptop", null, DeviceLinkPurpose.Pair);
            fixture.Approve(finished.UserCode!, fixture.Approver, pairing: true);
            fixture.Linking.MarkAdded(Handle, finished.LinkId);
            fixture.Linking.MarkPaired(finished.LinkId, finished.LinkSecret);
            DeviceLinkFinished done = fixture.Finish(finished, new SyntheticAuthenticator());
            DeviceLinkDecision finishedDeny = fixture.Linking.Deny(Handle, finished.LinkId);
            return new DenyOutcome(earlyDeny, earlyState, addedDeny, addedDenyAgain, addedState, confirm, addedClaim, pairedDeny, pairedFinish, pairedState, done, finishedDeny);
        })
        .TheTest
        .ShouldPass<DenyOutcome>((because, outcome) =>
        {
            because.ItsTrue("a deny before Added ends the pairing as denied", outcome.EarlyDeny.Success
                && outcome.EarlyState.State == new PairingState(PairingPhase.Ended, PairingEndReason.Denied, PairingSide.Link, null, null));
            because.ItsTrue("a deny after Added succeeds, again too, and doesn't end the pairing", outcome.AddedDeny.Success && outcome.AddedDenyAgain.Success
                && outcome.AddedState.State!.Phase == PairingPhase.Open && outcome.AddedState.State.DeniedUtc is not null && outcome.AddedState.State.AddedUtc is not null);
            because.ItsTrue("but the confirmation is refused for good, and so is the claim", outcome.Confirm.Refusal == DeviceLinkRefusal.Denied
                && outcome.AddedClaim.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("a deny after Paired withholds the passkey, and the pairing stays paired", outcome.PairedDeny.Success
                && outcome.PairedFinish.Refusal == DeviceLinkRefusal.Denied && outcome.PairedState.State!.Phase == PairingPhase.Paired && outcome.PairedState.State.DeniedUtc is not null);
            because.ItsTrue("a deny after finish says the link is used up", outcome.Done.Success && outcome.FinishedDeny.Refusal == DeviceLinkRefusal.Used);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AnswerAStrangerAsIfThereWereNoLink()
    {
        When.A<LinkFixture>("reads a pairing as another person, an ordinary link through the mailbox, with a wrong secret, and locks it", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened pair = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Approve(pair.UserCode!, fixture.Approver, pairing: true);
            PairingAccess stranger = fixture.Linking.ApproverWindow(LinkFixture.Other, pair.LinkId);
            PairingAccess unknown = fixture.Linking.ApproverWindow(Handle, "no-such-link");
            PairingAccess strangerAdded = fixture.Linking.MarkAdded(LinkFixture.Other, pair.LinkId);

            DeviceLinkOpened passkey = fixture.Linking.Open("Laptop", null);
            fixture.Approve(passkey.UserCode!, fixture.Approver);
            PairingAccess passkeyApprover = fixture.Linking.ApproverWindow(Handle, passkey.LinkId);
            PairingAccess passkeyRequester = fixture.Linking.RequesterWindow(passkey.LinkId, passkey.LinkSecret);

            List<DeviceLinkRefusal> wrong = new List<DeviceLinkRefusal>();
            for (int i = 0; i < 5; i++)
            {
                wrong.Add(fixture.Linking.RequesterWindow(pair.LinkId, "not-the-secret").Refusal);
            }
            PairingAccess locked = fixture.Linking.RequesterWindow(pair.LinkId, pair.LinkSecret);
            return new StrangerOutcome(stranger, unknown, strangerAdded, fixture.Links.Find(pair.LinkId!)!.AddedUtc, passkeyApprover, passkeyRequester, wrong, locked);
        })
        .TheTest
        .ShouldPass<StrangerOutcome>((because, outcome) =>
        {
            because.ItsTrue("another person's pairing reads like no link, and carries no state", outcome.Stranger.Refusal == DeviceLinkRefusal.CodeInvalid && outcome.Stranger.State is null
                && outcome.Unknown.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("another person can't write Added", outcome.StrangerAdded.Refusal == DeviceLinkRefusal.CodeInvalid && outcome.StoredAdded is null);
            because.ItsTrue("an ordinary link has no mailbox, from either side", outcome.PasskeyApprover.Refusal == DeviceLinkRefusal.CodeInvalid
                && outcome.PasskeyRequester.Refusal == DeviceLinkRefusal.CodeInvalid);
            because.ItsTrue("a wrong secret reads like no link", outcome.Wrong.All(refusal => refusal == DeviceLinkRefusal.CodeInvalid));
            because.ItsTrue("five of them lock the link, which ends the pairing", outcome.Locked.State == new PairingState(PairingPhase.Ended, PairingEndReason.Locked, PairingSide.Link, null, null));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepThePairingMarksAgainstAStaleCopy()
    {
        When.A<string>("copies a pairing record, then writes a stale copy over one with every mark set", "record", (_) =>
        {
            DateTime at = new DateTime(2026, 12, 27, 10, 0, 0, DateTimeKind.Utc);
            DeviceLinkRecord stored = new DeviceLinkRecord
            {
                LinkId = "p", State = nameof(DeviceLinkState.Approved), Purpose = nameof(DeviceLinkPurpose.Pair),
                AddedUtc = at, PairedUtc = at.AddMinutes(1), DeniedUtc = at.AddMinutes(2), EndReason = "NotAdded", EndedBy = "Requester"
            };
            DeviceLinkRecord copy = stored.Copy();
            bool taken = stored.AdvanceFrom(new DeviceLinkRecord { LinkId = "p", State = nameof(DeviceLinkState.Approved), WrongSecrets = 1, EndReason = "Cancelled", EndedBy = "Approver" });
            return new StaleOutcome(copy, taken, stored);
        })
        .TheTest
        .ShouldPass<StaleOutcome>((because, outcome) =>
        {
            because.ItsTrue("a copy carries the purpose and every mark", outcome.Copy.Purpose == "Pair" && outcome.Copy.AddedUtc is not null && outcome.Copy.PairedUtc is not null
                && outcome.Copy.DeniedUtc is not null && outcome.Copy.EndReason == "NotAdded" && outcome.Copy.EndedBy == "Requester");
            because.ItsTrue("a stale copy's other changes are taken", outcome.Taken && outcome.Stored.WrongSecrets == 1);
            because.ItsTrue("but it clears no mark, and doesn't replace the end", outcome.Stored.AddedUtc is not null && outcome.Stored.PairedUtc is not null && outcome.Stored.DeniedUtc is not null
                && outcome.Stored.EndReason == "NotAdded" && outcome.Stored.EndedBy == "Requester");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void WithholdRatherThanEndAPairingWhenTheApprovingPasskeyIsRemovedAfterAdded()
    {
        When.A<LinkFixture>("removes the approver's passkey with one pairing before Added and one after", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened before = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Approve(before.UserCode!, fixture.Approver, pairing: true);
            DeviceLinkOpened after = fixture.Linking.Open("Tablet", null, DeviceLinkPurpose.Pair);
            fixture.Approve(after.UserCode!, fixture.Approver, pairing: true);
            fixture.Linking.MarkAdded(Handle, after.LinkId);
            int ended = new DeviceLinkRevocation(fixture.Links, fixture.Clock).PasskeyRemoved(Handle, fixture.Approver.CredentialIdBase64Url);
            PairingAccess beforeState = fixture.Linking.RequesterWindow(before.LinkId, before.LinkSecret);
            PairingAccess afterState = fixture.Linking.RequesterWindow(after.LinkId, after.LinkSecret);
            PairingAccess confirm = fixture.Linking.MarkPaired(after.LinkId, after.LinkSecret);
            return new RemovalOutcome(ended, beforeState, afterState, confirm);
        })
        .TheTest
        .ShouldPass<RemovalOutcome>((because, outcome) =>
        {
            because.ItsTrue("both links are acted on", outcome.Ended == 2);
            because.ItsTrue("the one before Added ends as denied", outcome.Before.State!.Phase == PairingPhase.Ended && outcome.Before.State.EndReason == PairingEndReason.Denied);
            because.ItsTrue("the one after Added stays open, with its passkey withheld", outcome.After.State!.Phase == PairingPhase.Open && outcome.After.State.DeniedUtc is not null
                && outcome.Confirm.Refusal == DeviceLinkRefusal.Denied);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefusePairingLimitsThatArentUsable()
    {
        When.A<string>("validates a zero window, a negative grace and a missing pairing section", "options", (_) =>
        {
            bool zeroWindow = Refused(new DeviceLinkOptions { Pairing = new PairingMailboxOptions { PairingWindow = TimeSpan.Zero } });
            bool negativeGrace = Refused(new DeviceLinkOptions { Pairing = new PairingMailboxOptions { ChainGrace = TimeSpan.FromSeconds(-1) } });
            bool missing = Refused(new DeviceLinkOptions { Pairing = null! });
            bool defaults = !Refused(new DeviceLinkOptions());
            return new LimitsOutcome(zeroWindow, negativeGrace, missing, defaults, new DeviceLinkOptions().Pairing.Enabled);
        })
        .TheTest
        .ShouldPass<LimitsOutcome>((because, outcome) =>
        {
            because.ItsTrue("unusable pairing limits are refused", outcome.ZeroWindow && outcome.NegativeGrace && outcome.Missing);
            because.ItsTrue("the defaults are usable, and pairing is off by default", outcome.Defaults && !outcome.EnabledByDefault);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static bool Refused(DeviceLinkOptions options)
    {
        try
        {
            options.Validate();
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private sealed record OpenOutcome(DeviceLinkOpened Off, DeviceLinkOpened Pair, string StoredPurpose, DeviceLinkPreview Preview, DeviceLinkOpened Passkey, DeviceLinkPreview PasskeyPreview,
        DeviceLinkPurpose Blank, DeviceLinkRecord Junk);

    private sealed record FlagOutcome(List<DeviceLinkRefusal> Unflagged, DeviceLinkApprovalStart Flagged, DeviceLinkApprovalStart Begun, DeviceLinkDecision Switched, DeviceLinkState AfterSwitch,
        DeviceLinkDecision Approved, DeviceLinkState PairState, DeviceLinkDecision Ordinary);

    private sealed record ConfirmOutcome(PairingAccess BeforeApproval, DeviceLinkClaim PendingClaim, DeviceLinkClaim ApprovedClaim, PairingAccess Early, DeviceLinkClaim AfterEarly,
        PairingAccess Added, PairingAccess AddedAgain, PairingAccess Paired, PairingAccess PairedAgain, DeviceLinkClaim Claim, DeviceLinkClaim LateClaim, PairingAccess AfterWindow);

    private sealed record WindowOutcome(PairingAccess PastClaimWindow, PairingAccess InGrace, PairingAccess LateConfirm, PairingAccess PastGrace, DeviceLinkState State, PairingAccess LateAdded,
        bool LateAddedStored);

    private sealed record EndOutcome(List<PairingAccess> Refused, PairingAccess WrongCodes, PairingAccess SeenByNewDevice, PairingAccess EndedAgain, DeviceLinkClaim Claim,
        PairingAccess ApproverAfterAdded, PairingAccess NotAdded, PairingAccess SeenByApprover);

    private sealed record DenyOutcome(DeviceLinkDecision EarlyDeny, PairingAccess EarlyState, DeviceLinkDecision AddedDeny, DeviceLinkDecision AddedDenyAgain, PairingAccess AddedState,
        PairingAccess Confirm, DeviceLinkClaim AddedClaim, DeviceLinkDecision PairedDeny, DeviceLinkFinished PairedFinish, PairingAccess PairedState, DeviceLinkFinished Done,
        DeviceLinkDecision FinishedDeny);

    private sealed record StrangerOutcome(PairingAccess Stranger, PairingAccess Unknown, PairingAccess StrangerAdded, DateTime? StoredAdded, PairingAccess PasskeyApprover,
        PairingAccess PasskeyRequester, List<DeviceLinkRefusal> Wrong, PairingAccess Locked);

    private sealed record StaleOutcome(DeviceLinkRecord Copy, bool Taken, DeviceLinkRecord Stored);

    private sealed record RemovalOutcome(int Ended, PairingAccess Before, PairingAccess After, PairingAccess Confirm);

    private sealed record LimitsOutcome(bool ZeroWindow, bool NegativeGrace, bool Missing, bool Defaults, bool EnabledByDefault);
}
