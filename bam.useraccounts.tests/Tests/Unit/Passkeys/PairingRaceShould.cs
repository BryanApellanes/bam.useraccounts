using Bam.Data.Repositories;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Encryption.WebAuthn;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pairing links when two calls overlap (bam.useraccounts#213): a deny or a passkey removal that lands while another
/// call is moving the link, and copies read before a pairing step.  The store is the arbiter, so each test runs one
/// call between another call's read and its write, over the in-memory store and the persisted one.
/// </summary>
[UnitTestMenu("PairingRace Should", Selector = "prace")]
public class PairingRaceShould : UnitTestMenuContainer
{
    private const string Handle = LinkFixture.Handle;

    public PairingRaceShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LetAWithholdWinAgainstAFinishInProgress()
    {
        When.A<LinkFixture>("starts a finish on a paired link, and removes a passkey or denies before it writes; an ordinary link is the control", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened ordinary = Opened(fixture, pair: false, paired: false);
            int controlActed = 0;
            DeviceLinkFinished control = FinishWith(fixture, ordinary, () => controlActed = new DeviceLinkRevocation(fixture.Links, fixture.Clock).PasskeyRemoved(Handle, "removed"));

            DeviceLinkOpened removed = Opened(fixture, pair: true, paired: true);
            int removalActed = 0;
            DeviceLinkFinished afterRemoval = FinishWith(fixture, removed, () => removalActed = new DeviceLinkRevocation(fixture.Links, fixture.Clock).PasskeyRemoved(Handle, "removed"));

            DeviceLinkOpened denied = Opened(fixture, pair: true, paired: true);
            DeviceLinkDecision? deny = null;
            DeviceLinkFinished afterDeny = FinishWith(fixture, denied, () => deny = fixture.Linking.Deny(Handle, denied.LinkId));
            int passkeys = fixture.Passkeys.Credentials.FindByHandle(Handle).Count;
            return new WithholdOutcome(control, controlActed, afterRemoval, removalActed, afterDeny, deny!, passkeys,
                fixture.Links.Find(removed.LinkId!)!.State, fixture.Links.Find(denied.LinkId!)!.DeniedUtc is not null);
        })
        .TheTest
        .ShouldPass<WithholdOutcome>((because, outcome) =>
        {
            because.ItsTrue("an ordinary link's finish loses to the removal: " + outcome.Control.Refusal, !outcome.Control.Success && outcome.ControlActed == 1);
            because.ItsTrue("a paired link's finish loses to the removal too, and answers Denied: " + outcome.AfterRemoval.Refusal,
                outcome.AfterRemoval.Refusal == DeviceLinkRefusal.Denied && outcome.RemovalActed == 1 && outcome.RemovedState == nameof(DeviceLinkState.Approved));
            because.ItsTrue("and to a deny from another call: " + outcome.AfterDeny.Refusal, outcome.AfterDeny.Refusal == DeviceLinkRefusal.Denied && outcome.Deny.Success && outcome.DenyMarked);
            because.ItsTrue("no passkey was added beyond the approver's: " + outcome.Passkeys, outcome.Passkeys == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAConfirmationOrClaimReadBeforeADeny()
    {
        When.A<LinkFixture>("confirms, and claims a confirmed link, with a deny landing between the read and the write", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened added = Opened(fixture, pair: true, paired: false);
            InterleavedDeviceLinkRepository confirmStore = new InterleavedDeviceLinkRepository(fixture.Links);
            confirmStore.BeforeUpdate = () => fixture.Linking.Deny(Handle, added.LinkId);
            PairingAccess confirm = Second(fixture, confirmStore).MarkPaired(added.LinkId, added.LinkSecret);
            DeviceLinkRecord confirmRow = fixture.Links.Find(added.LinkId!)!;

            DeviceLinkOpened paired = Opened(fixture, pair: true, paired: true);
            InterleavedDeviceLinkRepository claimStore = new InterleavedDeviceLinkRepository(fixture.Links);
            claimStore.BeforeUpdate = () => fixture.Linking.Deny(Handle, paired.LinkId);
            DeviceLinkClaim claim = Second(fixture, claimStore).Claim(paired.LinkId, paired.LinkSecret);
            DeviceLinkRecord claimRow = fixture.Links.Find(paired.LinkId!)!;
            return new ConfirmOutcome(confirm, confirmRow.PairedUtc is not null, confirmRow.DeniedUtc is not null, claim, claimRow.RegistrationCeremonyId);
        })
        .TheTest
        .ShouldPass<ConfirmOutcome>((because, outcome) =>
        {
            because.ItsTrue("the confirmation answers Denied: " + outcome.Confirm.Refusal, outcome.Confirm.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("and the row is denied, not paired", outcome.Denied && !outcome.Paired);
            because.ItsTrue("the claim answers Denied and hands out nothing: " + outcome.Claim.Refusal, outcome.Claim.Refusal == DeviceLinkRefusal.Denied && outcome.Claim.Options is null);
            because.ItsTrue("and no ceremony was recorded on the link", string.IsNullOrEmpty(outcome.Ceremony));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepPairingStepsAgainstCopiesReadBeforeThem()
    {
        When.A<LinkFixture>("writes a stale wrong-secret count after a confirmation, and an approver end, a deny and a removal read before Added", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened confirmed = Opened(fixture, pair: true, paired: false);
            InterleavedDeviceLinkRepository countStore = new InterleavedDeviceLinkRepository(fixture.Links);
            countStore.BeforeUpdate = () => fixture.Linking.MarkPaired(confirmed.LinkId, confirmed.LinkSecret);
            Second(fixture, countStore).RequesterWindow(confirmed.LinkId, "a-wrong-secret");
            DeviceLinkClaim claim = fixture.Linking.Claim(confirmed.LinkId, confirmed.LinkSecret);

            DeviceLinkOpened ending = Approved(fixture);
            InterleavedDeviceLinkRepository endStore = new InterleavedDeviceLinkRepository(fixture.Links);
            endStore.BeforeUpdate = () => fixture.Linking.MarkAdded(Handle, ending.LinkId);
            PairingAccess end = Second(fixture, endStore).EndPairing(PairingSide.Approver, ending.LinkId, Handle, PairingEndReason.Cancelled);
            PairingState afterEnd = fixture.Linking.RequesterWindow(ending.LinkId, ending.LinkSecret).State!;

            DeviceLinkOpened denying = Approved(fixture);
            InterleavedDeviceLinkRepository denyStore = new InterleavedDeviceLinkRepository(fixture.Links);
            denyStore.BeforeUpdate = () => fixture.Linking.MarkAdded(Handle, denying.LinkId);
            DeviceLinkDecision deny = Second(fixture, denyStore).Deny(Handle, denying.LinkId);
            DeviceLinkRecord denyRow = fixture.Links.Find(denying.LinkId!)!;

            DeviceLinkOpened removing = Approved(fixture);
            InterleavedDeviceLinkRepository removeStore = new InterleavedDeviceLinkRepository(fixture.Links);
            removeStore.BeforeUpdate = () => fixture.Linking.MarkAdded(Handle, removing.LinkId);
            int removed = new DeviceLinkRevocation(removeStore, fixture.Clock).PasskeyRemoved(Handle, "removed");
            DeviceLinkRecord removeRow = fixture.Links.Find(removing.LinkId!)!;

            DeviceLinkOpened leaving = Approved(fixture);
            InterleavedDeviceLinkRepository leaveStore = new InterleavedDeviceLinkRepository(fixture.Links);
            leaveStore.BeforeUpdate = () => fixture.Linking.MarkAdded(Handle, leaving.LinkId);
            PairingAccess left = Second(fixture, leaveStore).EndPairing(PairingSide.Requester, leaving.LinkId, leaving.LinkSecret, PairingEndReason.Cancelled);
            return new StaleOutcome(claim, end, afterEnd, deny, denyRow.CurrentState(), denyRow.DeniedUtc is not null, denyRow.PairingStateNow(),
                removed, removeRow.CurrentState(), removeRow.DeniedUtc is not null, left);
        })
        .TheTest
        .ShouldPass<StaleOutcome>((because, outcome) =>
        {
            because.ItsTrue("a stale count doesn't clear the claim deadline: " + outcome.Claim.Refusal, outcome.Claim.Success);
            because.ItsTrue("an approver end read before Added answers PairingAlreadyAdded: " + outcome.End.Refusal, outcome.End.Refusal == DeviceLinkRefusal.PairingAlreadyAdded);
            because.ItsTrue("and the pairing stays open, after Added: " + outcome.AfterEnd, outcome.AfterEnd.Phase == PairingPhase.Open && outcome.AfterEnd.AddedUtc is not null);
            because.ItsTrue("a deny read before Added becomes a withhold: " + outcome.Deny.Refusal, outcome.Deny.Success && outcome.DenyState == DeviceLinkState.Approved
                && outcome.DenyMarked && outcome.DenyPairing.Phase == PairingPhase.Open);
            because.ItsTrue("and so does a removal: " + outcome.Removed, outcome.Removed >= 1 && outcome.RemoveState == DeviceLinkState.Approved && outcome.RemoveMarked);
            because.ItsTrue("the new device's own end read before Added is accepted, and its reply says it came after Added: " + outcome.Left.State,
                outcome.Left.Success && outcome.Left.State!.Phase == PairingPhase.Ended && outcome.Left.State.EndedBy == PairingSide.Requester && outcome.Left.State.AddedUtc is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CheckThePairingAgainInFinish()
    {
        When.A<LinkFixture>("claims a confirmed link, denies, then finishes; and finishes a link that was never confirmed", new LinkFixture(), (fixture) =>
        {
            DeviceLinkOpened paired = Opened(fixture, pair: true, paired: true);
            DeviceLinkClaim claim = fixture.Linking.Claim(paired.LinkId, paired.LinkSecret);
            DeviceLinkDecision deny = fixture.Linking.Deny(Handle, paired.LinkId);
            SyntheticAuthenticator device = new SyntheticAuthenticator();
            DeviceLinkFinished afterDeny = fixture.Linking.Finish(paired.LinkId, paired.LinkSecret, device.Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)), "Phone");

            DeviceLinkOpened unconfirmed = Opened(fixture, pair: true, paired: false);
            DeviceLinkFinished early = fixture.Linking.Finish(unconfirmed.LinkId, unconfirmed.LinkSecret, new SyntheticAuthenticator().Register(new byte[32]), "Phone");

            DeviceLinkOpened withheld = Opened(fixture, pair: true, paired: false);
            fixture.Linking.Deny(Handle, withheld.LinkId);
            fixture.Clock.Advance(TimeSpan.FromMinutes(16));
            PairingAccess lateWithheld = fixture.Linking.MarkPaired(withheld.LinkId, withheld.LinkSecret);
            return new FinishGateOutcome(claim, deny, afterDeny, early, fixture.Passkeys.Credentials.FindByHandle(Handle).Count, lateWithheld);
        })
        .TheTest
        .ShouldPass<FinishGateOutcome>((because, outcome) =>
        {
            because.ItsTrue("the claim got options before the deny", outcome.Claim.Success && outcome.Deny.Success);
            because.ItsTrue("finish after the deny answers Denied: " + outcome.AfterDeny.Refusal, outcome.AfterDeny.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("finish before the confirmation answers NotPaired: " + outcome.Early.Refusal, outcome.Early.Refusal == DeviceLinkRefusal.NotPaired);
            because.ItsTrue("and neither added a passkey", outcome.Passkeys == 1);
            because.ItsTrue("a withheld link confirmed past the grace answers Denied, the final answer, not the window: " + outcome.LateWithheld.Refusal,
                outcome.LateWithheld.Refusal == DeviceLinkRefusal.Denied);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseApprovalsThatPairingOrThePurposeDoesntAllow()
    {
        When.A<LinkFixture>("turns pairing off before an approval, completes an ordinary link as a pairing, and approves a link with an unknown purpose", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            DeviceLinkOpened pair = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            fixture.Options.Pairing.Enabled = false;
            DeviceLinkApprovalStart turnedOff = fixture.Linking.BeginApproval(Handle, pair.UserCode, LinkFixture.Session, pairing: true);
            fixture.Options.Pairing.Enabled = true;

            DeviceLinkOpened ordinary = fixture.Linking.Open("Laptop", null);
            DeviceLinkApprovalStart begun = fixture.Linking.BeginApproval(Handle, ordinary.UserCode, LinkFixture.Session, pairing: false);
            DeviceLinkDecision flagged = fixture.Linking.CompleteApproval(Handle, begun.LinkId,
                LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(begun.Options!.Challenge)), pairing: true);
            DeviceLinkState ordinaryState = fixture.StateOf(ordinary);

            DeviceLinkOpened odd = fixture.Linking.Open("Tablet", null);
            DeviceLinkRecord row = fixture.Links.Find(odd.LinkId!)!;
            InMemoryDeviceLinkRepository fresh = new InMemoryDeviceLinkRepository();
            row.Purpose = "PairV2";
            fresh.Add(row);
            DeviceLinking other = Second(fixture, fresh);
            DeviceLinkApprovalStart oddBegin = other.BeginApproval(Handle, odd.UserCode, LinkFixture.Session, pairing: false);
            DeviceLinkApprovalStart oddBeginPair = other.BeginApproval(Handle, odd.UserCode, LinkFixture.Session, pairing: true);

            DeviceLinkOpened approvedThenOdd = Opened(fixture, pair: false, paired: false);
            DeviceLinkRecord approvedRow = fixture.Links.Find(approvedThenOdd.LinkId!)!;
            InMemoryDeviceLinkRepository approvedStore = new InMemoryDeviceLinkRepository();
            approvedRow.Purpose = "PairV2";
            approvedStore.Add(approvedRow);
            DeviceLinkClaim oddClaim = Second(fixture, approvedStore).Claim(approvedThenOdd.LinkId, approvedThenOdd.LinkSecret);
            return new ApprovalOutcome(turnedOff, flagged, ordinaryState, oddBegin, oddBeginPair, oddClaim);
        })
        .TheTest
        .ShouldPass<ApprovalOutcome>((because, outcome) =>
        {
            because.ItsTrue("with pairing turned off, an approval of a pairing link is refused before the prompt: " + outcome.TurnedOff.Refusal,
                outcome.TurnedOff.Refusal == DeviceLinkRefusal.PairingDisabled && outcome.TurnedOff.Options is null);
            because.ItsTrue("an ordinary link completed with the pairing flag is refused: " + outcome.Flagged.Refusal, outcome.Flagged.Refusal == DeviceLinkRefusal.PurposeMismatch);
            because.ItsTrue("and stays waiting for approval", outcome.OrdinaryState == DeviceLinkState.Pending);
            because.ItsTrue("a link with an unknown purpose isn't approved as either kind: " + outcome.OddBegin.Refusal + "/" + outcome.OddBeginPair.Refusal,
                outcome.OddBegin.Refusal == DeviceLinkRefusal.PurposeMismatch && outcome.OddBeginPair.Refusal == DeviceLinkRefusal.PurposeMismatch);
            because.ItsTrue("nor claimed: " + outcome.OddClaim.Refusal, outcome.OddClaim.Refusal == DeviceLinkRefusal.PurposeMismatch && outcome.OddClaim.Options is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepThePairingMarksInThePersistedStore()
    {
        When.A<LinkFixture>("runs a pairing over the persisted store, then confirms, claims and finishes from copies read before a deny", new LinkFixture(), (fixture) =>
        {
            fixture.Options.Pairing.Enabled = true;
            PersistedDeviceLinkRepository persisted = Persisted();
            DeviceLinking linking = Second(fixture, persisted);
            DeviceLinkOpened opened = linking.Open("Phone", null, DeviceLinkPurpose.Pair);
            Approve(fixture, linking, opened, pairing: true);
            linking.MarkAdded(Handle, opened.LinkId);
            linking.MarkPaired(opened.LinkId, opened.LinkSecret);
            DeviceLinkRecord stored = persisted.Find(opened.LinkId!)!;

            DeviceLinkOpened confirming = linking.Open("Tablet", null, DeviceLinkPurpose.Pair);
            Approve(fixture, linking, confirming, pairing: true);
            linking.MarkAdded(Handle, confirming.LinkId);
            InterleavedDeviceLinkRepository confirmStore = new InterleavedDeviceLinkRepository(persisted);
            confirmStore.BeforeUpdate = () => linking.Deny(Handle, confirming.LinkId);
            PairingAccess confirm = Second(fixture, confirmStore).MarkPaired(confirming.LinkId, confirming.LinkSecret);

            DeviceLinkOpened claiming = linking.Open("Watch", null, DeviceLinkPurpose.Pair);
            Approve(fixture, linking, claiming, pairing: true);
            linking.MarkAdded(Handle, claiming.LinkId);
            linking.MarkPaired(claiming.LinkId, claiming.LinkSecret);
            InterleavedDeviceLinkRepository claimStore = new InterleavedDeviceLinkRepository(persisted);
            claimStore.BeforeUpdate = () => linking.Deny(Handle, claiming.LinkId);
            DeviceLinkClaim claim = Second(fixture, claimStore).Claim(claiming.LinkId, claiming.LinkSecret);

            DeviceLinkOpened finishing = linking.Open("Car", null, DeviceLinkPurpose.Pair);
            Approve(fixture, linking, finishing, pairing: true);
            linking.MarkAdded(Handle, finishing.LinkId);
            linking.MarkPaired(finishing.LinkId, finishing.LinkSecret);
            InterleavedDeviceLinkRepository finishStore = new InterleavedDeviceLinkRepository(persisted);
            DeviceLinking finisher = Second(fixture, finishStore);
            DeviceLinkClaim finishClaim = finisher.Claim(finishing.LinkId, finishing.LinkSecret);
            finishStore.BeforeUpdate = () => linking.Deny(Handle, finishing.LinkId);
            DeviceLinkFinished finish = finisher.Finish(finishing.LinkId, finishing.LinkSecret,
                new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(finishClaim.Options!.Challenge)), "Car");
            return new PersistedOutcome(stored, confirm, claim, finish, fixture.Passkeys.Credentials.FindByHandle(Handle).Count);
        })
        .TheTest
        .ShouldPass<PersistedOutcome>((because, outcome) =>
        {
            because.ItsTrue("the purpose and the marks come back from the store", outcome.Stored.Purpose == nameof(DeviceLinkPurpose.Pair) && outcome.Stored.AddedUtc is not null
                && outcome.Stored.PairedUtc is not null && outcome.Stored.DeniedUtc is null && outcome.Stored.ClaimExpiresUtc is not null);
            because.ItsTrue("a confirmation read before a deny answers Denied: " + outcome.Confirm.Refusal, outcome.Confirm.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("so does a claim: " + outcome.Claim.Refusal, outcome.Claim.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("and a finish: " + outcome.Finish.Refusal, outcome.Finish.Refusal == DeviceLinkRefusal.Denied);
            because.ItsTrue("and none added a passkey", outcome.Passkeys == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static DeviceLinking Second(LinkFixture fixture, IDeviceLinkRepository links)
        => new DeviceLinking(links, fixture.Passkeys.Ceremony, fixture.Inventory, fixture.Notice, new DeviceLinkCode(), fixture.Options, fixture.Clock);

    // A link approved, and for a pairing Added, and confirmed when asked.
    private static DeviceLinkOpened Opened(LinkFixture fixture, bool pair, bool paired)
    {
        fixture.Options.Pairing.Enabled = true;
        DeviceLinkOpened opened = fixture.Linking.Open("Phone", null, pair ? DeviceLinkPurpose.Pair : DeviceLinkPurpose.Passkey);
        fixture.Approve(opened.UserCode!, fixture.Approver, pairing: pair);
        if (pair)
        {
            fixture.Linking.MarkAdded(Handle, opened.LinkId);
        }
        if (paired)
        {
            fixture.Linking.MarkPaired(opened.LinkId, opened.LinkSecret);
        }
        return opened;
    }

    // A pairing link approved, with no Added yet.
    private static DeviceLinkOpened Approved(LinkFixture fixture)
    {
        fixture.Options.Pairing.Enabled = true;
        DeviceLinkOpened opened = fixture.Linking.Open("Phone", null, DeviceLinkPurpose.Pair);
        fixture.Approve(opened.UserCode!, fixture.Approver, pairing: true);
        return opened;
    }

    private static void Approve(LinkFixture fixture, DeviceLinking linking, DeviceLinkOpened opened, bool pairing)
    {
        DeviceLinkApprovalStart start = linking.BeginApproval(Handle, opened.UserCode, LinkFixture.Session, pairing);
        linking.CompleteApproval(Handle, start.LinkId, LinkFixture.Next(fixture.Approver).Assert(Base64UrlEncoder.Default.Decode(start.Options!.Challenge)), pairing);
    }

    // Claims through a second instance, then finishes with the action landing between the finish's read and its write.
    private static DeviceLinkFinished FinishWith(LinkFixture fixture, DeviceLinkOpened opened, Action between)
    {
        InterleavedDeviceLinkRepository store = new InterleavedDeviceLinkRepository(fixture.Links);
        DeviceLinking other = Second(fixture, store);
        DeviceLinkClaim claim = other.Claim(opened.LinkId, opened.LinkSecret);
        PasskeyRegistrationResponse made = new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge));
        store.BeforeUpdate = between;
        return other.Finish(opened.LinkId, opened.LinkSecret, made, "Phone");
    }

    // The persisted store over a list, as the database would hold the rows.
    private static PersistedDeviceLinkRepository Persisted()
    {
        List<DeviceLinkRecord> rows = new List<DeviceLinkRecord>();
        IRepository backing = Substitute.For<IRepository>();
        backing.Create(Arg.Any<DeviceLinkRecord>()).Returns(callInfo =>
        {
            DeviceLinkRecord row = callInfo.Arg<DeviceLinkRecord>();
            rows.Add(row);
            return row;
        });
        backing.Query<DeviceLinkRecord>(Arg.Any<Dictionary<string, object>>()).Returns(callInfo =>
        {
            KeyValuePair<string, object> pair = callInfo.Arg<Dictionary<string, object>>().Single();
            return rows.Where(row => Equals(typeof(DeviceLinkRecord).GetProperty(pair.Key)!.GetValue(row), pair.Value)).ToList();
        });
        return new PersistedDeviceLinkRepository(backing);
    }

    private sealed record WithholdOutcome(DeviceLinkFinished Control, int ControlActed, DeviceLinkFinished AfterRemoval, int RemovalActed, DeviceLinkFinished AfterDeny,
        DeviceLinkDecision Deny, int Passkeys, string RemovedState, bool DenyMarked);

    private sealed record ConfirmOutcome(PairingAccess Confirm, bool Paired, bool Denied, DeviceLinkClaim Claim, string? Ceremony);

    private sealed record StaleOutcome(DeviceLinkClaim Claim, PairingAccess End, PairingState AfterEnd, DeviceLinkDecision Deny, DeviceLinkState DenyState, bool DenyMarked,
        PairingState DenyPairing, int Removed, DeviceLinkState RemoveState, bool RemoveMarked, PairingAccess Left);

    private sealed record FinishGateOutcome(DeviceLinkClaim Claim, DeviceLinkDecision Deny, DeviceLinkFinished AfterDeny, DeviceLinkFinished Early, int Passkeys,
        PairingAccess LateWithheld);

    private sealed record ApprovalOutcome(DeviceLinkApprovalStart TurnedOff, DeviceLinkDecision Flagged, DeviceLinkState OrdinaryState, DeviceLinkApprovalStart OddBegin,
        DeviceLinkApprovalStart OddBeginPair, DeviceLinkClaim OddClaim);

    private sealed record PersistedOutcome(DeviceLinkRecord Stored, PairingAccess Confirm, DeviceLinkClaim Claim, DeviceLinkFinished Finish, int Passkeys);
}
