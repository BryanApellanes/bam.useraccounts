using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins bam.useraccounts#196: when a passkey leaves an account, by plain removal, key-set handover or lost-device
/// recovery, the account's approved device links that haven't finished end with it, and other accounts' links don't.
/// Runs over a real ceremony, registrar, handover and recovery (<see cref="HandoverFixture"/>).
/// </summary>
[UnitTestMenu("DeviceLinkRevocation Should", Selector = "dlrv")]
public class DeviceLinkRevocationShould : UnitTestMenuContainer
{
    private const string Handle = HandoverFixture.Handle;
    private const string OtherHandle = "someone-else";
    private const string Session = "session-1";

    public DeviceLinkRevocationShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void EndTheAccountsApprovedLinksWhenAPasskeyIsRemoved()
    {
        When.A<HandoverFixture>("approves a link for each of two accounts, removes one account's other passkey, then both devices finish", new HandoverFixture(nameof(EndTheAccountsApprovedLinksWhenAPasskeyIsRemoved)), (fixture) =>
        {
            Linked linked = new Linked(fixture);
            Removal removal = linked.Prepare();
            PasskeyRemoval removed = linked.Inventory.Remove(Handle, removal.SpareId, false);
            return linked.Outcome(removal, removed == PasskeyRemoval.Removed);
        })
        .TheTest
        .ShouldPass<RevocationOutcome>((because, outcome) => Check(because, outcome, "removal"))
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheAccountsApprovedLinksWhenAHandoverRemovesAPasskey()
    {
        When.A<HandoverFixture>("approves a link for each of two accounts, hands one account's key set over, then both devices finish", new HandoverFixture(nameof(EndTheAccountsApprovedLinksWhenAHandoverRemovesAPasskey)), (fixture) =>
        {
            Linked linked = new Linked(fixture);
            Removal removal = linked.Prepare();
            KeySetHandoverStart start = linked.Handover.Begin(Handle, removal.KeySetId, null, removal.SpareId);
            KeySetHandoverResult handedOver = start.Success
                ? linked.Handover.Complete(Handle, start.HandoverId, HandoverFixture.AssertionJson(removal.KeySet, start))
                : new KeySetHandoverResult { Refusal = start.Refusal };
            return linked.Outcome(removal, handedOver.Success);
        })
        .TheTest
        .ShouldPass<RevocationOutcome>((because, outcome) => Check(because, outcome, "handover"))
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheAccountsApprovedLinksWhenARecoveryRemovesAPasskey()
    {
        When.A<HandoverFixture>("ages the passkeys, approves a link for each of two accounts, recovers one account's key set from its lost passkey, then both devices finish", new HandoverFixture(nameof(EndTheAccountsApprovedLinksWhenARecoveryRemovesAPasskey)), (fixture) =>
        {
            Linked linked = new Linked(fixture);
            Removal removal = linked.Prepare(age: true);
            KeySetRecoveryStart start = linked.Recovery.Begin(Handle, removal.KeySetId, null, removal.SpareId);
            KeySetRecoveryResult recovered = start.Success
                ? linked.Recovery.Complete(Handle, start.RecoveryId, HandoverFixture.AssertionJson(removal.Spare, start))
                : new KeySetRecoveryResult { Refusal = start.Refusal };
            return linked.Outcome(removal, recovered.Success && recovered.RemovedCredentialId == removal.KeySetId);
        })
        .TheTest
        .ShouldPass<RevocationOutcome>((because, outcome) => Check(because, outcome, "recovery"))
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveLinksAloneWhenNothingIsRemoved()
    {
        When.A<HandoverFixture>("approves a link, has a removal refused as the person's last passkey, then finishes the link", new HandoverFixture(nameof(LeaveLinksAloneWhenNothingIsRemoved)), (fixture) =>
        {
            Linked linked = new Linked(fixture);
            SyntheticAuthenticator only = new SyntheticAuthenticator();
            string onlyId = fixture.SignUp(only);
            DeviceLinkOpened opened = linked.Linking.Open("Phone", null);
            DeviceLinkDecision approved = linked.Approve(opened, only, Handle);
            PasskeyRemoval refused = linked.Inventory.Remove(Handle, onlyId, true);
            DeviceLinkFinished finished = linked.Finish(opened, new SyntheticAuthenticator());
            int ended = new DeviceLinkRevocation(linked.Links, fixture.Clock).PasskeyRemoved(OtherHandle, "nothing");
            return new UntouchedOutcome(approved, refused, finished, ended);
        })
        .TheTest
        .ShouldPass<UntouchedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the link is approved ({outcome.Approved.Refusal})", outcome.Approved.Success);
            because.ItsTrue($"removing the only passkey is refused ({outcome.Refused})", outcome.Refused == PasskeyRemoval.LastCredential);
            because.ItsTrue($"so the link still finishes ({outcome.Finished.Refusal})", outcome.Finished.Success);
            because.ItsTrue($"and a person with no links has nothing ended ({outcome.Ended})", outcome.Ended == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static void Check(Because because, RevocationOutcome outcome, string path)
    {
        because.ItsTrue($"both links are approved before the {path}", outcome.ApprovedMine && outcome.ApprovedTheirs);
        because.ItsTrue($"the account's link was already claimed ({outcome.Claimed})", outcome.Claimed);
        because.ItsTrue($"the {path} removes the passkey", outcome.Removed);
        because.ItsTrue($"the account's unfinished link ends ({outcome.MineState})", outcome.MineState == DeviceLinkState.Denied);
        because.ItsTrue($"so finishing it is refused as an ended link ({outcome.MineFinished.Refusal})", outcome.MineFinished.Refusal == DeviceLinkRefusal.Denied);
        because.ItsTrue($"as is claiming it again ({outcome.MineClaimAgain.Refusal})", outcome.MineClaimAgain.Refusal == DeviceLinkRefusal.Denied);
        because.ItsTrue($"and no passkey is added ({outcome.PasskeysBefore} then {outcome.PasskeysAfter})", outcome.PasskeysAfter == outcome.PasskeysBefore - 1);
        because.ItsTrue($"the account's link it finished earlier stays finished ({outcome.EarlierState})", outcome.EarlierState == DeviceLinkState.Consumed);
        because.ItsTrue($"another account's approved link still finishes ({outcome.TheirsFinished.Refusal})", outcome.TheirsFinished.Success && outcome.TheirsFinished.PersonHandle == OtherHandle);
    }

    // Device linking over the fixture's ceremony, with the handover, recovery and inventory rebuilt to end links on removal,
    // the way PasskeysServiceRegistration builds them when device linking is on.
    private sealed class Linked
    {
        private readonly HandoverFixture _fixture;

        public Linked(HandoverFixture fixture)
        {
            _fixture = fixture;
            Links = new InMemoryDeviceLinkRepository();
            DeviceLinkRevocation revocation = new DeviceLinkRevocation(Links, fixture.Clock);
            Recovery = new KeySetRecovery(fixture.Credentials, fixture.Recoveries, fixture.Registrar, fixture.Proofs, fixture.Challenges, () => fixture.Ceremony, fixture.Options, fixture.Clock, revocation);
            Handover = new KeySetHandover(fixture.Credentials, fixture.Registrar, fixture.Proofs, fixture.Challenges, fixture.Options, Recovery, fixture.Clock, revocation);
            Inventory = new PasskeyInventory(fixture.Credentials, Handover, fixture.Recoveries, revocation);
            Linking = new DeviceLinking(Links, fixture.Ceremony, Inventory, new LogDeviceLinkNotice(), new DeviceLinkCode(), new DeviceLinkOptions { Enabled = true }, fixture.Clock);
        }

        public InMemoryDeviceLinkRepository Links { get; }
        public KeySetRecovery Recovery { get; }
        public KeySetHandover Handover { get; }
        public PasskeyInventory Inventory { get; }
        public DeviceLinking Linking { get; }

        private DeviceLinkOpened? _mine;
        private DeviceLinkOpened? _theirs;
        private DeviceLinkOpened? _earlier;
        private bool _approvedMine;
        private bool _approvedTheirs;
        private DeviceLinkClaim? _claim;

        // The person signs up (their key set) and adds a spare; someone else signs up.  One link of the person's finishes
        // before the removal; another is approved and claimed but not finished; the other account's is approved.
        public Removal Prepare(bool age = false)
        {
            SyntheticAuthenticator keySet = new SyntheticAuthenticator();
            SyntheticAuthenticator spare = new SyntheticAuthenticator();
            SyntheticAuthenticator theirs = new SyntheticAuthenticator();
            string keySetId = _fixture.SignUp(keySet);
            string spareId = _fixture.Add(spare);
            _fixture.SignUp(theirs, OtherHandle);
            if (age)
            {
                // Before any link opens, so the links' own windows aren't passed.
                _fixture.AgePasskeys();
            }
            _earlier = Linking.Open("Old phone", null);
            Approve(_earlier, spare, Handle);
            Finish(_earlier, new SyntheticAuthenticator());

            _mine = Linking.Open("Phone", null);
            _approvedMine = Approve(_mine, keySet, Handle).Success;
            _claim = Linking.Claim(_mine.LinkId, _mine.LinkSecret);
            _theirs = Linking.Open("Their phone", null);
            _approvedTheirs = Approve(_theirs, theirs, OtherHandle).Success;
            return new Removal(keySet, keySetId, spare, spareId, Inventory.List(Handle).Count);
        }

        public RevocationOutcome Outcome(Removal removal, bool removed)
        {
            DeviceLinkState mineState = Links.Find(_mine!.LinkId!)!.CurrentState();
            // The device already holds the claim's options, so it goes straight to finishing; claiming again is refused too.
            DeviceLinkFinished mineFinished = _claim is { Success: true }
                ? Linking.Finish(_mine.LinkId, _mine.LinkSecret, new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(_claim.Options!.Challenge)), "Phone")
                : new DeviceLinkFinished { Refusal = _claim?.Refusal ?? DeviceLinkRefusal.Invalid };
            DeviceLinkClaim claimAgain = Linking.Claim(_mine.LinkId, _mine.LinkSecret);
            DeviceLinkFinished theirsFinished = Finish(_theirs!, new SyntheticAuthenticator());
            return new RevocationOutcome(_approvedMine, _approvedTheirs, _claim is { Success: true }, removed, mineState, mineFinished, claimAgain, removal.PasskeysBefore, Inventory.List(Handle).Count,
                Links.Find(_earlier!.LinkId!)!.CurrentState(), theirsFinished);
        }

        public DeviceLinkDecision Approve(DeviceLinkOpened opened, SyntheticAuthenticator authenticator, string handle)
        {
            DeviceLinkApprovalStart start = Linking.BeginApproval(handle, opened.UserCode, handle + "|" + Session);
            if (!start.Success)
            {
                return new DeviceLinkDecision { Refusal = start.Refusal };
            }
            authenticator.SignCount++;
            return Linking.CompleteApproval(handle, start.LinkId, authenticator.Assert(Base64UrlEncoder.Default.Decode(start.Options!.Challenge)));
        }

        // Claims (again, when already claimed) and finishes, as a linking device does.
        public DeviceLinkFinished Finish(DeviceLinkOpened opened, SyntheticAuthenticator device)
        {
            DeviceLinkClaim claim = Linking.Claim(opened.LinkId, opened.LinkSecret);
            if (!claim.Success)
            {
                return new DeviceLinkFinished { Refusal = claim.Refusal };
            }
            return Linking.Finish(opened.LinkId, opened.LinkSecret, device.Register(Base64UrlEncoder.Default.Decode(claim.Options!.Challenge)), "Phone");
        }
    }

    private sealed record Removal(SyntheticAuthenticator KeySet, string KeySetId, SyntheticAuthenticator Spare, string SpareId, int PasskeysBefore);

    private sealed record RevocationOutcome(bool ApprovedMine, bool ApprovedTheirs, bool Claimed, bool Removed, DeviceLinkState MineState, DeviceLinkFinished MineFinished, DeviceLinkClaim MineClaimAgain,
        int PasskeysBefore, int PasskeysAfter, DeviceLinkState EarlierState, DeviceLinkFinished TheirsFinished);

    private sealed record UntouchedOutcome(DeviceLinkDecision Approved, PasskeyRemoval Refused, DeviceLinkFinished Finished, int Ended);
}
