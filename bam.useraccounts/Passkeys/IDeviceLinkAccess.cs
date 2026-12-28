namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The link checks the pairing mailbox needs (relay device pairing, bam.maui#117; bam.useraccounts#213), implemented
/// by <see cref="DeviceLinking"/>.  They count as its own steps do: a wrong secret adds to
/// <see cref="DeviceLinkRecord.WrongSecrets"/> and can lock the link, and a link past its deadline is settled.  An
/// unknown link, another person's link, a link that isn't a pairing and a wrong secret all answer
/// <see cref="DeviceLinkRefusal.CodeInvalid"/>, so none says whether the link exists.  Never throws on client input.
/// </summary>
public interface IDeviceLinkAccess
{
    /// <summary>The approver's view of its pairing link: the link must be a pairing that <paramref name="personHandle"/> approved.</summary>
    /// <param name="personHandle">The signed-in person's handle, from the session.</param>
    /// <param name="linkId">The link.</param>
    /// <returns>The state and windows, or a refusal.</returns>
    PairingAccess ApproverWindow(string personHandle, string? linkId);

    /// <summary>
    /// The new device's view of its pairing link, proved by the link secret.  Before approval it answers
    /// <see cref="PairingPhase.Open"/> with no window, so the new device can wait on its one read route.
    /// </summary>
    /// <param name="linkId">The link.</param>
    /// <param name="linkSecret">The secret from <see cref="IDeviceLinking.Open"/>.</param>
    /// <returns>The state and windows, or a refusal.</returns>
    PairingAccess RequesterWindow(string? linkId, string? linkSecret);

    /// <summary>
    /// Records that the approver wrote <c>Added</c>: <see cref="DeviceLinkRecord.AddedUtc"/>, set once and never cleared.
    /// Accepted while the pairing is open and the chain grace hasn't ended.
    /// </summary>
    /// <param name="personHandle">The signed-in person's handle.</param>
    /// <param name="linkId">The link.</param>
    /// <returns>The state after, or a refusal: <see cref="DeviceLinkRefusal.PairingWindowClosed"/> after the grace.</returns>
    PairingAccess MarkAdded(string personHandle, string? linkId);

    /// <summary>
    /// The new device's confirmation: sets <see cref="DeviceLinkRecord.PairedUtc"/> and starts the passkey's claim
    /// window.  Accepted only after <c>Added</c>, while the pairing is open, the link isn't denied, and the grace hasn't
    /// ended.  A repeated confirmation of a paired link succeeds.
    /// </summary>
    /// <param name="linkId">The link.</param>
    /// <param name="linkSecret">The link secret.</param>
    /// <returns>The state after, or a refusal: <see cref="DeviceLinkRefusal.PairingOutOfOrder"/> before <c>Added</c>,
    /// <see cref="DeviceLinkRefusal.Denied"/> once denied (final), <see cref="DeviceLinkRefusal.PairingWindowClosed"/>
    /// after the grace.</returns>
    PairingAccess MarkPaired(string? linkId, string? linkSecret);

    /// <summary>
    /// Ends the pairing from one side with one of its reasons (<see cref="PairingEnds.Allowed"/>).  The approver can't
    /// end it once <c>Added</c> is written.  Ending a pairing that already ended answers its state as it is; a paired one
    /// stays paired.
    /// </summary>
    /// <param name="side">The side ending it: <see cref="PairingSide.Approver"/> or <see cref="PairingSide.Requester"/>.</param>
    /// <param name="linkId">The link.</param>
    /// <param name="credential">The approver's handle, or the new device's link secret.</param>
    /// <param name="reason">Why.</param>
    /// <returns>The state after, or a refusal: <see cref="DeviceLinkRefusal.Invalid"/> for another side's reason,
    /// <see cref="DeviceLinkRefusal.PairingAlreadyAdded"/> for an approver end after <c>Added</c>.</returns>
    PairingAccess EndPairing(PairingSide side, string? linkId, string? credential, PairingEndReason reason);
}
