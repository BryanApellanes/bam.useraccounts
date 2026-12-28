namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// What a device link is for (relay device pairing, bam.maui#117; bam.useraccounts#213).  Fixed when the link
/// opens.  A link stored before purposes existed reads as <see cref="Passkey"/>.
/// </summary>
public enum DeviceLinkPurpose
{
    /// <summary>Today's links: the approval lets the new device make a passkey.</summary>
    Passkey,

    /// <summary>
    /// A device pairing: the approval opens the pairing mailbox, and the new device may make a passkey only after the
    /// pairing is confirmed (<see cref="DeviceLinkRecord.PairedUtc"/>).
    /// </summary>
    Pair
}

/// <summary>Where a pairing stands, as every mailbox read reports it.</summary>
public enum PairingPhase
{
    /// <summary>Running: messages may still be posted and read.</summary>
    Open,

    /// <summary>The new device confirmed.  Final: no later end, lock or expiry changes it.</summary>
    Paired,

    /// <summary>Ended, with a reason and the side that ended it.</summary>
    Ended
}

/// <summary>Who ended a pairing.</summary>
public enum PairingSide
{
    /// <summary>The existing, signed-in device that approved the link.</summary>
    Approver,

    /// <summary>The new device, which holds the link secret.</summary>
    Requester,

    /// <summary>The server, because the link was denied, locked or expired.</summary>
    Link
}

/// <summary>Why a pairing ended.  Each side may give only its own reasons (<see cref="PairingEnds"/>).</summary>
public enum PairingEndReason
{
    /// <summary>The person stopped (either device).</summary>
    Cancelled,

    /// <summary>The new device couldn't make its keys.</summary>
    KeysFailed,

    /// <summary>A side gave up waiting.</summary>
    TimedOut,

    /// <summary>The person said, on the new device, that the existing device didn't add it.</summary>
    NotAdded,

    /// <summary>The comparison code was wrong too many times.</summary>
    WrongCodes,

    /// <summary>The new device's attestation was refused.</summary>
    AttestationRefused,

    /// <summary>The existing device refused the new one for another reason.</summary>
    Refused,

    /// <summary>The link was denied before the new device was added.</summary>
    Denied,

    /// <summary>Too many wrong link secrets locked the link.</summary>
    Locked,

    /// <summary>The link, its pairing window or its grace ran out.</summary>
    Expired
}

/// <summary>Which reasons each side may end a pairing with (relay device pairing design, "Ends").</summary>
public static class PairingEnds
{
    /// <summary>Whether <paramref name="side"/> may end a pairing with <paramref name="reason"/>.  The server's own reasons are never accepted from a device.</summary>
    /// <param name="side">The side ending it.</param>
    /// <param name="reason">The reason it gives.</param>
    /// <returns>True when the reason is one of that side's.</returns>
    public static bool Allowed(PairingSide side, PairingEndReason reason)
    {
        return side switch
        {
            PairingSide.Requester => reason is PairingEndReason.Cancelled or PairingEndReason.KeysFailed or PairingEndReason.TimedOut or PairingEndReason.NotAdded,
            PairingSide.Approver => reason is PairingEndReason.WrongCodes or PairingEndReason.AttestationRefused or PairingEndReason.Refused
                or PairingEndReason.Cancelled or PairingEndReason.TimedOut,
            _ => false,
        };
    }
}

/// <summary>
/// A pairing's state, returned with every mailbox call.  <see cref="AddedUtc"/> and <see cref="DeniedUtc"/> stay on
/// the link record after the slots are deleted, so a side can always tell whether an end came before or after the new
/// device was added.
/// </summary>
/// <param name="Phase">Open, Paired or Ended.</param>
/// <param name="EndReason">Why it ended, when <paramref name="Phase"/> is <see cref="PairingPhase.Ended"/>.</param>
/// <param name="EndedBy">Who ended it, when it ended.</param>
/// <param name="AddedUtc">When the existing device said it added the new one; never cleared once set.</param>
/// <param name="DeniedUtc">When the approver withheld the passkey after the new device was added.</param>
/// <param name="Text">The slot's text on a read, or null ("not yet", or not a read).</param>
public sealed record PairingState(PairingPhase Phase, PairingEndReason? EndReason, PairingSide? EndedBy, DateTime? AddedUtc, DateTime? DeniedUtc, string? Text = null);

/// <summary>
/// The outcome of a link check for the pairing mailbox (<see cref="IDeviceLinkAccess"/>).  A refused check carries no
/// state, so a wrong secret or another person's link says nothing about the link.
/// </summary>
public sealed class PairingAccess
{
    /// <summary>Why the check was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; init; }

    /// <summary>Whether the caller proved its side and may be told the state.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The pairing's state, when the caller proved its side.</summary>
    public PairingState? State { get; init; }

    /// <summary>When the link was approved; null while it waits for approval.</summary>
    public DateTime? ApprovedUtc { get; init; }

    /// <summary>When the mailbox window closes; null while the link waits for approval.</summary>
    public DateTime? WindowEndsUtc { get; init; }

    /// <summary>When the chain grace ends, after the window; null while the link waits for approval.</summary>
    public DateTime? GraceEndsUtc { get; init; }

    /// <summary>A refused check.</summary>
    /// <param name="refusal">Why.</param>
    /// <returns>The outcome.</returns>
    public static PairingAccess Refused(DeviceLinkRefusal refusal) => new PairingAccess { Refusal = refusal };
}
