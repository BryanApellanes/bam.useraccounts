using Bam.Data.Repositories;

namespace Bam.UserAccounts.Passkeys;

/// <summary>Where a device link is in its life (threeheadz-tracker#77).  A link only moves forward.</summary>
public enum DeviceLinkState
{
    /// <summary>Opened by the new device, waiting for a signed-in person to approve it.</summary>
    Pending,

    /// <summary>Approved by a user-verified passkey; waiting for the new device to make its passkey.</summary>
    Approved,

    /// <summary>The new device made its passkey (or tried to): the link is used up.</summary>
    Consumed,

    /// <summary>A signed-in person said no, or a passkey left the approver's account before the device finished (bam.useraccounts#196).</summary>
    Denied,

    /// <summary>Not approved within its lifetime, or not finished within the claim window.</summary>
    Expired,

    /// <summary>Too many wrong link secrets.</summary>
    Locked
}

/// <summary>
/// One device link request.  Only hashes of its code and secret are kept, never the values.  Rows
/// are never deleted, so they are the audit trail of every link, and the account's record of the
/// devices linked to it.
/// </summary>
[Serializable]
public class DeviceLinkRecord : KeyedAuditRepoData
{
    /// <summary>The link's id, given to the new device.</summary>
    [CompositeKey]
    public string LinkId { get; set; } = null!;

    /// <summary>SHA-256 of the normalized code (<see cref="DeviceLinkCode.Hash"/>).</summary>
    public string CodeHash { get; set; } = null!;

    /// <summary>SHA-256 of the link secret only the new device holds.</summary>
    public string SecretHash { get; set; } = null!;

    /// <summary>The name the new device gave itself, cleaned (<see cref="DeviceLinking.MaxDeviceNameLength"/>).</summary>
    public string DeviceName { get; set; } = null!;

    /// <summary>The coarse platform the new device named ("Android phone", "Chrome on Windows"), cleaned.</summary>
    public string Platform { get; set; } = null!;

    /// <summary>The link's state, as its name (<see cref="DeviceLinkState"/>).</summary>
    public string State { get; set; } = nameof(DeviceLinkState.Pending);

    /// <summary>When the new device asked.</summary>
    public DateTime RequestedUtc { get; set; }

    /// <summary>When the link stops being approvable.</summary>
    public DateTime ExpiresUtc { get; set; }

    /// <summary>The handle an approval was begun for, with <see cref="ApprovalCeremonyId"/>.</summary>
    public string? ApprovalHandle { get; set; }

    /// <summary>The assertion ceremony an approval must complete; one approval attempt at a time.</summary>
    public string? ApprovalCeremonyId { get; set; }

    /// <summary>The handle that approved the link, from the approver's session.</summary>
    public string? ApprovedHandle { get; set; }

    /// <summary>When it was approved.</summary>
    public DateTime? ApprovedUtc { get; set; }

    /// <summary>When an approved link stops being claimable.</summary>
    public DateTime? ClaimExpiresUtc { get; set; }

    /// <summary>When it was consumed, denied, expired or locked.</summary>
    public DateTime? EndedUtc { get; set; }

    /// <summary>
    /// The registration ceremony the latest claim began for the new device (bam.useraccounts#23).  Finish completes
    /// exactly this ceremony, whatever the device sends, so another add-a-passkey for the person can't disturb it.
    /// </summary>
    public string? RegistrationCeremonyId { get; set; }

    /// <summary>The passkey the new device made, when it finished.</summary>
    public string? LinkedCredentialId { get; set; }

    /// <summary>
    /// A random token written with the link's end.  Only the writer that ended the link holds it, so a
    /// second end from another instance (a second Consumed included) is refused before it registers anything.
    /// </summary>
    public string? EndToken { get; set; }

    /// <summary>Wrong link secrets presented so far.</summary>
    public int WrongSecrets { get; set; }

    /// <summary>
    /// What the link is for, as its name (<see cref="DeviceLinkPurpose"/>), fixed when it opens.  Rows stored before
    /// purposes existed read as <see cref="DeviceLinkPurpose.Passkey"/>.
    /// </summary>
    public string Purpose { get; set; } = nameof(DeviceLinkPurpose.Passkey);

    /// <summary>When the approver wrote the pairing's <c>Added</c> slot.  Set once, never cleared, and kept after the slots are deleted.</summary>
    public DateTime? AddedUtc { get; set; }

    /// <summary>When the new device confirmed the pairing.  Set once; the passkey's claim window counts from it.</summary>
    public DateTime? PairedUtc { get; set; }

    /// <summary>When the approver withheld the passkey after <see cref="AddedUtc"/> (a deny that isn't an end).  Set once.</summary>
    public DateTime? DeniedUtc { get; set; }

    /// <summary>Why a side ended the pairing, as its name (<see cref="PairingEndReason"/>).  Set once.</summary>
    public string? EndReason { get; set; }

    /// <summary>Which side ended the pairing, as its name (<see cref="PairingSide"/>).  Set with <see cref="EndReason"/>.</summary>
    public string? EndedBy { get; set; }

    /// <summary>
    /// The purpose as the enum.  Null or empty (rows stored before purposes existed) reads as
    /// <see cref="DeviceLinkPurpose.Passkey"/>; check <see cref="PurposeReadable"/> before trusting it for any other value.
    /// </summary>
    public DeviceLinkPurpose CurrentPurpose()
    {
        return string.Equals(Purpose, nameof(DeviceLinkPurpose.Pair), StringComparison.Ordinal) ? DeviceLinkPurpose.Pair : DeviceLinkPurpose.Passkey;
    }

    /// <summary>
    /// Whether the stored purpose is one this version knows: null, empty, <c>Passkey</c> or <c>Pair</c>.  A link with any
    /// other purpose is neither approved nor claimed, so it never gives a passkey by default.
    /// </summary>
    public bool PurposeReadable()
    {
        return string.IsNullOrEmpty(Purpose)
            || string.Equals(Purpose, nameof(DeviceLinkPurpose.Passkey), StringComparison.Ordinal)
            || string.Equals(Purpose, nameof(DeviceLinkPurpose.Pair), StringComparison.Ordinal);
    }

    /// <summary>
    /// The pairing's state as a mailbox read reports it.  Paired is final.  Otherwise a side's end, or a link that was
    /// denied, locked or expired, reads as ended; everything else is open.
    /// </summary>
    public PairingState PairingStateNow()
    {
        if (PairedUtc is not null)
        {
            return new PairingState(PairingPhase.Paired, null, null, AddedUtc, DeniedUtc);
        }
        if (Enum.TryParse(EndReason, out PairingEndReason reason) && Enum.TryParse(EndedBy, out PairingSide side))
        {
            return new PairingState(PairingPhase.Ended, reason, side, AddedUtc, DeniedUtc);
        }
        return CurrentState() switch
        {
            DeviceLinkState.Denied => new PairingState(PairingPhase.Ended, PairingEndReason.Denied, PairingSide.Link, AddedUtc, DeniedUtc),
            DeviceLinkState.Locked => new PairingState(PairingPhase.Ended, PairingEndReason.Locked, PairingSide.Link, AddedUtc, DeniedUtc),
            DeviceLinkState.Expired or DeviceLinkState.Consumed => new PairingState(PairingPhase.Ended, PairingEndReason.Expired, PairingSide.Link, AddedUtc, DeniedUtc),
            _ => new PairingState(PairingPhase.Open, null, null, AddedUtc, DeniedUtc),
        };
    }

    /// <summary>The state as the enum; an unreadable value reads as <see cref="DeviceLinkState.Expired"/>.</summary>
    public DeviceLinkState CurrentState()
    {
        return Enum.TryParse(State, out DeviceLinkState state) ? state : DeviceLinkState.Expired;
    }

    /// <summary>A detached copy, so a store's rows are never changed by reference.</summary>
    public DeviceLinkRecord Copy()
    {
        return new DeviceLinkRecord
        {
            LinkId = LinkId,
            CodeHash = CodeHash,
            SecretHash = SecretHash,
            DeviceName = DeviceName,
            Platform = Platform,
            State = State,
            RequestedUtc = RequestedUtc,
            ExpiresUtc = ExpiresUtc,
            ApprovalHandle = ApprovalHandle,
            ApprovalCeremonyId = ApprovalCeremonyId,
            ApprovedHandle = ApprovedHandle,
            ApprovedUtc = ApprovedUtc,
            ClaimExpiresUtc = ClaimExpiresUtc,
            EndedUtc = EndedUtc,
            RegistrationCeremonyId = RegistrationCeremonyId,
            LinkedCredentialId = LinkedCredentialId,
            EndToken = EndToken,
            WrongSecrets = WrongSecrets,
            Purpose = Purpose,
            AddedUtc = AddedUtc,
            PairedUtc = PairedUtc,
            DeniedUtc = DeniedUtc,
            EndReason = EndReason,
            EndedBy = EndedBy
        };
    }

    /// <summary>Whether a link is one nobody approved whose code expired before <paramref name="expiredBefore"/>.</summary>
    /// <param name="row">The link.</param>
    /// <param name="expiredBefore">The cut-off.</param>
    /// <returns>True when the row can be pruned.</returns>
    public static bool Prunable(DeviceLinkRecord row, DateTime expiredBefore)
    {
        return string.IsNullOrEmpty(row.ApprovedHandle) && row.ExpiresUtc < expiredBefore;
    }

    /// <summary>
    /// Copies the fields a link may change after it is stored onto this row, forward only: an ended link
    /// (Consumed, Denied, Expired, Locked) keeps its state, an approved one never goes back to pending,
    /// the linked passkey is set once, and a recorded registration ceremony is never cleared.  A stale copy from another instance therefore can't move the row back
    /// or link a second passkey.
    /// </summary>
    /// <param name="changed">The changed row.</param>
    /// <returns>False, with this row unchanged, when the change would move the link backward.</returns>
    public bool AdvanceFrom(DeviceLinkRecord changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        DeviceLinkState from = CurrentState();
        DeviceLinkState to = changed.CurrentState();
        bool ended = from is DeviceLinkState.Consumed or DeviceLinkState.Denied or DeviceLinkState.Expired or DeviceLinkState.Locked;
        if ((ended && to != from) || (from == DeviceLinkState.Approved && to == DeviceLinkState.Pending))
        {
            return false;
        }
        // An ended link takes later writes only from the writer that ended it: same state is not enough.
        if (ended && !string.Equals(EndToken, changed.EndToken, StringComparison.Ordinal))
        {
            return false;
        }
        if (!string.IsNullOrEmpty(LinkedCredentialId) && !string.Equals(LinkedCredentialId, changed.LinkedCredentialId, StringComparison.Ordinal))
        {
            return false;
        }
        // A withheld passkey is final (bam.useraccounts#213): no confirmation, claim or finish moves the link on after it,
        // whoever read the row first.
        bool newCeremony = !string.IsNullOrEmpty(changed.RegistrationCeremonyId) && !string.Equals(RegistrationCeremonyId, changed.RegistrationCeremonyId, StringComparison.Ordinal);
        if (DeniedUtc is not null && ((to == DeviceLinkState.Consumed && from != DeviceLinkState.Consumed) || (PairedUtc is null && changed.PairedUtc is not null) || newCeremony))
        {
            return false;
        }
        // After Added only the new device may end the pairing: an approver's end, a deny or a removal from a copy read
        // before Added is refused, and its caller reads the row again.
        bool beforeAdded = AddedUtc is not null && changed.AddedUtc is null;
        if (beforeAdded && to != from && (to == DeviceLinkState.Denied || string.Equals(changed.EndedBy, nameof(PairingSide.Approver), StringComparison.Ordinal)))
        {
            return false;
        }
        State = changed.State;
        ApprovalHandle = changed.ApprovalHandle;
        ApprovalCeremonyId = changed.ApprovalCeremonyId;
        ApprovedHandle = changed.ApprovedHandle;
        ApprovedUtc = changed.ApprovedUtc;
        // The claim deadline is set with the confirmation: a copy from before it can't clear it.
        if (PairedUtc is null || changed.PairedUtc is not null)
        {
            ClaimExpiresUtc = changed.ClaimExpiresUtc;
        }
        EndedUtc = changed.EndedUtc;
        // Set by a claim, moved on only by a later claim: a stale copy from before the claim (another instance's
        // wrong-secret count, say) can't clear it and leave finish with no ceremony to complete.
        if (!string.IsNullOrEmpty(changed.RegistrationCeremonyId))
        {
            RegistrationCeremonyId = changed.RegistrationCeremonyId;
        }
        LinkedCredentialId = changed.LinkedCredentialId;
        EndToken = changed.EndToken;
        WrongSecrets = changed.WrongSecrets;
        // The purpose is fixed when the link opens, and the pairing's marks are set once: a stale copy from before one of
        // them can't clear it, so an end can't later read as before Added, and a confirmed pairing stays confirmed.
        AddedUtc ??= changed.AddedUtc;
        PairedUtc ??= changed.PairedUtc;
        DeniedUtc ??= changed.DeniedUtc;
        if (string.IsNullOrEmpty(EndReason) && !string.IsNullOrEmpty(changed.EndReason))
        {
            EndReason = changed.EndReason;
            EndedBy = changed.EndedBy;
        }
        return true;
    }
}
