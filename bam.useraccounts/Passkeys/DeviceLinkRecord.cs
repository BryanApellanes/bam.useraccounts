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
            WrongSecrets = WrongSecrets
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
        State = changed.State;
        ApprovalHandle = changed.ApprovalHandle;
        ApprovalCeremonyId = changed.ApprovalCeremonyId;
        ApprovedHandle = changed.ApprovedHandle;
        ApprovedUtc = changed.ApprovedUtc;
        ClaimExpiresUtc = changed.ClaimExpiresUtc;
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
        return true;
    }
}
