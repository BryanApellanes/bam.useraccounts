namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Custody of <see cref="DeviceLinkRecord"/> rows (threeheadz-tracker#77).  Every read returns a
/// copy; a change is stored only through <see cref="Update"/>.
/// </summary>
public interface IDeviceLinkRepository
{
    /// <summary>Stores a new link.</summary>
    /// <param name="record">The link.</param>
    void Add(DeviceLinkRecord record);

    /// <summary>The link with that id, or null.</summary>
    /// <param name="linkId">The link id.</param>
    DeviceLinkRecord? Find(string linkId);

    /// <summary>The pending link whose code hashes to <paramref name="codeHash"/>, or null.</summary>
    /// <param name="codeHash">The code's hash (<see cref="DeviceLinkCode.Hash"/>).</param>
    DeviceLinkRecord? FindPendingByCode(string codeHash);

    /// <summary>The links approved by a person, newest first: the account's linked devices.</summary>
    /// <param name="personHandle">The approving person's handle.</param>
    IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle);

    /// <summary>
    /// Removes every link a person approved, for account deletion (bam.useraccounts#41).  Idempotent:
    /// a person with no links is a success.
    /// </summary>
    /// <param name="personHandle">The person's handle.</param>
    /// <returns>How many links were removed.</returns>
    int RemoveFor(string personHandle);

    /// <summary>
    /// Removes links nobody approved whose code expired before <paramref name="expiredBefore"/>: the rows an
    /// anonymous request leaves behind.  Approved and consumed links stay, for <c>LinkedBy</c>.
    /// </summary>
    /// <param name="expiredBefore">Links whose code expired before this are removed.</param>
    /// <returns>How many links were removed.</returns>
    int Prune(DateTime expiredBefore);

    /// <summary>Stores the changed state of an existing link, forward only (see <see cref="DeviceLinkRecord.AdvanceFrom"/>).</summary>
    /// <param name="record">The link, as read and changed.</param>
    /// <returns>False when the link doesn't exist or the change would move it backward; the stored row is then unchanged.</returns>
    bool Update(DeviceLinkRecord record);
}
