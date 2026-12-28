using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Tests.TestClasses;

/// <summary>
/// Link custody that runs one action between a caller's read and its next write, as another thread or server
/// instance would.  The action runs once, before the first <see cref="Update"/> after it is set.
/// </summary>
public sealed class InterleavedDeviceLinkRepository : IDeviceLinkRepository
{
    private readonly IDeviceLinkRepository _inner;

    public InterleavedDeviceLinkRepository(IDeviceLinkRepository inner)
    {
        _inner = inner;
    }

    /// <summary>The action to run before the next write.</summary>
    public Action? BeforeUpdate { get; set; }

    public void Add(DeviceLinkRecord record) => _inner.Add(record);

    public DeviceLinkRecord? Find(string linkId) => _inner.Find(linkId);

    public DeviceLinkRecord? FindPendingByCode(string codeHash) => _inner.FindPendingByCode(codeHash);

    public IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle) => _inner.FindApprovedBy(personHandle);

    public int RemoveFor(string personHandle) => _inner.RemoveFor(personHandle);

    public int Prune(DateTime expiredBefore) => _inner.Prune(expiredBefore);

    public bool Update(DeviceLinkRecord record)
    {
        Action? act = BeforeUpdate;
        BeforeUpdate = null;
        act?.Invoke();
        return _inner.Update(record);
    }
}
