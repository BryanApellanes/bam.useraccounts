namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Process-local <see cref="IDeviceLinkRepository"/> for tests and single-process hosts.  A restart
/// loses links in flight, which only means their devices start again.  Register as a singleton.
/// </summary>
public sealed class InMemoryDeviceLinkRepository : IDeviceLinkRepository
{
    private readonly Dictionary<string, DeviceLinkRecord> _rows = new Dictionary<string, DeviceLinkRecord>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    /// <inheritdoc />
    public void Add(DeviceLinkRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            if (!_rows.TryAdd(record.LinkId, record.Copy()))
            {
                throw new InvalidOperationException("A link with that id is already stored.");
            }
        }
    }

    /// <inheritdoc />
    public DeviceLinkRecord? Find(string linkId)
    {
        if (string.IsNullOrEmpty(linkId))
        {
            return null;
        }
        lock (_lock)
        {
            return _rows.TryGetValue(linkId, out DeviceLinkRecord? row) ? row.Copy() : null;
        }
    }

    /// <inheritdoc />
    public DeviceLinkRecord? FindPendingByCode(string codeHash)
    {
        lock (_lock)
        {
            return _rows.Values
                .Where(row => row.CurrentState() == DeviceLinkState.Pending && string.Equals(row.CodeHash, codeHash, StringComparison.Ordinal))
                .OrderByDescending(row => row.RequestedUtc)
                .Select(row => row.Copy())
                .FirstOrDefault();
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle)
    {
        lock (_lock)
        {
            return _rows.Values
                .Where(row => string.Equals(row.ApprovedHandle, personHandle, StringComparison.Ordinal))
                .OrderByDescending(row => row.ApprovedUtc)
                .Select(row => row.Copy())
                .ToList();
        }
    }

    /// <inheritdoc />
    public int RemoveFor(string personHandle)
    {
        if (string.IsNullOrEmpty(personHandle))
        {
            return 0;
        }
        lock (_lock)
        {
            List<string> ids = _rows.Values
                .Where(row => string.Equals(row.ApprovedHandle, personHandle, StringComparison.Ordinal) || string.Equals(row.ApprovalHandle, personHandle, StringComparison.Ordinal))
                .Select(row => row.LinkId)
                .ToList();
            foreach (string id in ids)
            {
                _rows.Remove(id);
            }
            return ids.Count;
        }
    }

    /// <inheritdoc />
    public int Prune(DateTime expiredBefore)
    {
        lock (_lock)
        {
            List<string> ids = _rows.Values.Where(row => DeviceLinkRecord.Prunable(row, expiredBefore)).Select(row => row.LinkId).ToList();
            foreach (string id in ids)
            {
                _rows.Remove(id);
            }
            return ids.Count;
        }
    }

    /// <inheritdoc />
    public bool Update(DeviceLinkRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            if (!_rows.TryGetValue(record.LinkId, out DeviceLinkRecord? stored))
            {
                return false;
            }
            return stored.AdvanceFrom(record);
        }
    }
}
