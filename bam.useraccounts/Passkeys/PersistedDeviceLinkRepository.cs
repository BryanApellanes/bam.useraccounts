using Bam.Data.Repositories;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Durable <see cref="IDeviceLinkRepository"/> over an <see cref="IRepository"/>, the same shape as
/// <see cref="PersistedKeySetRecoveryRepository"/>: keyed queries only, <c>AddType</c> in the
/// constructor, a process-local lock around every operation.  Register as a singleton.
/// </summary>
public sealed class PersistedDeviceLinkRepository : IDeviceLinkRepository
{
    private readonly IRepository _repository;
    private readonly object _lock = new object();

    /// <summary>Initializes the repository over the backing store, registering <see cref="DeviceLinkRecord"/>.</summary>
    /// <param name="repository">The durable store.</param>
    public PersistedDeviceLinkRepository(IRepository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        _repository = repository;
        _repository.AddType<DeviceLinkRecord>();
    }

    /// <inheritdoc />
    public void Add(DeviceLinkRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            if (FindRow(record.LinkId) is not null)
            {
                throw new InvalidOperationException("A link with that id is already stored.");
            }
            _repository.Create(record.Copy());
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
            return FindRow(linkId)?.Copy();
        }
    }

    /// <inheritdoc />
    public DeviceLinkRecord? FindPendingByCode(string codeHash)
    {
        if (string.IsNullOrEmpty(codeHash))
        {
            return null;
        }
        lock (_lock)
        {
            Dictionary<string, object> query = new Dictionary<string, object> { { nameof(DeviceLinkRecord.CodeHash), codeHash } };
            return _repository.Query<DeviceLinkRecord>(query)
                .Where(row => row.CurrentState() == DeviceLinkState.Pending && string.Equals(row.CodeHash, codeHash, StringComparison.Ordinal))
                .OrderByDescending(row => row.RequestedUtc)
                .Select(row => row.Copy())
                .FirstOrDefault();
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<DeviceLinkRecord> FindApprovedBy(string personHandle)
    {
        if (string.IsNullOrEmpty(personHandle))
        {
            return new List<DeviceLinkRecord>();
        }
        lock (_lock)
        {
            Dictionary<string, object> query = new Dictionary<string, object> { { nameof(DeviceLinkRecord.ApprovedHandle), personHandle } };
            return _repository.Query<DeviceLinkRecord>(query)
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
            HashSet<string> removed = new HashSet<string>(StringComparer.Ordinal);
            foreach (string field in new[] { nameof(DeviceLinkRecord.ApprovedHandle), nameof(DeviceLinkRecord.ApprovalHandle) })
            {
                Dictionary<string, object> query = new Dictionary<string, object> { { field, personHandle } };
                foreach (DeviceLinkRecord row in _repository.Query<DeviceLinkRecord>(query).ToList())
                {
                    bool theirs = string.Equals(row.ApprovedHandle, personHandle, StringComparison.Ordinal) || string.Equals(row.ApprovalHandle, personHandle, StringComparison.Ordinal);
                    if (theirs && removed.Add(row.LinkId))
                    {
                        _repository.Delete(typeof(DeviceLinkRecord), row);
                    }
                }
            }
            return removed.Count;
        }
    }

    /// <inheritdoc />
    public int Prune(DateTime expiredBefore)
    {
        lock (_lock)
        {
            int removed = 0;
            foreach (DeviceLinkRecord row in _repository.Query<DeviceLinkRecord>((DeviceLinkRecord candidate) => DeviceLinkRecord.Prunable(candidate, expiredBefore)).ToList())
            {
                _repository.Delete(typeof(DeviceLinkRecord), row);
                removed++;
            }
            return removed;
        }
    }

    /// <inheritdoc />
    public bool Update(DeviceLinkRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            DeviceLinkRecord? stored = FindRow(record.LinkId);
            if (stored is null)
            {
                return false;
            }
            if (!stored.AdvanceFrom(record))
            {
                return false;
            }
            _repository.Update(stored);
            return true;
        }
    }

    private DeviceLinkRecord? FindRow(string linkId)
    {
        Dictionary<string, object> query = new Dictionary<string, object> { { nameof(DeviceLinkRecord.LinkId), linkId } };
        return _repository.Query<DeviceLinkRecord>(query).FirstOrDefault(row => string.Equals(row.LinkId, linkId, StringComparison.Ordinal));
    }
}
