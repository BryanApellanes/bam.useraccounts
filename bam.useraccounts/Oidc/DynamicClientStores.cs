using Bam.Data.Repositories;

namespace Bam.UserAccounts.Oidc;

/// <summary>Custody of the clients that registered themselves (bam.useraccounts#113).</summary>
public interface IDynamicClientStore
{
    /// <summary>The registered client with this id, or null.</summary>
    /// <param name="clientId">The id.</param>
    /// <returns>A copy of the client, or null.</returns>
    DynamicClientRecord? Find(string clientId);

    /// <summary>Stores a newly registered client.</summary>
    /// <param name="client">The client; its id must be new.</param>
    void Add(DynamicClientRecord client);

    /// <summary>Records that the client got a code or a token.</summary>
    /// <param name="clientId">The id.</param>
    /// <param name="usedUtc">When.</param>
    /// <returns>Whether the client exists.</returns>
    bool Touch(string clientId, DateTime usedUtc);

    /// <summary>Blocks or unblocks the client (the owner's action on whoiam.is <c>/admin</c>).</summary>
    /// <param name="clientId">The id.</param>
    /// <param name="blocked">Whether it's blocked.</param>
    /// <returns>Whether the client exists.</returns>
    bool SetBlocked(string clientId, bool blocked);

    /// <summary>Deletes every client neither created nor used since <paramref name="cutoffUtc"/>.</summary>
    /// <param name="cutoffUtc">The cutoff.</param>
    /// <returns>How many were deleted.</returns>
    int DeleteUnused(DateTime cutoffUtc);

    /// <summary>Every registered client, newest first.</summary>
    /// <returns>Copies of the clients.</returns>
    IReadOnlyList<DynamicClientRecord> List();
}

/// <summary>Registered clients in process memory, for tests and single-process hosts without a store: a restart forgets them.</summary>
public sealed class InMemoryDynamicClientStore : IDynamicClientStore
{
    private readonly Dictionary<string, DynamicClientRecord> _clients = new Dictionary<string, DynamicClientRecord>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    /// <inheritdoc />
    public DynamicClientRecord? Find(string clientId)
    {
        lock (_lock)
        {
            return clientId is not null && _clients.TryGetValue(clientId, out DynamicClientRecord? client) ? client.Copy() : null;
        }
    }

    /// <inheritdoc />
    public void Add(DynamicClientRecord client)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(client.ClientId);
        lock (_lock)
        {
            if (!_clients.TryAdd(client.ClientId, client.Copy()))
            {
                throw new InvalidOperationException("A client with this id is already registered.");
            }
        }
    }

    /// <inheritdoc />
    public bool Touch(string clientId, DateTime usedUtc)
    {
        lock (_lock)
        {
            if (clientId is null || !_clients.TryGetValue(clientId, out DynamicClientRecord? client))
            {
                return false;
            }
            client.LastUsedUtc = usedUtc;
            return true;
        }
    }

    /// <inheritdoc />
    public bool SetBlocked(string clientId, bool blocked)
    {
        lock (_lock)
        {
            if (clientId is null || !_clients.TryGetValue(clientId, out DynamicClientRecord? client))
            {
                return false;
            }
            client.Blocked = blocked;
            return true;
        }
    }

    /// <inheritdoc />
    public int DeleteUnused(DateTime cutoffUtc)
    {
        lock (_lock)
        {
            List<string> unused = _clients.Values.Where(client => client.LastActiveUtc < cutoffUtc).Select(client => client.ClientId).ToList();
            foreach (string clientId in unused)
            {
                _clients.Remove(clientId);
            }
            return unused.Count;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<DynamicClientRecord> List()
    {
        lock (_lock)
        {
            return _clients.Values.OrderByDescending(client => client.CreatedUtc).Select(client => client.Copy()).ToList();
        }
    }
}

/// <summary>
/// Durable <see cref="IDynamicClientStore"/> over an <see cref="IRepository"/>, the same shape as
/// <see cref="PersistedConsentStore"/>: keyed queries on the client id, <c>AddType</c> in the constructor, a
/// process-local lock around every operation, and an exact ordinal filter after each query.  Register as a singleton.
/// </summary>
public sealed class PersistedDynamicClientStore : IDynamicClientStore
{
    private readonly IRepository _repository;
    private readonly object _lock = new object();

    /// <summary>Creates the store over the backing repository, registering <see cref="DynamicClientRecord"/>.</summary>
    /// <param name="repository">The durable store.</param>
    public PersistedDynamicClientStore(IRepository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        _repository = repository;
        _repository.AddType<DynamicClientRecord>();
    }

    /// <inheritdoc />
    public DynamicClientRecord? Find(string clientId)
    {
        if (string.IsNullOrEmpty(clientId))
        {
            return null;
        }
        lock (_lock)
        {
            return Rows(clientId).FirstOrDefault()?.Copy();
        }
    }

    /// <inheritdoc />
    public void Add(DynamicClientRecord client)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(client.ClientId);
        lock (_lock)
        {
            if (Rows(client.ClientId).Count > 0)
            {
                throw new InvalidOperationException("A client with this id is already registered.");
            }
            _repository.Create(client.Copy());
        }
    }

    /// <inheritdoc />
    public bool Touch(string clientId, DateTime usedUtc)
    {
        return Change(clientId, client => client.LastUsedUtc = usedUtc);
    }

    /// <inheritdoc />
    public bool SetBlocked(string clientId, bool blocked)
    {
        return Change(clientId, client => client.Blocked = blocked);
    }

    /// <inheritdoc />
    public int DeleteUnused(DateTime cutoffUtc)
    {
        lock (_lock)
        {
            List<DynamicClientRecord> unused = _repository.RetrieveAll<DynamicClientRecord>().Where(client => client.LastActiveUtc < cutoffUtc).ToList();
            foreach (DynamicClientRecord client in unused)
            {
                _repository.Delete(typeof(DynamicClientRecord), client);
            }
            return unused.Count;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<DynamicClientRecord> List()
    {
        lock (_lock)
        {
            return _repository.RetrieveAll<DynamicClientRecord>().OrderByDescending(client => client.CreatedUtc).Select(client => client.Copy()).ToList();
        }
    }

    // Replaces the stored row with a changed copy, the way PersistedConsentStore replaces a widened approval.
    private bool Change(string clientId, Action<DynamicClientRecord> change)
    {
        if (string.IsNullOrEmpty(clientId))
        {
            return false;
        }
        lock (_lock)
        {
            List<DynamicClientRecord> rows = Rows(clientId);
            if (rows.Count == 0)
            {
                return false;
            }
            DynamicClientRecord changed = rows[0].Copy();
            change(changed);
            foreach (DynamicClientRecord row in rows)
            {
                _repository.Delete(typeof(DynamicClientRecord), row);
            }
            _repository.Create(changed);
            return true;
        }
    }

    // One keyed query on the client id, then an exact ordinal filter: the store's matching rules aren't trusted for case.
    private List<DynamicClientRecord> Rows(string clientId)
    {
        Dictionary<string, object> query = new Dictionary<string, object> { { nameof(DynamicClientRecord.ClientId), clientId } };
        return _repository.Query<DynamicClientRecord>(query)
            .Where(row => string.Equals(row.ClientId, clientId, StringComparison.Ordinal))
            .ToList();
    }
}
