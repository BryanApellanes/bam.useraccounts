using Bam.Data.Repositories;

namespace Bam.UserAccounts.Oidc;

/// <summary>Consent in process memory, for tests and single-process hosts without a store: a restart means people are asked again.</summary>
public sealed class InMemoryConsentStore : IConsentStore
{
    private readonly Dictionary<(string Handle, string ClientId, string Resource), ConsentRecord> _records = new Dictionary<(string Handle, string ClientId, string Resource), ConsentRecord>();
    private readonly object _lock = new object();

    /// <inheritdoc />
    public ConsentRecord? Find(string handle, string clientId, string resource)
    {
        lock (_lock)
        {
            return _records.TryGetValue((handle, clientId, resource), out ConsentRecord? record) ? record.Copy() : null;
        }
    }

    /// <inheritdoc />
    public ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc, string? returnTarget = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(handle);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(resource);
        ArgumentNullException.ThrowIfNull(scopes);
        lock (_lock)
        {
            _records.TryGetValue((handle, clientId, resource), out ConsentRecord? existing);
            IEnumerable<string> before = existing is not null ? existing.ScopeSet() : Enumerable.Empty<string>();
            ConsentRecord record = new ConsentRecord { Handle = handle, ClientId = clientId, Resource = resource, Scopes = ConsentRecord.Join(before.Concat(scopes)), GrantedUtc = grantedUtc,
                ReturnTargets = ConsentRecord.JoinTargets(existing is null ? Enumerable.Empty<string>() : new[] { existing.ReturnTargets }, returnTarget) };
            _records[(handle, clientId, resource)] = record;
            return record.Copy();
        }
    }

    /// <inheritdoc />
    public bool Remove(string handle, string clientId, string resource)
    {
        lock (_lock)
        {
            return _records.Remove((handle, clientId, resource));
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<ConsentRecord> ListFor(string handle)
    {
        lock (_lock)
        {
            return _records.Values.Where(record => string.Equals(record.Handle, handle, StringComparison.Ordinal)).OrderByDescending(record => record.GrantedUtc).Select(record => record.Copy()).ToList();
        }
    }
}

/// <summary>
/// Durable <see cref="IConsentStore"/> over an <see cref="IRepository"/>, the same shape as the
/// persisted passkey repositories: keyed queries only, <c>AddType</c> in the constructor, a
/// process-local lock around every operation.  Register as a singleton.
/// </summary>
public sealed class PersistedConsentStore : IConsentStore
{
    private readonly IRepository _repository;
    private readonly object _lock = new object();

    /// <summary>Creates the store over the backing repository, registering <see cref="ConsentRecord"/>.</summary>
    /// <param name="repository">The durable store.</param>
    public PersistedConsentStore(IRepository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        _repository = repository;
        _repository.AddType<ConsentRecord>();
    }

    /// <inheritdoc />
    public ConsentRecord? Find(string handle, string clientId, string resource)
    {
        if (string.IsNullOrEmpty(handle) || string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(resource))
        {
            return null;
        }
        lock (_lock)
        {
            return Rows(handle, clientId, resource).FirstOrDefault()?.Copy();
        }
    }

    /// <inheritdoc />
    public ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc, string? returnTarget = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(handle);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(resource);
        ArgumentNullException.ThrowIfNull(scopes);
        lock (_lock)
        {
            List<ConsentRecord> existing = Rows(handle, clientId, resource);
            IEnumerable<string> before = existing.SelectMany(row => row.ScopeSet());
            ConsentRecord record = new ConsentRecord { Handle = handle, ClientId = clientId, Resource = resource, Scopes = ConsentRecord.Join(before.Concat(scopes)), GrantedUtc = grantedUtc,
                ReturnTargets = ConsentRecord.JoinTargets(existing.Select(row => row.ReturnTargets), returnTarget) };
            foreach (ConsentRecord row in existing)
            {
                _repository.Delete(typeof(ConsentRecord), row);
            }
            _repository.Create(record.Copy());
            return record.Copy();
        }
    }

    /// <inheritdoc />
    public bool Remove(string handle, string clientId, string resource)
    {
        lock (_lock)
        {
            List<ConsentRecord> rows = Rows(handle, clientId, resource);
            foreach (ConsentRecord row in rows)
            {
                _repository.Delete(typeof(ConsentRecord), row);
            }
            return rows.Count > 0;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<ConsentRecord> ListFor(string handle)
    {
        if (string.IsNullOrEmpty(handle))
        {
            return new List<ConsentRecord>();
        }
        lock (_lock)
        {
            Dictionary<string, object> query = new Dictionary<string, object> { { nameof(ConsentRecord.Handle), handle } };
            return _repository.Query<ConsentRecord>(query)
                .Where(row => string.Equals(row.Handle, handle, StringComparison.Ordinal))
                .OrderByDescending(row => row.GrantedUtc)
                .Select(row => row.Copy())
                .ToList();
        }
    }

    // One keyed query on the handle, then an exact ordinal filter: the store's matching rules aren't trusted for case.
    private List<ConsentRecord> Rows(string handle, string clientId, string resource)
    {
        Dictionary<string, object> query = new Dictionary<string, object> { { nameof(ConsentRecord.Handle), handle } };
        return _repository.Query<ConsentRecord>(query)
            .Where(row => string.Equals(row.Handle, handle, StringComparison.Ordinal) && string.Equals(row.ClientId, clientId, StringComparison.Ordinal) && string.Equals(row.Resource, resource, StringComparison.Ordinal))
            .ToList();
    }
}
