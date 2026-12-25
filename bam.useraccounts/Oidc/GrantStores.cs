namespace Bam.UserAccounts.Oidc;

/// <summary>
/// One person's grant to one client for one resource, made when a code is redeemed
/// (threeheadz-tracker#84; bam.useraccounts#111).  Access tokens name it in <c>sid</c>, so revoking
/// it (bam.useraccounts#112) ends them at resource servers that introspect.
/// </summary>
public sealed record GrantRecord
{
    /// <summary>The grant id, carried as <c>sid</c>.</summary>
    public required string GrantId { get; init; }

    /// <summary>The person's handle (<c>sub</c>, design A8).</summary>
    public required string Handle { get; init; }

    /// <summary>The client the grant was made to.</summary>
    public required string ClientId { get; init; }

    /// <summary>The one resource the grant's access tokens are for (<c>aud</c>).</summary>
    public required string Resource { get; init; }

    /// <summary>The granted scopes, in the order they were asked for.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }

    /// <summary>The RFC 7638 thumbprint of the client's DPoP key the grant is bound to.</summary>
    public required string Jkt { get; init; }

    /// <summary>The passkey the person signed in with; the grant ends when it's removed.</summary>
    public required string CredentialId { get; init; }

    /// <summary>The tenant chosen at authorize, if any (<c>tid</c>).</summary>
    public string? Tenant { get; init; }

    /// <summary>The hash of the code the grant was made from, so a reused code can revoke it.</summary>
    public required string CodeHash { get; init; }

    /// <summary>When the grant was made.</summary>
    public required DateTimeOffset Created { get; init; }

    /// <summary>When the grant's code was issued, or null when unknown, which a cutoff refuses: an unknown time fails closed (#112 review).</summary>
    public DateTimeOffset? CodeIssued { get; init; }

    /// <summary>
    /// When the grant ends unless refreshed: its access token's expiry, or, with <c>offline_access</c>,
    /// its refresh token's, which each refresh moves forward (bam.useraccounts#112).
    /// </summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>When the person signed in for it, so a refreshed ID token keeps the real <c>auth_time</c>.</summary>
    public required DateTimeOffset AuthTime { get; init; }

    /// <summary>When the grant was revoked, or null while it's live.</summary>
    public DateTimeOffset? RevokedAt { get; init; }

    /// <summary>Who revoked it (<see cref="GrantRevokers"/>), or null while it's live.</summary>
    public string? RevokedBy { get; init; }

    /// <summary>Whether the grant can still back tokens at <paramref name="now"/>.</summary>
    /// <param name="now">The current time.</param>
    /// <returns>True when it's neither revoked nor past <see cref="ExpiresAt"/>.</returns>
    public bool LiveAt(DateTimeOffset now) => RevokedAt is null && now < ExpiresAt;
}

/// <summary>Who ended a grant, recorded on <see cref="GrantRecord.RevokedBy"/> (bam.useraccounts#112).</summary>
public static class GrantRevokers
{
    /// <summary>The person, disconnecting the app.</summary>
    public const string Person = "person";

    /// <summary>The site's owner, from <c>/admin</c>.</summary>
    public const string Owner = "owner";

    /// <summary>The client, through <c>/oauth/revoke</c>.</summary>
    public const string Client = "client";

    /// <summary>The provider itself: a reused token or code, a passkey no longer held, a store limit, or a client whose offline access was withdrawn (bam.useraccounts#160).</summary>
    public const string Provider = "provider";
}

/// <summary>What <see cref="IGrantStore.AddAsync"/> did.</summary>
public enum GrantAddOutcome
{
    /// <summary>The grant was added.</summary>
    Added,

    /// <summary>Its code was reported reused: no grant, no tokens.</summary>
    CodeRevoked,

    /// <summary>The person holds as many live grants as one may, none to this client and no client more than its share: refused.</summary>
    PersonFull,

    /// <summary>Its code was issued at or before the person disconnected the app, or the grant was revoked: refused (bam.useraccounts#112 review).</summary>
    CutOff,
}

/// <summary>The result of adding a grant.</summary>
/// <param name="Outcome">What happened.</param>
/// <param name="Replaced">The grant dropped to make room (the person's oldest to the same client, or the oldest of a client over its share), whose refresh tokens must end; else null.</param>
public sealed record GrantAddResult(GrantAddOutcome Outcome, string? Replaced = null);

/// <summary>Where grants are kept.</summary>
public interface IGrantStore
{
    /// <summary>
    /// How long a revoked code with no grant yet is remembered: as long as the code store remembers a
    /// taken code, plus the longest code lifetime, so no redemption of it can still be in flight.  It
    /// is deliberately generous: it only has to outlast the gap between taking a code and adding its
    /// grant.  A shared constant for both is a #112 criterion.
    /// </summary>
    static readonly TimeSpan RevokedCodeMemory = InMemoryAuthorizationCodeStore.RememberAfterExpiry + TimeSpan.FromMinutes(10);

    /// <summary>
    /// Adds a new grant, unless its code was already reported reused (<see cref="RevokeByCodeAsync"/>
    /// found no grant for it yet because the first redemption hadn't added one).  Refusing it then
    /// closes the race between taking a code and adding its grant (bam.useraccounts#144 review).
    /// The revoked-code check and the insert must be atomic with respect to
    /// <see cref="RevokeByCodeAsync"/>: one lock here, one transaction or constrained insert in a
    /// persistent store (bam.useraccounts#112), or the race comes back.
    /// </summary>
    /// <param name="grant">The grant.</param>
    /// <param name="now">The current time, for pruning.</param>
    /// <returns>
    /// Whether it was added.  A store that bounds what one person holds may make room by dropping a
    /// grant that is no longer live, then the person's oldest grant to the <b>same</b> client, then the
    /// oldest grant of a client holding more than its share; it names the grant dropped so its tokens can
    /// be ended.  A client within its share never loses a live grant: the store refuses instead (#159 reviews).
    /// </returns>
    Task<GrantAddResult> AddAsync(GrantRecord grant, DateTimeOffset now);

    /// <summary>Finds a grant by id, live or revoked.</summary>
    /// <param name="grantId">The grant id.</param>
    /// <returns>The grant, or null when there is none.</returns>
    Task<GrantRecord?> FindAsync(string grantId);

    /// <summary>
    /// Revokes the grant made from a code, for a reused code (RFC 6749 §4.1.2).  When no grant has been
    /// added for it yet, it remembers the code as revoked for <see cref="RevokedCodeMemory"/>, so a
    /// grant added for it later is refused.
    /// </summary>
    /// <param name="codeHash">The code's hash.</param>
    /// <param name="now">When it's revoked.</param>
    /// <returns>Whether a grant was found and revoked; false when only the code was remembered.</returns>
    Task<bool> RevokeByCodeAsync(string codeHash, DateTimeOffset now);

    /// <summary>
    /// Moves a live grant's expiry forward, for a refresh (bam.useraccounts#112).  Atomic with respect
    /// to <see cref="RevokeAsync"/>: a revoked or expired grant is never extended.
    /// </summary>
    /// <param name="grantId">The grant.</param>
    /// <param name="expiresAt">Its new expiry; an earlier one is ignored.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The extended grant, or null when it isn't live.</returns>
    Task<GrantRecord?> ExtendAsync(string grantId, DateTimeOffset expiresAt, DateTimeOffset now);

    /// <summary>Revokes a grant, recording who did it.  The first revocation's time and revoker stay.</summary>
    /// <param name="grantId">The grant.</param>
    /// <param name="now">When it's revoked.</param>
    /// <param name="by">Who revoked it (<see cref="GrantRevokers"/>).</param>
    /// <returns>Whether a grant was found; an already revoked one counts.</returns>
    Task<bool> RevokeAsync(string grantId, DateTimeOffset now, string by = GrantRevokers.Provider);

    /// <summary>The person's live grants, oldest first: what "Connected apps" lists.</summary>
    /// <param name="handle">The person.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The grants.</returns>
    Task<IReadOnlyList<GrantRecord>> ForPersonAsync(string handle, DateTimeOffset now);

    /// <summary>Every live grant made to the client, for the owner's revoke-by-client.  May scan.</summary>
    /// <param name="clientId">The client.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The grants.</returns>
    Task<IReadOnlyList<GrantRecord>> ForClientAsync(string clientId, DateTimeOffset now);

    /// <summary>
    /// Refuses, from now on, a grant for the person, client and resource whose code was issued at or
    /// before <paramref name="at"/>, so a code issued before a disconnect or a revocation can't become a
    /// grant after it (bam.useraccounts#112 review).  Remembered for <see cref="RevokedCodeMemory"/>,
    /// longer than any code lives.
    /// </summary>
    /// <param name="handle">The person.</param>
    /// <param name="clientId">The client.</param>
    /// <param name="resource">The resource.</param>
    /// <param name="at">The cutoff.</param>
    /// <returns>A task.</returns>
    Task CutOffAsync(string handle, string clientId, string resource, DateTimeOffset at);
}

/// <summary>
/// An in-memory <see cref="IGrantStore"/>, bounded (#159 review).  A revoked grant is kept until its
/// expiry so tokens that name it still fail.  Grants leave in expiry order through a queue, never by
/// scanning, with one entry per grant: an extended grant's entry moves on when it comes due.  One person
/// may hold only so many grants.  A new one beyond that first drops the person's grants that are no
/// longer live, then their oldest grant to the same client, then the oldest grant of the client holding
/// the most of theirs if it holds more than a quarter of the limit.  A client within its share never
/// loses a live grant; the new grant is refused instead (#159 reviews).
/// </summary>
public sealed class InMemoryGrantStore : IGrantStore
{
    /// <summary>The default limit on grants one person holds at once.</summary>
    public const int DefaultMaxGrantsPerPerson = 100;

    private readonly object _lock = new object();
    private readonly Dictionary<string, GrantRecord> _grants = new Dictionary<string, GrantRecord>(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _byCode = new Dictionary<string, string>(StringComparer.Ordinal);
    private readonly Dictionary<string, List<string>> _byPerson = new Dictionary<string, List<string>>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _expiry = new PriorityQueue<string, DateTimeOffset>();
    private readonly Dictionary<string, DateTimeOffset> _revokedCodes = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    // Disconnects and revocations: codes issued at or before the time are refused for that person, client and resource.
    private readonly Dictionary<(string Handle, string ClientId, string Resource), DateTimeOffset> _cutoffs = new Dictionary<(string Handle, string ClientId, string Resource), DateTimeOffset>();
    private readonly PriorityQueue<(string Handle, string ClientId, string Resource), DateTimeOffset> _forgetCutoffs = new PriorityQueue<(string Handle, string ClientId, string Resource), DateTimeOffset>();
    private readonly PriorityQueue<string, DateTimeOffset> _forgetCodes = new PriorityQueue<string, DateTimeOffset>();

    /// <summary>Creates the store.</summary>
    /// <param name="maxGrantsPerPerson">Grants one person may hold; beyond it a new grant replaces one or is refused (see the class summary).</param>
    public InMemoryGrantStore(int maxGrantsPerPerson = DefaultMaxGrantsPerPerson)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxGrantsPerPerson, 1);
        MaxGrantsPerPerson = maxGrantsPerPerson;
    }

    /// <summary>Grants one person may hold; beyond it a new grant replaces one or is refused (see the class summary).</summary>
    public int MaxGrantsPerPerson { get; }

    /// <inheritdoc />
    public Task<GrantAddResult> AddAsync(GrantRecord grant, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grant);
        lock (_lock)
        {
            Prune(now);
            if (_revokedCodes.ContainsKey(grant.CodeHash))
            {
                return Task.FromResult(new GrantAddResult(GrantAddOutcome.CodeRevoked));
            }

            if (_cutoffs.TryGetValue((grant.Handle, grant.ClientId, grant.Resource), out DateTimeOffset cutoff) && (grant.CodeIssued ?? DateTimeOffset.MinValue) <= cutoff)
            {
                return Task.FromResult(new GrantAddResult(GrantAddOutcome.CutOff));
            }

            if (!_byPerson.TryGetValue(grant.Handle, out List<string>? held))
            {
                held = new List<string>();
                _byPerson[grant.Handle] = held;
            }

            string? replaced = null;
            if (held.Count >= MaxGrantsPerPerson)
            {
                foreach (string ended in held.Where(id => !_grants[id].LiveAt(now)).ToList())
                {
                    Remove(ended);
                }

                if (held.Count >= MaxGrantsPerPerson)
                {
                    replaced = held.FirstOrDefault(id => _grants[id].ClientId == grant.ClientId) ?? OverShare(held);
                    if (replaced is null)
                    {
                        return Task.FromResult(new GrantAddResult(GrantAddOutcome.PersonFull));
                    }

                    Bam.Logging.Log.Warn("OIDC grants: a person reached {0} grants, so grant {1} of client {2} gives way to a new grant to client {3}.", MaxGrantsPerPerson, replaced, _grants[replaced].ClientId, grant.ClientId);
                    Remove(replaced);
                }
            }

            // Making room may have emptied the person's list, and Remove drops an empty list from
            // _byPerson: look it up again so the new grant is always counted (#159 review).
            if (!_byPerson.TryGetValue(grant.Handle, out held))
            {
                held = new List<string>();
                _byPerson[grant.Handle] = held;
            }

            _grants[grant.GrantId] = grant;
            _byCode[grant.CodeHash] = grant.GrantId;
            held.Add(grant.GrantId);
            _expiry.Enqueue(grant.GrantId, grant.ExpiresAt);
            return Task.FromResult(new GrantAddResult(GrantAddOutcome.Added, replaced));
        }
    }

    /// <inheritdoc />
    public Task<GrantRecord?> FindAsync(string grantId)
    {
        lock (_lock)
        {
            return Task.FromResult(grantId is not null && _grants.TryGetValue(grantId, out GrantRecord? grant) ? grant : null);
        }
    }

    /// <inheritdoc />
    public Task<bool> RevokeByCodeAsync(string codeHash, DateTimeOffset now)
    {
        lock (_lock)
        {
            ArgumentNullException.ThrowIfNull(codeHash);
            if (!_byCode.TryGetValue(codeHash, out string? grantId) || !_grants.TryGetValue(grantId, out GrantRecord? grant))
            {
                DateTimeOffset until = now + IGrantStore.RevokedCodeMemory;
                _revokedCodes[codeHash] = until;
                _forgetCodes.Enqueue(codeHash, until);
                return Task.FromResult(false);
            }

            if (grant.RevokedAt is null)
            {
                _grants[grantId] = grant with { RevokedAt = now, RevokedBy = GrantRevokers.Provider };
            }

            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<GrantRecord?> ExtendAsync(string grantId, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grantId);
        lock (_lock)
        {
            if (!_grants.TryGetValue(grantId, out GrantRecord? grant) || !grant.LiveAt(now))
            {
                return Task.FromResult<GrantRecord?>(null);
            }

            if (expiresAt > grant.ExpiresAt)
            {
                // Not queued again: Prune moves the grant's one entry on when it comes due (#159 review).
                grant = grant with { ExpiresAt = expiresAt };
                _grants[grantId] = grant;
            }

            return Task.FromResult<GrantRecord?>(grant);
        }
    }

    /// <inheritdoc />
    public Task<bool> RevokeAsync(string grantId, DateTimeOffset now, string by = GrantRevokers.Provider)
    {
        ArgumentNullException.ThrowIfNull(grantId);
        lock (_lock)
        {
            if (!_grants.TryGetValue(grantId, out GrantRecord? grant))
            {
                return Task.FromResult(false);
            }

            if (grant.RevokedAt is null)
            {
                _grants[grantId] = grant with { RevokedAt = now, RevokedBy = by };
            }

            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<GrantRecord>> ForPersonAsync(string handle, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(handle);
        lock (_lock)
        {
            Prune(now);
            IReadOnlyList<GrantRecord> live = _byPerson.TryGetValue(handle, out List<string>? held)
                ? held.Select(id => _grants[id]).Where(grant => grant.LiveAt(now)).ToList()
                : new List<GrantRecord>();
            return Task.FromResult(live);
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<GrantRecord>> ForClientAsync(string clientId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        lock (_lock)
        {
            Prune(now);
            IReadOnlyList<GrantRecord> live = _grants.Values.Where(grant => grant.ClientId == clientId && grant.LiveAt(now)).OrderBy(grant => grant.Created).ToList();
            return Task.FromResult(live);
        }
    }

    /// <inheritdoc />
    public Task CutOffAsync(string handle, string clientId, string resource, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(handle);
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(resource);
        lock (_lock)
        {
            Prune(at);
            (string Handle, string ClientId, string Resource) key = (handle, clientId, resource);
            if (!_cutoffs.TryGetValue(key, out DateTimeOffset current) || current < at)
            {
                _cutoffs[key] = at;
                _forgetCutoffs.Enqueue(key, at + IGrantStore.RevokedCodeMemory);
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>How many cutoffs are remembered (for tests).</summary>
    public int CutoffCount
    {
        get
        {
            lock (_lock)
            {
                return _cutoffs.Count;
            }
        }
    }

    /// <summary>How many grants are held (for tests).</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _grants.Count;
            }
        }
    }

    /// <summary>
    /// The oldest grant of the client holding the most of this person's grants, when that client holds
    /// more than a fair share (a quarter of the limit, at least one): the client that filled the limit
    /// gives way, not one that didn't (#159 review).  Null when no client is over its share.
    /// </summary>
    private string? OverShare(List<string> held)
    {
        IGrouping<string, string>? heaviest = held.GroupBy(id => _grants[id].ClientId, StringComparer.Ordinal).MaxBy(group => group.Count());
        return heaviest is not null && heaviest.Count() > Math.Max(1, MaxGrantsPerPerson / 4) ? heaviest.First() : null;
    }

    /// <summary>Queue entries held (for tests): one per grant, however often grants are extended.</summary>
    public int QueuedCount
    {
        get
        {
            lock (_lock)
            {
                return _expiry.Count;
            }
        }
    }

    private void Remove(string grantId)
    {
        if (!_grants.Remove(grantId, out GrantRecord? grant))
        {
            return;
        }

        _byCode.Remove(grant.CodeHash);
        if (_byPerson.TryGetValue(grant.Handle, out List<string>? held))
        {
            held.Remove(grantId);
            if (held.Count == 0)
            {
                _byPerson.Remove(grant.Handle);
            }
        }
    }

    private void Prune(DateTimeOffset now)
    {
        while (_expiry.TryPeek(out string? grantId, out DateTimeOffset expires) && now >= expires)
        {
            _expiry.Dequeue();
            if (!_grants.TryGetValue(grantId, out GrantRecord? grant))
            {
                continue;
            }

            if (now >= grant.ExpiresAt)
            {
                Remove(grantId);
            }
            else
            {
                // Extended since it was queued: its one entry moves to the new expiry.
                _expiry.Enqueue(grantId, grant.ExpiresAt);
            }
        }

        // A grant removed early (replaced) leaves its entry behind; rebuild when stale entries dominate.
        if (_expiry.Count > (2 * _grants.Count) + 64)
        {
            _expiry.Clear();
            foreach (GrantRecord kept in _grants.Values)
            {
                _expiry.Enqueue(kept.GrantId, kept.ExpiresAt);
            }
        }

        while (_forgetCodes.TryPeek(out string? code, out DateTimeOffset until) && now >= until)
        {
            _forgetCodes.Dequeue();
            if (_revokedCodes.TryGetValue(code, out DateTimeOffset current) && now >= current)
            {
                _revokedCodes.Remove(code);
            }
        }

        while (_forgetCutoffs.TryPeek(out (string Handle, string ClientId, string Resource) key, out DateTimeOffset until) && now >= until)
        {
            _forgetCutoffs.Dequeue();
            // A later cutoff for the same key queued its own entry; only the last one forgets it.
            if (_cutoffs.TryGetValue(key, out DateTimeOffset cutoff) && now >= cutoff + IGrantStore.RevokedCodeMemory)
            {
                _cutoffs.Remove(key);
            }
        }
    }
}
