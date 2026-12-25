using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// One refresh token, kept only as its SHA-256 (design A7; bam.useraccounts#112).  Every token made
/// by rotating another shares its <see cref="FamilyId"/>, so a reused token can revoke them all.
/// </summary>
public sealed record RefreshTokenRecord
{
    /// <summary>The SHA-256 of the token, base64url; the token itself is never stored.</summary>
    public required string TokenHash { get; init; }

    /// <summary>The family: every token rotated from the first one the grant got.</summary>
    public required string FamilyId { get; init; }

    /// <summary>The grant the token refreshes.</summary>
    public required string GrantId { get; init; }

    /// <summary>The person the grant is for.</summary>
    public required string Handle { get; init; }

    /// <summary>The client the grant was made to: limits count a person's tokens per client, so one app can't end another's grant.</summary>
    public required string ClientId { get; init; }

    /// <summary>The RFC 7638 thumbprint of the DPoP key the token is bound to.</summary>
    public required string Jkt { get; init; }

    /// <summary>When it was issued.</summary>
    public required DateTimeOffset IssuedAt { get; init; }

    /// <summary>When it stops working if it isn't used.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>When it was used (rotated), or null while unused.</summary>
    public DateTimeOffset? UsedAt { get; init; }

}

/// <summary>What <see cref="IRefreshTokenStore.FindAsync"/> or <see cref="IRefreshTokenStore.TakeAsync"/> found.</summary>
public enum RefreshTakeOutcome
{
    /// <summary>The token was unused and live; it's now used.</summary>
    Taken,

    /// <summary>The token is unused and live, and still unused: <see cref="IRefreshTokenStore.FindAsync"/> spends nothing.</summary>
    Found,

    /// <summary>The token was already used: someone else holds it, so its family must be revoked.</summary>
    Reused,

    /// <summary>No such token, or it expired or was revoked.</summary>
    Invalid,
}

/// <summary>The result of taking a refresh token.</summary>
/// <param name="Outcome">What was found.</param>
/// <param name="Record">The token's record, for <see cref="RefreshTakeOutcome.Found"/>, <see cref="RefreshTakeOutcome.Taken"/> and <see cref="RefreshTakeOutcome.Reused"/>.</param>
public sealed record RefreshTake(RefreshTakeOutcome Outcome, RefreshTokenRecord? Record);

/// <summary>Whether a family may take one more token (<see cref="IRefreshTokenStore.RoomAsync"/>).</summary>
public enum RefreshRoom
{
    /// <summary>There's room (perhaps after shedding a heavier holder's family).</summary>
    Available,

    /// <summary>The family, or its person and client, filled the limit itself: its grant must end.</summary>
    OwnerFull,
}

/// <summary>
/// What a limit check did.  <paramref name="Shed"/> holds one record from each family the store revoked
/// to make room, taken from the heaviest holder, never from a holder lighter than the one asking.  The
/// caller must end those families' grants too, so none is left live without tokens (#159 review).
/// </summary>
/// <param name="Room">The room there is for the family asking.</param>
/// <param name="Shed">Families revoked to make room.</param>
public sealed record RefreshRoomResult(RefreshRoom Room, IReadOnlyList<RefreshTokenRecord> Shed);

/// <summary>The result of adding a token.</summary>
/// <param name="Added">Whether it was added.</param>
/// <param name="Shed">Families revoked to make room, whose grants the caller must end.</param>
public sealed record RefreshAddResult(bool Added, IReadOnlyList<RefreshTokenRecord> Shed);

/// <summary>Where refresh tokens are kept (design A7).</summary>
public interface IRefreshTokenStore
{
    /// <summary>
    /// Looks a token up by hash without spending it, so a refresh can check everything that may fail
    /// before the token is used (#159 review): a live unused token is <see cref="RefreshTakeOutcome.Found"/>,
    /// a used one <see cref="RefreshTakeOutcome.Reused"/>, anything else <see cref="RefreshTakeOutcome.Invalid"/>.
    /// </summary>
    /// <param name="tokenHash">The token's hash.</param>
    /// <param name="now">The current time.</param>
    /// <returns>What was found.</returns>
    Task<RefreshTake> FindAsync(string tokenHash, DateTimeOffset now);

    /// <summary>
    /// Makes room for one more token in the record's family, as <see cref="AddAsync"/> would, without
    /// adding it: called before a token is spent, so a refresh that must end does so first.
    /// </summary>
    /// <param name="record">The record the next token would be rotated from.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The room there is, and any families shed for it.</returns>
    Task<RefreshRoomResult> RoomAsync(RefreshTokenRecord record, DateTimeOffset now);

    /// <summary>
    /// Adds a token, unless its family was revoked: a reuse reported while a rotation was being
    /// checked must stop the rotated token too (the same race #144 closed for codes).  The family
    /// check and the insert must be atomic with respect to <see cref="RevokeFamilyAsync"/>.  Limits never
    /// evict one spent token: a family that filled its own limit, or whose person and client did, is
    /// revoked whole; when the store is full, the heaviest holder's largest family is.
    /// </summary>
    /// <param name="record">The token's record.</param>
    /// <param name="now">The current time, for pruning.</param>
    /// <returns>Whether it was added (false when its family is revoked, or was for its own limit), and any families shed for it.</returns>
    Task<RefreshAddResult> AddAsync(RefreshTokenRecord record, DateTimeOffset now);

    /// <summary>
    /// Takes a token by hash, once and atomically: a live unused token becomes used and is returned as
    /// <see cref="RefreshTakeOutcome.Taken"/>; a used one is <see cref="RefreshTakeOutcome.Reused"/>.
    /// </summary>
    /// <param name="tokenHash">The token's hash.</param>
    /// <param name="now">The current time.</param>
    /// <returns>What was found.</returns>
    Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now);

    /// <summary>Revokes every token in a family, and remembers the family so no new token joins it.</summary>
    /// <param name="familyId">The family.</param>
    /// <param name="now">When it's revoked.</param>
    /// <returns>A task.</returns>
    Task RevokeFamilyAsync(string familyId, DateTimeOffset now);

    /// <summary>Revokes every token for a grant (bam.useraccounts#112, revocation).</summary>
    /// <param name="grantId">The grant.</param>
    /// <param name="now">When it's revoked.</param>
    /// <returns>A task.</returns>
    Task RevokeGrantAsync(string grantId, DateTimeOffset now);
}

/// <summary>
/// An in-memory <see cref="IRefreshTokenStore"/>, bounded (#159 reviews).  A used token is kept until it
/// would have expired, so a replay of it is still recognized as reuse, even days later.  Tokens leave in
/// expiry order through a queue, never by scanning.  Limits are counted per family and per person and
/// client, so the party that fills a limit is the one that pays: its family is revoked whole.  When the
/// store as a whole is full, the heaviest person-and-client's largest family goes, so a few heavy holders
/// can't stop everyone's refreshes.  A revoked family's records are dropped at once and only its id is
/// remembered, briefly (<see cref="RevokedFamilyMemory"/>): any of its tokens is refused either way.
/// </summary>
public sealed class InMemoryRefreshTokenStore : IRefreshTokenStore
{
    /// <summary>The default limit on tokens held in all.</summary>
    public const int DefaultMaxTokens = 250_000;

    /// <summary>The default limit on one family: a client refreshing every 5 minutes for 30 days holds about 8,640.</summary>
    public const int DefaultMaxTokensPerFamily = 10_000;

    /// <summary>The default limit on one person with one client, across their grants: two always-on devices at the 10-minute access-token lifetime hold about 8,640.</summary>
    public const int DefaultMaxTokensPerOwner = 20_000;

    /// <summary>
    /// How long a revoked family's id is remembered.  Its records are dropped at once, so its tokens are
    /// refused as unknown; the id only stops a rotation or mint already in flight from joining it, which
    /// takes seconds.  Kept short so ended families don't hold memory for 30 days (#159 review).
    /// </summary>
    public static readonly TimeSpan RevokedFamilyMemory = TimeSpan.FromMinutes(10);

    private static readonly IReadOnlyList<RefreshTokenRecord> NoneShed = Array.Empty<RefreshTokenRecord>();

    private readonly object _lock = new object();
    private readonly Dictionary<string, RefreshTokenRecord> _tokens = new Dictionary<string, RefreshTokenRecord>(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _families = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _grantFamilies = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _ownerFamilies = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _perOwner = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _expiry = new PriorityQueue<string, DateTimeOffset>();
    private readonly Dictionary<string, DateTimeOffset> _revokedFamilies = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _forget = new PriorityQueue<string, DateTimeOffset>();

    /// <summary>Creates the store.</summary>
    /// <param name="maxTokens">Tokens held in all before the heaviest holder's largest family is shed.</param>
    /// <param name="maxTokensPerFamily">Tokens one family may hold before its grant ends.</param>
    /// <param name="maxTokensPerOwner">Tokens one person may hold with one client before the largest of those families is shed.</param>
    public InMemoryRefreshTokenStore(int maxTokens = DefaultMaxTokens, int maxTokensPerFamily = DefaultMaxTokensPerFamily, int maxTokensPerOwner = DefaultMaxTokensPerOwner)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokens, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokensPerFamily, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokensPerOwner, 1);
        MaxTokens = maxTokens;
        MaxTokensPerFamily = maxTokensPerFamily;
        MaxTokensPerOwner = maxTokensPerOwner;
    }

    /// <summary>Tokens held in all before the heaviest holder's largest family is shed.</summary>
    public int MaxTokens { get; }

    /// <summary>Tokens one family may hold before its grant ends.</summary>
    public int MaxTokensPerFamily { get; }

    /// <summary>Tokens one person may hold with one client before the largest of those families is shed.</summary>
    public int MaxTokensPerOwner { get; }

    /// <inheritdoc />
    public Task<RefreshTake> FindAsync(string tokenHash, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(tokenHash);
        lock (_lock)
        {
            Prune(now);
            if (!_tokens.TryGetValue(tokenHash, out RefreshTokenRecord? record) || now >= record.ExpiresAt)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Invalid, null));
            }

            return Task.FromResult(record.UsedAt is not null
                ? new RefreshTake(RefreshTakeOutcome.Reused, record)
                : new RefreshTake(RefreshTakeOutcome.Found, record));
        }
    }

    /// <inheritdoc />
    public Task<RefreshRoomResult> RoomAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            Prune(now);
            List<RefreshTokenRecord> shed = new List<RefreshTokenRecord>();
            RefreshRoom room = MakeRoom(record, now, shed);
            return Task.FromResult(new RefreshRoomResult(room, shed.Count == 0 ? NoneShed : shed));
        }
    }

    /// <inheritdoc />
    public Task<RefreshAddResult> AddAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            Prune(now);
            if (_revokedFamilies.ContainsKey(record.FamilyId))
            {
                return Task.FromResult(new RefreshAddResult(false, NoneShed));
            }

            List<RefreshTokenRecord> shed = new List<RefreshTokenRecord>();
            if (MakeRoom(record, now, shed) == RefreshRoom.OwnerFull)
            {
                return Task.FromResult(new RefreshAddResult(false, shed));
            }

            Insert(record);
            return Task.FromResult(new RefreshAddResult(true, shed.Count == 0 ? NoneShed : shed));
        }
    }

    /// <inheritdoc />
    public Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(tokenHash);
        lock (_lock)
        {
            Prune(now);
            if (!_tokens.TryGetValue(tokenHash, out RefreshTokenRecord? record) || now >= record.ExpiresAt)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Invalid, null));
            }

            if (record.UsedAt is not null)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Reused, record));
            }

            RefreshTokenRecord used = record with { UsedAt = now };
            _tokens[tokenHash] = used;
            return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Taken, used));
        }
    }

    /// <inheritdoc />
    public Task RevokeFamilyAsync(string familyId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(familyId);
        lock (_lock)
        {
            RevokeFamily(familyId, now);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task RevokeGrantAsync(string grantId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grantId);
        lock (_lock)
        {
            if (_grantFamilies.TryGetValue(grantId, out HashSet<string>? families))
            {
                foreach (string family in families.ToList())
                {
                    RevokeFamily(family, now);
                }
            }
        }

        return Task.CompletedTask;
    }

    /// <summary>How many tokens are held (for tests).</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _tokens.Count;
            }
        }
    }

    private static string Owner(RefreshTokenRecord record) => record.Handle + "\n" + record.ClientId;

    private int FamilySize(string familyId) => _families.TryGetValue(familyId, out HashSet<string>? hashes) ? hashes.Count : 0;

    /// <summary>
    /// Frees room for one more token in the record's family.  Who pays: the family itself when it filled
    /// its own limit; the largest family of the record's person and client when that pair is full; the
    /// heaviest person-and-client's largest family when the store is full.  When the family that would
    /// go is the record's own, nothing else is shed and the answer is <see cref="RefreshRoom.OwnerFull"/>.
    /// </summary>
    private RefreshRoom MakeRoom(RefreshTokenRecord record, DateTimeOffset now, List<RefreshTokenRecord> shed)
    {
        if (FamilySize(record.FamilyId) >= MaxTokensPerFamily)
        {
            RevokeFamily(record.FamilyId, now);
            return RefreshRoom.OwnerFull;
        }

        string owner = Owner(record);
        while ((_perOwner.TryGetValue(owner, out int held) ? held : 0) >= MaxTokensPerOwner)
        {
            if (!ShedLargestFamily(owner, record.FamilyId, now, shed, "a person reached the limit of tokens they may hold with one client"))
            {
                return RefreshRoom.OwnerFull;
            }
        }

        while (_tokens.Count >= MaxTokens && _perOwner.Count > 0)
        {
            // Rare: the scan for the heaviest holder runs only when the store is full.
            string heaviest = _perOwner.MaxBy(entry => entry.Value).Key;
            if (!ShedLargestFamily(heaviest, record.FamilyId, now, shed, "the store reached its limit, so its heaviest holder gives way"))
            {
                return RefreshRoom.OwnerFull;
            }
        }

        return RefreshRoom.Available;
    }

    /// <summary>Revokes the owner's largest family; false, revoking it, when that family is the one asking.</summary>
    private bool ShedLargestFamily(string owner, string askingFamily, DateTimeOffset now, List<RefreshTokenRecord> shed, string limit)
    {
        string largest = _ownerFamilies[owner].MaxBy(FamilySize)!;
        if (largest == askingFamily)
        {
            RevokeFamily(largest, now);
            return false;
        }

        RefreshTokenRecord named = _tokens[_families[largest].First()];
        Bam.Logging.Log.Warn("OIDC refresh store: {0}; family {1} of grant {2} (client {3}) is shed.", limit, largest, named.GrantId, named.ClientId);
        shed.Add(named);
        RevokeFamily(largest, now);
        return true;
    }

    /// <summary>Queue entries held, live or stale (for tests): bounded by the records held plus the families revoked in the last <see cref="RevokedFamilyMemory"/>.</summary>
    public int QueuedCount
    {
        get
        {
            lock (_lock)
            {
                return _expiry.Count + _forget.Count;
            }
        }
    }

    /// <summary>
    /// Removing a record leaves its queue entry until the token would have expired.  When stale entries
    /// outnumber live ones, the queue is rebuilt from the records held, so memory follows the limits
    /// rather than the number of refreshes in the last 30 days (#159 review).  Amortized O(1).  Revoked
    /// family ids leave after <see cref="RevokedFamilyMemory"/>.
    /// </summary>
    private void CompactQueues()
    {
        if (_expiry.Count > (2 * _tokens.Count) + 64)
        {
            _expiry.Clear();
            foreach (RefreshTokenRecord held in _tokens.Values)
            {
                _expiry.Enqueue(held.TokenHash, held.ExpiresAt);
            }
        }

        if (_forget.Count > (2 * _revokedFamilies.Count) + 64)
        {
            _forget.Clear();
            foreach (KeyValuePair<string, DateTimeOffset> revoked in _revokedFamilies)
            {
                _forget.Enqueue(revoked.Key, revoked.Value);
            }
        }
    }

    private void Insert(RefreshTokenRecord record)
    {
        _tokens[record.TokenHash] = record;
        Index(_families, record.FamilyId, record.TokenHash);
        Index(_grantFamilies, record.GrantId, record.FamilyId);
        string owner = Owner(record);
        Index(_ownerFamilies, owner, record.FamilyId);
        _perOwner[owner] = (_perOwner.TryGetValue(owner, out int held) ? held : 0) + 1;
        _expiry.Enqueue(record.TokenHash, record.ExpiresAt);
        CompactQueues();
    }

    private static void Index(Dictionary<string, HashSet<string>> index, string key, string value)
    {
        if (!index.TryGetValue(key, out HashSet<string>? values))
        {
            values = new HashSet<string>(StringComparer.Ordinal);
            index[key] = values;
        }

        values.Add(value);
    }

    private static void Unindex(Dictionary<string, HashSet<string>> index, string key, string value)
    {
        if (index.TryGetValue(key, out HashSet<string>? values) && values.Remove(value) && values.Count == 0)
        {
            index.Remove(key);
        }
    }

    private void Remove(string tokenHash)
    {
        if (!_tokens.Remove(tokenHash, out RefreshTokenRecord? record))
        {
            return;
        }

        string owner = Owner(record);
        Unindex(_families, record.FamilyId, tokenHash);
        if (!_families.ContainsKey(record.FamilyId))
        {
            Unindex(_grantFamilies, record.GrantId, record.FamilyId);
            Unindex(_ownerFamilies, owner, record.FamilyId);
        }

        int left = _perOwner[owner] - 1;
        if (left == 0)
        {
            _perOwner.Remove(owner);
        }
        else
        {
            _perOwner[owner] = left;
        }
    }

    private void RevokeFamily(string familyId, DateTimeOffset now)
    {
        // Remembered only while an in-flight rotation or mint could still try to join it.
        DateTimeOffset until = now + RevokedFamilyMemory;
        _revokedFamilies[familyId] = until;
        _forget.Enqueue(familyId, until);
        if (_families.TryGetValue(familyId, out HashSet<string>? hashes))
        {
            foreach (string hash in hashes.ToList())
            {
                Remove(hash);
            }
        }

        CompactQueues();
    }

    private void Prune(DateTimeOffset now)
    {
        while (_expiry.TryPeek(out string? hash, out DateTimeOffset expires) && now >= expires)
        {
            _expiry.Dequeue();
            // A queue entry can outlive its record (a revoked family's records are removed at once).
            if (_tokens.TryGetValue(hash, out RefreshTokenRecord? record) && now >= record.ExpiresAt)
            {
                Remove(hash);
            }
        }

        while (_forget.TryPeek(out string? family, out DateTimeOffset until) && now >= until)
        {
            _forget.Dequeue();
            if (_revokedFamilies.TryGetValue(family, out DateTimeOffset current) && now >= current)
            {
                _revokedFamilies.Remove(family);
            }
        }
    }
}

/// <summary>
/// Makes refresh tokens (design A7; bam.useraccounts#112): 32 random bytes, base64url, given to the
/// client once; only the SHA-256 is stored.  A token lasts <see cref="Lifetime"/> unless used, and
/// each use rotates it, so the family slides forward while the client keeps using it.
/// </summary>
public sealed class RefreshTokens
{
    /// <summary>How long an unused refresh token lasts; each rotation starts it again (design A7: 30 days, sliding).</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);

    private readonly IRefreshTokenStore _store;

    /// <summary>Creates the minter.</summary>
    /// <param name="store">Where the hashes are kept.</param>
    public RefreshTokens(IRefreshTokenStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    /// <summary>The store, for exchange and revocation.</summary>
    public IRefreshTokenStore Store => _store;

    /// <summary>Mints and stores a token for a grant.</summary>
    /// <param name="grant">The grant it refreshes.</param>
    /// <param name="familyId">The family: a new id for a grant's first token, the old one's when rotating.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The token to give the client (null when its family was revoked in the meantime or ended for its limit), and any families shed for it.</returns>
    public Task<RefreshMint> MintAsync(GrantRecord grant, string familyId, DateTimeOffset now) => StoreAsync(NewToken(), grant, familyId, now);

    /// <summary>A new token, not yet stored: a refresh makes it before spending the old one, then stores it with <see cref="StoreAsync"/>.</summary>
    /// <returns>32 random bytes, base64url.</returns>
    public static string NewToken() => Base64Url(RandomNumberGenerator.GetBytes(32));

    /// <summary>Stores a token made by <see cref="NewToken"/> for a grant.</summary>
    /// <param name="token">The token.</param>
    /// <param name="grant">The grant it refreshes.</param>
    /// <param name="familyId">The family.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The token (null when its family was revoked in the meantime or ended for its limit), and any families shed for it.</returns>
    public async Task<RefreshMint> StoreAsync(string token, GrantRecord grant, string familyId, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentException.ThrowIfNullOrEmpty(familyId);
        RefreshTokenRecord record = new RefreshTokenRecord
        {
            TokenHash = Hash(token),
            FamilyId = familyId,
            GrantId = grant.GrantId,
            Handle = grant.Handle,
            ClientId = grant.ClientId,
            Jkt = grant.Jkt,
            IssuedAt = now,
            ExpiresAt = now + Lifetime,
        };
        RefreshAddResult added = await _store.AddAsync(record, now).ConfigureAwait(false);
        return new RefreshMint(added.Added ? token : null, added.Shed);
    }

    /// <summary>
    /// Ends the grants of families a store shed to make room, and logs each (ids only): a shed family's
    /// grant must not stay live without tokens (#159 review).
    /// </summary>
    /// <param name="grants">The grant store.</param>
    /// <param name="shed">The shed families' records.</param>
    /// <param name="now">The current time.</param>
    /// <returns>A task.</returns>
    public static async Task EndShedAsync(IGrantStore grants, IReadOnlyList<RefreshTokenRecord> shed, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grants);
        ArgumentNullException.ThrowIfNull(shed);
        foreach (RefreshTokenRecord record in shed)
        {
            Bam.Logging.Log.Warn("OIDC refresh: grant {0} (client {1}) is revoked because the store shed its family {2} to make room.", record.GrantId, record.ClientId, record.FamilyId);
            await grants.RevokeAsync(record.GrantId, now).ConfigureAwait(false);
        }
    }

    /// <summary>The stored form of a token: its SHA-256, base64url.</summary>
    /// <param name="token">The token as the client sent it.</param>
    /// <returns>The hash.</returns>
    public static string Hash(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>A minted refresh token.</summary>
/// <param name="Token">The token to give the client, or null when none could be stored.</param>
/// <param name="Shed">Families the store shed to make room, whose grants must end (<see cref="RefreshTokens.EndShedAsync"/>).</param>
public sealed record RefreshMint(string? Token, IReadOnlyList<RefreshTokenRecord> Shed);
