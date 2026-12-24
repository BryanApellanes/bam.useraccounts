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

    /// <summary>The person the grant is for, so the store can bound what one person holds.</summary>
    public required string Handle { get; init; }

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
/// <param name="Record">The token's record, for <see cref="RefreshTakeOutcome.Taken"/> and <see cref="RefreshTakeOutcome.Reused"/>.</param>
public sealed record RefreshTake(RefreshTakeOutcome Outcome, RefreshTokenRecord? Record);

/// <summary>Whether a family may take one more token (<see cref="IRefreshTokenStore.RoomAsync"/>).</summary>
public enum RefreshRoom
{
    /// <summary>There's room.</summary>
    Available,

    /// <summary>The store as a whole is full: refuse for now (503), spending nothing, so a retry can work.</summary>
    StoreFull,

    /// <summary>The family or its person holds as many tokens as one may: end the grant.</summary>
    OwnerFull,
}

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

    /// <summary>Whether the family, its person and the store have room for one more token.</summary>
    /// <param name="record">The record the next token would be rotated from.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The room there is.</returns>
    Task<RefreshRoom> RoomAsync(RefreshTokenRecord record, DateTimeOffset now);

    /// <summary>
    /// Adds a token, unless its family was revoked: a reuse reported while a rotation was being
    /// checked must stop the rotated token too (the same race #144 closed for codes).  The family
    /// check and the insert must be atomic with respect to <see cref="RevokeFamilyAsync"/>.  A family or
    /// person already at its limit is revoked instead, ending the grant, never evicting one spent token.
    /// </summary>
    /// <param name="record">The token's record.</param>
    /// <param name="now">The current time, for pruning.</param>
    /// <returns>Whether it was added; false when its family is revoked or was revoked for its limit.</returns>
    Task<bool> AddAsync(RefreshTokenRecord record, DateTimeOffset now);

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
/// An in-memory <see cref="IRefreshTokenStore"/>, bounded (#159 review).  A used token is kept until it
/// would have expired, so a replay of it is still recognized as reuse.  Tokens leave in expiry order
/// through a queue, never by scanning.  A family and a person may each hold only so many tokens;
/// reaching either limit revokes the family, so a grant ends whole rather than losing the spent record
/// that would detect a replay.  A revoked family's records are dropped at once and only its id is
/// remembered: any of its tokens is refused either way.  When the store as a whole is full, a refresh
/// is refused before anything is spent.
/// </summary>
public sealed class InMemoryRefreshTokenStore : IRefreshTokenStore
{
    /// <summary>The default limit on tokens held in all.</summary>
    public const int DefaultMaxTokens = 250_000;

    /// <summary>The default limit on one family: a client refreshing every 5 minutes for 30 days holds about 8,640.</summary>
    public const int DefaultMaxTokensPerFamily = 10_000;

    /// <summary>The default limit on one person, across their grants.</summary>
    public const int DefaultMaxTokensPerPerson = 20_000;

    private readonly object _lock = new object();
    private readonly Dictionary<string, RefreshTokenRecord> _tokens = new Dictionary<string, RefreshTokenRecord>(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _families = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _grantFamilies = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _perPerson = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _expiry = new PriorityQueue<string, DateTimeOffset>();
    private readonly Dictionary<string, DateTimeOffset> _revokedFamilies = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _forget = new PriorityQueue<string, DateTimeOffset>();

    /// <summary>Creates the store.</summary>
    /// <param name="maxTokens">Tokens held in all before refreshes are refused for now.</param>
    /// <param name="maxTokensPerFamily">Tokens one family may hold before its grant ends.</param>
    /// <param name="maxTokensPerPerson">Tokens one person may hold, across grants, before the refreshing grant ends.</param>
    public InMemoryRefreshTokenStore(int maxTokens = DefaultMaxTokens, int maxTokensPerFamily = DefaultMaxTokensPerFamily, int maxTokensPerPerson = DefaultMaxTokensPerPerson)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokens, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokensPerFamily, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTokensPerPerson, 1);
        MaxTokens = maxTokens;
        MaxTokensPerFamily = maxTokensPerFamily;
        MaxTokensPerPerson = maxTokensPerPerson;
    }

    /// <summary>Tokens held in all before refreshes are refused for now.</summary>
    public int MaxTokens { get; }

    /// <summary>Tokens one family may hold before its grant ends.</summary>
    public int MaxTokensPerFamily { get; }

    /// <summary>Tokens one person may hold before the refreshing grant ends.</summary>
    public int MaxTokensPerPerson { get; }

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
    public Task<RefreshRoom> RoomAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            Prune(now);
            return Task.FromResult(Room(record));
        }
    }

    /// <inheritdoc />
    public Task<bool> AddAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            Prune(now);
            if (_revokedFamilies.ContainsKey(record.FamilyId))
            {
                return Task.FromResult(false);
            }

            if (Room(record) == RefreshRoom.OwnerFull)
            {
                RevokeFamily(record.FamilyId, now);
                return Task.FromResult(false);
            }

            // The store-wide limit is checked before a token is spent (RoomAsync); a few concurrent
            // refreshes may pass it together, which is why it isn't enforced here.
            Insert(record);
            return Task.FromResult(true);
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

    private RefreshRoom Room(RefreshTokenRecord record)
    {
        int family = _families.TryGetValue(record.FamilyId, out HashSet<string>? hashes) ? hashes.Count : 0;
        int person = _perPerson.TryGetValue(record.Handle, out int held) ? held : 0;
        if (family >= MaxTokensPerFamily || person >= MaxTokensPerPerson)
        {
            return RefreshRoom.OwnerFull;
        }

        return _tokens.Count >= MaxTokens ? RefreshRoom.StoreFull : RefreshRoom.Available;
    }

    private void Insert(RefreshTokenRecord record)
    {
        _tokens[record.TokenHash] = record;
        if (!_families.TryGetValue(record.FamilyId, out HashSet<string>? hashes))
        {
            hashes = new HashSet<string>(StringComparer.Ordinal);
            _families[record.FamilyId] = hashes;
        }

        hashes.Add(record.TokenHash);
        if (!_grantFamilies.TryGetValue(record.GrantId, out HashSet<string>? families))
        {
            families = new HashSet<string>(StringComparer.Ordinal);
            _grantFamilies[record.GrantId] = families;
        }

        families.Add(record.FamilyId);
        _perPerson[record.Handle] = (_perPerson.TryGetValue(record.Handle, out int held) ? held : 0) + 1;
        _expiry.Enqueue(record.TokenHash, record.ExpiresAt);
    }

    private void Remove(string tokenHash)
    {
        if (!_tokens.Remove(tokenHash, out RefreshTokenRecord? record))
        {
            return;
        }

        if (_families.TryGetValue(record.FamilyId, out HashSet<string>? hashes))
        {
            hashes.Remove(tokenHash);
            if (hashes.Count == 0)
            {
                _families.Remove(record.FamilyId);
                if (_grantFamilies.TryGetValue(record.GrantId, out HashSet<string>? families))
                {
                    families.Remove(record.FamilyId);
                    if (families.Count == 0)
                    {
                        _grantFamilies.Remove(record.GrantId);
                    }
                }
            }
        }

        int left = _perPerson[record.Handle] - 1;
        if (left == 0)
        {
            _perPerson.Remove(record.Handle);
        }
        else
        {
            _perPerson[record.Handle] = left;
        }
    }

    private void RevokeFamily(string familyId, DateTimeOffset now)
    {
        // Remembered as long as any token of the family could still be presented, so none joins it.
        DateTimeOffset until = now + RefreshTokens.Lifetime;
        _revokedFamilies[familyId] = until;
        _forget.Enqueue(familyId, until);
        if (_families.TryGetValue(familyId, out HashSet<string>? hashes))
        {
            foreach (string hash in hashes.ToList())
            {
                Remove(hash);
            }
        }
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
    /// <returns>The token to give the client, or null when its family was revoked in the meantime or reached its limit.</returns>
    public Task<string?> MintAsync(GrantRecord grant, string familyId, DateTimeOffset now) => StoreAsync(NewToken(), grant, familyId, now);

    /// <summary>A new token, not yet stored: a refresh makes it before spending the old one, then stores it with <see cref="StoreAsync"/>.</summary>
    /// <returns>32 random bytes, base64url.</returns>
    public static string NewToken() => Base64Url(RandomNumberGenerator.GetBytes(32));

    /// <summary>Stores a token made by <see cref="NewToken"/> for a grant.</summary>
    /// <param name="token">The token.</param>
    /// <param name="grant">The grant it refreshes.</param>
    /// <param name="familyId">The family.</param>
    /// <param name="now">The current time.</param>
    /// <returns>The token, or null when its family was revoked in the meantime or reached its limit.</returns>
    public async Task<string?> StoreAsync(string token, GrantRecord grant, string familyId, DateTimeOffset now)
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
            Jkt = grant.Jkt,
            IssuedAt = now,
            ExpiresAt = now + Lifetime,
        };
        return await _store.AddAsync(record, now).ConfigureAwait(false) ? token : null;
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
