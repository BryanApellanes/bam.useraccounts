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

    /// <summary>The RFC 7638 thumbprint of the DPoP key the token is bound to.</summary>
    public required string Jkt { get; init; }

    /// <summary>When it was issued.</summary>
    public required DateTimeOffset IssuedAt { get; init; }

    /// <summary>When it stops working if it isn't used.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>When it was used (rotated), or null while unused.</summary>
    public DateTimeOffset? UsedAt { get; init; }

    /// <summary>When its family was revoked, or null.</summary>
    public DateTimeOffset? RevokedAt { get; init; }
}

/// <summary>What <see cref="IRefreshTokenStore.TakeAsync"/> found.</summary>
public enum RefreshTakeOutcome
{
    /// <summary>The token was unused and live; it's now used.</summary>
    Taken,

    /// <summary>The token was already used: someone else holds it, so its family must be revoked.</summary>
    Reused,

    /// <summary>No such token, or it expired or was revoked.</summary>
    Invalid,
}

/// <summary>The result of taking a refresh token.</summary>
/// <param name="Outcome">What was found.</param>
/// <param name="Record">The token's record, for <see cref="RefreshTakeOutcome.Taken"/> and <see cref="RefreshTakeOutcome.Reused"/>.</param>
public sealed record RefreshTake(RefreshTakeOutcome Outcome, RefreshTokenRecord? Record);

/// <summary>Where refresh tokens are kept (design A7).</summary>
public interface IRefreshTokenStore
{
    /// <summary>
    /// Adds a token, unless its family was revoked: a reuse reported while a rotation was being
    /// checked must stop the rotated token too (the same race #144 closed for codes).  The family
    /// check and the insert must be atomic with respect to <see cref="RevokeFamilyAsync"/>.
    /// </summary>
    /// <param name="record">The token's record.</param>
    /// <param name="now">The current time, for pruning.</param>
    /// <returns>Whether it was added; false when its family is revoked.</returns>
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
/// An in-memory <see cref="IRefreshTokenStore"/>.  A used token is kept until it would have expired,
/// so a replay of it is still recognized as reuse; expired tokens are dropped on the next add.
/// </summary>
public sealed class InMemoryRefreshTokenStore : IRefreshTokenStore
{
    private readonly object _lock = new object();
    private readonly Dictionary<string, RefreshTokenRecord> _tokens = new Dictionary<string, RefreshTokenRecord>(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _revokedFamilies = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task<bool> AddAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            foreach (string expired in _tokens.Where(entry => now >= entry.Value.ExpiresAt).Select(entry => entry.Key).ToList())
            {
                _tokens.Remove(expired);
            }

            foreach (string forgotten in _revokedFamilies.Where(entry => now >= entry.Value).Select(entry => entry.Key).ToList())
            {
                _revokedFamilies.Remove(forgotten);
            }

            if (_revokedFamilies.ContainsKey(record.FamilyId))
            {
                return Task.FromResult(false);
            }

            _tokens[record.TokenHash] = record;
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc />
    public Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(tokenHash);
        lock (_lock)
        {
            if (!_tokens.TryGetValue(tokenHash, out RefreshTokenRecord? record) || now >= record.ExpiresAt)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Invalid, null));
            }

            if (record.UsedAt is not null)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Reused, record));
            }

            if (record.RevokedAt is not null)
            {
                return Task.FromResult(new RefreshTake(RefreshTakeOutcome.Invalid, null));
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
            // Remembered as long as any token of the family could still be presented.
            _revokedFamilies[familyId] = now + RefreshTokens.Lifetime;
            Revoke(record => record.FamilyId == familyId, now);
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task RevokeGrantAsync(string grantId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grantId);
        lock (_lock)
        {
            foreach (string family in _tokens.Values.Where(record => record.GrantId == grantId).Select(record => record.FamilyId).Distinct().ToList())
            {
                _revokedFamilies[family] = now + RefreshTokens.Lifetime;
            }

            Revoke(record => record.GrantId == grantId, now);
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

    private void Revoke(Func<RefreshTokenRecord, bool> which, DateTimeOffset now)
    {
        foreach (RefreshTokenRecord record in _tokens.Values.Where(which).Where(record => record.RevokedAt is null).ToList())
        {
            _tokens[record.TokenHash] = record with { RevokedAt = now };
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
    /// <returns>The token to give the client, or null when its family was revoked in the meantime.</returns>
    public async Task<string?> MintAsync(GrantRecord grant, string familyId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentException.ThrowIfNullOrEmpty(familyId);
        string token = Base64Url(RandomNumberGenerator.GetBytes(32));
        RefreshTokenRecord record = new RefreshTokenRecord
        {
            TokenHash = Hash(token),
            FamilyId = familyId,
            GrantId = grant.GrantId,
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
