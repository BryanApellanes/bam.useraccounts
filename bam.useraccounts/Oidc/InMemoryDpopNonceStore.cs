using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The token endpoint's own one-time-use store for DPoP proof and client assertion <c>jti</c>s
/// (bam.useraccounts#111).  It is deliberately separate from the store actor request proofs use:
/// DPoP keys are made by the client, so throwaway keys could otherwise fill a shared store and
/// refuse actors' ordinary requests (the bam.protocol#318 spin-off).  Bounded per scope (one DPoP
/// key or one client) and in total; expired entries are dropped before the bounds are checked.
/// Expiries are kept in a queue ordered by time, so dropping them touches only entries that have
/// expired: a full store never scans everything it holds on each claim (bam.useraccounts#148 review).
/// </summary>
public sealed class InMemoryDpopNonceStore : IRequestProofNonceStore
{
    private readonly object _lock = new object();
    private readonly Dictionary<string, DateTimeOffset> _entries = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _perScope = new Dictionary<string, int>(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _byExpiry = new PriorityQueue<string, DateTimeOffset>();

    /// <summary>Creates the store.</summary>
    /// <param name="maxEntries">The most <c>jti</c>s held at once.</param>
    /// <param name="maxPerScope">The most held for one key or client.</param>
    public InMemoryDpopNonceStore(int maxEntries = 100_000, int maxPerScope = 100)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxPerScope, 1);
        MaxEntries = maxEntries;
        MaxPerScope = maxPerScope;
    }

    /// <summary>The most <c>jti</c>s held at once.</summary>
    public int MaxEntries { get; }

    /// <summary>The most held for one scope.</summary>
    public int MaxPerScope { get; }

    /// <summary>How many are held (for tests).</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _entries.Count;
            }
        }
    }

    /// <inheritdoc />
    public NonceClaimResult TryClaim(string scope, string nonce, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(nonce);
        string key = scope + "\n" + nonce;
        lock (_lock)
        {
            if (_entries.TryGetValue(key, out DateTimeOffset held))
            {
                if (now < held)
                {
                    return NonceClaimResult.AlreadyUsed;
                }

                Forget(key, scope);
            }

            DropExpired(now);

            if (_perScope.TryGetValue(scope, out int count) && count >= MaxPerScope)
            {
                return NonceClaimResult.KeyFull;
            }

            if (_entries.Count >= MaxEntries)
            {
                return NonceClaimResult.StoreFull;
            }

            _entries[key] = expiresAt;
            _perScope[scope] = count + 1;
            _byExpiry.Enqueue(key, expiresAt);
            return NonceClaimResult.Claimed;
        }
    }

    private void DropExpired(DateTimeOffset now)
    {
        while (_byExpiry.TryPeek(out string? key, out DateTimeOffset expiresAt) && now >= expiresAt)
        {
            _byExpiry.Dequeue();
            // A queued expiry is stale when its jti was re-claimed after expiring: the entry then carries a later time.
            if (_entries.TryGetValue(key, out DateTimeOffset held) && now >= held)
            {
                Forget(key, key.Substring(0, key.IndexOf('\n')));
            }
        }
    }

    private void Forget(string key, string scope)
    {
        _entries.Remove(key);
        if (_perScope.TryGetValue(scope, out int count))
        {
            if (count <= 1)
            {
                _perScope.Remove(scope);
            }
            else
            {
                _perScope[scope] = count - 1;
            }
        }
    }
}
