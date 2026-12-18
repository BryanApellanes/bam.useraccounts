namespace Bam.UserAccounts;

/// <summary>
/// Process-local <see cref="IConfirmationChallengeRepository"/> backed by an in-memory dictionary.
/// Pending challenges do not survive a process restart and are not visible to other processes;
/// use <see cref="PersistedConfirmationChallengeRepository"/> for server deployments.
/// Register as a singleton — a transient binding yields a new, empty store on every resolution,
/// so no challenge would ever be found at verification time.
/// <para>
/// The store is bounded (bam.useraccounts#59). Callers such as <c>PinnedPasskeySignIn.Begin</c> save a challenge for
/// every anonymous request, and a ceremony that's never completed is never taken. So each <see cref="Save"/> first
/// drops expired challenges, oldest first, and then, if the store still holds <see cref="Capacity"/> challenges, evicts
/// the oldest pending one. An evicted ceremony finds nothing pending when it completes, which callers already handle
/// (e.g. <c>NoPendingChallenge</c>).
/// </para>
/// </summary>
public class InMemoryConfirmationChallengeRepository : IConfirmationChallengeRepository
{
    /// <summary>
    /// The default <see cref="Capacity"/>: far above any one host's concurrent ceremonies, small enough to bound memory.
    /// </summary>
    public const int DefaultCapacity = 10_000;

    private readonly Dictionary<string, LinkedListNode<PendingChallenge>> _pendingChallenges = new();
    private readonly LinkedList<PendingChallenge> _oldestFirst = new();
    private readonly Func<DateTime> _utcNow;
    private readonly object _lock = new();

    /// <summary>
    /// Creates a store holding at most <see cref="DefaultCapacity"/> pending challenges.
    /// </summary>
    public InMemoryConfirmationChallengeRepository() : this(DefaultCapacity, () => DateTime.UtcNow)
    {
    }

    /// <summary>
    /// Creates a store holding at most <paramref name="capacity"/> pending challenges.
    /// </summary>
    /// <param name="capacity">The most pending challenges kept at once; at least 1.</param>
    /// <param name="utcNow">The clock that decides expiry (UTC).</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="capacity"/> is less than 1.</exception>
    public InMemoryConfirmationChallengeRepository(int capacity, Func<DateTime> utcNow)
    {
        if (capacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), capacity, "The challenge store needs a capacity of at least 1.");
        }
        ArgumentNullException.ThrowIfNull(utcNow);
        Capacity = capacity;
        _utcNow = utcNow;
    }

    /// <summary>
    /// Gets the most pending challenges this store keeps at once.
    /// </summary>
    public int Capacity { get; }

    /// <summary>
    /// Gets the number of challenges pending now, expired ones included until the next <see cref="Save"/>.
    /// </summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _pendingChallenges.Count;
            }
        }
    }

    public void Save(ConfirmationChallenge challenge)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        lock (_lock)
        {
            if (_pendingChallenges.TryGetValue(challenge.PersonHandle, out LinkedListNode<PendingChallenge>? prior))
            {
                Remove(prior);
            }
            DropExpired(_utcNow());
            while (_pendingChallenges.Count >= Capacity && _oldestFirst.First != null)
            {
                Remove(_oldestFirst.First);
            }
            _pendingChallenges[challenge.PersonHandle] = _oldestFirst.AddLast(new PendingChallenge(challenge.PersonHandle, challenge));
        }
    }

    public ConfirmationChallenge? Take(string personHandle)
    {
        lock (_lock)
        {
            if (!_pendingChallenges.TryGetValue(personHandle, out LinkedListNode<PendingChallenge>? node))
            {
                return null;
            }

            Remove(node);
            return node.Value.Challenge;
        }
    }

    /// <summary>
    /// Drops expired challenges from the oldest end until it reaches one that hasn't expired. Challenges are saved with
    /// one lifetime per host, so expiry follows save order; one saved with a longer lifetime only delays the pruning of
    /// those behind it, and <see cref="Capacity"/> still bounds the total.
    /// </summary>
    private void DropExpired(DateTime nowUtc)
    {
        while (_oldestFirst.First != null && _oldestFirst.First.Value.Challenge.ExpiresUtc < nowUtc)
        {
            Remove(_oldestFirst.First);
        }
    }

    /// <summary>
    /// Removes a pending challenge by the key it was saved under, not the challenge's current
    /// <see cref="ConfirmationChallenge.PersonHandle"/>, which a caller can change after <see cref="Save"/>.
    /// </summary>
    private void Remove(LinkedListNode<PendingChallenge> node)
    {
        _pendingChallenges.Remove(node.Value.Key);
        _oldestFirst.Remove(node);
    }

    /// <summary>
    /// A pending challenge and the key it was saved under.
    /// </summary>
    private sealed record PendingChallenge(string Key, ConfirmationChallenge Challenge);
}
