namespace Bam.UserAccounts.Passkeys;

/// <summary>An <see cref="IPasskeyCounterStore"/> held in memory: for tests, and for hosts that accept losing the counter on restart.</summary>
public sealed class InMemoryPasskeyCounterStore : IPasskeyCounterStore
{
    private readonly Dictionary<string, long> _counters = new Dictionary<string, long>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    /// <inheritdoc />
    public long Read(string credentialId)
    {
        lock (_lock)
        {
            return _counters.TryGetValue(credentialId, out long counter) ? counter : 0;
        }
    }

    /// <inheritdoc />
    public bool TryAdvance(string credentialId, long expected, long next)
    {
        lock (_lock)
        {
            long current = _counters.TryGetValue(credentialId, out long counter) ? counter : 0;
            if (current != expected)
            {
                return false;
            }

            _counters[credentialId] = next;
            return true;
        }
    }
}
