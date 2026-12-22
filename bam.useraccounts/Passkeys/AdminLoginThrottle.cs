namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Limits admin sign-in failures (moved from airroamer's Server1#215, bam.useraccounts#86).  After
/// <see cref="MaxFailures"/> failures within <see cref="Window"/>, sign-in is refused for <see cref="Lockout"/>.
/// Attempts still in flight count against the limit, so a burst of parallel requests can't get past it.
/// </summary>
/// <remarks>
/// The limit is global, not per caller: behind a proxy every request can arrive from one address.  A guesser can
/// therefore lock sign-in for everyone, which is the safer failure.
/// </remarks>
public sealed class AdminLoginThrottle
{
    /// <summary>Failed attempts allowed within <see cref="Window"/>.</summary>
    public const int MaxFailures = 5;

    /// <summary>How far back failures are counted.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    /// <summary>How long sign-in stays refused once the limit is reached.</summary>
    public static readonly TimeSpan Lockout = TimeSpan.FromMinutes(15);

    private readonly TimeProvider _clock;
    private readonly object _gate = new object();
    private readonly Queue<DateTimeOffset> _failures = new Queue<DateTimeOffset>();
    private DateTimeOffset _lockedUntil = DateTimeOffset.MinValue;
    private int _inFlight;

    /// <summary>Creates a throttle.</summary>
    /// <param name="clock">The clock.</param>
    public AdminLoginThrottle(TimeProvider clock)
    {
        _clock = clock;
    }

    /// <summary>
    /// Reserves one attempt.  Returns false, with how long to wait, when sign-in is locked or the attempt would go
    /// over the limit.  Every true result must be followed by exactly one <see cref="EndAttempt"/>.
    /// </summary>
    /// <param name="retryAfter">How long to wait when refused; zero otherwise.</param>
    /// <returns>Whether the attempt may go ahead.</returns>
    public bool TryBeginAttempt(out TimeSpan retryAfter)
    {
        lock (_gate)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            Prune(now);
            if (now < _lockedUntil)
            {
                retryAfter = _lockedUntil - now;
                return false;
            }

            if (_failures.Count + _inFlight >= MaxFailures)
            {
                retryAfter = _failures.Count > 0 ? _failures.Peek() + Window - now : TimeSpan.FromSeconds(1);
                return false;
            }

            _inFlight++;
            retryAfter = TimeSpan.Zero;
            return true;
        }
    }

    /// <summary>Ends an attempt reserved by <see cref="TryBeginAttempt"/>.</summary>
    /// <param name="succeeded">Whether it signed in.</param>
    public void EndAttempt(bool succeeded)
    {
        lock (_gate)
        {
            _inFlight--;
            DateTimeOffset now = _clock.GetUtcNow();
            if (succeeded)
            {
                _failures.Clear();
                return;
            }

            Prune(now);
            _failures.Enqueue(now);
            if (_failures.Count >= MaxFailures)
            {
                _lockedUntil = now + Lockout;
                _failures.Clear();
            }
        }
    }

    private void Prune(DateTimeOffset now)
    {
        while (_failures.Count > 0 && _failures.Peek() <= now - Window)
        {
            _failures.Dequeue();
        }
    }
}
