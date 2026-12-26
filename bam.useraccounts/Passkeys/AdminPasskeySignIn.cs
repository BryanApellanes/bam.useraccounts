using Bam.Encryption;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The owner's admin sign-in with one pinned passkey (moved from airroamer, bam.useraccounts#86).  It wraps
/// <see cref="PinnedPasskeySignIn"/> with the settings, a counter kept in a file, and a cap on challenges, so a flood of
/// sign-in starts can't push the owner's ceremony out.  Sessions stay with each host.
/// <para>
/// Register one instance per host (a singleton): it holds the pending challenges and the cap.  The cap is safe because
/// <see cref="MaxChallengesPerLifetime"/> is far below <see cref="InMemoryConfirmationChallengeRepository.DefaultCapacity"/>,
/// which evicts the oldest challenge first (#59), so the owner's pending ceremony can't be evicted by a flood.  The cap
/// is global: a host should also limit the begin endpoint per client.
/// </para>
/// </summary>
public sealed class AdminPasskeySignIn
{
    /// <summary>The most challenges issued within one challenge lifetime.</summary>
    public const int MaxChallengesPerLifetime = 500;

    private readonly PinnedPasskeySignIn? _signIn;
    private readonly TimeSpan _lifetime;
    private readonly TimeProvider _clock;
    private readonly Queue<DateTimeOffset> _issued = new Queue<DateTimeOffset>();
    private readonly object _gate = new object();

    private AdminPasskeySignIn(PinnedPasskeySignIn? signIn, TimeSpan lifetime, TimeProvider clock)
    {
        _signIn = signIn;
        _lifetime = lifetime;
        _clock = clock;
    }

    /// <summary>Whether a credential is pinned.  Without one, a host's passkey endpoints answer 404.</summary>
    public bool IsConfigured => _signIn is not null;

    /// <summary>
    /// Builds the sign-in from <see cref="AdminPasskeySettings"/>.  No pinned credential id means passkey sign-in is
    /// off.  A pin that is there but incomplete or inconsistent refuses to start, so a typo can't silently lock the
    /// owner out or let a wrong key in.
    /// </summary>
    /// <param name="settings">The settings.</param>
    /// <param name="contentRoot">What a relative <see cref="AdminPasskeySettings.CounterDirectory"/> is resolved against.</param>
    /// <param name="clock">The clock; the system clock when null.</param>
    /// <returns>The sign-in.</returns>
    /// <exception cref="InvalidOperationException">The pin is set but isn't valid.</exception>
    public static AdminPasskeySignIn FromSettings(AdminPasskeySettings settings, string contentRoot, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        TimeProvider time = clock ?? TimeProvider.System;
        PinnedPasskeyCredential? credential = settings.Credential;
        if (credential is null || string.IsNullOrWhiteSpace(credential.CredentialId))
        {
            return new AdminPasskeySignIn(null, TimeSpan.Zero, time);
        }

        PasskeyOptions options = new PasskeyOptions
        {
            RpId = settings.RpId ?? string.Empty,
            RpName = settings.RpName,
            // A blank entry (an optional key left empty, e.g. RelatedOrigins__1 on a level with one host) is no origin.
            // PasskeyOptions.Validate refuses an allowed origin off the RP id's host and a related origin on it.
            AllowedOrigins = NonBlank(settings.AllowedOrigins),
            RelatedOrigins = NonBlank(settings.RelatedOrigins),
            RequireUserVerification = settings.RequireUserVerification,
        };

        try
        {
            DirectoryInfo counters = new DirectoryInfo(Path.GetFullPath(settings.CounterDirectory, contentRoot));
            return new AdminPasskeySignIn(new PinnedPasskeySignIn(options, credential,
                new InMemoryConfirmationChallengeRepository(InMemoryConfirmationChallengeRepository.DefaultCapacity, () => time.GetUtcNow().UtcDateTime),
                new FilePasskeyCounterStore(counters), new DetachedSignatureVerifier(), time), options.ChallengeLifetime, time);
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException($"{AdminPasskeySettings.SectionName} pins a credential that isn't valid: {ex.Message}", ex);
        }
    }

    private static List<string> NonBlank(List<string>? origins) =>
        (origins ?? new List<string>()).Where(origin => !string.IsNullOrWhiteSpace(origin)).ToList();

    /// <summary>
    /// Issues a single-use challenge for the pinned credential, or returns null with how long to wait when
    /// <see cref="MaxChallengesPerLifetime"/> challenges were already issued within the last challenge lifetime.
    /// </summary>
    /// <param name="retryAfter">How long to wait when refused; zero otherwise.</param>
    /// <returns>The challenge, or null when refused.</returns>
    public PasskeyRequestOptions? TryBegin(out TimeSpan retryAfter)
    {
        PinnedPasskeySignIn signIn = _signIn ?? throw NotConfigured();
        lock (_gate)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            while (_issued.Count > 0 && _issued.Peek() + _lifetime <= now)
            {
                _issued.Dequeue();
            }

            if (_issued.Count >= MaxChallengesPerLifetime)
            {
                retryAfter = _issued.Peek() + _lifetime - now;
                return null;
            }

            _issued.Enqueue(now);
        }

        retryAfter = TimeSpan.Zero;
        return signIn.Begin();
    }

    /// <summary>Verifies the browser's assertion against the pinned credential.</summary>
    /// <param name="response">The assertion.</param>
    /// <returns>The result.</returns>
    public PasskeySignInResult Complete(PasskeyAssertionResponse? response) => (_signIn ?? throw NotConfigured()).Complete(response);

    private static InvalidOperationException NotConfigured() => new InvalidOperationException("No admin passkey is pinned.");
}
