using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Everything an authorization code stands for (threeheadz-tracker#84): it is bound to the
/// client, redirect URI, PKCE challenge, DPoP key, nonce, scopes, resource and tenant, so a code
/// redeemed with any of them changed is refused (bam.useraccounts#111).
/// </summary>
public sealed record AuthorizationCodeContext
{
    public required string ClientId { get; init; }
    public required string RedirectUri { get; init; }
    public required string CodeChallenge { get; init; }
    public string? DpopJkt { get; init; }
    public string? Nonce { get; init; }
    public required IReadOnlyList<string> Scopes { get; init; }
    public required string Resource { get; init; }

    /// <summary>The organization handle (design A13); always null until bam.protocol#301 lands.</summary>
    public string? Tenant { get; init; }

    /// <summary>The person's handle (<c>sub</c>, design A8).</summary>
    public required string Handle { get; init; }

    /// <summary>The passkey the person signed in with; the grant ends when it is removed (design A7).</summary>
    public required string CredentialId { get; init; }

    /// <summary>When the person signed in.</summary>
    public required DateTimeOffset AuthTime { get; init; }

    /// <summary>When the code was issued; set by <see cref="AuthorizationCodes.IssueAsync"/>.  A disconnect refuses codes issued at or before it (bam.useraccounts#112 review).</summary>
    public DateTimeOffset? IssuedAt { get; init; }
}

/// <summary>A stored code: its context, when it expires, and whether it was taken.</summary>
public sealed record StoredAuthorizationCode(AuthorizationCodeContext Context, DateTimeOffset ExpiresAt, bool Taken);

/// <summary>
/// Custody of authorization codes, keyed by the SHA-256 of the code so the code itself is never
/// stored.  <see cref="TakeAsync"/> must be atomic: of any number of concurrent takers, one sees
/// the code untaken.
/// </summary>
public interface IAuthorizationCodeStore
{
    /// <summary>
    /// Stores a new code unless its person already holds <paramref name="maxLivePerPerson"/> live,
    /// untaken codes (bam.useraccounts#128).  The check and the add are one atomic step.
    /// </summary>
    /// <param name="codeHash">The code's hash.</param>
    /// <param name="code">The code to store.</param>
    /// <param name="now">The current time, for which codes are live and which may be forgotten.</param>
    /// <param name="maxLivePerPerson">How many live, untaken codes one person may hold.</param>
    /// <returns>Whether the code was stored.</returns>
    Task<bool> TryAddAsync(string codeHash, StoredAuthorizationCode code, DateTimeOffset now, int maxLivePerPerson);

    /// <summary>
    /// Marks a live, untaken code taken and returns it as it was before, or null when unknown.  An
    /// expired code that was never taken is returned but stays untaken.
    /// </summary>
    Task<StoredAuthorizationCode?> TakeAsync(string codeHash, DateTimeOffset now);
}

/// <summary>
/// Codes in process memory.  Codes live 60 seconds, so losing them on a restart only fails a
/// sign-in in flight; one instance per level (design risk "nonce store is in-memory") makes this
/// enough until whoiam.is scales out.  A code is kept for <see cref="RememberAfterExpiry"/> after
/// it expires, so a second redemption is still recognised as a reuse; adding is cheap however many
/// codes are held (bam.useraccounts#128).
/// </summary>
public sealed class InMemoryAuthorizationCodeStore : IAuthorizationCodeStore
{
    /// <summary>How long a code is remembered after it expires, so a late redemption still reads as a reuse.</summary>
    public static readonly TimeSpan RememberAfterExpiry = TimeSpan.FromMinutes(15);

    private readonly Dictionary<string, StoredAuthorizationCode> _codes = new Dictionary<string, StoredAuthorizationCode>(StringComparer.Ordinal);
    // Codes in the order they were added.  Every code lives the same CodeLifetime, so this is also
    // expiry order and forgetting is a dequeue rather than a scan of every held code.  If the clock
    // steps back, a code may be forgotten late, never early.
    private readonly Queue<(DateTimeOffset ForgetAt, string CodeHash)> _forget = new Queue<(DateTimeOffset ForgetAt, string CodeHash)>();
    // Each person's codes that may still be live: at most the cap, pruned on every add.
    private readonly Dictionary<string, List<string>> _byPerson = new Dictionary<string, List<string>>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    /// <inheritdoc />
    public Task<bool> TryAddAsync(string codeHash, StoredAuthorizationCode code, DateTimeOffset now, int maxLivePerPerson)
    {
        ArgumentNullException.ThrowIfNull(code);
        lock (_lock)
        {
            Forget(now);
            string handle = code.Context.Handle;
            if (!_byPerson.TryGetValue(handle, out List<string>? held))
            {
                held = new List<string>();
                _byPerson[handle] = held;
            }
            held.RemoveAll(hash => !_codes.TryGetValue(hash, out StoredAuthorizationCode? stored) || stored.Taken || now >= stored.ExpiresAt);
            if (held.Count >= maxLivePerPerson)
            {
                return Task.FromResult(false);
            }
            _codes[codeHash] = code;
            _forget.Enqueue((code.ExpiresAt + RememberAfterExpiry, codeHash));
            held.Add(codeHash);
            return Task.FromResult(true);
        }
    }

    private void Forget(DateTimeOffset now)
    {
        while (_forget.Count > 0 && _forget.Peek().ForgetAt <= now)
        {
            (DateTimeOffset _, string hash) = _forget.Dequeue();
            if (_codes.TryGetValue(hash, out StoredAuthorizationCode? stored))
            {
                _codes.Remove(hash);
                if (_byPerson.TryGetValue(stored.Context.Handle, out List<string>? held))
                {
                    held.Remove(hash);
                    if (held.Count == 0)
                    {
                        _byPerson.Remove(stored.Context.Handle);
                    }
                }
            }
        }
    }

    /// <inheritdoc />
    public Task<StoredAuthorizationCode?> TakeAsync(string codeHash, DateTimeOffset now)
    {
        lock (_lock)
        {
            if (!_codes.TryGetValue(codeHash, out StoredAuthorizationCode? stored))
            {
                return Task.FromResult<StoredAuthorizationCode?>(null);
            }
            // An expired code that was never redeemed stays untaken, so every late try reads as
            // Expired rather than as a reuse that would revoke a grant; a redeemed one stays taken.
            if (!stored.Taken && now < stored.ExpiresAt)
            {
                _codes[codeHash] = stored with { Taken = true };
            }
            return Task.FromResult<StoredAuthorizationCode?>(stored);
        }
    }

    /// <summary>How many people have codes that may still be live (for tests).</summary>
    public int People
    {
        get
        {
            lock (_lock)
            {
                return _byPerson.Count;
            }
        }
    }

    /// <summary>How many codes are held (for tests).</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _codes.Count;
            }
        }
    }

    /// <summary>Whether a stored key equals <paramref name="value"/> (for tests that check the code itself is not stored).</summary>
    public bool HoldsKey(string value)
    {
        lock (_lock)
        {
            return _codes.ContainsKey(value);
        }
    }
}

/// <summary>What happened when a code was taken.</summary>
public enum CodeTakeOutcome
{
    /// <summary>First redemption within its lifetime.</summary>
    Taken,

    /// <summary>Taken before: the grant made from it must be revoked (RFC 6749 §4.1.2).</summary>
    Reused,

    /// <summary>Past its lifetime.</summary>
    Expired,

    /// <summary>Never issued, or already forgotten.</summary>
    Unknown,
}

/// <summary>The result of <see cref="AuthorizationCodes.TakeAsync"/>.</summary>
/// <param name="Outcome">What happened.</param>
/// <param name="Context">The code's context, for <see cref="CodeTakeOutcome.Taken"/> and <see cref="CodeTakeOutcome.Reused"/>.</param>
public sealed record CodeTake(CodeTakeOutcome Outcome, AuthorizationCodeContext? Context);

/// <summary>Issues and atomically takes single-use authorization codes (design A7: 60 seconds).</summary>
public sealed class AuthorizationCodes
{
    private readonly IAuthorizationCodeStore _store;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;

    /// <summary>Creates the code issuer.</summary>
    public AuthorizationCodes(IAuthorizationCodeStore store, OidcIssuerOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _store = store;
        _options = options;
        _clock = clock;
    }

    /// <summary>Issues a code: 32 random bytes, base64url.  Only its hash is stored.</summary>
    /// <param name="context">What the code stands for.</param>
    /// <returns>The code to send to the client, or null when the person already holds <see cref="OidcIssuerOptions.MaxLiveCodesPerPerson"/> live codes.</returns>
    public async Task<string?> IssueAsync(AuthorizationCodeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        string code = Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(32));
        DateTimeOffset now = _clock.GetUtcNow();
        bool stored = await _store.TryAddAsync(Hash(code), new StoredAuthorizationCode(context with { IssuedAt = now }, now + _options.CodeLifetime, false), now, _options.MaxLiveCodesPerPerson);
        return stored ? code : null;
    }

    /// <summary>Takes a code once.</summary>
    /// <param name="code">The code from the token request.</param>
    /// <returns>What happened, and the context when the code was known and live.</returns>
    public async Task<CodeTake> TakeAsync(string? code)
    {
        if (string.IsNullOrEmpty(code) || code.Length > 256)
        {
            return new CodeTake(CodeTakeOutcome.Unknown, null);
        }
        DateTimeOffset now = _clock.GetUtcNow();
        StoredAuthorizationCode? stored = await _store.TakeAsync(Hash(code), now);
        if (stored is null)
        {
            return new CodeTake(CodeTakeOutcome.Unknown, null);
        }
        if (stored.Taken)
        {
            return new CodeTake(CodeTakeOutcome.Reused, stored.Context);
        }
        if (now >= stored.ExpiresAt)
        {
            return new CodeTake(CodeTakeOutcome.Expired, null);
        }
        return new CodeTake(CodeTakeOutcome.Taken, stored.Context);
    }

    /// <summary>The store key for a code: lowercase hex SHA-256.</summary>
    public static string Hash(string code)
    {
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(code)));
    }
}
