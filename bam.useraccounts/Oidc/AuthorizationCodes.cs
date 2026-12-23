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
    /// <summary>Stores a new code.</summary>
    Task AddAsync(string codeHash, StoredAuthorizationCode code);

    /// <summary>
    /// Marks a live, untaken code taken and returns it as it was before, or null when unknown.  An
    /// expired code that was never taken is returned but stays untaken.
    /// </summary>
    Task<StoredAuthorizationCode?> TakeAsync(string codeHash, DateTimeOffset now);
}

/// <summary>
/// Codes in process memory.  Codes live 60 seconds, so losing them on a restart only fails a
/// sign-in in flight; one instance per level (design risk "nonce store is in-memory") makes this
/// enough until whoiam.is scales out.  A taken code is kept until it would have expired, so a
/// second redemption is recognised as a reuse.
/// </summary>
public sealed class InMemoryAuthorizationCodeStore : IAuthorizationCodeStore
{
    private readonly Dictionary<string, StoredAuthorizationCode> _codes = new Dictionary<string, StoredAuthorizationCode>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    /// <inheritdoc />
    public Task AddAsync(string codeHash, StoredAuthorizationCode code)
    {
        lock (_lock)
        {
            // Forget codes that expired well before this one was issued; a taken code stays until then so its reuse is still seen.
            DateTimeOffset forgetBefore = code.ExpiresAt - TimeSpan.FromMinutes(15);
            foreach (string expired in _codes.Where(pair => pair.Value.ExpiresAt < forgetBefore).Select(pair => pair.Key).ToList())
            {
                _codes.Remove(expired);
            }
            _codes[codeHash] = code;
        }
        return Task.CompletedTask;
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
    /// <returns>The code to send to the client.</returns>
    public async Task<string> IssueAsync(AuthorizationCodeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        string code = Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(32));
        await _store.AddAsync(Hash(code), new StoredAuthorizationCode(context, _clock.GetUtcNow() + _options.CodeLifetime, false));
        return code;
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
