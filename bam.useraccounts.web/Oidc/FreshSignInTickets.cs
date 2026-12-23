using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using System.Buffers.Text;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// Marks the sign-in an authorize request forced (<c>max_age</c> or <c>prompt=login</c>,
/// bam.useraccounts#124) so the person comes back once rather than in a loop.  With
/// <c>max_age=0</c>, the fresh sign-in is itself already too old when the person returns, so the
/// request alone can't tell it apart from the stale session it replaced.
/// <para>
/// The ticket rides in the sign-in return URL as <see cref="Parameter"/>.  It holds when it was
/// issued and a hash of the request it belongs to, protected with the host's Data Protection keys
/// (the same keys the session cookie uses), so a client can neither forge one nor move one to a
/// different request.  A returning request is fresh when its ticket is genuine, belongs to it, is
/// at most <see cref="Lifetime"/> old, and the session's sign-in happened at or after the ticket
/// was issued.  Replaying a ticket gains nothing: it only passes for a session that signed in
/// after the ticket was made, and the ID token carries <c>auth_time</c> for the client to check.
/// </para>
/// </summary>
public sealed class FreshSignInTickets
{
    /// <summary>The query parameter that carries the ticket back to authorize.</summary>
    public const string Parameter = "fresh_signin";

    /// <summary>How long a ticket is honoured: long enough to sign in with a passkey.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private const string Purpose = "Bam.UserAccounts.Web.Oidc.FreshSignInTickets.v1";

    private readonly IDataProtector _protector;
    private readonly TimeProvider _clock;

    /// <summary>Creates the tickets.</summary>
    /// <param name="protection">The host's Data Protection.</param>
    /// <param name="clock">The clock.</param>
    public FreshSignInTickets(IDataProtectionProvider protection, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(protection);
        ArgumentNullException.ThrowIfNull(clock);
        _protector = protection.CreateProtector(Purpose);
        _clock = clock;
    }

    /// <summary>A new ticket for the request with this query.</summary>
    /// <param name="query">The authorize request's query.</param>
    /// <returns>The protected ticket.</returns>
    public string Issue(IReadOnlyDictionary<string, IReadOnlyList<string>> query)
    {
        long issuedAt = _clock.GetUtcNow().ToUnixTimeSeconds();
        return _protector.Protect(issuedAt.ToString(CultureInfo.InvariantCulture) + ":" + Hash(query));
    }

    /// <summary>
    /// Whether the query carries a genuine, current ticket for this same request, and the session
    /// signed in at or after it was issued.
    /// </summary>
    /// <param name="query">The returning authorize request's query, ticket included.</param>
    /// <param name="authTime">When the session signed in.</param>
    /// <returns>True when the person has just signed in for this request.</returns>
    public bool SignedInFreshFor(IReadOnlyDictionary<string, IReadOnlyList<string>> query, DateTimeOffset authTime)
    {
        if (!query.TryGetValue(Parameter, out IReadOnlyList<string>? values) || values.Count != 1 || values[0].Length > 1024)
        {
            return false;
        }
        string payload;
        try
        {
            payload = _protector.Unprotect(values[0]);
        }
        catch (CryptographicException)
        {
            return false;
        }
        int colon = payload.IndexOf(':', StringComparison.Ordinal);
        if (colon < 1 || !long.TryParse(payload.AsSpan(0, colon), NumberStyles.None, CultureInfo.InvariantCulture, out long issuedAt))
        {
            return false;
        }
        long now = _clock.GetUtcNow().ToUnixTimeSeconds();
        bool current = now >= issuedAt && now - issuedAt <= (long)Lifetime.TotalSeconds;
        bool sameRequest = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(payload.Substring(colon + 1)), Encoding.ASCII.GetBytes(Hash(query)));
        return current && sameRequest && authTime.ToUnixTimeSeconds() >= issuedAt;
    }

    /// <summary>The query without any ticket, for the return URL.</summary>
    /// <param name="query">The authorize request's query.</param>
    /// <returns>The query string, starting with <c>?</c>, with the ticket removed.</returns>
    public static string WithoutTicket(IReadOnlyDictionary<string, IReadOnlyList<string>> query)
    {
        List<KeyValuePair<string, string?>> pairs = query.Where(pair => pair.Key != Parameter)
            .SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value))).ToList();
        return Microsoft.AspNetCore.Http.QueryString.Create(pairs).ToUriComponent();
    }

    // The request the ticket belongs to: every parameter but the ticket, in a fixed order.
    private static string Hash(IReadOnlyDictionary<string, IReadOnlyList<string>> query)
    {
        StringBuilder canonical = new StringBuilder();
        foreach (KeyValuePair<string, IReadOnlyList<string>> pair in query.Where(pair => pair.Key != Parameter).OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            foreach (string value in pair.Value)
            {
                canonical.Append(Uri.EscapeDataString(pair.Key)).Append('=').Append(Uri.EscapeDataString(value)).Append('&');
            }
        }
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())));
    }
}
