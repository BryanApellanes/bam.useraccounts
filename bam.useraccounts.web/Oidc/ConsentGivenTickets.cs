using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// Marks the consent a <c>prompt=consent</c> request just asked for (bam.useraccounts#134), so
/// approving on the consent page comes back to authorize once rather than in a loop.  Without it,
/// authorize can't tell a request that has just been approved from one that asks for consent again.
/// <para>
/// The consent endpoint adds the ticket to the authorize URL it sends the person back to, as
/// <see cref="Parameter"/>.  It holds when it was issued, who approved, and a hash of the request
/// (<see cref="AuthorizeQuery.Hash"/>), protected with the host's Data Protection keys, so a client
/// can neither forge one nor move it to another request or person.  It's honoured for
/// <see cref="Lifetime"/>.  Replaying it within that time gains nothing: it only stands in for an
/// approval the same person just gave to the same request, which the consent store holds anyway.
/// </para>
/// </summary>
public sealed class ConsentGivenTickets
{
    /// <summary>The query parameter that carries the ticket back to authorize.</summary>
    public const string Parameter = "consent_given";

    /// <summary>How long a ticket is honoured: the redirect straight back to authorize, with room to spare.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    private const string Purpose = "Bam.UserAccounts.Web.Oidc.ConsentGivenTickets.v1";

    private readonly IDataProtector _protector;
    private readonly TimeProvider _clock;

    /// <summary>Creates the tickets.</summary>
    /// <param name="protection">The host's Data Protection.</param>
    /// <param name="clock">The clock.</param>
    public ConsentGivenTickets(IDataProtectionProvider protection, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(protection);
        ArgumentNullException.ThrowIfNull(clock);
        _protector = protection.CreateProtector(Purpose);
        _clock = clock;
    }

    /// <summary>A new ticket: <paramref name="handle"/> just approved the request with this query.</summary>
    /// <param name="query">The authorize request's query.</param>
    /// <param name="handle">Who approved.</param>
    /// <returns>The protected ticket.</returns>
    public string Issue(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string handle)
    {
        ArgumentException.ThrowIfNullOrEmpty(handle);
        long issuedAt = _clock.GetUtcNow().ToUnixTimeSeconds();
        return _protector.Protect(issuedAt.ToString(CultureInfo.InvariantCulture) + ":" + AuthorizeQuery.Hash(query) + ":" + handle);
    }

    /// <summary>Whether the query carries a genuine, current ticket saying <paramref name="handle"/> just approved this same request.</summary>
    /// <param name="query">The returning authorize request's query, ticket included.</param>
    /// <param name="handle">The signed-in person.</param>
    /// <returns>True when consent was just given for this request by this person.</returns>
    public bool GivenFor(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string handle)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (string.IsNullOrEmpty(handle) || !query.TryGetValue(Parameter, out IReadOnlyList<string>? values) || values.Count != 1 || values[0].Length > 2048)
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
        string[] parts = payload.Split(':', 3);
        if (parts.Length != 3 || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out long issuedAt))
        {
            return false;
        }
        long now = _clock.GetUtcNow().ToUnixTimeSeconds();
        bool current = now >= issuedAt && now - issuedAt <= (long)Lifetime.TotalSeconds;
        bool sameRequest = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(parts[1]), Encoding.ASCII.GetBytes(AuthorizeQuery.Hash(query)));
        bool samePerson = CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(parts[2]), Encoding.UTF8.GetBytes(handle));
        return current && sameRequest && samePerson;
    }
}
