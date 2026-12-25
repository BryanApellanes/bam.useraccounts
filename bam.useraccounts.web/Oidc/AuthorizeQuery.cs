using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// The authorize request's query, as the tickets that ride on it see it.  Each ticket
/// (<see cref="FreshSignInTickets"/>, <see cref="ConsentGivenTickets"/>) is bound to a hash of the
/// request it belongs to, and that hash leaves every ticket out: otherwise adding one ticket would
/// void the other, and <c>prompt=login consent</c> would loop.
/// </summary>
public static class AuthorizeQuery
{
    /// <summary>The query parameters that carry tickets, never part of the request a ticket is bound to.</summary>
    public static readonly IReadOnlyList<string> TicketParameters = new[] { FreshSignInTickets.Parameter, ConsentGivenTickets.Parameter };

    /// <summary>A hash of the request: every parameter but the tickets, in a fixed order.</summary>
    /// <param name="query">The authorize request's query.</param>
    /// <returns>The base64url SHA-256 of the canonical query.</returns>
    public static string Hash(IReadOnlyDictionary<string, IReadOnlyList<string>> query)
    {
        ArgumentNullException.ThrowIfNull(query);
        StringBuilder canonical = new StringBuilder();
        foreach (KeyValuePair<string, IReadOnlyList<string>> pair in query.Where(pair => !TicketParameters.Contains(pair.Key, StringComparer.Ordinal)).OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            foreach (string value in pair.Value)
            {
                canonical.Append(Uri.EscapeDataString(pair.Key)).Append('=').Append(Uri.EscapeDataString(value)).Append('&');
            }
        }
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())));
    }

    /// <summary>The query string without the named parameter.</summary>
    /// <param name="query">The authorize request's query.</param>
    /// <param name="parameter">The parameter to leave out.</param>
    /// <returns>The query string, starting with <c>?</c> unless it's empty.</returns>
    public static string Without(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string parameter)
    {
        ArgumentNullException.ThrowIfNull(query);
        List<KeyValuePair<string, string?>> pairs = query.Where(pair => pair.Key != parameter)
            .SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string?>(pair.Key, value))).ToList();
        return Microsoft.AspNetCore.Http.QueryString.Create(pairs).ToUriComponent();
    }
}
