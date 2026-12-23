using Bam.Data.Repositories;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// What a person approved for one client and one resource (design A11, bam.sites#193): the
/// scopes, space-separated, and when.  A later approval of more scopes replaces the set with the
/// union.  Removing the record means the person is asked again.
/// </summary>
[Serializable]
public class ConsentRecord : KeyedAuditRepoData
{
    /// <summary>The person's handle.</summary>
    [CompositeKey]
    public string Handle { get; set; } = null!;

    /// <summary>The client's id.</summary>
    [CompositeKey]
    public string ClientId { get; set; } = null!;

    /// <summary>The resource indicator.</summary>
    [CompositeKey]
    public string Resource { get; set; } = null!;

    /// <summary>The approved scopes, space-separated and sorted.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>When the person last approved.</summary>
    public DateTime GrantedUtc { get; set; }

    /// <summary>The approved scopes as a set.</summary>
    /// <returns>The scopes.</returns>
    public HashSet<string> ScopeSet()
    {
        return new HashSet<string>((Scopes ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries), StringComparer.Ordinal);
    }

    /// <summary>Whether these scopes include every one in <paramref name="requested"/>.</summary>
    /// <param name="requested">The scopes a request asks for.</param>
    /// <returns>True when nothing new is asked for.</returns>
    public bool Covers(IEnumerable<string> requested)
    {
        HashSet<string> approved = ScopeSet();
        return requested.All(approved.Contains);
    }

    /// <summary>A detached copy, so callers never hold the stored instance.</summary>
    /// <returns>The copy.</returns>
    public ConsentRecord Copy()
    {
        return new ConsentRecord { Handle = Handle, ClientId = ClientId, Resource = Resource, Scopes = Scopes, GrantedUtc = GrantedUtc };
    }

    /// <summary>Joins scopes the way they're stored: distinct, sorted, space-separated.</summary>
    /// <param name="scopes">The scopes.</param>
    /// <returns>The stored form.</returns>
    public static string Join(IEnumerable<string> scopes)
    {
        return string.Join(' ', scopes.Distinct(StringComparer.Ordinal).OrderBy(scope => scope, StringComparer.Ordinal));
    }
}

/// <summary>Custody of consent records, one per (person, client, resource).</summary>
public interface IConsentStore
{
    /// <summary>The person's consent for this client and resource, or null.</summary>
    ConsentRecord? Find(string handle, string clientId, string resource);

    /// <summary>
    /// Records that the person approved <paramref name="scopes"/> for this client and resource,
    /// adding them to any scopes approved before.
    /// </summary>
    /// <returns>The stored record.</returns>
    ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc);

    /// <summary>Removes the person's consent for this client and resource.</summary>
    /// <returns>Whether there was one.</returns>
    bool Remove(string handle, string clientId, string resource);

    /// <summary>Every consent the person has given, newest first.</summary>
    IReadOnlyList<ConsentRecord> ListFor(string handle);
}

/// <summary>
/// Asks the consent store (bam.sites#193): approved when the person already approved every
/// requested scope for this client and resource, otherwise ask.
/// </summary>
public sealed class StoredConsentDecision : IConsentDecision
{
    private readonly IConsentStore _store;

    /// <summary>Creates the decision.</summary>
    /// <param name="store">The consent store.</param>
    public StoredConsentDecision(IConsentStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    /// <inheritdoc />
    public Task<ConsentAnswer> DecideAsync(string handle, AuthorizationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ConsentRecord? record = _store.Find(handle, request.Client.ClientId, request.Resource.Resource);
        return Task.FromResult(record is not null && record.Covers(request.Scopes) ? ConsentAnswer.Approved : ConsentAnswer.Ask);
    }
}
