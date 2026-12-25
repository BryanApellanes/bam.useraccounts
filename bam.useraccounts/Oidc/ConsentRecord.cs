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

    /// <summary>
    /// For a self-registered client, the return targets the person was shown when approving (<see cref="AuthorizationRequest.ReturnTarget"/>),
    /// space-separated and sorted; empty for a configured client (bam.useraccounts#166 review).
    /// </summary>
    public string ReturnTargets { get; set; } = string.Empty;

    /// <summary>Whether the person approved <paramref name="returnTarget"/>.</summary>
    /// <param name="returnTarget">The request's return target.</param>
    /// <returns>True when they were shown it before.</returns>
    public bool CoversReturnTarget(string returnTarget)
    {
        return (ReturnTargets ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(returnTarget, StringComparer.Ordinal);
    }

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
        return new ConsentRecord { Handle = Handle, ClientId = ClientId, Resource = Resource, Scopes = Scopes, GrantedUtc = GrantedUtc, ReturnTargets = ReturnTargets };
    }

    /// <summary>Joins stored return targets with a new one, the way they're stored: distinct, sorted, space-separated.</summary>
    /// <param name="stored">The stored forms.</param>
    /// <param name="added">The target just approved, or null.</param>
    /// <returns>The stored form.</returns>
    public static string JoinTargets(IEnumerable<string?> stored, string? added)
    {
        IEnumerable<string> before = stored.SelectMany(each => (each ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return Join(string.IsNullOrEmpty(added) ? before : before.Append(added));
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
    /// <param name="returnTarget">For a self-registered client, the return target the person was shown (<see cref="AuthorizationRequest.ReturnTarget"/>), added to any approved before.</param>
    /// <returns>The stored record.</returns>
    ConsentRecord Approve(string handle, string clientId, string resource, IEnumerable<string> scopes, DateTime grantedUtc, string? returnTarget = null);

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
        bool covered = record is not null && record.Covers(request.Scopes);
        if (covered && request.Client.Origin == OidcClientOrigin.Dynamic)
        {
            // The person approved where they were shown they'd be sent back; a new place means asking again (bam.useraccounts#166 review).
            // A redirect that can't be read has no target, so it's asked every time; registration refuses such redirects, so a stored
            // client only has one if its record predates that check.
            covered = request.ReturnTarget is string target && record!.CoversReturnTarget(target);
        }
        return Task.FromResult(covered ? ConsentAnswer.Approved : ConsentAnswer.Ask);
    }
}
