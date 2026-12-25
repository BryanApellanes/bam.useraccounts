using Bam.Data.Repositories;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// A client that registered itself through RFC 7591 (bam.useraccounts#113), as it's stored.  Lists are kept
/// space-separated: redirect URIs, scopes and resource indicators can't contain spaces.  <see cref="ToClient"/>
/// gives the <see cref="OidcClientRecord"/> the rest of the provider uses, always public, dynamic and unverified.
/// </summary>
[Serializable]
public class DynamicClientRecord : KeyedAuditRepoData
{
    /// <summary>The client id the provider made for it.</summary>
    [CompositeKey]
    public string ClientId { get; set; } = null!;

    /// <summary>The name it registered, shown on consent as not verified.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Its redirect URIs, space-separated.</summary>
    public string RedirectUris { get; set; } = string.Empty;

    /// <summary>The scopes it may ask for, space-separated.</summary>
    public string AllowedScopes { get; set; } = string.Empty;

    /// <summary>The resources it may ask tokens for, space-separated.</summary>
    public string AllowedResources { get; set; } = string.Empty;

    /// <summary>When it registered.</summary>
    public DateTime CreatedUtc { get; set; }

    /// <summary>When it last got a code or a token, or null.</summary>
    public DateTime? LastUsedUtc { get; set; }

    /// <summary>Whether the owner blocked it.</summary>
    public bool Blocked { get; set; }

    /// <summary>When it was last created or used: the clock its <see cref="OidcIssuerOptions.UnusedClientLifetime"/> runs from.</summary>
    public DateTime LastActiveUtc => LastUsedUtc is DateTime used && used > CreatedUtc ? used : CreatedUtc;

    /// <summary>A copy, so callers never hold a store's own row.</summary>
    /// <returns>The copy.</returns>
    public DynamicClientRecord Copy()
    {
        return new DynamicClientRecord
        {
            ClientId = ClientId, Name = Name, RedirectUris = RedirectUris, AllowedScopes = AllowedScopes, AllowedResources = AllowedResources,
            CreatedUtc = CreatedUtc, LastUsedUtc = LastUsedUtc, Blocked = Blocked
        };
    }

    /// <summary>The client as the provider sees it: public, dynamic, never verified.</summary>
    /// <param name="offlineAccessAllowed">Whether the operator lets registered clients hold refresh tokens
    /// (<see cref="OidcIssuerOptions.RegistrationOfflineAccess"/>); false keeps <see cref="OidcClientRecord.AllowOfflineAccess"/>
    /// off whatever the client registered.</param>
    /// <returns>The client.</returns>
    public OidcClientRecord ToClient(bool offlineAccessAllowed = true)
    {
        return new OidcClientRecord
        {
            ClientId = ClientId,
            Name = Name,
            RedirectUris = Split(RedirectUris),
            TokenEndpointAuthMethod = OidcClientRecord.PublicClient,
            Origin = OidcClientOrigin.Dynamic,
            Verified = false,
            Blocked = Blocked,
            AllowedScopes = Split(AllowedScopes),
            // ClientRegistrationPolicy keeps offline_access only with the refresh_token grant (bam.useraccounts#160).
            AllowOfflineAccess = offlineAccessAllowed && Split(AllowedScopes).Contains(OidcScopes.OfflineAccess, StringComparer.Ordinal),
            AllowedResources = Split(AllowedResources),
            CreatedUtc = CreatedUtc,
            LastUsedUtc = LastUsedUtc
        };
    }

    /// <summary>Joins values the way they're stored.</summary>
    /// <param name="values">The values.</param>
    /// <returns>The values, distinct and space-separated, in their given order.</returns>
    public static string Join(IEnumerable<string> values)
    {
        return string.Join(' ', values.Distinct(StringComparer.Ordinal));
    }

    private static IReadOnlyList<string> Split(string? values)
    {
        return (values ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
    }
}
