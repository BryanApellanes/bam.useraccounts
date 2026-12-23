using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// A resource that accepts the provider's access tokens (threeheadz-tracker#84, design A5).  An
/// access token is always for one resource: the authorize request's <c>resource</c> (RFC 8707)
/// becomes its audience.  Each of the resource's scopes is a <see cref="BamAccess"/> ceiling the
/// resource still enforces itself.
/// </summary>
public sealed record ProtectedResourceRecord
{
    /// <summary>The resource indicator: an absolute https URI with no fragment.</summary>
    public required string Resource { get; init; }

    /// <summary>The name shown on the consent screen.</summary>
    public required string Name { get; init; }

    /// <summary>The resource's own scopes and the access each allows at most.  Empty for a resource that takes OpenID scopes only.</summary>
    public IReadOnlyDictionary<string, BamAccess> Scopes { get; init; } = new Dictionary<string, BamAccess>(StringComparer.Ordinal);
}

/// <summary>The resources one level knows about.</summary>
public interface IProtectedResourceRegistry
{
    /// <summary>The resource with this indicator, compared ordinally, or null.</summary>
    /// <param name="resource">The request's <c>resource</c>.</param>
    /// <returns>The resource, or null.</returns>
    ProtectedResourceRecord? Find(string resource);

    /// <summary>Every resource.</summary>
    IReadOnlyList<ProtectedResourceRecord> All { get; }
}

/// <summary>The level's configured resources, from <see cref="OidcIssuerOptions.Resources"/>.</summary>
public sealed class ConfiguredProtectedResources : IProtectedResourceRegistry
{
    private readonly Dictionary<string, ProtectedResourceRecord> _resources;

    /// <summary>Creates the registry.</summary>
    /// <param name="resources">The resources.</param>
    public ConfiguredProtectedResources(IEnumerable<ProtectedResourceRecord> resources)
    {
        ArgumentNullException.ThrowIfNull(resources);
        All = resources.ToList();
        _resources = All.ToDictionary(resource => resource.Resource, StringComparer.Ordinal);
    }

    /// <inheritdoc />
    public IReadOnlyList<ProtectedResourceRecord> All { get; }

    /// <inheritdoc />
    public ProtectedResourceRecord? Find(string resource)
    {
        return resource is not null && _resources.TryGetValue(resource, out ProtectedResourceRecord? found) ? found : null;
    }
}
