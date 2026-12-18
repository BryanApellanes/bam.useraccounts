using Bam.DependencyInjection;

namespace Bam.UserAccounts;

/// <summary>
/// What a registry of actor stores (from <c>AddPersistentActorStores</c>) has been given to. The two uses replace each
/// other's account confirmation and share each other's key sets, so one registry serves exactly one of them
/// (bam.useraccounts#46).
/// </summary>
public enum ActorStoresUse
{
    /// <summary>Bridged into a host's actor authentication (<c>services.AddActorAuthentication(actorStores)</c>).</summary>
    ActorAuthentication,

    /// <summary>Turned into a passkey accounts registry (<c>PasskeyAccountStore.Create</c>).</summary>
    PasskeyAccounts,
}

/// <summary>
/// Marks a registry of actor stores with the one use it serves, and refuses a second, different use. Both
/// <c>PasskeyAccountStore.Create</c> and bam.protocol's actor-authentication bridge claim the registry they are given, so
/// passing one registry to both fails in either order instead of silently sharing stores (bam.useraccounts#46).
/// </summary>
/// <remarks>
/// The claim is held by the registry instance. A copy or clone of a registry made before either claim (for example with
/// <c>Include</c>) carries no claim, yet shares the same singleton stores, so it isn't protected: build each registry
/// with its own <c>AddPersistentActorStores</c> call.
/// </remarks>
public sealed class ActorStoresClaim
{
    private ActorStoresClaim(ActorStoresUse use)
    {
        Use = use;
    }

    /// <summary>The use the registry was claimed for.</summary>
    public ActorStoresUse Use { get; }

    /// <summary>
    /// Returns the use <paramref name="registry"/> was claimed for, or <c>null</c> when it hasn't been claimed.
    /// </summary>
    /// <param name="registry">The actor-stores registry.</param>
    /// <returns>The claimed use, or <c>null</c>.</returns>
    public static ActorStoresUse? ClaimedUse(ServiceRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        // Contains first: nothing is resolved (or constructed) for a registry that was never claimed.
        return registry.Contains<ActorStoresClaim>() ? registry.Get<ActorStoresClaim>().Use : null;
    }

    /// <summary>
    /// Claims <paramref name="registry"/> for <paramref name="use"/>. Claiming it again for the same use is allowed.
    /// </summary>
    /// <param name="registry">The actor-stores registry.</param>
    /// <param name="use">The use to claim it for.</param>
    /// <exception cref="InvalidOperationException">The registry is already claimed for a different use.</exception>
    public static void Claim(ServiceRegistry registry, ActorStoresUse use)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ActorStoresUse? claimed = ClaimedUse(registry);
        if (claimed is ActorStoresUse existing && existing != use)
        {
            throw new InvalidOperationException(
                $"This actor-stores registry is already used for {Describe(existing)}, so it can't also be used for {Describe(use)}: " +
                "build a separate registry with AddPersistentActorStores for each.");
        }
        registry.For<ActorStoresClaim>().UseSingleton(new ActorStoresClaim(use));
    }

    private static string Describe(ActorStoresUse use)
    {
        return use switch
        {
            ActorStoresUse.ActorAuthentication => "actor authentication",
            ActorStoresUse.PasskeyAccounts => "passkey accounts",
            _ => throw new ArgumentOutOfRangeException(nameof(use), use, "Unknown actor-stores use."),
        };
    }
}
