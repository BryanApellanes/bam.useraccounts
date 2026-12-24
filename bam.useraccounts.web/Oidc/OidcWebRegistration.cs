using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.UserAccounts.Oidc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// Host wiring for the OpenID provider (threeheadz-tracker#84): <see cref="AddOidcProvider"/>
/// after <see cref="AccountWebRegistration.AddPasskeyAccounts"/>, then
/// <see cref="OidcEndpoints.MapOidc"/>.  The issuer's signing key is read from the host
/// registry's <see cref="INamedKeyStorage"/>.
/// </summary>
public static class OidcWebRegistration
{
    /// <summary>Registers the provider for one issuer.</summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="registry">The host's bam registry; it must bind <see cref="INamedKeyStorage"/>.</param>
    /// <param name="options">The issuer settings, validated here.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddOidcProvider(this IServiceCollection services, ServiceRegistry registry, OidcIssuerOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        services.AddSingleton(options);
        services.AddSingleton(DiscoveryDocument.Compose(options));
        services.AddSingleton(new OidcRegistry(registry));
        services.AddSingleton(provider => new OidcSigningKeys(provider.GetRequiredService<OidcRegistry>().Registry.Get<INamedKeyStorage>(), options, provider.GetRequiredService<TimeProvider>()));
        // A host may bind its own client store, resource registry, code store or consent decision first.
        services.TryAddSingleton<IOidcClientStore>(new ConfiguredOidcClients(options.Clients));
        services.TryAddSingleton<IProtectedResourceRegistry>(new ConfiguredProtectedResources(options.Resources));
        services.TryAddSingleton<IAuthorizationCodeStore>(new InMemoryAuthorizationCodeStore());
        // Consent (bam.sites#193): durable when the registry has a repository, else in memory, where a restart means people are asked again.
        if (!services.Any(descriptor => descriptor.ServiceType == typeof(IConsentStore)))
        {
            if (registry.Contains<Bam.Data.Repositories.IRepository>())
            {
                services.AddSingleton<IConsentStore>(provider => new PersistedConsentStore(provider.GetRequiredService<OidcRegistry>().Registry.Get<Bam.Data.Repositories.IRepository>()));
            }
            else
            {
                Bam.Logging.Log.Warn("AddOidcProvider: no IRepository and no IConsentStore bound; consent is kept in memory, so a restart asks people again.");
                services.AddSingleton<IConsentStore>(new InMemoryConsentStore());
            }
        }
        services.TryAddSingleton<IConsentDecision>(provider => new StoredConsentDecision(provider.GetRequiredService<IConsentStore>()));
        // The same clock AddPasskeyAccounts registers, whichever is called first (bam.useraccounts#131).
        services.TryAddSingleton<TimeProvider>(_ => registry.Contains<TimeProvider>() ? registry.Get<TimeProvider>() : TimeProvider.System);
        services.AddSingleton(provider => new AuthorizationRequestValidator(provider.GetRequiredService<IOidcClientStore>(), provider.GetRequiredService<IProtectedResourceRegistry>()));
        services.AddSingleton(provider => new FreshSignInTickets(provider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new AuthorizationCodes(provider.GetRequiredService<IAuthorizationCodeStore>(), options, provider.GetRequiredService<TimeProvider>()));
        return services;
    }

    /// <summary>
    /// Throws <see cref="InvalidOperationException"/> listing everything the provider needs and
    /// does not have: the account template, a key store, and a usable signing key (created on
    /// dev and test when <see cref="OidcIssuerOptions.CreateSigningKeyIfMissing"/> is on).
    /// </summary>
    /// <param name="services">The host's built service provider.</param>
    public static void VerifyPrerequisites(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        OidcRegistry holder = services.GetService<OidcRegistry>()
            ?? throw new InvalidOperationException("Call AddOidcProvider before MapOidc.");
        List<string> problems = new List<string>();
        if (services.GetService<AccountSiteOptions>() is null)
        {
            problems.Add("The OpenID provider signs people in with passkey accounts; call AddPasskeyAccounts first.");
        }
        if (!holder.Registry.Contains<INamedKeyStorage>())
        {
            problems.Add("The ServiceRegistry has no binding for INamedKeyStorage, where the issuer signing key is kept.");
        }
        else
        {
            string? keyProblem = services.GetRequiredService<OidcSigningKeys>().EnsureCurrent();
            if (keyProblem is not null)
            {
                problems.Add(keyProblem);
            }
        }
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("The OpenID provider cannot start. " + string.Join(" ", problems));
        }
    }
}

internal sealed class OidcRegistry
{
    public OidcRegistry(ServiceRegistry registry)
    {
        Registry = registry;
    }

    public ServiceRegistry Registry { get; }
}
