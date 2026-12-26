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
    /// <param name="registry">The host's bam registry; it must bind <see cref="INamedKeyStorage"/>.  It may hold nothing else: services the account site owns (passkeys, profiles, a repository) are found in the registry given to <c>AddPasskeyAccounts</c> when this one lacks them (#155).  Actor key sets (<c>IPublicKeySetResolver</c>) are read from this registry only, never the account site's, whose key sets belong to people; without one here, actor clients are refused.</param>
    /// <param name="options">The issuer settings, validated here.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddOidcProvider(this IServiceCollection services, ServiceRegistry registry, OidcIssuerOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        services.AddSingleton(options);
        // Configured actor client ids aren't sign-up handles, whichever of this and AddPasskeyAccounts is called first (#158).
        ActorClientHandles.Reserve(services);
        services.AddSingleton(DiscoveryDocument.Compose(options));
        services.AddSingleton(new OidcRegistry(registry));
        services.AddSingleton(provider => new OidcSigningKeys(provider.GetRequiredService<OidcRegistry>().Registry.Get<INamedKeyStorage>(), options, provider.GetRequiredService<TimeProvider>()));
        // A host may bind its own client store, resource registry, code store or consent decision first.
        services.TryAddSingleton<IProtectedResourceRegistry>(new ConfiguredProtectedResources(options.Resources));
        // Registered clients (bam.useraccounts#113): durable when there's a repository, like consent, else in memory.
        services.TryAddSingleton<IDynamicClientStore>(provider =>
        {
            Bam.Data.Repositories.IRepository? repository = OidcBindings.Optional<Bam.Data.Repositories.IRepository>(provider);
            if (repository is not null)
            {
                return new PersistedDynamicClientStore(repository);
            }

            if (options.RegistrationEnabled)
            {
                Bam.Logging.Log.Warn("AddOidcProvider: no IRepository and no IDynamicClientStore bound; registered clients are kept in memory, so a restart forgets them.");
            }
            return new InMemoryDynamicClientStore();
        });
        services.AddSingleton(provider => new RegisteredOidcClients(options, provider.GetRequiredService<IDynamicClientStore>(), provider.GetRequiredService<TimeProvider>()));
        services.TryAddSingleton<IOidcClientStore>(provider => provider.GetRequiredService<RegisteredOidcClients>());
        services.AddSingleton(provider => new ClientRegistration(
            new ClientRegistrationPolicy(options, provider.GetRequiredService<IProtectedResourceRegistry>()),
            provider.GetRequiredService<IDynamicClientStore>(),
            options,
            provider.GetRequiredService<TimeProvider>()));
        services.TryAddSingleton<IAuthorizationCodeStore>(new InMemoryAuthorizationCodeStore());
        // Consent (bam.sites#193): durable when the registry has a repository, else in memory, where a restart means people are asked again.
        // Decided when first resolved, so a repository bound on the account side (AddPasskeyAccounts) is found too (#155).
        services.TryAddSingleton<IConsentStore>(provider =>
        {
            Bam.Data.Repositories.IRepository? repository = OidcBindings.Optional<Bam.Data.Repositories.IRepository>(provider);
            if (repository is not null)
            {
                return new PersistedConsentStore(repository);
            }

            Bam.Logging.Log.Warn("AddOidcProvider: no IRepository and no IConsentStore bound; consent is kept in memory, so a restart asks people again.");
            return new InMemoryConsentStore();
        });
        services.TryAddSingleton<IConsentDecision>(provider => new StoredConsentDecision(provider.GetRequiredService<IConsentStore>()));
        // The same clock AddPasskeyAccounts registers, whichever is called first (bam.useraccounts#131, #141).
        AccountClock.Register(services, registry);
        services.AddSingleton(provider => new AuthorizationRequestValidator(provider.GetRequiredService<IOidcClientStore>(), provider.GetRequiredService<IProtectedResourceRegistry>()));
        services.AddSingleton(provider => new EndSessionRequestValidator(provider.GetRequiredService<IOidcClientStore>(), provider.GetRequiredService<OidcSigningKeys>(), options));
        services.AddSingleton(provider => new FreshSignInTickets(provider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new ConsentGivenTickets(provider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new AuthorizationCodes(provider.GetRequiredService<IAuthorizationCodeStore>(), options, provider.GetRequiredService<TimeProvider>()));
        // Token and userinfo (bam.useraccounts#111).  DPoP and client-assertion jtis get their own store, never the one
        // actor request proofs use: DPoP keys are made by clients, so they could fill a shared one (bam.protocol#318 spin-off).
        services.TryAddSingleton<IGrantStore>(new InMemoryGrantStore());
        services.TryAddSingleton<IRefreshTokenStore>(new InMemoryRefreshTokenStore());
        services.AddSingleton(provider => new RefreshTokens(provider.GetRequiredService<IRefreshTokenStore>()));
        services.AddSingleton(new OidcDpopNonces(new InMemoryDpopNonceStore()));
        services.TryAddSingleton<IOidcPersonClaims>(provider =>
            OidcBindings.Optional<Bam.Protocol.Data.IProfileRepository>(provider) is Bam.Protocol.Data.IProfileRepository profiles ? new ProfilePersonClaims(profiles) : new NoPersonClaims());
        services.AddSingleton(provider => new OidcTokenIssuer(provider.GetRequiredService<OidcSigningKeys>(), options, provider.GetRequiredService<IOidcPersonClaims>(), provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new OidcRequestLimits(provider.GetRequiredService<AccountSiteOptions>().RateLimits));
        // One client authentication for the token and revocation routes.
        services.AddSingleton(provider =>
        {
            // Actor key sets come from the OpenID registry only.  The account registry's key sets are people's passkeys, so a
            // fallback there would let someone who signs up with an actor client's id pass as that client (#156 review).
            ServiceRegistry oidcRegistry = provider.GetRequiredService<OidcRegistry>().Registry;
            Bam.Protocol.Data.IPublicKeySetResolver? actorKeys = oidcRegistry.Contains<Bam.Protocol.Data.IPublicKeySetResolver>() ? oidcRegistry.Get<Bam.Protocol.Data.IPublicKeySetResolver>() : null;
            // And an actor client whose id a person holds is refused at each use, whatever the order or client source (#158).
            // Only when the key is the person's too: a two-registry host's actor key sets are separate, so a stranger's sign-up
            // under the id mustn't lock the real client out (#181 round 2).
            ServiceRegistry? accountRegistry = provider.GetService<AccountRegistry>()?.Registry;
            Bam.Protocol.Data.IPublicKeySetResolver? accountKeys = accountRegistry is not null && accountRegistry.Contains<Bam.Protocol.Data.IPublicKeySetResolver>() ? accountRegistry.Get<Bam.Protocol.Data.IPublicKeySetResolver>() : null;
            IPersonHandles people = new AccountPersonHandles(OidcBindings.Optional<Bam.Protocol.Data.IProfileRepository>(provider), OidcBindings.Optional<Bam.UserAccounts.Passkeys.IPasskeyCredentialRepository>(provider), accountKeys);
            return new ClientAuthentication(provider.GetRequiredService<IOidcClientStore>(), actorKeys, provider.GetRequiredService<OidcDpopNonces>().Store, options, provider.GetRequiredService<TimeProvider>(), people);
        });
        services.AddSingleton(provider =>
        {
            TimeProvider clock = provider.GetRequiredService<TimeProvider>();
            Bam.Protocol.IRequestProofNonceStore nonces = provider.GetRequiredService<OidcDpopNonces>().Store;
            return new TokenExchange(
                provider.GetRequiredService<ClientAuthentication>(),
                new Bam.Protocol.DpopProofVerifier(nonces, clock),
                provider.GetRequiredService<AuthorizationCodes>(),
                provider.GetRequiredService<IGrantStore>(),
                OidcBindings.Credentials(provider),
                provider.GetRequiredService<OidcTokenIssuer>(),
                provider.GetRequiredService<RefreshTokens>(),
                options,
                clock);
        });
        // The refresh_token grant (#112): the same client authentication, DPoP verifier and nonce store as the code grant.
        services.AddSingleton(provider =>
        {
            TimeProvider clock = provider.GetRequiredService<TimeProvider>();
            Bam.Protocol.IRequestProofNonceStore nonces = provider.GetRequiredService<OidcDpopNonces>().Store;
            return new RefreshExchange(
                provider.GetRequiredService<ClientAuthentication>(),
                new Bam.Protocol.DpopProofVerifier(nonces, clock),
                provider.GetRequiredService<RefreshTokens>(),
                provider.GetRequiredService<IGrantStore>(),
                OidcBindings.Credentials(provider),
                provider.GetRequiredService<OidcTokenIssuer>(),
                options,
                clock);
        });
        services.AddSingleton(provider => new GrantRevocation(
            provider.GetRequiredService<IGrantStore>(),
            provider.GetRequiredService<RefreshTokens>().Store,
            provider.GetRequiredService<IConsentStore>(),
            provider.GetRequiredService<OidcSigningKeys>(),
            provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(provider => new UserInfoReader(
            provider.GetRequiredService<OidcSigningKeys>(),
            new Bam.Protocol.DpopProofVerifier(provider.GetRequiredService<OidcDpopNonces>().Store, provider.GetRequiredService<TimeProvider>()),
            provider.GetRequiredService<IGrantStore>(),
            provider.GetRequiredService<IOidcPersonClaims>(),
            options,
            provider.GetRequiredService<TimeProvider>()));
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
        else
        {
            // The token endpoint needs the passkey repository on every call; find a missing one now, not per request (#155).
            try
            {
                OidcBindings.Credentials(services);
            }
            catch (Exception ex) when (ex is BindingNotFoundException or InvalidOperationException)
            {
                problems.Add($"The token endpoint can't resolve IPasskeyCredentialRepository from the OpenID registry or the account site's: {ex.GetBaseException().Message}");
            }

            // Choose the consent and registered-client stores now, so a fallback to memory is warned about in the boot log.
            services.GetService<IConsentStore>();
            services.GetService<IDynamicClientStore>();
            // A host's own client store wouldn't find registered clients: they'd get 201 and could never sign anyone in (the #164 review).
            if (services.GetService<OidcIssuerOptions>()?.RegistrationEnabled == true && services.GetService<IOidcClientStore>() is not RegisteredOidcClients)
            {
                problems.Add("Registration is open (RegistrationResources), but IOidcClientStore isn't RegisteredOidcClients, so registered clients could never authorize. Bind your clients through OidcIssuerOptions.Clients, or close registration.");
            }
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
        AccountClock.Check(services, holder.Registry, problems);
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("The OpenID provider cannot start. " + string.Join(" ", problems));
        }
    }
}

/// <summary>
/// Where the provider finds services the account site owns (bam.useraccounts#155).  A host may give
/// <c>AddOidcProvider</c> a registry of its own holding only key custody (bam.sites does), so the
/// OpenID registry is asked first and the account site's registry (<c>AddPasskeyAccounts</c>) next.
/// </summary>
internal static class OidcBindings
{
    /// <summary>The binding from the OpenID registry, else the account site's, else null.</summary>
    public static T? Optional<T>(IServiceProvider provider) where T : class
    {
        ServiceRegistry oidc = provider.GetRequiredService<OidcRegistry>().Registry;
        if (oidc.Contains<T>())
        {
            return oidc.Get<T>();
        }

        ServiceRegistry? accounts = provider.GetService<AccountRegistry>()?.Registry;
        return accounts is not null && accounts.Contains<T>() ? accounts.Get<T>() : null;
    }

    /// <summary>
    /// The passkey repository: the OpenID registry's when it binds one, else the ASP.NET service
    /// <c>AddPasskeyAccounts</c> registers.  Throws when neither has one.
    /// </summary>
    public static Bam.UserAccounts.Passkeys.IPasskeyCredentialRepository Credentials(IServiceProvider provider)
    {
        ServiceRegistry oidc = provider.GetRequiredService<OidcRegistry>().Registry;
        return oidc.Contains<Bam.UserAccounts.Passkeys.IPasskeyCredentialRepository>()
            ? oidc.Get<Bam.UserAccounts.Passkeys.IPasskeyCredentialRepository>()
            : provider.GetRequiredService<Bam.UserAccounts.Passkeys.IPasskeyCredentialRepository>();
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

/// <summary>The token endpoint's own DPoP and client-assertion nonce store, kept apart from actor request proofs' store.</summary>
internal sealed class OidcDpopNonces
{
    public OidcDpopNonces(Bam.Protocol.IRequestProofNonceStore store)
    {
        Store = store;
    }

    public Bam.Protocol.IRequestProofNonceStore Store { get; }
}

/// <summary>Used when the registry has no profile repository: ID tokens and userinfo carry no name or email.</summary>
internal sealed class NoPersonClaims : IOidcPersonClaims
{
    public OidcPersonClaims? Find(string handle) => null;
}
