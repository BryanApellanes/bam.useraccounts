using System.Threading.RateLimiting;
using Bam.DependencyInjection;
using Bam.Protocol.Data;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Web.Oidc;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Host wiring for the passkey account template: one call to register it, one to add its
/// middleware, and <see cref="AccountEndpoints.MapPasskeyAccounts"/> to map its endpoints.  The
/// bam <see cref="ServiceRegistry"/> stays the owner of every account service; ASP.NET Core's
/// container resolves them from it, so nothing is registered twice.
/// </summary>
public static class AccountWebRegistration
{
    /// <summary>The authorization policy the signed-in endpoints and the manage page require.</summary>
    public const string Policy = "Bam.Account";

    /// <summary>
    /// The <c>residentKey</c> value <see cref="AddPasskeyAccounts"/> sets when
    /// <see cref="SignUpPolicy.AllowHandleAvailabilityCheck"/> is off: sign-in there never names
    /// a credential, so every passkey must be discoverable.
    /// </summary>
    public const string DiscoverableResidentKey = "required";

    /// <summary>
    /// Registers the account template.  The registry must already bind what the host owns: an
    /// <see cref="IPublicKeySetRegistrar"/>, an <see cref="IUserAccountService"/> and an
    /// <see cref="IProfileRepository"/> (and whatever the persisted passkey and challenge
    /// repositories need, unless the host binds its own).
    /// </summary>
    /// <param name="services">The host's service collection.</param>
    /// <param name="registry">The host's bam registry.</param>
    /// <param name="site">Branding, cookie, rate-limit and sign-up settings.</param>
    /// <param name="passkeys">
    /// The relying party: id, name and allowed origins.  When the host keeps handles private
    /// (<see cref="SignUpPolicy.AllowHandleAvailabilityCheck"/> off), this instance's
    /// <see cref="PasskeyOptions.ResidentKey"/> is set to <see cref="DiscoverableResidentKey"/>.
    /// </param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddPasskeyAccounts(this IServiceCollection services, ServiceRegistry registry, AccountSiteOptions site, PasskeyOptions passkeys)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(passkeys);
        site.Validate();
        if (!site.SignUp.AllowHandleAvailabilityCheck)
        {
            // A host that keeps handles private signs in with the discoverable ceremony only, so a
            // passkey the authenticator can't offer by itself could never be used. Ask for one it can.
            passkeys.ResidentKey = DiscoverableResidentKey;
        }
        registry.AddPasskeys(passkeys).AddPasskeySignUp(site.SignUp);
        if (site.DeviceLinking.Enabled && !registry.Contains<IDeviceLinking>())
        {
            registry.AddDeviceLinking(site.DeviceLinking);
        }

        services.AddSingleton(site);
        services.AddSingleton(passkeys);
        // Configured actor client ids aren't sign-up handles, whichever of this and AddOidcProvider is called first (#158).
        ActorClientHandles.Reserve(services);
        services.AddSingleton(new AccountRegistry(registry));
        // The pages load the module and stylesheet with a content version, read once from the host's web root (bam.useraccounts#82).
        services.TryAddSingleton(provider => AccountAssets.From(provider.GetRequiredService<IWebHostEnvironment>().WebRootFileProvider));
        services.AddTransient<IPasskeySignUp>(_ => registry.Get<IPasskeySignUp>());
        services.AddTransient<IPasskeyCeremony>(_ => registry.Get<IPasskeyCeremony>());
        services.AddTransient<IPasskeyInventory>(_ => registry.Get<IPasskeyInventory>());
        services.AddTransient<IKeySetHandover>(_ => registry.Get<IKeySetHandover>());
        services.AddTransient<IKeySetRecovery>(_ => registry.Get<IKeySetRecovery>());
        if (site.DeviceLinking.Enabled)
        {
            services.AddTransient<IDeviceLinking>(_ => registry.Get<IDeviceLinking>());
        }
        // The manage page resolves the key set once per view; a host that already binds the registrar keeps its binding.
        services.TryAddTransient<IPublicKeySetRegistrar>(_ => registry.Get<IPublicKeySetRegistrar>());
        services.AddTransient<IPasskeyCredentialRepository>(_ => registry.Get<IPasskeyCredentialRepository>());
        // One clock for sessions, the passkey services and the OpenID provider: the registry's TimeProvider when it binds one
        // (as PasskeysServiceRegistration reads it), else the system clock.  It replaces the framework's default System clock
        // that an earlier AddAuthentication registers; a clock the host added itself is kept and checked at startup.
        AccountClock.Register(services, registry);
        services.AddScoped<AccountSession>();
        // Adding or removing a passkey needs a recent passkey sign-in, on the same clock (bam.useraccounts#192).
        services.AddSingleton<RecentSignIn>();

        services.AddAuthentication(options => options.DefaultScheme ??= AccountCookieOptions.Scheme)
            .AddCookie(AccountCookieOptions.Scheme, options => ConfigureCookie(options, site));
        services.AddAuthorization(options => options.AddPolicy(Policy, policy => policy
            .AddAuthenticationSchemes(AccountCookieOptions.Scheme)
            .RequireAuthenticatedUser()
            .RequireClaim(AccountClaims.Handle)
            .RequireClaim(AccountClaims.CredentialId)));
        services.AddCascadingAuthenticationState();
        services.AddRateLimiter(options => ConfigureRateLimiter(options, site.RateLimits));
        return services;
    }

    /// <summary>
    /// Adds the rate limiter, authentication and authorization middleware, in that order, after
    /// checking the registry (see <see cref="VerifyPrerequisites"/>).  Call it after
    /// <c>UseForwardedHeaders</c> on a host behind a proxy, so limits are per visitor.
    /// </summary>
    /// <param name="app">The host's pipeline.</param>
    /// <returns>The pipeline.</returns>
    public static IApplicationBuilder UsePasskeyAccounts(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        VerifyPrerequisites(app.ApplicationServices);
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        return app;
    }

    /// <summary>
    /// Throws <see cref="InvalidOperationException"/> listing every bam binding the account
    /// template needs and cannot resolve, so a host learns of all of them at startup instead of
    /// one per request.
    /// </summary>
    /// <param name="services">The host's built service provider.</param>
    public static void VerifyPrerequisites(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        AccountRegistry holder = services.GetService<AccountRegistry>()
            ?? throw new InvalidOperationException("Call AddPasskeyAccounts before UsePasskeyAccounts or MapPasskeyAccounts.");
        ServiceRegistry registry = holder.Registry;
        List<string> problems = new List<string>();
        RequireBinding<IPublicKeySetRegistrar>(registry, problems);
        RequireBinding<IUserAccountService>(registry, problems);
        RequireBinding<IProfileRepository>(registry, problems);
        if (problems.Count == 0)
        {
            RequireResolvable<IPasskeyCredentialRepository>(registry, problems);
            RequireResolvable<IPasskeyCeremony>(registry, problems);
            RequireResolvable<IPasskeySignUp>(registry, problems);
            RequireResolvable<IPasskeyInventory>(registry, problems);
            RequireResolvable<IKeySetHandover>(registry, problems);
            RequireResolvable<IKeySetRecovery>(registry, problems);
            AccountSiteOptions? site = services.GetService<AccountSiteOptions>();
            if (site is not null && site.DeviceLinking.Enabled)
            {
                RequireResolvable<IDeviceLinking>(registry, problems);
            }
        }
        AccountClock.Check(services, registry, problems);
        if (problems.Count > 0)
        {
            throw new InvalidOperationException("The passkey account template cannot start. " + string.Join(" ", problems));
        }
    }

    private static void RequireBinding<TService>(ServiceRegistry registry, List<string> problems)
    {
        if (!registry.Contains<TService>())
        {
            problems.Add($"The ServiceRegistry has no binding for {typeof(TService).Name}.");
        }
    }

    private static void RequireResolvable<TService>(ServiceRegistry registry, List<string> problems)
    {
        try
        {
            if (registry.Get<TService>() is null)
            {
                problems.Add($"The ServiceRegistry resolved {typeof(TService).Name} to null.");
            }
        }
        catch (Exception e)
        {
            problems.Add($"The ServiceRegistry cannot construct {typeof(TService).Name}: {e.GetBaseException().Message}");
        }
    }

    private static void ConfigureCookie(CookieAuthenticationOptions options, AccountSiteOptions site)
    {
        options.Cookie.Name = site.Cookie.CookieName;
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = site.Cookie.SameSite;
        options.Cookie.IsEssential = true;
        options.ExpireTimeSpan = site.Cookie.SessionLifetime;
        options.SlidingExpiration = site.Cookie.SlidingExpiration;
        options.LoginPath = AccountRoutes.SignIn;
        options.AccessDeniedPath = AccountRoutes.SignIn;
        options.ReturnUrlParameter = "returnUrl";
        options.Events.OnValidatePrincipal = context => context.HttpContext.RequestServices.GetRequiredService<AccountSession>().ValidateAsync(context);
        options.Events.OnRedirectToLogin = context => RedirectOrRefuse(context, StatusCodes.Status401Unauthorized);
        options.Events.OnRedirectToAccessDenied = context => RedirectOrRefuse(context, StatusCodes.Status403Forbidden);
    }

    // A page request is sent to the sign-in page; an endpoint request (the browser module or a
    // native client) gets a status it can read instead of a redirect to HTML.
    private static Task RedirectOrRefuse(RedirectContext<CookieAuthenticationOptions> context, int statusCode)
    {
        if (AccountEndpoints.IsEndpointRequest(context.Request))
        {
            context.Response.StatusCode = statusCode;
            return Task.CompletedTask;
        }
        context.Response.Redirect(context.RedirectUri);
        return Task.CompletedTask;
    }

    private static void ConfigureRateLimiter(RateLimiterOptions options, AccountRateLimitOptions limits)
    {
        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        options.AddPolicy(AccountRateLimitOptions.AnonymousPolicy, context => Partition(context, limits, limits.PermitLimit));
        options.AddPolicy(AccountRateLimitOptions.AvailabilityPolicy, context => Partition(context, limits, limits.AvailabilityPermitLimit));
        options.AddPolicy(AccountRateLimitOptions.DeviceClaimPolicy, context => Partition(context, limits, limits.DeviceClaimPermitLimit));
    }

    /// <summary>
    /// The account limiters' partition for a request: one fixed window per client address, keyed by
    /// <see cref="ClientAddressPartition.For"/> so IPv6 counts by /64 (bam.useraccounts#149), as the OIDC limits do.
    /// </summary>
    internal static RateLimitPartition<string> Partition(HttpContext context, AccountRateLimitOptions limits, int permitLimit)
    {
        if (!limits.Enabled)
        {
            return RateLimitPartition.GetNoLimiter("unlimited");
        }
        string client = ClientAddressPartition.For(context.Connection.RemoteIpAddress);
        return RateLimitPartition.GetFixedWindowLimiter(client, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = permitLimit,
            Window = limits.Window,
            QueueLimit = 0,
            AutoReplenishment = true
        });
    }
}

/// <summary>Carries the host's bam registry through ASP.NET Core's container to <see cref="AccountWebRegistration.VerifyPrerequisites"/>.</summary>
internal sealed class AccountRegistry
{
    public AccountRegistry(ServiceRegistry registry)
    {
        Registry = registry;
    }

    public ServiceRegistry Registry { get; }
}
