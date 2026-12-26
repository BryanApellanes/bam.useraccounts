using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// Keeps configured actor client ids out of sign-up (bam.useraccounts#158).  An actor client (<c>private_key_jwt</c>)
/// authenticates with the key set registered under its client id as a handle.  On a host that passes one registry to both
/// <c>AddPasskeyAccounts</c> and <c>AddOidcProvider</c>, a person's sign-up registers key sets by handle in the registry the
/// provider reads, so whoever took a configured actor client id as a handle could pass as that client.  Both registrations
/// call <see cref="Reserve"/>; whichever runs second finds the other's options and adds each actor client id to
/// <see cref="SignUpPolicy.ReservedHandles"/>, the policy sign-up reads.  This stops new sign-ups only, for clients configured
/// in <see cref="OidcIssuerOptions.Clients"/>; a person who already holds the id, or a client from a host's own
/// <see cref="IOidcClientStore"/>, is caught when the client authenticates (<see cref="AccountPersonHandles"/>).
/// </summary>
internal static class ActorClientHandles
{
    /// <summary>Adds every configured actor client id to the account site's reserved handles, once both are registered.</summary>
    /// <param name="services">The host's service collection.</param>
    public static void Reserve(IServiceCollection services)
    {
        AccountSiteOptions? site = Instance<AccountSiteOptions>(services);
        OidcIssuerOptions? issuer = Instance<OidcIssuerOptions>(services);
        if (site is null || issuer is null)
        {
            return;
        }
        foreach (OidcClientRecord client in issuer.Clients)
        {
            if (client.TokenEndpointAuthMethod != OidcClientRecord.ActorClient)
            {
                continue;
            }
            string handle = SignUpPolicy.NormalizeHandle(client.ClientId);
            if (handle.Length > 0 && !site.SignUp.ReservedHandles.Contains(handle, StringComparer.OrdinalIgnoreCase))
            {
                site.SignUp.ReservedHandles.Add(handle);
            }
        }
    }

    private static T? Instance<T>(IServiceCollection services) where T : class
    {
        return services.LastOrDefault(descriptor => descriptor.ServiceType == typeof(T) && !descriptor.IsKeyedService)?.ImplementationInstance as T;
    }
}
