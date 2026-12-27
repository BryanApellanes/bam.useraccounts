using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Whether an account session's last passkey sign-in is recent enough for a sensitive change (bam.useraccounts#192):
/// its <c>auth_time</c> is no older than <see cref="AccountSiteOptions.RecentSignInLimit"/> on the host's clock.  Only a
/// passkey ceremony sets <c>auth_time</c> (sign-in, sign-up, a device finishing a link); the cookie handler's routine
/// revalidation and renewal keep it as it was, so they never make a session recent.
/// </summary>
public sealed class RecentSignIn
{
    private readonly AccountSiteOptions _site;
    private readonly TimeProvider _clock;

    /// <summary>Initializes the check over the host's options and its clock.</summary>
    /// <param name="site">The host's account options.</param>
    /// <param name="clock">The host's clock, the one sessions stamp <c>auth_time</c> with.</param>
    public RecentSignIn(AccountSiteOptions site, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(clock);
        _site = site;
        _clock = clock;
    }

    /// <summary>The limit: <see cref="AccountSiteOptions.RecentSignInLimit"/>.</summary>
    public TimeSpan Limit => _site.RecentSignInLimit;

    /// <summary>
    /// Whether the principal is an account session whose passkey sign-in is at most <see cref="Limit"/> old.  A session
    /// without a readable <c>auth_time</c>, or one stamped later than now (the clock was set back), is not recent.  Ages
    /// are counted in whole seconds, as <c>auth_time</c> is.
    /// </summary>
    /// <param name="principal">The request's user.</param>
    /// <returns>True when the sign-in is recent.</returns>
    public bool IsRecent(ClaimsPrincipal? principal)
    {
        DateTimeOffset? signedInAt = AccountPrincipal.AuthenticationTime(principal);
        if (signedInAt is null)
        {
            return false;
        }
        // In whole seconds, the precision auth_time is stamped with.
        long age = _clock.GetUtcNow().ToUnixTimeSeconds() - signedInAt.Value.ToUnixTimeSeconds();
        return age >= 0 && age <= (long)Limit.TotalSeconds;
    }

    /// <summary>
    /// The refusal a request gets when its session's sign-in isn't recent: 403 with
    /// <see cref="AccountErrorCodes.RecentSignInRequired"/> and the host's <see cref="AccountStrings.RecentSignInRequiredMessage"/>.
    /// The page asks for a passkey and sends the request again.
    /// </summary>
    /// <returns>The refusal.</returns>
    public IResult Refusal()
    {
        return AccountEndpoints.Refusal(StatusCodes.Status403Forbidden, AccountErrorCodes.RecentSignInRequired, _site.Strings.RecentSignInRequiredMessage);
    }
}

/// <summary>Endpoint conventions for <see cref="RecentSignIn"/>.</summary>
public static class RecentSignInConventions
{
    /// <summary>
    /// Refuses the endpoint with <see cref="RecentSignIn.Refusal"/> unless the request's session signed in with a passkey
    /// within <see cref="AccountSiteOptions.RecentSignInLimit"/>.  Put it on an endpoint that already requires the account
    /// session, so a request with no session is still answered as not signed in.
    /// <para>
    /// It is an endpoint filter, so it applies to minimal-API and controller endpoints only.  Razor component endpoints
    /// (<c>MapRazorComponents</c>) never run endpoint filters, so on a page it would do nothing: a page calls
    /// <see cref="RecentSignIn.IsRecent"/> with the request's user instead.
    /// </para>
    /// </summary>
    /// <typeparam name="TBuilder">The endpoint builder.</typeparam>
    /// <param name="builder">The endpoint.</param>
    /// <returns>The builder, for further conventions.</returns>
    public static TBuilder RequireRecentSignIn<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.AddEndpointFilter(async (invocation, next) =>
        {
            RecentSignIn recent = invocation.HttpContext.RequestServices.GetRequiredService<RecentSignIn>();
            if (!recent.IsRecent(invocation.HttpContext.User))
            {
                return recent.Refusal();
            }
            return await next(invocation);
        });
        return builder;
    }
}
