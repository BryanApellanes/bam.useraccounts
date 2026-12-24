using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// Fixed-window limits for the OpenID routes (bam.useraccounts#111): token and userinfo per client
/// address, checked before any proof is verified, and codes issued per signed-in person at authorize
/// (the bam.useraccounts#129 review).  They're checked in the handlers rather than by the rate-limiter
/// middleware so a refusal can carry an OAuth error body and <c>Retry-After</c>.  They follow
/// <see cref="AccountRateLimitOptions"/>, including <see cref="AccountRateLimitOptions.Enabled"/>.
/// </summary>
public sealed class OidcRequestLimits : IDisposable
{
    private readonly AccountRateLimitOptions _limits;
    private readonly PartitionedRateLimiter<string> _byAddress;
    private readonly PartitionedRateLimiter<string> _byPerson;

    /// <summary>Creates the limits.</summary>
    /// <param name="limits">The account template's rate-limit settings.</param>
    public OidcRequestLimits(AccountRateLimitOptions limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        _limits = limits;
        _byAddress = Create(limits.OidcPermitLimit, limits.Window);
        _byPerson = Create(limits.OidcAuthorizePermitLimitPerPerson, limits.Window);
    }

    /// <summary>How long a refused caller should wait.</summary>
    public TimeSpan RetryAfter => _limits.Window;

    /// <summary>Counts a token or userinfo request from the caller's address (IPv6 by /64, see <see cref="ClientAddressPartition"/>).</summary>
    /// <param name="context">The request.</param>
    /// <returns>Whether it's within the limit.</returns>
    public bool TryAddress(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return !_limits.Enabled || Acquire(_byAddress, ClientAddressPartition.For(context.Connection.RemoteIpAddress));
    }

    /// <summary>
    /// Counts an authorize attempt that would issue a person a code.  It is spent before the code store
    /// is asked, so an attempt refused there still counts: it limits attempts, not codes issued.
    /// </summary>
    /// <param name="handle">The person's handle.</param>
    /// <returns>Whether it's within the limit.</returns>
    public bool TryPerson(string handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return !_limits.Enabled || Acquire(_byPerson, handle);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _byAddress.Dispose();
        _byPerson.Dispose();
    }

    private static bool Acquire(PartitionedRateLimiter<string> limiter, string key)
    {
        using RateLimitLease lease = limiter.AttemptAcquire(key);
        return lease.IsAcquired;
    }

    private static PartitionedRateLimiter<string> Create(int permitLimit, TimeSpan window) =>
        PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = permitLimit,
            Window = window,
            QueueLimit = 0,
            AutoReplenishment = true,
        }));
}
