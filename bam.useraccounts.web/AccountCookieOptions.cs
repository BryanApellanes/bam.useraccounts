using Microsoft.AspNetCore.Http;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The account session cookie.  It is always <c>HttpOnly</c> and <c>Secure</c>; these are the
/// settings a host may change.
/// </summary>
public sealed class AccountCookieOptions
{
    /// <summary>The authentication scheme the account session is issued under.</summary>
    public const string Scheme = "Bam.Account";

    /// <summary>The cookie's name.</summary>
    public string CookieName { get; set; } = ".Bam.Account";

    /// <summary>How long a session lasts without use.  Defaults to 14 days.</summary>
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>Whether use extends the session.  Defaults to true.</summary>
    public bool SlidingExpiration { get; set; } = true;

    /// <summary>
    /// How often a session's passkey is checked against the credential store.  A session whose
    /// passkey was removed ends at the first request after this interval.  Zero checks on every
    /// request.  Defaults to 5 minutes.
    /// </summary>
    public TimeSpan RevalidateEvery { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>The cookie's SameSite mode: <see cref="SameSiteMode.Lax"/> (default) or <see cref="SameSiteMode.Strict"/>.</summary>
    public SameSiteMode SameSite { get; set; } = SameSiteMode.Lax;

    /// <summary>Throws <see cref="InvalidOperationException"/> naming the first setting that is not usable.</summary>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(CookieName))
        {
            throw new InvalidOperationException("AccountCookieOptions.CookieName is required.");
        }
        if (SessionLifetime <= TimeSpan.Zero)
        {
            throw new InvalidOperationException("AccountCookieOptions.SessionLifetime must be positive.");
        }
        if (RevalidateEvery < TimeSpan.Zero)
        {
            throw new InvalidOperationException("AccountCookieOptions.RevalidateEvery must not be negative.");
        }
        if (SameSite != SameSiteMode.Lax && SameSite != SameSiteMode.Strict)
        {
            throw new InvalidOperationException("AccountCookieOptions.SameSite must be Lax or Strict: the session cookie is never sent on cross-site requests.");
        }
    }
}

/// <summary>Fixed-window, per-client-address limits on the anonymous account endpoints.</summary>
public sealed class AccountRateLimitOptions
{
    /// <summary>The rate-limiter policy on the sign-up and sign-in endpoints.</summary>
    public const string AnonymousPolicy = "account-anonymous";

    /// <summary>The rate-limiter policy on the handle availability check.</summary>
    public const string AvailabilityPolicy = "account-availability";

    /// <summary>
    /// The rate-limiter policy on a linking device's <c>claim</c> polls (bam.useraccounts#84).  Polls have their own count,
    /// so a device waiting for approval can't use up the sign-in limit the approving browser on the same address needs.
    /// </summary>
    public const string DeviceClaimPolicy = "account-device-claim";

    /// <summary>Whether the limits apply.  Defaults to true; a host limiting at its proxy may turn them off.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Sign-up and sign-in requests allowed per client address per window.  Defaults to 10.</summary>
    public int PermitLimit { get; set; } = 10;

    /// <summary>Availability checks allowed per client address per window.  Defaults to 30.</summary>
    public int AvailabilityPermitLimit { get; set; } = 30;

    /// <summary>
    /// Device-link claim polls allowed per client address per window.  Defaults to 30: a device polls every 5 seconds
    /// (12 a minute), so two devices linking behind one address still fit, with headroom.
    /// </summary>
    public int DeviceClaimPermitLimit { get; set; } = 30;

    /// <summary>
    /// OpenID token and userinfo requests allowed per client address per window (bam.useraccounts#111).  Defaults to
    /// 60.  Counted before any proof is verified, so making DPoP keys isn't free.
    /// </summary>
    public int OidcPermitLimit { get; set; } = 60;

    /// <summary>
    /// OpenID authorization attempts that would issue one signed-in person a code, per window
    /// (bam.useraccounts#111, the #129 review); an attempt the code store refuses still counts.  Defaults to 30.  Redeemed codes are remembered to catch reuse, so this, not
    /// <c>MaxLiveCodesPerPerson</c>, bounds a person who redeems every code.
    /// </summary>
    public int OidcAuthorizePermitLimitPerPerson { get; set; } = 30;

    /// <summary>
    /// OpenID client registrations allowed per client address per day (bam.useraccounts#113).  Defaults to 10.  The
    /// window is a day, not <see cref="Window"/>.
    /// </summary>
    public int OidcRegistrationsPerAddressPerDay { get; set; } = 10;

    /// <summary>
    /// OpenID client registrations allowed per day from everyone together (bam.useraccounts#113).  Defaults to 100.
    /// With registered clients deleted after 30 days unused, this also bounds how many the store can hold.
    /// </summary>
    public int OidcRegistrationsPerDay { get; set; } = 100;

    /// <summary>The window.  Defaults to one minute.</summary>
    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Throws <see cref="InvalidOperationException"/> naming the first setting that is not usable.</summary>
    public void Validate()
    {
        if (PermitLimit < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.PermitLimit must be at least 1.");
        }
        if (AvailabilityPermitLimit < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.AvailabilityPermitLimit must be at least 1.");
        }
        if (DeviceClaimPermitLimit < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.DeviceClaimPermitLimit must be at least 1.");
        }
        if (OidcPermitLimit < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.OidcPermitLimit must be at least 1.");
        }
        if (OidcAuthorizePermitLimitPerPerson < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.OidcAuthorizePermitLimitPerPerson must be at least 1.");
        }
        if (OidcRegistrationsPerAddressPerDay < 1)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.OidcRegistrationsPerAddressPerDay must be at least 1.");
        }
        if (OidcRegistrationsPerDay < OidcRegistrationsPerAddressPerDay)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.OidcRegistrationsPerDay must be at least OidcRegistrationsPerAddressPerDay.");
        }
        if (Window <= TimeSpan.Zero)
        {
            throw new InvalidOperationException("AccountRateLimitOptions.Window must be positive.");
        }
    }
}
