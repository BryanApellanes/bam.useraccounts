namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The limits of device linking (threeheadz-tracker#77): how long a code lives, how long an approved
/// link waits for its device, how often that device may ask, and when wrong entries lock a link or a
/// session.  Linking is off unless <see cref="Enabled"/> is set; a host that leaves it off maps no
/// link routes at all.
/// </summary>
public sealed class DeviceLinkOptions
{
    /// <summary>Whether device linking is offered.  Off by default.</summary>
    public bool Enabled { get; set; }

    /// <summary>How long a link request, and so its code, can be approved.  Ten minutes by default.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>How long an approved link waits for its device to claim and finish it.  Five minutes by default.</summary>
    public TimeSpan ClaimWindow { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How often the requesting device is told to ask whether the link was approved.  Five seconds by default.  The web
    /// host limits these polls per address (<c>AccountRateLimitOptions.DeviceClaimPermitLimit</c>, 30 a minute); a
    /// shorter interval needs a higher limit there.
    /// </summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Wrong link secrets that lock a link for good.  Five by default.</summary>
    public int MaxWrongSecrets { get; set; } = 5;

    /// <summary>Wrong codes one signed-in session may enter before it is locked out of linking.  Five by default.</summary>
    public int MaxWrongCodes { get; set; } = 5;

    /// <summary>How long a session that entered too many wrong codes stays locked out.  Fifteen minutes by default.</summary>
    public TimeSpan SessionLockout { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Device pairing over a link's mailbox (relay device pairing, bam.useraccounts#213).  Off by default; while it's
    /// off, a <see cref="DeviceLinkPurpose.Pair"/> link can't be opened.
    /// </summary>
    public PairingMailboxOptions Pairing { get; set; } = new PairingMailboxOptions();

    /// <summary>Throws <see cref="InvalidOperationException"/> naming the first limit that is not usable.</summary>
    public void Validate()
    {
        if (Lifetime <= TimeSpan.Zero || Lifetime > TimeSpan.FromHours(1))
        {
            throw new InvalidOperationException("DeviceLinkOptions.Lifetime must be more than zero and at most an hour.");
        }
        if (ClaimWindow <= TimeSpan.Zero || ClaimWindow > TimeSpan.FromHours(1))
        {
            throw new InvalidOperationException("DeviceLinkOptions.ClaimWindow must be more than zero and at most an hour.");
        }
        if (PollInterval < TimeSpan.FromSeconds(1) || PollInterval > TimeSpan.FromMinutes(1))
        {
            throw new InvalidOperationException("DeviceLinkOptions.PollInterval must be between one second and one minute.");
        }
        if (MaxWrongSecrets < 1 || MaxWrongCodes < 1)
        {
            throw new InvalidOperationException("DeviceLinkOptions.MaxWrongSecrets and MaxWrongCodes must be at least 1.");
        }
        if (SessionLockout <= TimeSpan.Zero)
        {
            throw new InvalidOperationException("DeviceLinkOptions.SessionLockout must be more than zero.");
        }
        if (Pairing is null)
        {
            throw new InvalidOperationException("DeviceLinkOptions.Pairing must be set.");
        }
        Pairing.Validate();
    }
}
