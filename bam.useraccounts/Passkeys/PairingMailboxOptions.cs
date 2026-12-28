namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The limits of device pairing over a link's mailbox (relay device pairing, bam.maui#117; bam.useraccounts#213),
/// under <see cref="DeviceLinkOptions.Pairing"/>.  Off unless <see cref="Enabled"/> is set: while it's off, opening a
/// <see cref="DeviceLinkPurpose.Pair"/> link is refused with <see cref="DeviceLinkRefusal.PairingDisabled"/>, and
/// ordinary links work as before.
/// </summary>
public sealed class PairingMailboxOptions
{
    /// <summary>Whether pairing links are offered.  Off by default; dev and test turn it on first.</summary>
    public bool Enabled { get; set; }

    /// <summary>How long the mailbox stays open after the link is approved.  Ten minutes by default.</summary>
    public TimeSpan PairingWindow { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long after the window closes the <c>Added</c> and <c>Chain</c> slots may still be written and read, and the
    /// new device may still confirm.  Five minutes by default.
    /// </summary>
    public TimeSpan ChainGrace { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Throws <see cref="InvalidOperationException"/> naming the first limit that is not usable.</summary>
    public void Validate()
    {
        if (PairingWindow <= TimeSpan.Zero || PairingWindow > TimeSpan.FromHours(1))
        {
            throw new InvalidOperationException("DeviceLinkOptions.Pairing.PairingWindow must be more than zero and at most an hour.");
        }
        if (ChainGrace < TimeSpan.Zero || ChainGrace > TimeSpan.FromHours(1))
        {
            throw new InvalidOperationException("DeviceLinkOptions.Pairing.ChainGrace must be zero or more and at most an hour.");
        }
    }
}
