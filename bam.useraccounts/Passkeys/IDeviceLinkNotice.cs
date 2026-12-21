using Bam.Encryption.WebAuthn;
using Bam.Logging;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Tells an account that a device was linked to it (threeheadz-tracker#77, decision D4).  Every
/// finished link is announced.  The account's own record of linked devices is
/// <see cref="IDeviceLinkRepository.FindApprovedBy"/>, which the manage page reads.
/// </summary>
public interface IDeviceLinkNotice
{
    /// <summary>Announces a finished link.  Never throws.</summary>
    /// <param name="personHandle">The account.</param>
    /// <param name="deviceName">The device's name.</param>
    /// <param name="credentialId">The passkey the device made.</param>
    void Linked(string personHandle, string deviceName, string credentialId);
}

/// <summary>The default <see cref="IDeviceLinkNotice"/>: a warning in the log, which the admin page's log stream shows.</summary>
public sealed class LogDeviceLinkNotice : IDeviceLinkNotice
{
    /// <inheritdoc />
    public void Linked(string personHandle, string deviceName, string credentialId)
    {
        Log.Warn("Device linked to {0}: \"{1}\" added passkey {2}", WebAuthnText.Printable(personHandle), WebAuthnText.Printable(deviceName), WebAuthnText.Printable(credentialId));
    }
}
