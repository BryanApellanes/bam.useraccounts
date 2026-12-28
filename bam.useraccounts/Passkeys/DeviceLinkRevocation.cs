using Bam.DependencyInjection;
using Bam.Encryption.WebAuthn;
using Bam.Logging;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Ends a person's approved, unfinished device links when one of their passkeys leaves the account
/// (bam.useraccounts#196): plain removal (<see cref="PasskeyInventory"/>), key-set handover
/// (<see cref="KeySetHandover"/>) and lost-device recovery (<see cref="KeySetRecovery"/>).  A link
/// ended this way is <see cref="DeviceLinkState.Denied"/>, so the new device is answered as for any
/// other ended link, and finishing it adds no passkey.  A pairing link whose <c>Added</c> was written isn't ended:
/// its passkey is withheld (<see cref="DeviceLinkRecord.DeniedUtc"/>), as a deny does, so the pairing state and the new
/// device's keys stay (bam.useraccounts#213).  Links that already finished, ended or are still waiting for approval are
/// left as they are, as are other people's links.
/// </summary>
public sealed class DeviceLinkRevocation
{
    private readonly IDeviceLinkRepository _links;
    private readonly TimeProvider _clock;

    /// <summary>Initializes the revocation over link custody and the host's clock.</summary>
    /// <param name="links">Device link custody.</param>
    /// <param name="clock">The clock an ended link's time is stamped with.</param>
    public DeviceLinkRevocation(IDeviceLinkRepository links, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(links);
        ArgumentNullException.ThrowIfNull(clock);
        _links = links;
        _clock = clock;
    }

    /// <summary>
    /// The revocation over the registry's link custody and clock, or null when the registry holds no
    /// <see cref="IDeviceLinkRepository"/> (device linking isn't on, so there are no links to end).
    /// </summary>
    /// <param name="registry">The host registry.</param>
    /// <returns>The revocation, or null.</returns>
    public static DeviceLinkRevocation? From(ServiceRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        return registry.Contains<IDeviceLinkRepository>() ? new DeviceLinkRevocation(registry.Get<IDeviceLinkRepository>(), RegistryClock.From(registry)) : null;
    }

    /// <summary>
    /// Ends every approved, unfinished link <paramref name="personHandle"/> approved, because
    /// <paramref name="removedCredentialId"/> left the account.  Never throws: a fault is logged, and
    /// the removal it follows stands.
    /// </summary>
    /// <param name="personHandle">The person whose passkey was removed.</param>
    /// <param name="removedCredentialId">The removed passkey, for the log.</param>
    /// <returns>How many links were ended.</returns>
    public int PasskeyRemoved(string personHandle, string removedCredentialId)
    {
        if (string.IsNullOrWhiteSpace(personHandle))
        {
            return 0;
        }
        IReadOnlyList<DeviceLinkRecord> approved;
        try
        {
            approved = _links.FindApprovedBy(personHandle);
        }
        catch (Exception e)
        {
            Log.Warn("Finding the device links of {0} to end after passkey {1} was removed failed: {2}", WebAuthnText.Printable(personHandle), WebAuthnText.Printable(removedCredentialId),
                WebAuthnText.Printable(e.Message, PasskeyVerification.MaxDetailLength));
            return 0;
        }
        int ended = 0;
        foreach (DeviceLinkRecord record in approved)
        {
            // One link at a time, so a fault on one still ends the others.
            try
            {
                if (record.CurrentState() != DeviceLinkState.Approved)
                {
                    continue;
                }
                if (record.CurrentPurpose() == DeviceLinkPurpose.Pair && record.AddedUtc is not null)
                {
                    if (Withhold(record))
                    {
                        ended++;
                        Log.Info("Device link {0} of {1}: passkey withheld, passkey {2} was removed", record.LinkId, WebAuthnText.Printable(personHandle), WebAuthnText.Printable(removedCredentialId));
                    }
                    continue;
                }
                // Forward only: a link the device finished first stays finished, and the device can't move this one back.
                if (End(_links, record, DeviceLinkState.Denied, _clock.GetUtcNow().UtcDateTime))
                {
                    ended++;
                    Log.Info("Device link {0} of {1} ended: passkey {2} was removed", record.LinkId, WebAuthnText.Printable(personHandle), WebAuthnText.Printable(removedCredentialId));
                    continue;
                }
                // Refused: if the pairing's Added was written meanwhile, withhold the passkey instead of ending the pairing.
                DeviceLinkRecord? stored = _links.Find(record.LinkId);
                if (stored is not null && stored.CurrentState() == DeviceLinkState.Approved && stored.CurrentPurpose() == DeviceLinkPurpose.Pair && stored.AddedUtc is not null
                    && Withhold(stored))
                {
                    ended++;
                    Log.Info("Device link {0} of {1}: passkey withheld, passkey {2} was removed", record.LinkId, WebAuthnText.Printable(personHandle), WebAuthnText.Printable(removedCredentialId));
                }
            }
            catch (Exception e)
            {
                Log.Warn("Ending device link {0} of {1} after passkey {2} was removed failed: {3}", record.LinkId, WebAuthnText.Printable(personHandle), WebAuthnText.Printable(removedCredentialId),
                    WebAuthnText.Printable(e.Message, PasskeyVerification.MaxDetailLength));
            }
        }
        return ended;
    }

    // Sets the pairing link's withhold mark; true when this call set it.  A mark already there counts as done elsewhere.
    private bool Withhold(DeviceLinkRecord record)
    {
        if (record.DeniedUtc is not null)
        {
            return false;
        }
        record.DeniedUtc = _clock.GetUtcNow().UtcDateTime;
        return _links.Update(record);
    }

    /// <summary>Ends a link in custody; false when the store refused, because the link had already ended elsewhere.</summary>
    internal static bool End(IDeviceLinkRepository links, DeviceLinkRecord record, DeviceLinkState state, DateTime now)
    {
        record.State = state.ToString();
        record.EndedUtc = now;
        record.EndToken = Base64UrlEncoder.Default.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        record.ApprovalCeremonyId = null;
        record.ApprovalHandle = null;
        return links.Update(record);
    }
}
