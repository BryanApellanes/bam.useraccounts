namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The life of a device link (threeheadz-tracker#77, RFC 8628's device-authorization shape): a
/// device that isn't signed in opens a link and shows its code; a signed-in person enters the code,
/// sees the device, and approves it with a user-verified passkey; the new device then makes its own
/// passkey for that account and signs in.  A link moves only forward: Pending, Approved, Consumed,
/// or Denied, Expired or Locked.  Implementations never throw on client input.
/// </summary>
public interface IDeviceLinking
{
    /// <summary>
    /// Opens a link for a device that isn't signed in.  Anonymous: the host must rate-limit it.  A
    /// <see cref="DeviceLinkPurpose.Pair"/> link is refused with <see cref="DeviceLinkRefusal.PairingDisabled"/> while
    /// pairing is off.
    /// </summary>
    /// <param name="deviceName">The name the device gives itself.</param>
    /// <param name="platform">The coarse platform it runs on.</param>
    /// <param name="purpose">What the link is for; fixed from here on.</param>
    DeviceLinkOpened Open(string? deviceName, string? platform, DeviceLinkPurpose purpose = DeviceLinkPurpose.Passkey);

    /// <summary>
    /// Looks up a pending link by its code for a signed-in person.  A wrong code counts against
    /// <paramref name="sessionKey"/>; too many lock that session out of linking for a while.
    /// </summary>
    /// <param name="personHandle">The signed-in person's handle, from the session.</param>
    /// <param name="code">The code as typed.</param>
    /// <param name="sessionKey">What identifies the session, for the lockout.</param>
    DeviceLinkPreview Preview(string personHandle, string? code, string sessionKey);

    /// <summary>
    /// Begins approving the link the code names: assertion options for the person's own passkeys,
    /// user verification required, whose ceremony id the approval must echo.  Counts wrong codes as
    /// <see cref="Preview"/> does.
    /// </summary>
    /// <param name="personHandle">The signed-in person's handle, from the session.</param>
    /// <param name="code">The code as typed.</param>
    /// <param name="sessionKey">What identifies the session, for the lockout.</param>
    /// <param name="pairing">Whether the caller is approving a pairing.  It must match the link's purpose, either way,
    /// or the approval is refused with <see cref="DeviceLinkRefusal.PurposeMismatch"/> before any passkey prompt.</param>
    DeviceLinkApprovalStart BeginApproval(string personHandle, string? code, string sessionKey, bool pairing = false);

    /// <summary>
    /// Approves the link with the assertion begun by <see cref="BeginApproval"/>.  Refused unless
    /// <paramref name="personHandle"/> began this link's approval, the assertion verifies against the
    /// ceremony that begin recorded, belongs to <paramref name="personHandle"/> and reports user
    /// verification: a session cookie alone never approves a link.  The ceremony comes from the link,
    /// so the client sends the platform's assertion as it is; if the assertion names a ceremony
    /// anyway, it must be this one.  Each begin allows one complete, whatever its outcome.
    /// </summary>
    /// <param name="personHandle">The signed-in person's handle, from the session.</param>
    /// <param name="linkId">The link.</param>
    /// <param name="response">The browser's assertion, with or without a ceremony id.</param>
    /// <param name="pairing">The same flag as at begin; checked against the link's purpose again.</param>
    DeviceLinkDecision CompleteApproval(string personHandle, string? linkId, PasskeyAssertionResponse? response, bool pairing = false);

    /// <summary>
    /// Denies a link: a pending one, or one this person approved that hasn't finished.  On a pairing link written
    /// <c>Added</c>, a deny isn't an end: it records <see cref="DeviceLinkRecord.DeniedUtc"/> and withholds the passkey
    /// (confirm, claim and finish refuse), and leaves the pairing state alone.  After finish it answers
    /// <see cref="DeviceLinkRefusal.Used"/>: the link was used up, and its passkey may exist (registration can still fail after that).
    /// </summary>
    /// <param name="personHandle">The signed-in person's handle, from the session.</param>
    /// <param name="linkId">The link.</param>
    DeviceLinkDecision Deny(string personHandle, string? linkId);

    /// <summary>
    /// The new device asks whether its link was approved.  Needs the link secret.  Once approved,
    /// returns creation options for the approved account (additional registration, so the device's
    /// own authenticator is excluded if it already has a passkey there).  A pairing link answers
    /// <see cref="DeviceLinkRefusal.NotPaired"/> until the pairing is confirmed.
    /// </summary>
    /// <param name="linkId">The link.</param>
    /// <param name="linkSecret">The secret from <see cref="Open"/>.</param>
    DeviceLinkClaim Claim(string? linkId, string? linkSecret);

    /// <summary>
    /// The new device finishes: its passkey is registered for the approved account and the link is
    /// used up, whatever the outcome.  Only ever adds a passkey to an existing account; it never
    /// creates one, so linking works where sign-up is closed.
    /// </summary>
    /// <param name="linkId">The link.</param>
    /// <param name="linkSecret">The secret from <see cref="Open"/>.</param>
    /// <param name="response">The browser's registration response.</param>
    /// <param name="passkeyName">A name for the new passkey, or null.</param>
    DeviceLinkFinished Finish(string? linkId, string? linkSecret, PasskeyRegistrationResponse? response, string? passkeyName);

    /// <summary>The links a person approved, newest first.</summary>
    /// <param name="personHandle">The person's handle.</param>
    IReadOnlyList<DeviceLinkRecord> LinkedBy(string personHandle);
}
