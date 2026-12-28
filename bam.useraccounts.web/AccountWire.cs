using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Web;

// The JSON bodies of the account endpoints (camelCase on the wire).  The browser module and
// non-browser clients (a native app) speak exactly these shapes.

/// <summary>Body of <c>registration/complete</c>: the sign-up form again, plus the browser's registration response.</summary>
public sealed class RegistrationCompleteRequest
{
    /// <summary>The handle sent at begin.</summary>
    public string? Handle { get; set; }

    /// <summary>The display name sent at begin.</summary>
    public string? DisplayName { get; set; }

    /// <summary>The email sent at begin, if any.</summary>
    public string? Email { get; set; }

    /// <summary>The invite code sent at begin, if any.</summary>
    public string? InviteCode { get; set; }

    /// <summary>The ceremony id <c>registration/begin</c> returned; without it nothing completes (bam.useraccounts#23).</summary>
    public string? CeremonyId { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the created credential.</summary>
    public PasskeyRegistrationResponse? Credential { get; set; }

    /// <summary>
    /// Where to go after sign-up when no post-sign-up step names a page; used only when it is a path on this site
    /// (bam.useraccounts#85).  Carried from the sign-in page through the sign-up link.
    /// </summary>
    public string? ReturnUrl { get; set; }
}

/// <summary>Body of <c>assertion/begin</c>.</summary>
public sealed class AssertionBeginRequest
{
    /// <summary>The handle to sign in as, or null/blank to let the authenticator offer its passkeys.</summary>
    public string? Handle { get; set; }
}

/// <summary>Body of <c>passkey/reauthentication/begin</c> (bam.useraccounts#192); the body may be omitted.</summary>
public sealed class ReauthenticationBeginRequest
{
    /// <summary>
    /// The credential id of the passkey this confirmation is for removing, or null (bam.useraccounts#203).  When it is
    /// one of the session's own passkeys it is left out of the options and can't complete the ceremony; when it is their
    /// only passkey, begin is refused with <see cref="AccountErrorCodes.LastPasskey"/>.  Any other id is ignored.
    /// </summary>
    public string? RemovingCredentialId { get; set; }
}

/// <summary>Body of <c>assertion/complete</c>.</summary>
public sealed class AssertionCompleteRequest
{
    /// <summary>The <c>ceremonyId</c> returned by <c>assertion/begin</c>.</summary>
    public string? CeremonyId { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the assertion.</summary>
    public PasskeyAssertionResponse? Credential { get; set; }

    /// <summary>Where to go after sign-in; used only when it is a path on this site.</summary>
    public string? ReturnUrl { get; set; }
}

/// <summary>Body of <c>passkeys/{id}/handover/begin</c> (bam.useraccounts#20).</summary>
public sealed class HandoverBeginRequest
{
    /// <summary>The passkey to move the key set to, or null for the passkey this session signed in with.</summary>
    public string? Heir { get; set; }
}

/// <summary>Body of <c>keyset/recovery/begin</c> (bam.protocol#85).</summary>
public sealed class RecoveryBeginRequest
{
    /// <summary>The lost key-set passkey to take out of sign-in, or null when it was already removed.</summary>
    public string? Removes { get; set; }

    /// <summary>The passkey to move the key set to, or null for the passkey this session signed in with.</summary>
    public string? Heir { get; set; }
}

/// <summary>Body of <c>keyset/recovery/complete</c>.</summary>
public sealed class RecoveryCompleteRequest
{
    /// <summary>The <c>recoveryId</c> returned by <c>keyset/recovery/begin</c>.</summary>
    public string? RecoveryId { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the assertion the heir made.</summary>
    public PasskeyAssertionResponse? Credential { get; set; }
}

/// <summary>Body of <c>passkeys/{id}/handover/complete</c>.</summary>
public sealed class HandoverCompleteRequest
{
    /// <summary>The <c>handoverId</c> returned by <c>handover/begin</c>.</summary>
    public string? HandoverId { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the assertion the passkey being removed made.</summary>
    public PasskeyAssertionResponse? Credential { get; set; }
}

/// <summary>Body of <c>additional/complete</c>.</summary>
public sealed class AdditionalCompleteRequest
{
    /// <summary>The ceremony id <c>additional/begin</c> returned; without it nothing completes (bam.useraccounts#23).</summary>
    public string? CeremonyId { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the created credential.</summary>
    public PasskeyRegistrationResponse? Credential { get; set; }

    /// <summary>A name for the new passkey, or null.</summary>
    public string? Name { get; set; }
}

/// <summary>Body of <c>passkeys/{credentialId}/name</c>.</summary>
public sealed class RenameRequest
{
    /// <summary>The new name; blank clears it.</summary>
    public string? Name { get; set; }
}

/// <summary>Body of <c>profile</c>: the details for a profile that wasn't saved at sign-up.</summary>
public sealed class ProfileRequest
{
    /// <summary>The name to show; the handle when blank.</summary>
    public string? DisplayName { get; set; }

    /// <summary>The email address, or null. Required when the host's sign-up policy requires one.</summary>
    public string? Email { get; set; }
}

/// <summary>Every refusal: a coarse code a client can branch on and a message a person can read.</summary>
public sealed class AccountError
{
    /// <summary>The coarse code, one of <see cref="AccountErrorCodes"/>.</summary>
    public string Error { get; set; } = string.Empty;

    /// <summary>The host's wording for that code.</summary>
    public string Message { get; set; } = string.Empty;
}

/// <summary>
/// The values of <see cref="AccountError.Error"/>.  Sign-in and ceremony failures carry one code
/// each whatever the cause, so a response never says which check failed.
/// </summary>
public static class AccountErrorCodes
{
    /// <summary>The request was not well-formed JSON of the expected shape.</summary>
    public const string BadRequest = "BadRequest";

    /// <summary>The request lacked the <see cref="AccountRoutes.RequestHeader"/> header or came from an origin that is not this site's.</summary>
    public const string RequestRefused = "RequestRefused";

    /// <summary>The caller is not signed in.</summary>
    public const string NotSignedIn = "NotSignedIn";

    /// <summary>Sign-up is closed.</summary>
    public const string SignUpClosed = "SignUpClosed";

    /// <summary>An invite code is required and was missing or wrong.</summary>
    public const string InviteRequired = "InviteRequired";

    /// <summary>The handle does not fit the host's rules.</summary>
    public const string InvalidHandle = "InvalidHandle";

    /// <summary>The handle is taken (only reported when the host allows the availability check).</summary>
    public const string HandleTaken = "HandleTaken";

    /// <summary>An email address is required and was missing or malformed.</summary>
    public const string EmailRequired = "EmailRequired";

    /// <summary>Sign-up failed for a reason that is not disclosed.</summary>
    public const string SignUpFailed = "SignUpFailed";

    /// <summary>Sign-in failed.</summary>
    public const string SignInFailed = "SignInFailed";

    /// <summary>Adding a passkey failed.</summary>
    public const string PasskeyNotAdded = "PasskeyNotAdded";

    /// <summary>The person has no such passkey.</summary>
    public const string NotFound = "NotFound";

    /// <summary>The passkey is the person's only one and cannot be removed.</summary>
    public const string LastPasskey = "LastPasskey";

    /// <summary>
    /// The session's last passkey sign-in is older than <see cref="AccountSiteOptions.RecentSignInLimit"/>: ask for a passkey
    /// (<c>passkey/reauthentication/begin</c>, then <c>passkey/assertion/complete</c>) and send the request again.
    /// </summary>
    public const string RecentSignInRequired = "RecentSignInRequired";

    /// <summary>Too many requests from this address.</summary>
    public const string RateLimited = "RateLimited";

    /// <summary>The profile couldn't be saved; try again later.</summary>
    public const string ProfileNotSaved = "ProfileNotSaved";

    /// <summary>The passkey holds the account's key set: hand it over first, or remove it with <c>?keySet=keep</c>.</summary>
    public const string KeySetHandoverRequired = "KeySetHandoverRequired";

    /// <summary>A handover was asked for the person's only passkey.</summary>
    public const string LastCredential = "LastCredential";

    /// <summary>The heir isn't another registered passkey of this person.</summary>
    public const string InvalidHeir = "InvalidHeir";

    /// <summary>The passkey doesn't hold the key set; remove it with a plain <c>DELETE</c>.</summary>
    public const string NotKeySet = "NotKeySet";

    /// <summary>This host can't move a key set between passkeys; <c>DELETE ?keySet=keep</c> removes it.</summary>
    public const string RotationUnavailable = "RotationUnavailable";

    /// <summary>The <c>handoverId</c> is unknown, used or expired.</summary>
    public const string HandoverExpired = "HandoverExpired";

    /// <summary>The assertion didn't prove the move.</summary>
    public const string ProofRefused = "ProofRefused";

    /// <summary>The key set moved, or the passkey was removed, since the handover began.</summary>
    public const string KeySetChanged = "KeySetChanged";

    /// <summary>The heir was removed since the handover began.</summary>
    public const string HeirGone = "HeirGone";

    /// <summary>The heir passkey was registered too recently to recover the key set; the body carries <c>eligibleUtc</c>.</summary>
    public const string HeirTooNew = "HeirTooNew";

    /// <summary>A lost-device recovery is already waiting.</summary>
    public const string RecoveryPending = "RecoveryPending";

    /// <summary>A passkey still holds the key set: name it in <c>removes</c>, or hand the key set over with it.</summary>
    public const string RemovesRequired = "RemovesRequired";

    /// <summary>There is no key set to recover.</summary>
    public const string NoKeySet = "NoKeySet";

    /// <summary>No pending device link has that code, or that link id and secret.</summary>
    public const string DeviceLinkCodeInvalid = "DeviceLinkCodeInvalid";

    /// <summary>The device link was not approved, or not finished, in time.</summary>
    public const string DeviceLinkExpired = "DeviceLinkExpired";

    /// <summary>The device link was denied.</summary>
    public const string DeviceLinkDenied = "DeviceLinkDenied";

    /// <summary>Too many wrong secrets locked the link, or too many wrong codes locked this session out of linking.</summary>
    public const string DeviceLinkLocked = "DeviceLinkLocked";

    /// <summary>The device link was already used.</summary>
    public const string DeviceLinkUsed = "DeviceLinkUsed";

    /// <summary>The device link isn't approved yet; claim again after the interval.</summary>
    public const string DeviceLinkPending = "DeviceLinkPending";

    /// <summary>The approval's passkey check failed: it did not verify, was not this person's, or was not user-verified.</summary>
    public const string DeviceLinkApprovalRefused = "DeviceLinkApprovalRefused";

    /// <summary>An approval's <c>pairing</c> flag doesn't match the link's purpose, either way (bam.useraccounts#213).</summary>
    public const string DeviceLinkPurposeMismatch = "DeviceLinkPurposeMismatch";

    /// <summary>A claim or finish of a pairing link whose pairing isn't confirmed.</summary>
    public const string NotPaired = "NotPaired";

    /// <summary>This server doesn't pair devices (its pairing mailbox is off); ordinary links still work.</summary>
    public const string PairingDisabled = "PairingDisabled";

    /// <summary>The pairing window and its grace have ended.</summary>
    public const string PairingWindowClosed = "PairingWindowClosed";

    /// <summary>A pairing step came before the one it needs.</summary>
    public const string PairingOutOfOrder = "PairingOutOfOrder";

    /// <summary>The approver tried to end a pairing after writing <c>Added</c>.</summary>
    public const string PairingAlreadyAdded = "PairingAlreadyAdded";
}

/// <summary>The <see cref="AccountErrorCodes.HeirTooNew"/> refusal: the usual error body plus when the heir becomes old enough.</summary>
public sealed class HeirTooNewError
{
    /// <summary>Always <see cref="AccountErrorCodes.HeirTooNew"/>.</summary>
    public string Error { get; set; } = AccountErrorCodes.HeirTooNew;

    /// <summary>The host's message.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>When the heir can recover the key set.</summary>
    public DateTime EligibleUtc { get; set; }
}

/// <summary>Response of <c>registration/begin</c> and <c>additional/begin</c>.</summary>
public sealed class CreationOptionsResponse
{
    /// <summary>The options for <c>navigator.credentials.create</c> (<c>publicKey</c> member).</summary>
    public PasskeyCreationOptions Options { get; set; } = null!;

    /// <summary>The ceremony id to send back at <c>registration/complete</c> or <c>additional/complete</c>.</summary>
    public string CeremonyId { get; set; } = string.Empty;
}

/// <summary>Response of <c>assertion/begin</c>.</summary>
public sealed class RequestOptionsResponse
{
    /// <summary>The options for <c>navigator.credentials.get</c> (<c>publicKey</c> member).</summary>
    public PasskeyRequestOptions Options { get; set; } = null!;

    /// <summary>The ceremony id to send back at <c>assertion/complete</c>.</summary>
    public string CeremonyId { get; set; } = string.Empty;
}

/// <summary>Response of <c>registration/complete</c> and <c>assertion/complete</c>; the session cookie rides on the same response.</summary>
public sealed class SignedInResponse
{
    /// <summary>The signed-in person's handle.</summary>
    public string Handle { get; set; } = string.Empty;

    /// <summary>The person's display name.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Where the client should go next; always a path on this site.</summary>
    public string NextUrl { get; set; } = string.Empty;

    /// <summary>False when sign-up claimed the handle but the profile could not be written; true otherwise.</summary>
    public bool ProfileCreated { get; set; } = true;

    /// <summary>
    /// The person's lost-device recovery that is waiting to move the key set, or null.  Set on
    /// sign-in, when <see cref="NextUrl"/> is then the manage page: a client shows it and offers the
    /// cancel (<c>keyset/recovery/{id}/cancel</c>).
    /// </summary>
    public PendingRecoverySummary? PendingRecovery { get; set; }
}

/// <summary>Response of <c>passkeys/{id}/handover/begin</c>.</summary>
public sealed class HandoverBeginResponse
{
    /// <summary>Send back to <c>handover/complete</c>; works once, for as long as a ceremony does.</summary>
    public string HandoverId { get; set; } = string.Empty;

    /// <summary>Assertion options that allow only the passkey being removed.</summary>
    public PasskeyRequestOptions Options { get; set; } = null!;
}

/// <summary>Response of <c>keyset/recovery/begin</c>.</summary>
public sealed class RecoveryBeginResponse
{
    /// <summary>Send back to <c>keyset/recovery/complete</c>; works once, for as long as a ceremony does.  Also the waiting recovery's id.</summary>
    public string RecoveryId { get; set; } = string.Empty;

    /// <summary>Assertion options that allow only the heir, user verification required.</summary>
    public PasskeyRequestOptions Options { get; set; } = null!;
}

/// <summary>Response (202) of <c>keyset/recovery/complete</c>.</summary>
public sealed class RecoveryCompleteResponse
{
    /// <summary>Whether this session ended (it was signed in with the passkey taken out of sign-in).</summary>
    public bool SignedOut { get; set; }

    /// <summary>Where to go when <see cref="SignedOut"/>, else null.</summary>
    public string? NextUrl { get; set; }

    /// <summary>When the key set moves unless the recovery is canceled.</summary>
    public DateTime EffectiveUtc { get; set; }
}

/// <summary>A waiting lost-device recovery, as <c>GET passkeys</c> shows it.</summary>
public sealed class PendingRecoverySummary
{
    /// <summary>The recovery id, for <c>keyset/recovery/{id}/cancel</c>.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>The passkey that was taken out of sign-in, or null.</summary>
    public string? Removes { get; set; }

    /// <summary>The passkey the key set moves to.</summary>
    public string Heir { get; set; } = string.Empty;

    /// <summary>When the key set moves.</summary>
    public DateTime EffectiveUtc { get; set; }

    /// <summary>Builds the summary of a stored recovery.</summary>
    /// <param name="recovery">The waiting recovery.</param>
    public static PendingRecoverySummary Of(PendingKeySetRecoveryData recovery)
    {
        ArgumentNullException.ThrowIfNull(recovery);
        return new PendingRecoverySummary { Id = recovery.RecoveryId, Removes = recovery.RemovedCredentialId, Heir = recovery.HeirCredentialId, EffectiveUtc = recovery.EffectiveUtc };
    }
}

/// <summary>Response of <c>additional/complete</c>.</summary>
public sealed class PasskeyAddedResponse
{
    /// <summary>The new passkey's credential id, base64url.</summary>
    public string CredentialId { get; set; } = string.Empty;
}

/// <summary>Response of <c>signout</c> and of removing a passkey.</summary>
public sealed class SignedOutResponse
{
    /// <summary>Whether the session ended.</summary>
    public bool SignedOut { get; set; }

    /// <summary>Where the client should go when it did.</summary>
    public string? NextUrl { get; set; }
}

/// <summary>Response of the handle availability check.</summary>
public sealed class AvailabilityResponse
{
    /// <summary>The handle as normalized.</summary>
    public string Handle { get; set; } = string.Empty;

    /// <summary>Whether it can be signed up with.</summary>
    public bool Available { get; set; }

    /// <summary>The name of the <see cref="HandleAvailabilityReason"/>.</summary>
    public string Reason { get; set; } = string.Empty;
}

/// <summary>Response of <c>GET passkeys</c>.</summary>
public sealed class PasskeyListResponse
{
    /// <summary>The signed-in person's passkeys, oldest first.</summary>
    public List<PasskeySummary> Passkeys { get; set; } = new List<PasskeySummary>();

    /// <summary>The waiting lost-device recovery, or null (bam.protocol#85).</summary>
    public PendingRecoverySummary? PendingRecovery { get; set; }

    /// <summary>Whether the person can start a recovery: this host can recover, they have a key set, no passkey holds it, and nothing is waiting.</summary>
    public bool KeySetRecoverable { get; set; }

    /// <summary>
    /// Whether passkey recovery can't move the person's key set: they have one, no passkey holds it,
    /// nothing is waiting, and no recovery can start for it (<see cref="Bam.UserAccounts.Passkeys.IKeySetRecovery.IsUnrecoverable"/>).
    /// Not a fault by itself (a device key or a support re-bind also hold key sets no passkey
    /// holds), so a client shows where the key is and suggests support only if what holds it was
    /// lost.  Omitted when false; never true together with <see cref="KeySetRecoverable"/>, and
    /// false when the person has no key set.
    /// </summary>
    // The wire is written by PasskeyJson (Newtonsoft), so the omission is Newtonsoft's attribute.
    [Newtonsoft.Json.JsonProperty(DefaultValueHandling = Newtonsoft.Json.DefaultValueHandling.Ignore)]
    public bool KeySetUnrecoverable { get; set; }
}

/// <summary>One passkey as the manage page shows it.  No key material.</summary>
public sealed class PasskeySummary
{
    /// <summary>The credential id, base64url.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>The name the person gave it, or null.</summary>
    public string? Name { get; set; }

    /// <summary>When it was registered.</summary>
    public DateTime CreatedUtc { get; set; }

    /// <summary>When it last signed in, or null.</summary>
    public DateTime? LastUsedUtc { get; set; }

    /// <summary>Whether this session was opened with it.</summary>
    public bool Current { get; set; }

    /// <summary>Whether it is the person's registered key set (their first passkey).</summary>
    public bool RegisteredKeySet { get; set; }

    /// <summary>
    /// Whether the authenticator flagged it as backed up (the WebAuthn BS flag) in its most recent verified ceremony: a
    /// synced passkey, such as one a password manager keeps, rather than one saved on a single device. It is as current as
    /// <see cref="LastUsedUtc"/>, or as registration when it hasn't been used since (bam.useraccounts#88).
    /// </summary>
    public bool BackedUp { get; set; }

    /// <summary>Builds the summary of a stored credential.</summary>
    /// <param name="credential">The stored credential.</param>
    /// <param name="currentCredentialId">The session's credential id.</param>
    public static PasskeySummary Of(PasskeyCredentialData credential, string? currentCredentialId)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return new PasskeySummary
        {
            Id = credential.CredentialId,
            Name = credential.Name,
            CreatedUtc = credential.CreatedUtc,
            LastUsedUtc = credential.LastUsedUtc,
            Current = string.Equals(credential.CredentialId, currentCredentialId, StringComparison.Ordinal),
            RegisteredKeySet = credential.IsRegisteredKeySet,
            BackedUp = credential.BackedUp
        };
    }
}

/// <summary>
/// The settings that pin one passkey on another site (bam.useraccounts#54): what a <c>PinnedPasskeyCredential</c>
/// needs to accept exactly this passkey.  Every value is public (an id, an opaque user handle, a public key and its
/// algorithm); none of them signs anything.  The JSON binds straight into a <c>PinnedPasskeyCredential</c> and passes its
/// <c>Validate</c> on a host with the same RP id.
/// </summary>
public sealed class PasskeyPinSettings
{
    /// <summary>
    /// The name the pinning site signs the person in as: their handle here, as a default the pinning site may change
    /// (for example to <c>owner</c>).
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The credential id, base64url.</summary>
    public string CredentialId { get; set; } = string.Empty;

    /// <summary>The user handle the authenticator returns with each assertion, base64url.</summary>
    public string UserHandle { get; set; } = string.Empty;

    /// <summary>The credential's public key as PEM.</summary>
    public string PublicKeyPem { get; set; } = string.Empty;

    /// <summary>The COSE algorithm of the key (-7 for ES256, -257 for RS256).</summary>
    public long Algorithm { get; set; }

    /// <summary>The relying party id the passkey was registered for.</summary>
    public string RpId { get; set; } = string.Empty;

    /// <summary>Builds the settings of a stored credential.</summary>
    /// <param name="credential">The stored credential.</param>
    /// <param name="rpId">The relying party id of this host.</param>
    /// <param name="name">The default name the pinning site signs the person in as.</param>
    public static PasskeyPinSettings Of(PasskeyCredentialData credential, string rpId, string name)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return new PasskeyPinSettings
        {
            Name = name,
            CredentialId = credential.CredentialId,
            UserHandle = credential.UserHandle,
            PublicKeyPem = credential.PublicKeyPem,
            Algorithm = credential.Algorithm,
            RpId = rpId
        };
    }
}

/// <summary>Body of <c>devices/link/request</c> (threeheadz-tracker#77).</summary>
public sealed class DeviceLinkRequestBody
{
    /// <summary>The name the device gives itself.</summary>
    public string? DeviceName { get; set; }

    /// <summary>The coarse platform it runs on ("Android phone", "Chrome on Windows").</summary>
    public string? Platform { get; set; }

    /// <summary>Reserved for phase 2 (bam.maui#36): the device key's SPKI.  Accepted and ignored.</summary>
    public string? DeviceKeySpki { get; set; }

    /// <summary>Reserved for phase 2 (bam.maui#36): the request key's SPKI.  Accepted and ignored.</summary>
    public string? RequestKeySpki { get; set; }

    /// <summary><c>Pair</c> (case ignored) for a device pairing (bam.useraccounts#213); anything else, or none, opens a passkey link.</summary>
    public string? Purpose { get; set; }
}

/// <summary>Response of <c>devices/link/request</c>.</summary>
public sealed class DeviceLinkOpenedResponse
{
    /// <summary>The link's id.</summary>
    public string LinkId { get; set; } = string.Empty;

    /// <summary>The secret only this device holds; claim and finish need it.  Keep it in memory only.</summary>
    public string LinkSecret { get; set; } = string.Empty;

    /// <summary>The code to show, <c>XXXX-XXXX</c>.</summary>
    public string UserCode { get; set; } = string.Empty;

    /// <summary>Where the signed-in person enters the code.</summary>
    public string VerificationUri { get; set; } = string.Empty;

    /// <summary>Seconds the code lives.</summary>
    public int ExpiresIn { get; set; }

    /// <summary>Seconds between claims.</summary>
    public int Interval { get; set; }

    /// <summary>The link's purpose as opened, <c>Passkey</c> or <c>Pair</c>: a device that asked to pair goes on only on <c>Pair</c>.</summary>
    public string Purpose { get; set; } = nameof(DeviceLinkPurpose.Passkey);
}

/// <summary>Body of <c>devices/link/preview</c> and <c>devices/link/approve/begin</c>.</summary>
public sealed class DeviceLinkCodeRequest
{
    /// <summary>The code as typed; case and dashes don't matter.</summary>
    public string? Code { get; set; }

    /// <summary>On <c>approve/begin</c>: whether the caller is approving a pairing.  Must match the link's purpose.</summary>
    public bool Pairing { get; set; }
}

/// <summary>Response of <c>devices/link/preview</c>: what the device said it is, and when it asked.  No IP address or user agent.</summary>
public sealed class DeviceLinkPreviewResponse
{
    /// <summary>The link's id.</summary>
    public string LinkId { get; set; } = string.Empty;

    /// <summary>The name the device gave itself; empty when it gave none.</summary>
    public string DeviceName { get; set; } = string.Empty;

    /// <summary>The coarse platform it named; empty when it named none.</summary>
    public string Platform { get; set; } = string.Empty;

    /// <summary>When it asked.</summary>
    public DateTime RequestedUtc { get; set; }

    /// <summary>The host's warning to show before approving.</summary>
    public string Warning { get; set; } = string.Empty;

    /// <summary>The link's purpose, <c>Passkey</c> or <c>Pair</c>.  A pairing link is approved only from the app.</summary>
    public string Purpose { get; set; } = nameof(DeviceLinkPurpose.Passkey);
}

/// <summary>Response of <c>devices/link/approve/begin</c>.</summary>
public sealed class DeviceLinkApprovalBeginResponse
{
    /// <summary>The link's id, to send back with the assertion.</summary>
    public string LinkId { get; set; } = string.Empty;

    /// <summary>Options for <c>navigator.credentials.get</c>, user verification required.</summary>
    public PasskeyRequestOptions Options { get; set; } = null!;
}

/// <summary>Body of <c>devices/link/approve/complete</c>.</summary>
public sealed class DeviceLinkApprovalCompleteRequest
{
    /// <summary>The link's id from <c>approve/begin</c>.</summary>
    public string? LinkId { get; set; }

    /// <summary>
    /// <c>PublicKeyCredential.toJSON()</c> of the assertion, as the platform gives it. The ceremony comes from the
    /// link's <c>approve/begin</c>, so no <c>ceremonyId</c> is needed; one that names another ceremony is refused.
    /// </summary>
    public PasskeyAssertionResponse? Credential { get; set; }

    /// <summary>The same flag as at <c>approve/begin</c>; checked against the link's purpose again.</summary>
    public bool Pairing { get; set; }
}

/// <summary>Body of <c>devices/link/deny</c>.</summary>
public sealed class DeviceLinkIdRequest
{
    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }
}

/// <summary>Response of <c>devices/link/approve/complete</c> and <c>devices/link/deny</c>.</summary>
public sealed class DeviceLinkDecisionResponse
{
    /// <summary>The link's id.</summary>
    public string LinkId { get; set; } = string.Empty;

    /// <summary><c>approved</c> or <c>denied</c>.</summary>
    public string Outcome { get; set; } = string.Empty;
}

/// <summary>Body of <c>devices/link/claim</c>.</summary>
public sealed class DeviceLinkClaimRequest
{
    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }

    /// <summary>The secret from <c>request</c>.</summary>
    public string? LinkSecret { get; set; }
}

/// <summary>Response of <c>devices/link/claim</c> once approved: creation options for this device's own passkey.</summary>
public sealed class DeviceLinkClaimResponse
{
    /// <summary>Options for <c>navigator.credentials.create</c>.</summary>
    public PasskeyCreationOptions Options { get; set; } = null!;
}

/// <summary>The <see cref="AccountErrorCodes.DeviceLinkPending"/> refusal: the usual error body plus how long to wait.</summary>
public sealed class DeviceLinkPendingError
{
    /// <summary>Always <see cref="AccountErrorCodes.DeviceLinkPending"/>.</summary>
    public string Error { get; set; } = AccountErrorCodes.DeviceLinkPending;

    /// <summary>The host's wording.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>Seconds to wait before claiming again.</summary>
    public int Interval { get; set; }
}

/// <summary>Body of <c>devices/link/finish</c>.</summary>
public sealed class DeviceLinkFinishRequest
{
    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }

    /// <summary>The secret from <c>request</c>.</summary>
    public string? LinkSecret { get; set; }

    /// <summary><c>PublicKeyCredential.toJSON()</c> of the new passkey.</summary>
    public PasskeyRegistrationResponse? Credential { get; set; }

    /// <summary>A name for the new passkey; the device's name when blank.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// Where to go once linked, from the sign-in page's <c>returnUrl</c>; used only when it is a path on this site
    /// (bam.useraccounts#96).
    /// </summary>
    public string? ReturnUrl { get; set; }
}
