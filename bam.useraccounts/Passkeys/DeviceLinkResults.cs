namespace Bam.UserAccounts.Passkeys;

/// <summary>Why a device-link step was refused (threeheadz-tracker#77).</summary>
public enum DeviceLinkRefusal
{
    /// <summary>Not refused.</summary>
    None,

    /// <summary>The request was missing something it needs.</summary>
    Invalid,

    /// <summary>No pending link has that code, or that link id and secret.</summary>
    CodeInvalid,

    /// <summary>The link was not approved in time, or not finished in time after approval.</summary>
    Expired,

    /// <summary>The link was denied.</summary>
    Denied,

    /// <summary>Too many wrong secrets locked the link, or too many wrong codes locked this session out.</summary>
    Locked,

    /// <summary>The link was already finished.</summary>
    Used,

    /// <summary>The link has not been approved yet; ask again after the poll interval.</summary>
    Pending,

    /// <summary>The approval's passkey assertion did not verify, was another person's, or was not user-verified.</summary>
    ApprovalRefused,

    /// <summary>The new device's passkey did not register.</summary>
    RegistrationFailed,

    /// <summary>An approval's <c>pairing</c> flag doesn't match the link's purpose, either way (bam.useraccounts#213).</summary>
    PurposeMismatch,

    /// <summary>A claim or finish of a pairing link that hasn't been confirmed (<see cref="DeviceLinkRecord.PairedUtc"/>).</summary>
    NotPaired,

    /// <summary>Pairing links are off on this server (<see cref="PairingMailboxOptions.Enabled"/>); ordinary links still work.</summary>
    PairingDisabled,

    /// <summary>The pairing window and its grace have ended.</summary>
    PairingWindowClosed,

    /// <summary>A pairing step came before the one it needs (a confirmation before <c>Added</c>).</summary>
    PairingOutOfOrder,

    /// <summary>The approver tried to end a pairing after writing <c>Added</c>.</summary>
    PairingAlreadyAdded
}

/// <summary>What the new device gets when it opens a link.</summary>
public sealed class DeviceLinkOpened
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the link was opened.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }

    /// <summary>The secret only this device holds; claim and finish need it.  Never stored by the server.</summary>
    public string? LinkSecret { get; set; }

    /// <summary>The code to show, <c>XXXX-XXXX</c>.</summary>
    public string? UserCode { get; set; }

    /// <summary>When the code stops working.</summary>
    public DateTime ExpiresUtc { get; set; }

    /// <summary>How long the code lives.</summary>
    public TimeSpan ExpiresIn { get; set; }

    /// <summary>How often to claim.</summary>
    public TimeSpan Interval { get; set; }

    /// <summary>What the link is for, as opened.</summary>
    public DeviceLinkPurpose Purpose { get; set; }
}

/// <summary>What a signed-in person sees about a link before approving it.  No IP address or user agent: only what the device said it is.</summary>
public sealed class DeviceLinkPreview
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the code named a pending link.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }

    /// <summary>The name the device gave itself.</summary>
    public string? DeviceName { get; set; }

    /// <summary>The coarse platform it named.</summary>
    public string? Platform { get; set; }

    /// <summary>When it asked.</summary>
    public DateTime RequestedUtc { get; set; }

    /// <summary>What the link is for: a pairing link is approved only from the app.</summary>
    public DeviceLinkPurpose Purpose { get; set; }
}

/// <summary>The start of an approval: assertion options for the approver, user verification required.</summary>
public sealed class DeviceLinkApprovalStart
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the approval began.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }

    /// <summary>Options to pass to <c>navigator.credentials.get</c>; their ceremony id binds the assertion to this link.</summary>
    public PasskeyRequestOptions? Options { get; set; }
}

/// <summary>The outcome of approving or denying a link.</summary>
public sealed class DeviceLinkDecision
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the approval or denial was recorded.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The link's id.</summary>
    public string? LinkId { get; set; }
}

/// <summary>What the new device gets when it claims an approved link: creation options for its own passkey.</summary>
public sealed class DeviceLinkClaim
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>; <see cref="DeviceLinkRefusal.Pending"/> while it waits.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the link is approved and the options are ready.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>Options to pass to <c>navigator.credentials.create</c>, for the approved account.</summary>
    public PasskeyCreationOptions? Options { get; set; }

    /// <summary>How often to claim again while pending.</summary>
    public TimeSpan Interval { get; set; }
}

/// <summary>The outcome of finishing a link: the new device's passkey, ready to sign in with.</summary>
public sealed class DeviceLinkFinished
{
    /// <summary>Why it was refused, or <see cref="DeviceLinkRefusal.None"/>.</summary>
    public DeviceLinkRefusal Refusal { get; set; }

    /// <summary>Whether the new device's passkey was added.</summary>
    public bool Success => Refusal == DeviceLinkRefusal.None;

    /// <summary>The account the device joined.</summary>
    public string? PersonHandle { get; set; }

    /// <summary>The new passkey.</summary>
    public string? CredentialId { get; set; }

    /// <summary>The canonical fingerprint of its key.</summary>
    public string? KeyFingerprint { get; set; }
}
