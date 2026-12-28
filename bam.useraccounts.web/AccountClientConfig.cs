using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Web;

/// <summary>
/// What the page hands the browser module: whether the availability check is on, and the host's
/// wording for the messages the module shows on its own.  Serialized into a data attribute on
/// the page shell.  The endpoint prefix and the request header are constants in the module, never
/// read from the page, so markup injected into a host page can't point the module elsewhere.
/// </summary>
public sealed class AccountClientConfig
{
    /// <summary>Whether the handle availability check is mapped.</summary>
    public bool Availability { get; set; }

    /// <summary>Messages by key.</summary>
    public Dictionary<string, string> Messages { get; set; } = new Dictionary<string, string>(StringComparer.Ordinal);

    /// <summary>Builds the configuration for a host's options.</summary>
    /// <param name="site">The host's account options.</param>
    public static AccountClientConfig For(AccountSiteOptions site)
    {
        return For(site, recoveryAvailable: false);
    }

    /// <summary>Builds the configuration for a host's options.</summary>
    /// <param name="site">The host's account options.</param>
    /// <param name="recoveryAvailable">Whether the host can recover a key set after the key-set passkey is removed (<see cref="IKeySetRecovery.IsAvailable"/>); picks the removal wording that says so.</param>
    public static AccountClientConfig For(AccountSiteOptions site, bool recoveryAvailable)
    {
        ArgumentNullException.ThrowIfNull(site);
        AccountStrings strings = site.Strings;
        AccountClientConfig config = new AccountClientConfig { Availability = site.SignUp.AllowHandleAvailabilityCheck };
        config.Messages["cancelled"] = strings.CancelledMessage;
        config.Messages["unsupported"] = strings.UnsupportedMessage;
        config.Messages["rateLimited"] = strings.RateLimitedMessage;
        config.Messages["signUpFailed"] = strings.SignUpFailedMessage;
        config.Messages["signInFailed"] = strings.SignInFailedMessage;
        config.Messages["actionFailed"] = strings.ActionFailedMessage;
        config.Messages["working"] = strings.WorkingMessage;
        config.Messages["removeConfirmation"] = strings.RemoveConfirmation;
        config.Messages["pinCopied"] = strings.PinSettingsCopiedMessage;
        config.Messages["pinShown"] = strings.PinSettingsShownMessage;
        config.Messages["keySetHandoverPrompt"] = strings.KeySetHandoverPrompt;
        config.Messages["keySetKeepConfirmation"] = recoveryAvailable ? strings.KeySetKeepRecoverableConfirmation : strings.KeySetKeepConfirmation;
        config.Messages["handoverFailed"] = strings.HandoverFailedMessage;
        config.Messages["recoveryConfirmation"] = strings.RecoveryConfirmation;
        config.Messages["handleTaken"] = strings.HandleTakenMessage;
        config.Messages["handleInvalid"] = strings.HandleInvalidMessage;
        config.Messages["handleAvailable"] = strings.HandleAvailableMessage;
        // Device linking (bam.useraccounts#71): every refusal code has its own wording here, so the
        // module never shows the server's text for one.
        config.Messages["link.DeviceLinkCodeInvalid"] = strings.DeviceLinkCodeInvalidMessage;
        config.Messages["link.DeviceLinkExpired"] = strings.DeviceLinkExpiredMessage;
        config.Messages["link.DeviceLinkDenied"] = strings.DeviceLinkDeniedMessage;
        config.Messages["link.DeviceLinkLocked"] = strings.DeviceLinkLockedMessage;
        config.Messages["link.DeviceLinkUsed"] = strings.DeviceLinkUsedMessage;
        config.Messages["link.DeviceLinkPending"] = strings.DeviceLinkPendingMessage;
        config.Messages["link.DeviceLinkApprovalRefused"] = strings.DeviceLinkApprovalFailedMessage;
        config.Messages["link.PasskeyNotAdded"] = strings.DeviceLinkRegistrationFailedMessage;
        config.Messages["link.DeviceLinkPurposeMismatch"] = strings.DeviceLinkPurposeMismatchMessage;
        config.Messages["link.PairingDisabled"] = strings.PairingDisabledMessage;
        config.Messages["linkPairInApp"] = strings.LinkDevicePairInApp;
        config.Messages["linkAskedJustNow"] = strings.LinkDeviceAskedJustNow;
        config.Messages["linkAskedMinutesAgo"] = strings.LinkDeviceAskedMinutesAgo;
        config.Messages["linkApproved"] = strings.LinkDeviceApprovedMessage;
        config.Messages["linkDenied"] = strings.LinkDeviceDeniedMessage;
        config.Messages["linkTakenBack"] = strings.LinkDeviceTakenBackMessage;
        config.Messages["linkApprovedDevice"] = strings.LinkDeviceApprovedDevice;
        config.Messages["linkCallsItself"] = strings.LinkDeviceCallsItself;
        config.Messages["linkGaveNoName"] = strings.LinkDeviceGaveNoName;
        config.Messages["linkTooLate"] = strings.LinkDeviceTooLateMessage;
        config.Messages["linkExpiresIn"] = strings.LinkDeviceExpiresIn;
        config.Messages["linkJoining"] = strings.LinkDeviceJoining;
        return config;
    }

    /// <summary>The configuration as JSON.</summary>
    public string ToJson()
    {
        return PasskeyJson.Serialize(this);
    }
}
