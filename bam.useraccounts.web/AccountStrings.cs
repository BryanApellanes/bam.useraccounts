using System.Reflection;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Every string the account pages and the browser module show, with English defaults.  A host
/// overrides the members it wants to reword or translate.
/// </summary>
public sealed class AccountStrings
{
    /// <summary>Sign-up page heading.</summary>
    public string SignUpTitle { get; set; } = "Create your account";

    /// <summary>Sign-in page heading.</summary>
    public string SignInTitle { get; set; } = "Sign in";

    /// <summary>Manage page heading.</summary>
    public string ManageTitle { get; set; } = "Your passkeys";

    /// <summary>Consent page heading (bam.sites#193).</summary>
    public string ConsentTitle { get; set; } = "Approve access";

    /// <summary>Consent page lead; {0} is the client's name.</summary>
    public string ConsentIntro { get; set; } = "{0} is asking to use your account.";

    /// <summary>The label on a client nobody has verified, such as one that registered itself (design A11).</summary>
    public string ConsentUnverified { get; set; } = "Not verified by Three Headz";

    /// <summary>Where a self-registered client sends the person back; {0} is the host (bam.useraccounts#165).</summary>
    public string ConsentReturnsTo { get; set; } = "Sends you back to {0}";

    /// <summary>A self-registered client with a loopback redirect (bam.useraccounts#165).</summary>
    public string ConsentReturnsToThisComputer { get; set; } = "Sends you back to this computer";

    /// <summary>A self-registered client whose redirect couldn't be read (bam.useraccounts#166 review).</summary>
    public string ConsentReturnsToUnclear { get; set; } = "Sends you back to an address it didn't state clearly";

    /// <summary>Shown in place of a client name with no visible character (bam.useraccounts#165).</summary>
    public string ConsentUnnamed { get; set; } = "Unnamed app";

    /// <summary>Introduces the resource the client wants.</summary>
    public string ConsentResourceLabel { get; set; } = "It wants access to:";

    /// <summary>Introduces the list of what the client will be able to do.</summary>
    public string ConsentScopesLabel { get; set; } = "It will be able to:";

    /// <summary>The <c>openid</c> scope in plain words.</summary>
    public string ConsentScopeOpenId { get; set; } = "Confirm who you are (your handle)";

    /// <summary>The <c>profile</c> scope in plain words.</summary>
    public string ConsentScopeProfile { get; set; } = "See your display name";

    /// <summary>The <c>email</c> scope in plain words.</summary>
    public string ConsentScopeEmail { get; set; } = "See your email address";

    /// <summary>The <c>offline_access</c> scope in plain words (refresh tokens, bam.useraccounts#112).</summary>
    public string ConsentScopeOfflineAccess { get; set; } = "Stay connected when you're not using it, until you disconnect it or it goes unused for 30 days";

    /// <summary>Any other scope; {0} is the scope and {1} the access it grants.</summary>
    public string ConsentScopeOther { get; set; } = "{0} ({1} access)";

    /// <summary>
    /// A scope the resource describes: {0} its description, {1} the scope, {2} its access.  The derived
    /// scope and access stay beside the resource's words, so the words can't hide what is granted.
    /// </summary>
    public string ConsentScopeDescribed { get; set; } = "{0} ({1}, {2} access)";

    /// <summary>Who is signed in; {0} is the handle.</summary>
    public string ConsentSignedInAs { get; set; } = "Signed in as {0}.";

    /// <summary>The approve button.</summary>
    public string ConsentApprove { get; set; } = "Approve";

    /// <summary>The deny button.</summary>
    public string ConsentDeny { get; set; } = "Deny";

    /// <summary>Shown instead of the choice when the request can't be honoured.</summary>
    public string ConsentInvalid { get; set; } = "This sign-in request isn't valid, so there's nothing to approve. Go back to the app and try again.";

    /// <summary>Logout page heading (bam.useraccounts#161).</summary>
    public string LogoutTitle { get; set; } = "Sign out?";

    /// <summary>Logout page lead when an app is named; {0} is its name.</summary>
    public string LogoutIntro { get; set; } = "{0} is asking to sign you out here.";

    /// <summary>Logout page lead when no app is named.</summary>
    public string LogoutIntroUnknown { get; set; } = "A link is asking to sign you out here.";

    /// <summary>What signing out means.</summary>
    public string LogoutExplained { get; set; } = "You'll need your passkey to sign in again, here and in apps that use this account.";

    /// <summary>The sign-out button.</summary>
    public string LogoutConfirm { get; set; } = "Sign out";

    /// <summary>The link that keeps the person signed in.</summary>
    public string LogoutStay { get; set; } = "Stay signed in";

    /// <summary>Shown when nobody is signed in; the link after it goes back to the app.</summary>
    public string LogoutAlreadySignedOut { get; set; } = "You're already signed out.";

    /// <summary>The link back to the app; {0} is its host.</summary>
    public string LogoutContinue { get; set; } = "Continue to {0}";

    /// <summary>Shown instead of the choice when the request can't be honoured.</summary>
    public string LogoutInvalid { get; set; } = "This sign-out link isn't valid, so nothing was changed.";

    /// <summary>Signed-out page heading.</summary>
    public string SignedOutTitle { get; set; } = "You're signed out";

    /// <summary>Label of the handle field.</summary>
    public string HandleLabel { get; set; } = "Handle";

    /// <summary>Help text under the handle field.</summary>
    public string HandleHelp { get; set; } = "3 to 32 characters: lowercase letters, digits and hyphens.";

    /// <summary>Label of the display-name field.</summary>
    public string DisplayNameLabel { get; set; } = "Name";

    /// <summary>Label of the email field.</summary>
    public string EmailLabel { get; set; } = "Email";

    /// <summary>Suffix on the email label when email is optional.</summary>
    public string OptionalSuffix { get; set; } = "(optional)";

    /// <summary>Label of the invite-code field.</summary>
    public string InviteCodeLabel { get; set; } = "Invite code";

    /// <summary>The sign-up button.</summary>
    public string CreatePasskey { get; set; } = "Create passkey";

    /// <summary>The sign-in button.</summary>
    public string SignInWithPasskey { get; set; } = "Sign in with a passkey";

    /// <summary>Label of the optional handle field on the sign-in page.</summary>
    public string SignInHandleLabel { get; set; } = "Handle (optional)";

    /// <summary>The add-a-passkey button on the manage page.</summary>
    public string AddPasskey { get; set; } = "Add a passkey";

    /// <summary>Label of the name field beside the add button.</summary>
    public string PasskeyNameLabel { get; set; } = "Passkey name";

    /// <summary>The rename button.</summary>
    public string Rename { get; set; } = "Rename";

    /// <summary>The button on each passkey that shows and copies its pin settings.</summary>
    public string CopyPinSettings { get; set; } = "Copy pin settings";

    /// <summary>The line beside <see cref="CopyPinSettings"/> saying what the settings are for.</summary>
    public string PinSettingsNote { get; set; } = "For a site that accepts only this passkey. These values are public and can't sign you in by themselves.";

    /// <summary>Shown when the pin settings were copied to the clipboard.</summary>
    public string PinSettingsCopiedMessage { get; set; } = "Pin settings copied.";

    /// <summary>Shown when the browser wouldn't copy; the settings are on the page to copy by hand.</summary>
    public string PinSettingsShownMessage { get; set; } = "Copy the pin settings below.";

    /// <summary>The remove button.</summary>
    public string Remove { get; set; } = "Remove";

    /// <summary>The sign-out button.</summary>
    public string SignOut { get; set; } = "Sign out";

    /// <summary>Link from sign-up to sign-in.</summary>
    public string HaveAccount { get; set; } = "Already have an account? Sign in";

    /// <summary>Link from sign-in to sign-up.</summary>
    public string NeedAccount { get; set; } = "New here? Create an account";

    /// <summary>Shown on the sign-up page when sign-up is closed.</summary>
    public string SignUpClosed { get; set; } = "Sign-up is closed right now.";

    /// <summary>Shown when the chosen handle is taken.</summary>
    public string HandleTakenMessage { get; set; } = "That handle is taken. Try another.";

    /// <summary>Shown when the chosen handle does not fit the rules.</summary>
    public string HandleInvalidMessage { get; set; } = "That handle can't be used. Use lowercase letters, digits and hyphens.";

    /// <summary>Shown when the handle is free.</summary>
    public string HandleAvailableMessage { get; set; } = "That handle is available.";

    /// <summary>Shown when an invite code is missing or wrong.</summary>
    public string InviteRequiredMessage { get; set; } = "A valid invite code is required.";

    /// <summary>Shown when an email address is required and missing or malformed.</summary>
    public string EmailRequiredMessage { get; set; } = "Enter a valid email address.";

    /// <summary>Shown when sign-up fails for a reason the page does not disclose.</summary>
    public string SignUpFailedMessage { get; set; } = "We couldn't create your account. Try again.";

    /// <summary>Shown when sign-in fails.  The same text for every cause.</summary>
    public string SignInFailedMessage { get; set; } = "We couldn't sign you in with that passkey.";

    /// <summary>Shown when the person cancels the browser's passkey prompt or it times out.</summary>
    public string CancelledMessage { get; set; } = "The passkey prompt was dismissed. Try again when you're ready.";

    /// <summary>Shown when the browser has no passkey support.</summary>
    public string UnsupportedMessage { get; set; } = "This browser doesn't support passkeys.";

    /// <summary>Shown when too many requests were made.</summary>
    public string RateLimitedMessage { get; set; } = "Too many attempts. Wait a minute and try again.";

    /// <summary>Shown when a manage-page action fails.</summary>
    public string ActionFailedMessage { get; set; } = "That didn't work. Reload the page and try again.";

    /// <summary>Shown when the person tries to remove their only passkey.</summary>
    public string LastPasskeyMessage { get; set; } = "This is your only passkey. Add another before removing it.";

    /// <summary>Shown when adding or removing a passkey needs a recent passkey sign-in first (bam.useraccounts#192).</summary>
    public string RecentSignInRequiredMessage { get; set; } = "Confirm it's you with a passkey to continue.";

    /// <summary>Asked when the passkey being removed holds the account's key (bam.useraccounts#20).</summary>
    public string KeySetHandoverPrompt { get; set; } = "This passkey holds your account's key. Confirm with it once to move the key to another of your passkeys, then it's removed.";

    /// <summary>Asked when the key can't be moved first: the passkey is removed and the key stays with it.</summary>
    public string KeySetKeepConfirmation { get; set; } = "This passkey holds your account's key, and moving the key needs this passkey. Remove it anyway? You can't sign in with it after that, but its key still counts as your account key until it is replaced, and you can't replace it here yet.";

    /// <summary>The badge on the passkey that holds the account's key.</summary>
    public string KeySetBadge { get; set; } = "Account key";

    /// <summary>Under the key-set passkey when removing it moves the key first.</summary>
    public string KeySetMovesNote { get; set; } = "Removing it moves the key to another of your passkeys first.";

    /// <summary>Under the key-set passkey when the key can't be moved: removing it leaves the key on record.</summary>
    public string KeySetStaysNote { get; set; } = "Removing it doesn't move the key. You can't sign in with it after that, but its key still counts as your account key until it is replaced, and you can't replace it here yet.";

    /// <summary>Shown when moving the key didn't go through.</summary>
    public string HandoverFailedMessage { get; set; } = "The key didn't move and nothing was removed. Reload the page and try again.";

    /// <summary>Why the key can't be moved here: this site has no key rotation (the 409 <c>RotationUnavailable</c> refusal).</summary>
    public string KeySetRotationUnavailableMessage { get; set; } = "This site can't move your account's key.";

    /// <summary>
    /// The confirmation before removing the key-set passkey without moving the key, on a site that
    /// can recover the key afterwards (bam.protocol#85).  Replaces <see cref="KeySetKeepConfirmation"/> there.
    /// </summary>
    public string KeySetKeepRecoverableConfirmation { get; set; } = "This passkey holds your account's key, and moving the key now needs this passkey. Remove it anyway? You can't sign in with it after that. You can then recover the key with another passkey you've had for a while: the key moves after a waiting period, and you can cancel it until then.";

    /// <summary>Shown when none of the person's passkeys holds their account key and it can be recovered.</summary>
    public string RecoveryRecoverableNote { get; set; } = "None of your passkeys holds your account key. Recover it with the passkey on this device: the key moves after a waiting period, and any of your signed-in devices can cancel it until then.";

    /// <summary>The button that starts a lost-device recovery.</summary>
    public string RecoverKeySet { get; set; } = "Recover your account key";

    /// <summary>The confirmation before a recovery begins.</summary>
    public string RecoveryConfirmation { get; set; } = "Move your account key to this passkey? It moves after a waiting period, and any of your signed-in devices can cancel it until then.";

    /// <summary>The banner while a recovery waits.  <c>{0}</c> is the heir passkey's name, <c>{1}</c> the date the key moves.</summary>
    public string RecoveryPendingBanner { get; set; } = "Your account key moves to {0} on {1}. Until then you can cancel it here or on any device you're signed in on. If you didn't start this, cancel it and remove that passkey.";

    /// <summary>The heading of the banner while a recovery waits (the native app uses the same words).</summary>
    public string RecoveryPendingTitle { get; set; } = "Your account key is moving";

    /// <summary>How the banner names an heir that is no longer in the person's passkey list.</summary>
    public string RecoveryHeirNotListed { get; set; } = "a passkey that isn't in your list";

    /// <summary>The heading of the note when no passkey holds the account key and it can be recovered.</summary>
    public string RecoveryRecoverableTitle { get; set; } = "No passkey holds your account key";

    /// <summary>
    /// Shown under that heading when passkey recovery can't move the key set (the passkeys list's
    /// <c>keySetUnrecoverable</c>).  Informational, not an error: the key may be on a device key or
    /// one support set up.  The native app uses the same words.
    /// </summary>
    public string RecoveryUnrecoverableNote { get; set; } = "Your account key is held somewhere other than your passkeys, such as another device or a key support set up, so it can't be moved from here. If you've lost what holds it, contact support.";

    /// <summary>The button that cancels a waiting recovery.</summary>
    public string CancelRecovery { get; set; } = "Cancel the move";

    /// <summary>A recovery is already waiting (the 409 <c>RecoveryPending</c> refusal).</summary>
    public string RecoveryPendingMessage { get; set; } = "A move of your account key is already waiting. Reload the page to see it.";

    /// <summary>The heir is too new to recover the key (the 409 <c>HeirTooNew</c> refusal).</summary>
    public string RecoveryHeirTooNewMessage { get; set; } = "This passkey is too new to recover your account key. Try again later, or use a passkey you've had longer.";

    /// <summary>A recovery step failed; nothing changed.</summary>
    public string RecoveryFailedMessage { get; set; } = "Your account key didn't move and nothing was removed. Reload the page and try again.";

    /// <summary>Shown while a ceremony is running.</summary>
    public string WorkingMessage { get; set; } = "Waiting for your passkey...";

    /// <summary>Asked before a passkey is removed.</summary>
    public string RemoveConfirmation { get; set; } = "Remove this passkey? It will stop working for sign-in.";

    /// <summary>Marks the passkey this session signed in with.</summary>
    public string CurrentPasskeyBadge { get; set; } = "This device";

    /// <summary>Shown for a passkey without a name.</summary>
    public string UnnamedPasskey { get; set; } = "Passkey";

    /// <summary>Prefix of a passkey's creation date.</summary>
    public string AddedPrefix { get; set; } = "Added";

    /// <summary>Prefix of a passkey's last-use date.</summary>
    public string LastUsedPrefix { get; set; } = "Last used";

    /// <summary>Shown on the manage page when the person's profile was not written at sign-up.</summary>
    public string ProfileIncompleteMessage { get; set; } = "Your profile wasn't saved when you signed up. Check your details and save them.";

    /// <summary>The button that saves a profile that wasn't saved at sign-up.</summary>
    public string SaveProfile { get; set; } = "Save profile";

    /// <summary>Shown when saving the profile failed.</summary>
    public string ProfileNotSavedMessage { get; set; } = "We couldn't save your profile. Try again later.";

    /// <summary>Body of the signed-out page.</summary>
    public string SignedOutMessage { get; set; } = "Come back any time.";

    /// <summary>Shown before approving a device link (threeheadz-tracker#77).</summary>
    public string DeviceLinkWarning { get; set; } = "Only approve a device you are holding right now. We never send you a code to enter.";

    /// <summary>A device-link code that names no pending link.</summary>
    public string DeviceLinkCodeInvalidMessage { get; set; } = "That code doesn't match a device waiting to link. Check it and try again.";

    /// <summary>A device link that ran out of time.</summary>
    public string DeviceLinkExpiredMessage { get; set; } = "That code has expired. Start again on the new device.";

    /// <summary>A device link that was denied.</summary>
    public string DeviceLinkDeniedMessage { get; set; } = "That device wasn't approved.";

    /// <summary>A locked device link, or a session locked out of linking.</summary>
    public string DeviceLinkLockedMessage { get; set; } = "Too many wrong tries. Wait 15 minutes, then start again.";

    /// <summary>A device link that was already used.</summary>
    public string DeviceLinkUsedMessage { get; set; } = "That link was already used. Start again on the new device.";

    /// <summary>A device link that isn't approved yet.</summary>
    public string DeviceLinkPendingMessage { get; set; } = "Waiting for approval.";

    /// <summary>A device-link approval whose passkey check failed.</summary>
    public string DeviceLinkApprovalFailedMessage { get; set; } = "The device wasn't approved: your passkey check didn't go through. Try again.";

    /// <summary>A linked device whose passkey didn't register.</summary>
    public string DeviceLinkRegistrationFailedMessage { get; set; } = "This device's passkey wasn't added. Start again.";

    /// <summary>A code approved on the wrong screen: a pairing code where a passkey link was expected, or the other way (bam.useraccounts#213).</summary>
    public string DeviceLinkPurposeMismatchMessage { get; set; } = "That code is for a different kind of request.";

    /// <summary>A claim or finish of a pairing link that hasn't been confirmed yet.</summary>
    public string DeviceLinkNotPairedMessage { get; set; } = "Finish adding this device on your other device first.";

    /// <summary>This server doesn't pair devices; ordinary device links still work.</summary>
    public string PairingDisabledMessage { get; set; } = "This account server can't add devices to your account's keys.";

    /// <summary>A pairing whose window and grace have ended.</summary>
    public string PairingWindowClosedMessage { get; set; } = "The time to add this device ran out. Start again.";

    /// <summary>A pairing step that came too early.</summary>
    public string PairingOutOfOrderMessage { get; set; } = "That step came too early. Wait for your other device.";

    /// <summary>An end the existing device sent after it added the new one.</summary>
    public string PairingAlreadyAddedMessage { get; set; } = "The new device was already added. Remove it from your devices instead.";

    /// <summary>Shown on a pairing link's preview, in place of the approve button: it can only be approved from the app.</summary>
    public string LinkDevicePairInApp { get; set; } = "Approve this from the app on your other device.";

    /// <summary>Heading of the manage page's connected-apps section (bam.useraccounts#112).</summary>
    public string ConnectedAppsTitle { get; set; } = "Connected apps";

    /// <summary>Shown when no app is connected.</summary>
    public string ConnectedAppsNone { get; set; } = "You haven't approved or connected any apps.";

    /// <summary>Shown when the connected apps couldn't be loaded.</summary>
    public string ConnectedAppsUnavailable { get; set; } = "Your connected apps couldn't be loaded just now. Reload the page to try again.";

    /// <summary>The button that disconnects an app.</summary>
    public string Disconnect { get; set; } = "Disconnect";

    /// <summary>Before the day an app was connected.</summary>
    public string ConnectedPrefix { get; set; } = "Connected";

    /// <summary>Shown for an app that holds a refresh token.</summary>
    public string StaysConnectedNote { get; set; } = "Stays connected when you're not using it";

    /// <summary>After the day, when the app holds more than one sign-in; {0} is how many.</summary>
    public string SignInsNote { get; set; } = "{0} sign-ins";

    /// <summary>For an app the person approved that holds no live sign-in now.</summary>
    public string NotConnectedNote { get; set; } = "Approved, not connected now";

    /// <summary>Badge for an app whose name nobody has checked.</summary>
    public string UnverifiedBadge { get; set; } = "unverified";

    /// <summary>Under the list: what disconnecting does.</summary>
    public string ConnectedAppsNote { get; set; } = "Disconnecting ends the app's access to your account at once, and it asks you again before it can connect. You may still be signed in to the app itself.";

    /// <summary>Heading of the manage page's device-link section (bam.useraccounts#71).</summary>
    public string LinkDeviceTitle { get; set; } = "Link a device";

    /// <summary>Label of the code field on the manage page.</summary>
    public string LinkDeviceCodeLabel { get; set; } = "Code shown on the new device";

    /// <summary>The button that looks up a typed code.</summary>
    public string LinkDeviceLookUp { get; set; } = "Continue";

    /// <summary>The button that approves the previewed device with a passkey.</summary>
    public string LinkDeviceApprove { get; set; } = "Approve with my passkey";

    /// <summary>The button that denies the previewed device.</summary>
    public string LinkDeviceDeny { get; set; } = "Deny";

    /// <summary>When the previewed device asked, under a minute ago.</summary>
    public string LinkDeviceAskedJustNow { get; set; } = "Asked just now";

    /// <summary>When the previewed device asked; {0} is minutes.</summary>
    public string LinkDeviceAskedMinutesAgo { get; set; } = "Asked {0} min ago";

    /// <summary>Shown after an approval.</summary>
    public string LinkDeviceApprovedMessage { get; set; } = "Approved. Finish on the new device.";

    /// <summary>Shown after a deny.</summary>
    public string LinkDeviceDeniedMessage { get; set; } = "Denied. That device can't use the code.";

    /// <summary>Names the approved device beside its take-back; {0} is the device.</summary>
    public string LinkDeviceApprovedDevice { get; set; } = "Approved: {0}";

    /// <summary>
    /// How a device waiting for approval is named on the manage page, {0} being the name and platform it sent: what the
    /// device says about itself, not something the site checked (bam.useraccounts#197).  The words around {0} are shown
    /// apart from the device's own text, so a name can't pass as the site's words.
    /// </summary>
    public string LinkDeviceCallsItself { get; set; } = "It calls itself {0}.";

    /// <summary>Shown on the manage page in place of <see cref="LinkDeviceCallsItself"/> when the device sent no name or platform.</summary>
    public string LinkDeviceGaveNoName { get; set; } = "It didn't say what it is.";

    /// <summary>Takes back an approval before the device finishes.</summary>
    public string LinkDeviceTakeBack { get; set; } = "Take it back";

    /// <summary>Shown after an approval is taken back.</summary>
    public string LinkDeviceTakenBackMessage { get; set; } = "Approval taken back. That device can't finish linking.";

    /// <summary>Shown when an approval was taken back too late, after the device finished.</summary>
    public string LinkDeviceTooLateMessage { get; set; } = "Too late: that device already finished linking. Remove its passkey from your list.";

    /// <summary>The manage page's notice for a recently linked device; {0} is its name, {1} the day.</summary>
    public string LinkedDeviceNotice { get; set; } = "{0} was linked to your account on {1}.";

    /// <summary>Removes the passkey of a device the person didn't link.</summary>
    public string LinkedDeviceNotMe { get; set; } = "Not me: remove it";

    /// <summary>The sign-in page's way in for a device with no passkey here yet.</summary>
    public string SignInWithAnotherDevice { get; set; } = "Sign in with another device";

    /// <summary>Shown with the code on the new device; {0} is where to enter it.</summary>
    public string LinkDeviceEnterCodeNote { get; set; } = "On a device where you're signed in, open {0}, choose Link a device and enter this code.";

    /// <summary>The code's countdown; {0} is minutes and seconds.</summary>
    public string LinkDeviceExpiresIn { get; set; } = "Expires in {0}";

    /// <summary>Shown on the new device once approved; {0} is the account's handle.</summary>
    public string LinkDeviceJoining { get; set; } = "This device will join @{0}. Continue only if that's your account.";

    /// <summary>The button that creates the new device's passkey.</summary>
    public string LinkDeviceCreatePasskey { get; set; } = "Create this device's passkey";

    /// <summary>Terms link text.</summary>
    public string TermsLink { get; set; } = "Terms";

    /// <summary>Privacy link text.</summary>
    public string PrivacyLink { get; set; } = "Privacy";

    /// <summary>Support link text.</summary>
    public string SupportLink { get; set; } = "Support";

    /// <summary>Throws <see cref="InvalidOperationException"/> naming a string that was set to null.</summary>
    public void Validate()
    {
        foreach (PropertyInfo property in typeof(AccountStrings).GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (property.PropertyType == typeof(string) && property.GetValue(this) is null)
            {
                throw new InvalidOperationException($"AccountStrings.{property.Name} must not be null (use an empty string to show nothing).");
            }
        }
    }
}
