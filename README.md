# bam.useraccounts

User account management library providing authentication, credential management, role-based access control, email composition, and a generated DAO data layer.

## Overview

The `bam.useraccounts` project is a .NET 10 class library that provides a comprehensive user account management system for the Bam framework. It spans several concerns: credential storage and retrieval (`Bam.Encryption` namespace), authentication (`Bam.UserAccounts`), role-based authorization (`Bam.ServiceProxy`), email template composition (`Bam.Messaging`), and a generated DAO data layer with tables for users, accounts, logins, passwords, sessions, groups, roles, and permissions.

The credential subsystem defines a layered provider model (`ICredentialProvider` -> `INamedCredentialProvider` -> `IServiceCredentialProvider` -> `ICredentialManager`) supporting simple, target-scoped, and machine-service-scoped credential retrieval. The default implementation reads credentials from application configuration settings.

Authentication is handled through the `IAuthenticator` interface and its implementations: `Authenticator` (abstract base with SHA1 password hashing) and `CompositeAuthenticator` (chains multiple authenticators, short-circuiting on first success). The generated DAO layer (in `UserAccounts/UserAccounts_Generated/`) provides database-backed entities for Account, User, Login, Password, Session, Group, Role, Permission, and their relationships, though several DAO-dependent classes (`DaoAuthenticator`, `DaoIdentity`, `DaoRoleResolver`, `DaoUserResolver`, `UserManager`) are excluded from compilation.

## Key Classes

| Class | Description |
|-------|-------------|
| **Credential Management** | |
| `ICredentialProvider` | Base interface: `GetUserName()`, `GetPassword()`. |
| `INamedCredentialProvider` | Target-scoped credentials: `GetUserNameFor(targetIdentifier)`, `GetPasswordFor(targetIdentifier)`. |
| `IServiceCredentialProvider` | Machine-service-scoped credentials: `GetUserNameFor(machineName, serviceName)`. |
| `ICredentialManager` | Read/write credential management combining all three provider interfaces with `Set*` methods. |
| `CredentialProvider` | Abstract base class implementing all three provider interfaces. Has a static `Default` singleton. |
| `DefaultConfigurationCredentialProvider` | Reads credentials from `DefaultConfiguration` app settings using a configurable key pattern. |
| `CredentialInfo` | Data class: `UserName`, `Password`, `TargetService`, `MachineName`. |
| **Authentication** | |
| `IAuthenticator` | Interface: `IsPasswordValid(userName, password)`. |
| `Authenticator` | Abstract base: validates passwords by SHA1 hashing and comparing against stored hashes. |
| `CompositeAuthenticator` | Chains multiple `IAuthenticator` instances, returning `true` on first match. Extends `Loggable`. |
| **Roles and Authorization** | |
| `IRoleResolver` | Interface: `IsInRole(userResolver, roleName)`, `GetRoles(userResolver)`. Requires HTTP context. |
| `IRoleProvider` | Interface: CRUD for roles (`AddUsersToRoles`, `CreateRole`, `DeleteRole`, `RemoveUsersFromRoles`). |
| `RoleRequiredAttribute` | Attribute for classes/methods specifying required roles and a redirect URL. |
| **User Management** | |
| `IUserProvider` | Interface: `SetUser(context, userName, isAuthenticated)`. |
| `IDaoUserResolver` | Combined `IUserResolver` + `IUserProvider` with database access. |
| `UserAccountsDatabase` | Wrapper around `IDatabase` with implicit conversion from `Database`. |
| `UserAccountResponse` | Abstract base response class (`Success`, `Message`, `Data`) with JSON serialization. |
| `LoginResponse` | Response for login operations. |
| `SignUpResponse` | Response for sign-up operations. |
| `SignUpOptions` | Input data: `EmailAddress`, `UserName`, `PasswordHash`, `SendConfirmation`. |
| **Passkeys (`Bam.UserAccounts.Passkeys`)** | |
| `PasskeyOptions` | Relying-party policy: `RpId`, `RpName`, `AllowedOrigins`, `RelatedOrigins` (another site's https origins that may sign in with this RP id's passkeys, never register; list only origins this host serves), `AllowedAppOrigins`, `RequireUserVerification`, `ChallengeLifetime`, `Algorithms` (ES256, RS256 by default). `Validate()` runs at registration. |
| `IPasskeyCeremony` / `PasskeyCeremony` | The WebAuthn ceremonies: sign-up `BeginRegistration` / `CompleteRegistration`, authenticated-only `BeginAdditionalRegistration` / `CompleteAdditionalRegistration`, `BeginAssertion` / `CompleteAssertion`, plus `ToRequestOptions` for a confirmation challenge. Challenges live in `IConfirmationChallengeRepository` under `passkey-*:` prefixed handles. |
| `PasskeyRegistrationVerifier`, `PasskeyAssertionVerifier` | Pure verifiers for a registration response (WebAuthn section 7.1) and an assertion (section 7.2). Never throw on client input; return a `PasskeyVerification` with a `PasskeyVerificationFailure`. |
| `IPasskeyCredentialRepository` | Credential custody: `Save`, `FindByCredentialId`, `FindByHandle`, `FindByUserHandle`, `RecordUse`, `FlagSignCountRegression`, `Activate`, `Remove`. `InMemoryPasskeyCredentialRepository` and `PersistedPasskeyCredentialRepository` (over `IRepository`). |
| `PasskeyCredentialData` | The stored credential: credential id, user handle, public key PEM, COSE algorithm, sign counter, AAGUID, transports, backup flags, whether it is the person's registered key set. |
| `PasskeyChallengeSignatureVerifier` | `IChallengeSignatureVerifier` whose signed challenge is the JSON of a `PasskeyAssertionResponse`. |
| `PasskeyAccountConfirmation` | `IAccountConfirmation` for passkeys; issues the same signed actor certificate as `DeviceKeyAccountConfirmation`. |
| `PasskeysServiceRegistration` | `AddPasskeys(ServiceRegistry, PasskeyOptions)` wires everything above. |
| **Email** | |
| `EmailComposer` | Abstract base for composing emails from templates stored as JSON files. Supports template caching and HTML/text modes. |
| `NamedFormatEmailComposer` | Concrete composer using named format strings (e.g., `{PropertyName}`) to populate templates. |
| `EmailTemplate` | Data class: `EmailName`, `IsHtml`, `TemplateContent`. |
| **Generated DAO Layer** | |
| `Account`, `User`, `Login`, `Password`, `Session`, `Group`, `Role`, `Permission`, etc. | Auto-generated DAO classes with collections, column definitions, queries, and partial extensions. Located in `UserAccounts/UserAccounts_Generated/`. |

## Dependencies

### Project References
- `bam.base` -- core framework primitives, extension methods, `Email`, `BamProfile`, `Args`
- `bam.data.repositories` -- data repository interfaces
- `bam.data` -- `Database`, `IDatabase`, data access layer
- `bam.encryption` -- `IPublicKey`, `EccPublicKey`/`RsaPublicKey`, COSE key parsing and detached signature verification used by passkeys
- `bam.protocol.data`, `bam.protocol.profile` -- `IPublicKeySetRegistrar`, `IProfileRepository`, `PublicKeyFingerprint`

### Package References
- `Newtonsoft.Json` 13.0.4 -- JSON serialization for `CredentialInfo`, `UserAccountResponse`, and email templates

### Content Files
- `UserAccounts/UserAccounts.db.js` -- JavaScript literal schema definition for the UserAccounts database

## Usage Examples

### Credential retrieval from configuration
```csharp
using Bam.Encryption;

ICredentialProvider provider = DefaultConfigurationCredentialProvider.Instance;
string userName = provider.GetUserName();
string password = provider.GetPassword();
```

### Named/service credential retrieval
```csharp
using Bam.Encryption;

INamedCredentialProvider provider = CredentialProvider.Default;
string dbUser = provider.GetUserNameFor("DatabaseService");
string dbPass = provider.GetPasswordFor("DatabaseService");
```

### Authentication
```csharp
using Bam.UserAccounts;

// Single authenticator
IAuthenticator authenticator = GetMyAuthenticator();
bool valid = authenticator.IsPasswordValid("admin", "password123");

// Composite authenticator (chains multiple)
var composite = new CompositeAuthenticator();
composite.AddAuthenticators(localAuthenticator, ldapAuthenticator);
bool authenticated = composite.IsPasswordValid("admin", "password123");
```

### Role-based access control via attribute
```csharp
using Bam;

[RoleRequired("/unauthorized", "Admin", "SuperUser")]
public class AdminController
{
    // Only accessible to users in "Admin" or "SuperUser" roles
}
```

### Composing emails from templates
```csharp
using Bam.Messaging;

var composer = new NamedFormatEmailComposer("./email-templates");
composer.SetEmailTemplate("welcome", "Hello {UserName}, welcome!", isHtml: false);

Email email = composer.Compose("Welcome!", "welcome", new { UserName = "Alice" });
```

### Passkeys

A passkey (WebAuthn credential) is registered as the person's key set and then used to sign in or to confirm the account. The library does the server half of both ceremonies; the host serves the options to the browser, which runs `navigator.credentials.create()` / `get()`, and posts the browser's response back as JSON.

```csharp
using Bam.UserAccounts.Passkeys;

// Registration. IRepository, IPublicKeySetRegistrar, IProfileRepository and ICertificateManager
// come from the host registry.
registry.AddPasskeys(new PasskeyOptions
{
    RpId = "example.com",
    RpName = "Example",
    AllowedOrigins = new List<string> { "https://example.com" }
});
IPasskeyCeremony ceremony = registry.Get<IPasskeyCeremony>();

// 1. Sign-up: send the creation options to the browser, verify what it returns. Anonymous callers
//    may reach this; it claims the handle for its first passkey and refuses a handle that is taken.
PasskeyCreationOptions creation = ceremony.BeginRegistration("person-handle", "Jane Doe");
// ... browser runs navigator.credentials.create({ publicKey: creation }) and posts the result ...
PasskeyRegistrationResponse registration = PasskeyRegistrationResponse.FromJson(requestBodyBytes);
PasskeyRegistrationResult registered = ceremony.CompleteRegistration("person-handle", registration);
// registered.KeySetRegistered is true: this credential is the person's key set.

// 1b. Adding a passkey to an existing person. ONLY for a caller the host has already
//     authenticated as "person-handle" (a signed-in session): never on an anonymous surface.
PasskeyCreationOptions more = ceremony.BeginAdditionalRegistration("person-handle", "Jane Doe");
PasskeyRegistrationResult added = ceremony.CompleteAdditionalRegistration("person-handle", PasskeyRegistrationResponse.FromJson(requestBodyBytes));

// 2. Sign-in: a discoverable (handle-less) or handle-scoped assertion.
PasskeyRequestOptions request = ceremony.BeginAssertion(personHandle: null);
// ... browser runs navigator.credentials.get({ publicKey: request }); the response carries request.CeremonyId ...
PasskeySignInResult signedIn = ceremony.CompleteAssertion(PasskeyAssertionResponse.FromJson(requestBodyBytes));

// 3. Account confirmation with the passkey instead of a device key.
PasskeyAccountConfirmation confirmation = registry.Get<PasskeyAccountConfirmation>();
ConfirmationChallenge challenge = confirmation.CreateChallenge("person-handle");
PasskeyRequestOptions toSign = ceremony.ToRequestOptions(challenge);
// ... browser signs; the signed challenge is the UTF-8 JSON of the assertion response ...
ConfirmationResult confirmed = confirmation.VerifySignedChallenge("person-handle", signedChallengeBytes);
```

Behaviour worth knowing:

- Every failure returns one generic message (`PasskeyCeremony.VerificationFailedMessage` or `DeviceKeyAccountConfirmation.VerificationFailedMessage`); the specific `PasskeyVerificationFailure` and detail are logged at warning level and carried on the result for the host, never for the wire.
- Challenges are single-use and expire after `PasskeyOptions.ChallengeLifetime`. A failed attempt consumes the challenge.
- Sign-up (`BeginRegistration` / `CompleteRegistration`) claims a handle: the passkey is registered as the person's public key set through `IPublicKeySetRegistrar`, and a handle that already has a passkey or a key set is refused (`HandleAlreadyRegistered`) with nothing stored, so an anonymous caller can never attach a credential to an existing person. `BeginRegistration` reveals nothing about whether a handle exists. Key material already registered to another handle, or revoked, is refused. The credential row is saved before the registrar is consulted, marked `Pending`, and removed when the registrar refuses. A pending credential cannot sign in or confirm an account and is not offered in `allowCredentials`; it becomes usable only once the registrar has accepted its key. A pending row left by a process that stopped, or a store that faulted, mid-registration is inert. After `PasskeyCeremony.PendingCredentialGrace` (5 minutes) the next registration for its handle settles it by asking the registrar: a row whose key the registrar holds as the handle's key set is activated, any other is removed. Custody enforces credential-id uniqueness itself: `Save` throws `PasskeyCredentialConflictException` for an id that already has a row, and `Activate` / `Remove` address a row by person handle and credential id together.
- Adding a passkey (`BeginAdditionalRegistration` / `CompleteAdditionalRegistration`) is the authenticated path: call it only for a caller already signed in as the handle. It reuses the person's user id, excludes their existing credentials, and stores the passkey as an additional credential; when the person has only a device-key key set, that key set stands.
- `BeginAssertion(handle)` binds the ceremony to the handle: a credential belonging to anyone else fails. It also reveals whether the handle has credentials, so anonymous sign-in surfaces should prefer discoverable sign-in (`BeginAssertion(null)`) and read the person from `PasskeySignInResult.PersonHandle`.
- Every `Begin*` call stores a challenge row for any caller; hosts rate-limit anonymous surfaces as they do for confirmation challenges.
- The sign counter is enforced when the stored counter is non-zero; a counter that does not advance flags the credential (`SignCountRegressed`) and refuses the assertion.
- Base64url fields over 64 KiB are refused before decoding. Hosts should still bound the request body.
- `AddPasskeys` binds the two adapters under their concrete types and, when the host has not bound them, under `IAccountConfirmation` / `IChallengeSignatureVerifier`, so a passkey-only host gets `UserAccountService.ConfirmAccount` on passkeys purely by registration. A host that calls `AddDeviceKeyAccountConfirmation` first keeps the device-key bindings and reaches the passkey path by resolving `PasskeyAccountConfirmation`. Existing `IConfirmationChallengeRepository`, `IPasskeyCredentialRepository` and `IDetachedSignatureVerifier` bindings are respected; note that `AddDeviceKeyAccountConfirmation` itself rebinds challenge custody, so bind custom custody after it.
- Attestation statements are not verified; registration asks for `attestation: "none"`.

### Passkeys from native apps

A browser presents an https origin. A native Android app that uses Credential Manager presents `android:apk-key-hash:<hash>` instead, where the hash identifies the certificate the app was signed with. List each one in `AllowedAppOrigins`:

```csharp
registry.AddPasskeys(new PasskeyOptions
{
    RpId = "example.com",
    RpName = "Example",
    AllowedOrigins = new List<string> { "https://example.com" },
    AllowedAppOrigins = new List<string>
    {
        "android:apk-key-hash:<release key hash>",
        "android:apk-key-hash:<debug key hash>"
    }
});
```

App origins are matched as exact, case-sensitive strings and only against this list. The browser list keeps its own rule (scheme, host and port), and the two never cross. The list is empty by default, so no Android app is accepted until one is listed. A browser origin is still required: the relying-party domain has to exist to serve the association files.

Every certificate a device might see the app signed with needs its own entry: the Play app signing key for releases installed from Play, and the debug key of each developer machine for local builds. With Play app signing the upload key never reaches a device, so list it only if you sideload builds signed with it. Leave debug hashes out of production configuration.

To get the value, take the SHA-256 fingerprint of the signing certificate (`keytool -list -v -keystore <keystore> -alias <alias>`, or the Play Console's app signing page), convert the 32 bytes from hex to base64url, and drop the `=` padding. This is the recipe in Google's passkey guide (https://developer.android.com/identity/passkeys/create-passkeys). The list takes unpadded base64url only (`A-Z`, `a-z`, `0-9`, `-`, `_`); anything else is refused at startup.

To confirm the value you computed, run one ceremony from the app before listing it and look at the server log: the refusal is logged as a warning that names the origin the app presented. The app itself only ever sees a generic failure. Treat the log as a check on your computation, not as the source of the value, since anyone can send any origin.

iOS and Mac Catalyst apps present `https://<rp id>`, so `AllowedOrigins` already covers them.

The app's domain also has to vouch for the app (`/.well-known/assetlinks.json` for Android, `/.well-known/apple-app-site-association` for Apple) or the operating system refuses the ceremony before the server sees it. Serving those from options is tracked in #13.

### Passkey sign-up and the account template

`IPasskeySignUp` runs sign-up end to end over the ceremony: the host's `SignUpPolicy` (open or invite-only, handle rules, optional email), the passkey registration that claims the handle, the person profile, then every registered `IPostSignUpStep`. `IPasskeyInventory` holds the manage-page rules: list, rename, remove, never the last passkey, never another person's. Neither depends on a web host.

```csharp
registry.AddPasskeys(passkeyOptions).AddPasskeySignUp(new SignUpPolicy { OpenSignUp = false, InviteCodes = { "welcome-2026" } });
registry.AddPostSignUpStep<MyPostSignUpStep>();

IPasskeySignUp signUp = registry.Get<IPasskeySignUp>();
PasskeySignUpBeginResult begun = signUp.Begin(request);            // options for the browser, or a SignUpRefusal
PasskeySignUpResult done = signUp.Complete(request, response);     // the same request again, plus the browser's response
```

`Complete` takes the request again because nothing from `Begin` is kept on the server except the challenge. The profile is written after the passkey claims the handle; if that write fails, `ProfileCreated` is false, the person can still sign in, and `CompleteProfile` saves it later from the details they enter again (`HasProfile` says whether it's needed).

`bam.useraccounts.web` is the Blazor shell over these: branded pages, JSON endpoints, a session cookie and the browser module. See [bam.useraccounts.web/README.md](bam.useraccounts.web/README.md).

### Moving the key set to another passkey

A person's first passkey is also their registered key set. Removing it would leave the key trusted in `bam.protocol`, so `IKeySetHandover` moves the key set to a passkey they keep first, then removes the old one. The old passkey signs the rotation once, and its key is blocklisted under every handle.

```csharp
PasskeyRemoval removal = inventory.Remove("person-handle", credentialId);
if (removal == PasskeyRemoval.KeySetHandoverRequired)
{
    IKeySetHandover handover = registry.Get<IKeySetHandover>();
    // heir: the passkey to move to, or null for the session's own passkey. Anything else is InvalidHeir.
    KeySetHandoverStart start = handover.Begin("person-handle", credentialId, heirCredentialId, sessionCredentialId);
    // ... browser runs navigator.credentials.get({ publicKey: start.Options }) with the OLD passkey ...
    KeySetHandoverResult done = handover.Complete("person-handle", start.HandoverId!, assertionJsonBytes);
}
```

- The handover is available only when `PasskeyKeySetRotationProof` is in the host's `KeySetRotationProofs` (bam.protocol#72). `AddPasskeys` adds it when the proof list is already registered, which the profile repository registration does. A host that registers the profile repository after `AddPasskeys` calls `registry.AddPasskeyKeySetRotation()` afterwards.
- Without it, `Remove` behaves as before: the passkey goes and its key stays registered until revoked (`IsAvailable` is false, `Begin` refuses with `RotationUnavailable`). `Remove(handle, id, keepKeySet: true)` does that on purpose.
- The proof anchors only a key set that is exactly one accepted passkey's key under that handle, and verifies an assertion by that passkey over SHA-256 of the tagged rotation payload (`PasskeyKeySetRotationProof.Challenge`). Its failure messages carry no assertion bytes or credential ids.
- The challenge is single-use. A refused, expired or abandoned handover changes nothing: both passkeys and the key set stay as they were. If the key set moved or the heir went away in between, `Complete` refuses with `KeySetChanged` or `HeirGone`.
- A lost key-set passkey can't sign a handover; see the next section.

### Recovering the key set after the key-set passkey is lost

When the passkey that holds the key set is lost, it can't sign a handover. `IKeySetRecovery` moves the key set to a surviving passkey instead, under a rule that makes a stolen session a poor way to take an account (bam.protocol#85, option 2):

- The heir must be at least `PasskeyOptions.RecoveryCredentialAge` old (7 days) and must assert with user verification over the rotation challenge.
- The key set moves `PasskeyOptions.RecoveryDelay` (72 hours) after the recovery is proved. Until then the old key still verifies as the handle, and any signed-in session of the person can cancel it.
- The lost passkey stops signing in at once. Its key is blocklisted only when the key set moves.

```csharp
IKeySetRecovery recovery = registry.Get<IKeySetRecovery>();
// removes: the lost passkey, or null when it was already removed with ?keySet=keep.
KeySetRecoveryStart start = recovery.Begin("person-handle", lostCredentialId, heirCredentialId: null, sessionCredentialId);
// start.Options goes to navigator.credentials.get(); post the assertion JSON back.
KeySetRecoveryResult proved = recovery.Complete("person-handle", start.RecoveryId!, assertionJsonBytes);
// proved.EffectiveUtc is when the key set moves. Cancel before then:
recovery.Cancel("person-handle", start.RecoveryId!, sessionCredentialId);
// Any request after EffectiveUtc settles it; Settle never throws.
recovery.Settle("person-handle");
```

- Recovery is available when both `PasskeyKeySetRotationProof` and `PasskeyRecoveryRotationProof` are trusted. `AddPasskeyKeySetRotation` adds both.
- Waiting recoveries are kept in `IKeySetRecoveryRepository`: `PersistedKeySetRecoveryRepository` when the registry has an `IRepository`, else in memory with a warning. The in-memory store suits a single-process host only. A restart loses a waiting recovery and the removed-key records with it. If that recovery had already removed the lost passkey, the key set can then be recovered only by an operator (bam.useraccounts#29). Another instance can't see or cancel a recovery.
- A recovery that names no `removes` moves only a key set holding exactly the key of a passkey the person removed (the store records each removed passkey's key). A key set no passkey of the person held, such as an admin rebind or a device key, is refused as `NoKeySet` and isn't offered.
- `PasskeyRecoveryRotationProof` anchors a key set only while exactly one open recovery for that handle began from it and is due: both its effective time and its begin time plus the current delay have passed, the same rule `Settle` uses. It verifies the stored assertion again (signature, challenge, user verification; the counter was checked at complete), so a row altered at rest doesn't move the key. The tombstone reads `rotation:passkey-recovery`.
- Complete refuses an assertion whose signed parts (authenticator data, client data and signature) match one an earlier recovery of the person stored. Changing unsigned JSON fields doesn't get past it, so replaying a canceled recovery's assertion can't restart it (a synced passkey's counter stays at 0). What's left: an ES256 signature can be re-encoded as a second valid one, so only a server nonce in the challenge closes replay fully (bam.useraccounts#32). Such a replay gains nothing, because the key set still moves only to the heir, and canceling ends it again. To stop a recovery you didn't start, cancel it and remove the heir passkey. `Update` writes only the end and completion fields, forward only: a canceled recovery stays canceled.
- One recovery waits at a time, and a handover is refused while one waits. Removing the heir cancels it. A key set that moved some other way ends it. A refusal at settle (the proof refuses cleanly, or the heir key is blocklisted or claimed) ends it. A fault never does: a store error while the proof or the registrar verifies, and `KeySetRotationTooSoonException` (bam.protocol#91), leave it waiting for the next request.
- Begin refuses `HeirTooNew` with the time the heir becomes eligible, plus `NotFound`, `NotKeySet`, `RemovesRequired`, `InvalidHeir`, `NoKeySet`, `RotationUnavailable` and `RecoveryPending`. Complete refuses `RecoveryExpired`, `ProofRefused`, `KeySetChanged`, `HeirGone` and `RecoveryPending`; a refused complete changes nothing.

### Linking another device with a passkey

A browser or app that isn't signed in can get a passkey for an account a person already holds, without sign-up being open (bam.useraccounts#70, threeheadz-tracker#77). The new device shows a short code, the person approves it from a signed-in session with a user-verified passkey, and the new device makes its own passkey for that account and is signed in.

```csharp
registry.AddDeviceLinking(new DeviceLinkOptions { Enabled = true });   // after AddPasskeys
IDeviceLinking linking = registry.Get<IDeviceLinking>();

// The new device: show opened.UserCode (XXXX-XXXX); keep LinkId and LinkSecret to itself.
DeviceLinkOpened opened = linking.Open("Pixel 8", "Android phone");
// The signed-in person enters the code; sessionKey scopes the wrong-code lockout.
DeviceLinkPreview preview = linking.Preview(handle, code, sessionKey);
DeviceLinkApprovalStart start = linking.BeginApproval(handle, code, sessionKey);
// start.Options goes to navigator.credentials.get() with user verification required.
DeviceLinkDecision decision = linking.CompleteApproval(handle, start.LinkId, assertion);
// The new device polls Claim until approved, then registers and finishes.
DeviceLinkClaim claim = linking.Claim(opened.LinkId, opened.LinkSecret);
DeviceLinkFinished finished = linking.Finish(opened.LinkId, opened.LinkSecret, registration, "Phone");
```

- A code lives 10 minutes (`Lifetime`); an approved link must finish within 5 (`ClaimWindow`). The device claims every 5 seconds (`PollInterval`); before approval a claim answers `Pending`.
- Only SHA-256 hashes of the code and the 32-byte link secret are stored, compared in constant time. Codes use Crockford base32: case, spaces and dashes are ignored, and O, I and L read as 0, 1 and 1.
- The approval must come from the signed-in person's own passkey, for the ceremony begin started, with user verification. Each begin allows one complete. The ceremony comes from the link, so `approve/complete` takes the platform's assertion as it is, without a `ceremonyId` (bam.useraccounts#185); an assertion that names a different ceremony is refused.
- A wrong secret answers like an unknown link and changes nothing; 5 lock the link. 5 wrong codes lock that session out of linking for 15 minutes (kept in memory, per instance).
- Finish never signs anyone up. It adds a passkey to the approver's account only, uses the link up even when the registration fails, and tells `IDeviceLinkNotice` (a log warning by default). `LinkedBy(handle)` lists the links a person approved, and `IDeviceLinkRepository.RemoveFor(handle)` removes them for account deletion.
- Links are kept in `PersistedDeviceLinkRepository` when the registry has an `IRepository`, else in memory. Links nobody approved are pruned a day after their code expires. Approved and consumed links stay. A link only moves forward (an ended link keeps its state, and the linked passkey is set once), and each end is one-time (its `EndToken`), so finish registers nothing and deny reports nothing if another instance ended the link first. Across instances that holds until two writes interleave inside the store's own read and write; the compare-and-set for that is bam.useraccounts#74.
- The approver can deny an approved link until the device finishes. To anyone else, a deny or a second approval looks like no link.
- When a passkey leaves the account, by removal, key-set handover or lost-device recovery, every link the account approved that hasn't finished ends (`Denied`), so the device can neither claim nor finish it (bam.useraccounts#196). An approval and a removal never overlap: storing the approval and removing a passkey take the same lock.
- **Don't enable linking on a production host yet.** The person isn't yet told when a device is linked (an email and a banner on their other devices, bam.useraccounts#73); `LogDeviceLinkNotice` only writes a log line.
- Known limit until bam.useraccounts#23: the pending registration is keyed by handle, so another add-a-passkey for the same person during the claim window makes the device's finish fail closed, using the link up.
- The web template maps `/account/devices/link/request`, `preview`, `approve/begin`, `approve/complete`, `deny`, `claim` and `finish` only when `AccountSiteOptions.DeviceLinking.Enabled` is set.

### Pairing links (bam.useraccounts#213)
A link can be opened for a device pairing (relay device pairing, design bam.maui#117) rather than a passkey: `Open(name, platform, DeviceLinkPurpose.Pair)`, or `purpose: "Pair"` on `devices/link/request`. The purpose is fixed when the link opens and echoed in the open response and the preview. A row stored before purposes existed reads as `Passkey`.
- **Off by default.** `DeviceLinkOptions.Pairing.Enabled` turns it on (dev and test first). While it's off, a pairing request is refused with `PairingDisabled` and ordinary links work as before.
- **The approval names the purpose.** `BeginApproval` and `CompleteApproval` take a `pairing` flag (`pairing` on both approval routes). It must match the link's purpose either way, or the approval is refused with `DeviceLinkPurposeMismatch` before any passkey prompt. That refusal doesn't count as a wrong code. The web account page shows a pairing link's preview with "Approve this from the app on your other device." and no approve button.
- **Approval opens the pairing, not the passkey.** `Claim` and `Finish` on a pairing link answer `NotPaired` until the new device confirms (`PairedUtc`). The passkey's claim window counts from then. Until then the link lasts for `Pairing.PairingWindow` (10 minutes from approval) plus `Pairing.ChainGrace` (5 minutes), however long the claim window is.
- **The link side of the mailbox** is `IDeviceLinkAccess`, implemented by `DeviceLinking`:
  - `ApproverWindow` and `RequesterWindow` give the pairing's state (`Open`, `Paired` or `Ended`, with the reason, the side, `AddedUtc` and `DeniedUtc`) and its windows. An unknown link, another person's link, an ordinary link and a wrong secret all answer `CodeInvalid`. A wrong secret counts towards the lock, as on `Claim`.
  - `MarkAdded` records `AddedUtc` once, until the grace ends.
  - `MarkPaired` confirms. It is refused before `Added` (`PairingOutOfOrder`), after a deny (`DeviceLinkDenied`, final) and after the grace (`PairingWindowClosed`). A repeated confirmation succeeds.
  - `EndPairing` ends it with one of that side's own reasons. The existing device can't end it after `Added` (`PairingAlreadyAdded`).
  - `Paired` is final: after it, every read says `Paired`, even after the claim window, a use or a lock.
- **A deny after `Added` isn't an end.** It records `DeniedUtc` and withholds the passkey: the confirmation, `Claim` and `Finish` refuse. The pairing state is left alone. A passkey leaving the approver's account does the same to such a link. After `Finish`, a deny answers `DeviceLinkUsed`: the link is used up and the passkey may exist. A deny or removal that lands while another call is moving the link still wins: the store refuses a finish, a claim or a confirmation over a withheld passkey, and an approver's end, deny or removal from a copy read before `Added`. Those callers read the link again and answer `Denied` or `PairingAlreadyAdded`. A link whose stored purpose this version can't read is never approved or claimed.
- `AddedUtc`, `PairedUtc`, `DeniedUtc` and the end's reason and side are set once. A stale copy from another instance can't clear them.
- The mailbox itself (its slots, store, sweep and routes) builds on this.

## Known Gaps / Not Yet Implemented

- **`IAuthenticator` interface** -- Contains a `TODO: redesign this concept to align with modern authentication concepts` comment, suggesting a future move toward challenge-based authentication.
- **Excluded DAO classes** -- `DaoAuthenticator.cs`, `DaoIdentity.cs`, `DaoRoleResolver.cs`, `DaoUserResolver.cs`, and `UserManager.cs` are excluded from compilation in the `.csproj`. These were likely database-backed implementations that need updating.
- **`Password` partial** -- The `Set` method in `UserAccounts_Generated/Partials/Password.cs` throws `NotImplementedException("Revisit this to correct password storage handling")`.
- **`Session` partial** -- Contains a `TODO: Write unit test` comment on `Session.End()` and throws `NotImplementedException("Revisit this to determine appropriate implementation for binary data")` in session state handling.
- **`UserAccountsDatabase.Default`** -- The static default database property is commented out, with the previous SQLite-based implementation disabled.
- **Generated DAO layer excluded** -- The entire `UserAccounts/UserAccounts_Generated/` directory is removed from compilation via the `.csproj`, meaning the DAO data layer is not actively compiled or used.
