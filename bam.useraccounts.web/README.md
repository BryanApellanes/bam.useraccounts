# bam.useraccounts.web

A white-label passkey account template for Blazor hosts: sign-up, sign-in and manage-passkeys pages, the JSON endpoints behind them, a session cookie and a browser module. A visitor picks a handle, creates a passkey and is signed in. The passkey is both their credential and their registered key set.

The decisions live in `bam.useraccounts` (`IPasskeySignUp`, `IPasskeyInventory`, `IPasskeyCeremony`). This library is the web shell over them.

## Wiring a host

```csharp
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Web;

builder.Services.AddRazorComponents();
builder.Services.AddPasskeyAccounts(
    registry,                                        // the host's bam ServiceRegistry
    new AccountSiteOptions { ProductName = "Example" },
    new PasskeyOptions
    {
        RpId = "example.com",
        RpName = "Example",
        AllowedOrigins = new List<string> { "https://example.com" }
    });

WebApplication app = builder.Build();
app.UseForwardedHeaders();                           // behind a proxy, before UsePasskeyAccounts
app.UseStaticFiles();                                // or MapStaticAssets
app.UsePasskeyAccounts();                            // rate limiter, authentication, authorization
app.UseAntiforgery();
app.MapPasskeyAccounts();                            // the JSON endpoints
app.MapRazorComponents<App>().AddAdditionalAssemblies(typeof(AccountEndpoints).Assembly);
```

Add the same assembly to the router in `Routes.razor` (`AdditionalAssemblies="new[] { typeof(AccountEndpoints).Assembly }"`).

The host project must be a web-SDK project (`Microsoft.NET.Sdk.Web`). That is what serves the library's `wwwroot` under `/_content/bam.useraccounts.web/`.

### What the registry must already bind

`AddPasskeyAccounts` calls `AddPasskeys` and `AddPasskeySignUp` on the registry. The host binds the rest before calling it:

- `IPublicKeySetRegistrar`: where the passkey is registered as the person's key set.
- `IUserAccountService`: writes the person profile after the passkey claims the handle.
- `IProfileRepository`: the availability check reads it, so a person without a passkey still counts as taken.
- Whatever `PersistedPasskeyCredentialRepository` and `PersistedConfirmationChallengeRepository` need, unless the host binds its own `IPasskeyCredentialRepository` and `IConfirmationChallengeRepository`.

`UsePasskeyAccounts` and `MapPasskeyAccounts` check this at startup and throw one `InvalidOperationException` naming every binding that is missing.

## Pages

| Path | Page |
|---|---|
| `/account/signup` | Handle, name, optional email, invite code when sign-up is invite-only. Honours a local `returnUrl` (carried from the sign-in page's sign-up link, and back on its sign-in link) |
| `/account/signin` | Sign in with a passkey; honours a local `returnUrl` |
| `/account` | Manage passkeys: add, rename, remove, sign out. Requires a session |
| `/account/signedout` | Shown after signing out |

The prefix is fixed. The pages are routable components, so their routes are compiled in.

The pages are static server-rendered and render inside the host's own layout. They don't open a circuit.

The browser module listens on the document rather than binding to page elements, so it keeps working when Blazor's enhanced navigation swaps an account page in. A host that uses `blazor.web.js` should load the module once from `App.razor` as well, so it's there whichever page a visitor arrives on. Load it by the versioned URL `AccountAssets` gives, the one the account layout uses:

```razor
@inject Bam.UserAccounts.Web.AccountAssets AccountAssetUrls

<script type="module" src="@AccountAssetUrls.Module"></script>
```

Loaded that way, the module runs next to content the host didn't write: comments, bios, rendered markdown. So it takes nothing from the page that decides where a request goes or where the browser navigates. The prefix and the request header are constants in the module. It acts only on `data-account-action` elements inside the account shell the pages render, and reads forms only from that shell. It runs nothing off the `/account` pages, runs the account-changing actions (add, rename, remove, profile) only on the manage page, and runs nothing at all on a page that has more than one shell, so markup injected next to the real shell disables the module rather than borrowing it. Don't put account actions in the host's own markup. Before it navigates it checks the target is a local path, by the same rule the server uses, and falls back to `/account` or `/account/signedout` if it isn't. The shell's `data-account-config` carries only the availability flag and the host's wording.

The account layout loads the same URL, and a module only runs once per URL in a document, so loading it from both places is harmless. Loading it by the plain path `_content/bam.useraccounts.web/passkeys.js` instead would run a second copy next to the layout's, so don't.

The URLs carry a version taken from each file's content (`?v=`, bam.useraccounts#82): a deploy that changes `passkeys.js` or `account.css` gives it a new URL, so no browser or proxy can serve a copy cached before the change. The plain paths are still served, for a page cached before versioning.

## Branding

Everything a host changes is on `AccountSiteOptions`:

- `ProductName`, `LogoUrl`, `Tagline`, `SupportEmail`, `TermsUrl`, `PrivacyUrl`.
- `Branding`: `None` (default), `ThreeHeadzCompany` or `ThreeHeadzPlatform` for the footer line.
- `Theme`: colours, radius and font, emitted as CSS custom properties (`--account-primary` and friends) on the page shell.
- `Strings`: every visible string, English by default.
- `Slots`: host components for the hero, the manage page and the footer.
- `DefaultReturnUrl` and `SignedOutUrl`: where people land. Both must be paths on the site.

Markup carries Bootstrap 5 classes. The library ships only `account.css`, which lays the pages out and gives a host without Bootstrap usable defaults.

## Sign-up policy

`AccountSiteOptions.SignUp` is the core `SignUpPolicy`: `OpenSignUp`, `InviteCodes`, `RequireEmail`, `HandlePattern`, `ReservedHandlePrefixes`, `ReservedHandles`, `AllowHandleAvailabilityCheck`. `AddOidcProvider` adds each configured actor client id (`private_key_jwt`) to `ReservedHandles`, and the token endpoint refuses an actor client whose id a person already holds when the client's key is that person's (#158). On a host whose OpenID registry keeps its own actor key sets, a stranger who signs up with the id holds a different key, so the real client keeps working. With sign-up closed and no invite codes the page shows a message and no form.

The availability check is on by default because a handle is a public identifier. Turn it off and handles stay private: the endpoint isn't mapped, a taken handle fails sign-up without saying why, and sign-in ignores the handle it's sent and runs the discoverable ceremony. A handle-scoped sign-in lists that handle's passkeys, which would say the handle exists. So every passkey there has to be discoverable. `AddPasskeyAccounts` sets `PasskeyOptions.ResidentKey` to `required` on such a host (for sign-up and for added passkeys alike), and the browser refuses an authenticator that can't store one rather than creating a passkey that could never sign in. The sign-in page doesn't show the handle field there, since it would be ignored.

A host runs its own step after sign-up by registering an `IPostSignUpStep` on the registry (`registry.AddPostSignUpStep<MyStep>()`). Its `NextUrl` is where the new person lands, when it is a path on the site.

## Session

A verified sign-up or sign-in issues a cookie under the `Bam.Account` scheme: `HttpOnly`, `Secure`, `SameSite=Lax`, 14 days, sliding. `[Authorize(Policy = AccountWebRegistration.Policy)]` requires it. `AccountPrincipal.Handle(user)` reads the person's handle; the claim types are on `AccountClaims`. `User.Identity.Name` is the handle too. The display name is the person's own choice, so it's only on `AccountClaims.DisplayName` and `AccountPrincipal.DisplayName(user)`; don't use it to identify anyone.

The session's passkey is checked against the credential store every `Cookie.RevalidateEvery` (5 minutes). With `SlidingExpiration` off the cookie is never reissued, so the check runs on every request instead. Removing a passkey ends the sessions opened with it at their next check. Adding a passkey doesn't wait for that check: both `additional` routes check the session's passkey on every request, and again in the same step as the new passkey is saved, and answer a session whose passkey is gone with 401 `NotSignedIn`, as an ended session.

### Recent sign-in

Beginning to add a passkey and removing one need a recent passkey sign-in: the session's `auth_time` must be no older than `AccountSiteOptions.RecentSignInLimit` (5 minutes by default, at least one second) on the host's clock. An older session gets 403 `RecentSignInRequired`. The page then asks for a passkey (`POST /passkey/reauthentication/begin`, then `POST /passkey/assertion/complete`), which re-issues the session with a new `auth_time`, and sends the request again; the browser module does this by itself. Only a passkey ceremony sets `auth_time`: the revalidation above keeps it as it was, so it never counts. A first passkey, at sign-up, isn't affected.

A host can ask the same of its own endpoints with `.RequireRecentSignIn()` after `.RequireAuthorization(AccountWebRegistration.Policy)`, or call `RecentSignIn.IsRecent(user)` itself. `.RequireRecentSignIn()` is an endpoint filter, and Razor component endpoints never run those: on a page, call `RecentSignIn.IsRecent(user)`.

Confirming keeps the session's display name when the passkey is the same person's; a different person signing in never inherits it.

Confirming renews the session on whichever passkey answers, so a confirmation for removing a passkey should name it: send `{ "removingCredentialId": "<the passkey's id>" }` to `reauthentication/begin` (bam.useraccounts#203). That passkey is then left out of the options, and completing the ceremony with it is refused (400 `SignInFailed`), so the person confirms with another passkey and the removal doesn't end the session they have just renewed. When it is the account's only passkey, begin answers 409 `LastPasskey`, the answer the removal itself would give. An id that isn't one of the session's own passkeys is ignored: the options are the same as without it, and nothing says whose it is. Without the field (or without a body) begin works as it always has. The browser module sends it on its removal path; native clients such as the bam.maui app (bam.maui#148) should send it too.

The key-set handover, lost-device recovery and device-link approval also change a person's passkeys but aren't guarded, on purpose: each already asks for a passkey assertion of its own at that moment (the handover from the passkey being removed, recovery and linking user-verified), so a recent sign-in would add a second prompt and no protection.

`AddPasskeyAccounts` makes `Bam.Account` the default authentication scheme only when the host hasn't set one.

On sign-in the display name claim is the handle. Sign-up carries the name the person typed.

## Endpoints

All under `/account`, JSON in and out, camelCase. The types are in `AccountWire.cs`.

| Method and path | Body | Returns |
|---|---|---|
| `POST /passkey/registration/begin` | `{ handle, displayName, email?, inviteCode? }` | `{ options, ceremonyId }` for `navigator.credentials.create`. Each begin is its own ceremony; a second one for the handle leaves the first alone |
| `POST /passkey/registration/complete` | the same fields plus `ceremonyId`, `credential` (the `RegistrationResponseJSON`) and optional `returnUrl`. Without the begin's `ceremonyId` nothing completes | `{ handle, displayName, nextUrl, profileCreated }` (`nextUrl`: a post-sign-up step's page, else a local `returnUrl`, else `DefaultReturnUrl`) and the cookie |
| `POST /passkey/assertion/begin` | `{ handle? }` | `{ options, ceremonyId }` for `navigator.credentials.get` |
| `POST /passkey/assertion/complete` | `{ ceremonyId, credential, returnUrl? }` | `{ handle, displayName, nextUrl, pendingRecovery }` and the cookie. While a key-set recovery waits, `pendingRecovery` is set and `nextUrl` is the manage page |
| `POST /passkey/reauthentication/begin` | `{ removingCredentialId? }` (the body may be omitted) | `{ options, ceremonyId }` for `navigator.credentials.get`, listing only the session's own passkeys; complete it with `assertion/complete`. With `removingCredentialId`, the id of the session's passkey the confirmation is for removing, that passkey isn't listed and can't complete it; 409 `LastPasskey` when it is the account's only passkey. An id that isn't one of the session's passkeys is ignored. Session required |
| `POST /passkey/additional/begin` | `{}` | `{ options, ceremonyId }`. 403 `RecentSignInRequired` when the session's sign-in is older than `RecentSignInLimit`. Session required |
| `POST /passkey/additional/complete` | `{ ceremonyId, credential, name? }` | `{ credentialId }`. Session required |
| `GET /passkeys` | | `{ passkeys: [{ id, name, createdUtc, lastUsedUtc, current, registeredKeySet, backedUp }] }`. `backedUp` is the authenticator's backup-state flag from the passkey's most recent verified ceremony, so it is as current as `lastUsedUtc`. Session required |
| `GET /passkeys/{id}/pin` | | `{ name, credentialId, userHandle, publicKeyPem, algorithm, rpId }`: what another site needs to accept exactly this passkey. It binds into a `PinnedPasskeyCredential` as is; `name` defaults to the person's handle and the pinning site may change it. Only the session's own passkeys, else 404 `NotFound`; `Cache-Control: no-store`. Session required. Like every GET here, not origin-guarded: the SameSite session cookie and the absence of CORS keep it same-site |
| `POST /passkeys/{id}/name` | `{ name }` | 204. Session required |
| `DELETE /passkeys/{id}` | | `{ signedOut, nextUrl }`. 409 `KeySetHandoverRequired` when the passkey holds the key set and it can move; `?keySet=keep` removes it anyway and leaves the key registered. 403 `RecentSignInRequired` when the session's sign-in is older than `RecentSignInLimit`. Session required |
| `POST /passkeys/{id}/handover/begin` | `{ heir? }` | `{ handoverId, options }` for `navigator.credentials.get` with the passkey being removed. 404 `NotFound`, 409 `LastCredential`, 400 `InvalidHeir`, 400 `NotKeySet`, 409 `RotationUnavailable`. Session required |
| `POST /passkeys/{id}/handover/complete` | `{ handoverId, credential }` | `{ signedOut, nextUrl }`: the key set has moved and the passkey is removed. 400 `HandoverExpired`, 400 `ProofRefused`, 409 `KeySetChanged`, 409 `HeirGone`. Session required |
| `POST /keyset/recovery/begin` | `{ removes?, heir? }` | `{ recoveryId, options }` for `navigator.credentials.get` with the heir (default: the session's passkey), user verification required. 409 `HeirTooNew` with `eligibleUtc`, 400 `RemovesRequired`, 400 `NotKeySet`, 400 `InvalidHeir`, 404 `NotFound`, 409 `NoKeySet`, 409 `RecoveryPending`, 409 `RotationUnavailable`. Session required |
| `POST /keyset/recovery/complete` | `{ recoveryId, credential }` | 202 `{ signedOut, nextUrl, effectiveUtc }`: the lost passkey is removed and the key set moves at `effectiveUtc`. 400 `HandoverExpired`, 400 `ProofRefused`, 409 `KeySetChanged`, 409 `HeirGone`, 409 `RecoveryPending`. Session required |
| `POST /keyset/recovery/{recoveryId}/cancel` | `{}` | 204, or 404 `NotFound`. Any session of the person. Session required, rate-limited |
| `POST /profile` | `{ displayName, email? }` | 204 when saved or already there. 400 `EmailRequired` when the host requires an email and none (or an implausible one) is sent. 409 `ProfileNotSaved` when the store refuses or the session's handle has no passkey. 401 without a session. Saves a profile that wasn't saved at sign-up. The session's display name updates at the next sign-in |
| `POST /signout` | `{}` | `{ signedOut, nextUrl }` |
| `GET /handle/{handle}/availability` | | `{ handle, available, reason }` |

The signed-in endpoints take the person from the cookie. No body carries a handle for them.

A refusal is `{ error, message }`. `error` is one of `AccountErrorCodes`; `message` is the host's wording. Sign-in fails with `SignInFailed` whatever the cause. A request without a session gets 401, not a redirect. A request past the rate limit gets 429.

### The rule every state-changing request must meet

A `POST` or `DELETE` must carry the header `X-Bam-Account` with any non-empty value. If it also carries an `Origin` header, that origin must be the host's own or one of `PasskeyOptions.AllowedOrigins`, or a `PasskeyOptions.RelatedOrigins` entry whose host and port are the request's own `Host` (a related site calling its own endpoints, even behind a proxy that doesn't forward the scheme). Anything else is refused with 403 `RequestRefused`.

A browser can't add a custom header to a cross-site request without a preflight the host never grants, so another site can't drive these endpoints with a visitor's cookie. A native client sends the header and no `Origin`, and keeps the cookie in its own HTTP client.

### Native apps

The endpoints are the whole contract; the pages are optional. An Android app's origin goes in `PasskeyOptions.AllowedAppOrigins` (see the passkey section of the repository README). iOS and Mac Catalyst apps present `https://<rp id>`.

## Rate limits

The sign-up and sign-in endpoints allow 10 requests a minute per client address (an IPv6 address counts by its /64 and an IPv4-mapped one as its IPv4 address, `ClientAddressPartition`, bam.useraccounts#149), the availability check 30, and a linking device's `claim` polls 30 (`DeviceClaimPermitLimit`, its own count so polling can't starve the approver's sign-in; `AccountSiteOptions.RateLimits`). A device polls at `DeviceLinkOptions.PollInterval` (5 s, 12 a minute); a host that shortens it should raise `DeviceClaimPermitLimit` to match, or the device is answered 429 and backs off. Behind a proxy the host must call `UseForwardedHeaders` first, or every visitor shares one bucket. `AddPasskeyAccounts` sets the rate limiter's rejection status to 429 for the whole host.

A host behind Caddy can also limit at the edge (with the `caddy-ratelimit` module):

```
rate_limit {
    zone account {
        match {
            path /account/passkey/* /account/handle/*
        }
        key    {remote_host}
        events 30
        window 1m
    }
}
```

`{remote_host}` counts each full IPv6 address, while the application limits above count by /64 (bam.useraccounts#149). A host that limits only at the edge, with the application limits off, should use `caddy-ratelimit`'s network-prefix option to count IPv6 by /64 too.

## OpenID provider (in progress)

A host can also act as an OpenID Connect provider for other apps (threeheadz-tracker#84). The first slice, bam.useraccounts#109, serves only the public metadata:

```csharp
builder.Services.AddPasskeyAccounts(registry, site, passkeys);
builder.Services.AddOidcProvider(registry, new OidcIssuerOptions
{
    Issuer = "https://test.whoiam.is",
    CreateSigningKeyIfMissing = true // dev and test only; prod gets its key through the secrets hand-off
});
// ...
app.MapPasskeyAccounts();
app.MapOidc();
```

- `GET /.well-known/openid-configuration` and `GET /.well-known/oauth-authorization-server` serve the same document: the code flow with S256 PKCE only, ES256 everywhere, DPoP, no client secrets, and the `iss` response parameter. The required endpoints (`authorization_endpoint`, `token_endpoint`) are advertised from the start, so the token endpoint answers 404 until bam.useraccounts#111 serves it; the optional ones (userinfo, revocation, introspection, registration) are advertised only once they exist.
- `GET /oauth/jwks` publishes the issuer's P-256 key from `INamedKeyStorage` (`oidc-issuer-key`), with its RFC 7638 thumbprint as `kid`, and a key stored under `oidc-issuer-key.previous` after it. The document is derived from storage at most once a minute (or per `MetadataMaxAge` when shorter), never per request. Don't rotate by hand: design A10 needs a new key published at least `MetadataMaxAge` before it signs, which is the staged rotation in bam.useraccounts#112.
- Accepted key forms for `oidc-issuer-key`: a PKCS#8 PEM (`BEGIN PRIVATE KEY`, what `CreateSigningKeyIfMissing` writes) or a SEC1 PEM (`BEGIN EC PRIVATE KEY`) with a named or explicit P-256 curve, such as bam's `EccPublicPrivateKeyPair` writes. It must hold the private key: a public-key-only PEM is refused at start. A `.previous` key only has to be published, so its public key is enough.
- All three answer any origin (`Access-Control-Allow-Origin: *`, no credentials) and may be cached for `MetadataMaxAge` (5 minutes by default).
- `GET /oauth/authorize` (bam.useraccounts#110) runs the code flow for the clients and resources in `OidcIssuerOptions.Clients` and `Resources`:
  - A client id or redirect URI that isn't registered gets a 400 on the provider and is never redirected. Every other error goes back to the client with `state` and `iss`, except for a client that registered itself: nobody vouches for its redirect URI, so all its errors are shown on the provider, `login_required`, `consent_required` and `temporarily_unavailable` included (RFC 9700 section 4.11.2). Only the person's own Allow or Deny on the consent page sends them back to it.
  - Redirect URIs match exactly, except that a loopback redirect (`http://127.0.0.1:{port}`, `http://[::1]:{port}`) matches on any port, since native and MCP clients pick a free port each run (RFC 8252 section 7.3).
  - A client with `AllowedResources` or `AllowedScopes` (every registered client) may ask only for those; anything else is `invalid_target` or `invalid_scope`, except `offline_access` for a client without `AllowOfflineAccess`, which is dropped (below).
  - **Refresh tokens are opt-in** (bam.useraccounts#160): only a client with `AllowOfflineAccess: true` in `OidcIssuerOptions.Clients` may hold them. A registered client has it when it registered `offline_access` with the `refresh_token` grant, unless `OidcIssuerOptions.RegistrationOfflineAccess` is false (below). For any other client, `offline_access` is dropped at authorize: its sign-in still works, the consent page doesn't mention staying connected, and no refresh token is issued. Turning the flag off later ends the client's existing refresh tokens and their grants at their next use (`invalid_grant`), so turning it back on revives none, and a code already issued signs in without one. A client with the flag whose `AllowedScopes` doesn't list `offline_access` is a configuration error at startup.
  - `response_type=code`, S256 PKCE (no `plain`) and one registered `resource` (RFC 8707) are required. Scopes must be OpenID scopes or the resource's own.
  - `request`, `request_uri`, `tenant` (until bam.protocol#301) and `prompt` values other than `none`, `login` and `consent` are refused rather than ignored; `none` can't be combined with the others.
  - A person without a session goes to `/account/signin` and comes back; with `prompt=none` the client gets `login_required`.
  - `prompt=login`, `max_age=0`, and a sign-in older than `max_age` send even a signed-in person through the passkey sign-in again (bam.useraccounts#124); with `prompt=none` that's `login_required` instead. The way back carries a `fresh_signin` ticket, protected with the host's Data Protection keys and bound to the request, so the new sign-in counts once instead of looping. It lasts five minutes and only passes for a session that signed in after it was made.
  - A session without a readable `auth_time` doesn't count as signed in.
  - A code is issued only when `IConsentDecision` says `Approved`. The default, `StoredConsentDecision`, approves when the person already approved every requested scope for this client and resource (`IConsentStore`). Otherwise authorize sends the person to the consent page with the query unchanged, `fresh_signin` included; with `prompt=none` the client gets `consent_required` instead.
  - `prompt=consent` sends the person to the consent page even when consent is stored (bam.useraccounts#134). Approving it comes back with a `consent_given` ticket: protected with the host's Data Protection keys, bound to the person and the request, and honoured for two minutes. That way the approval issues the code once instead of asking again. Both tickets are bound to a hash of the request that leaves every ticket out, so `prompt=login consent` passes the fresh sign-in and the consent once each.
- **Consent** (`/account/consent`, bam.sites#193, design A11):
  - The page shows the client's name, a **Not verified by Three Headz** label on a client nobody verified, the resource, what the client asks for in plain words, and who is signed in. It re-validates the request the way authorize does and shows nothing to approve for a request the provider wouldn't honour. It can't be framed or cached.
  - **Approve** and **Deny** post to `/account/consent/decision`. That endpoint re-validates the whole request and accepts the answer only with the account header, an `Origin` that is this site or one of its passkey origins (a related origin doesn't count), no cross-site fetch metadata, and a session whose passkey is still registered.
    - Approving stores the scopes, adding to any approved before, and returns to the same authorize request, which issues the code.
    - Denying sends the person to the client's registered redirect URI with `access_denied`, `state` and `iss`, and stores nothing.
  - Consent is kept by `PersistedConsentStore` when the registry has an `IRepository`, else in memory, where a restart means people are asked again. A host may bind its own `IConsentStore` or `IConsentDecision` first.
  - The account page lists connected apps with a Disconnect button (bam.useraccounts#132, built with #112): see **Revocation** below.
  - Codes are 32 random bytes, single use, live 60 seconds, and are stored only as a SHA-256 hash, bound to the client, redirect URI, challenge, `dpop_jkt`, nonce, scopes, resource and passkey.
  - One person may hold at most `MaxLiveCodesPerPerson` (default 10) live, unredeemed codes. Past that, the client gets `temporarily_unavailable` (bam.useraccounts#128). Redirect URIs must be printable ASCII: register an internationalized host as punycode and a path percent-encoded.
- **Refresh tokens** (`grant_type=refresh_token` on `/oauth/token`, bam.useraccounts#112, design A7):
  - A client gets one only when its grant includes `offline_access`. That grant then lasts 30 days from its last refresh instead of 10 minutes. The consent page says so in plain words.
  - A refresh needs a DPoP proof from the key the code was redeemed with, the same client, and for an actor client its assertion and registered key. An optional `scope` may only narrow the grant.
  - **Every refresh rotates the token.** Keep the new one and drop the old. A spent token presented again means two parties hold it, so the provider revokes the whole token family and the grant, and the person has to sign in again. So does a token presented by another client or with another key.
  - **Serialize refreshes.** Two refreshes at once with the same token, from two tabs or two workers, look like reuse and end the grant. A response lost on the network has the same effect; that's the cost of strict rotation.
  - A refresh that fails before it's committed doesn't spend the token: a 503 (`Retry-After`), `invalid_scope` or a wrong actor key can be retried with the same token. Each refresh checks that the person still holds the passkey they signed in with.
  - Tokens are 32 random bytes, stored only as a SHA-256 hash. The in-memory stores are bounded, and a limit lands on whoever filled it:
    - **One token family** (default 10,000 tokens, one refresh about every 4.3 minutes for 30 days): a family that fills it ends its own grant.
    - **One person with one client** (default 20,000 tokens, about two always-on devices at the 10-minute access-token lifetime): when full, that pair's largest family is ended, never another app's.
    - **The whole store** (default 250,000): when full, the heaviest person-and-client's largest family is ended, so other people's refreshes go on.
    - **One person's grants** (default 100): a new grant first drops ended ones, then replaces the oldest grant to the same client, then the oldest grant of an app holding more than a quarter of them. An app within its share never loses a live grant; when none is over, the sign-in gets `invalid_grant` and must start again.
  - Every grant ended this way is logged with its ids (grant and client, and the family when a token limit ended it), never a token. Persistent stores are bam.useraccounts#153.
- **Revocation** (bam.useraccounts#112, design A7):
  - `POST /oauth/revoke` (RFC 7009) takes `token` and an optional `token_type_hint`, and authenticates the client as `/oauth/token` does (`client_id` for a public client; an actor client's assertion may name the issuer as its audience). It answers 200 whether or not the token was known, so it can't be used to test tokens. Revoking a refresh or access token ends its whole grant: the refresh tokens stop at once, and userinfo refuses the grant's access tokens because it checks that the grant is live. A token issued to another client changes nothing. Discovery lists it as `revocation_endpoint`.
  - **Connected apps:** `GET /account/connected-apps` lists the signed-in person's connected apps: every client and resource they approved or hold live grants for, so an approval stays listed after a short grant ends (name, verified, scopes, approved, whether it stays connected, how many sign-ins). `DELETE /account/connected-apps/{appId}` disconnects one; the id names the client and resource, never a grant. Disconnecting forgets the consent first, so a failure partway can be retried; then it refuses codes issued before it and revokes every live grant for that app, so the app asks again before it can reconnect. The delete needs the `X-Bam-Account` header and an own origin, like removing a passkey. The manage page shows the list with a Disconnect button wherever the provider runs.
  - Every grant records who ended it (`GrantRecord.RevokedBy`: person, owner, client, or provider, which includes a reused code). Disconnecting ends the app's access to the account; it doesn't sign the person out of the app itself (RP logout is #161). `GrantRevocation` also revokes all of a person's or a client's grants, for the owner's actions. Every revocation refuses codes the person was issued for that app before it, so a code in flight can't become a grant afterwards.
- **Logout** (OpenID Connect RP-Initiated Logout 1.0, bam.useraccounts#161): `GET` or `POST /oauth/logout`, advertised as `end_session_endpoint`.
  - It takes `id_token_hint`, `client_id`, `post_logout_redirect_uri` and `state`; `logout_hint` and `ui_locales` are ignored. The hint must be an ID token this provider signed for a client it knows; its expiry is ignored. `client_id`, when sent with it, must be the hint's audience.
  - `post_logout_redirect_uri` needs the hint or `client_id`, and must exactly match one of the client's `PostLogoutRedirectUris` in `OidcIssuerOptions.Clients` (validated at startup like redirect URIs). Registered clients have none, so they end on the signed-out page. Anything that doesn't check out is a 400 on the provider: nobody is signed out and nothing redirects.
  - With a hint for the person whose session cookie came with the request, they're signed out and sent back with `state`, or to `AccountSiteOptions.SignedOutUrl` when there's no redirect. With a `Lax` cookie and none sent, nobody is signed in here, so they're just sent on. Otherwise (no hint, someone else's, or a `Strict` cookie a visit from another site can't carry) `/account/logout` asks first, so a forged link can't silently sign people out; its "Sign out" button posts to `/account/logout/decision`, which accepts only this site's own origin, re-checks the request and signs out.
  - A hint alone is never proof: anyone can hold an ID token of their own. A cross-site form `POST` arrives without the SameSite cookie, so it's checked and sent on as the same request by `GET` (303), which carries a `Lax` cookie. The route reads forms the way `/oauth/token` does (16 KB cap, 400 for an unreadable form) and shares its per-address limit.
  - Logout ends the sign-in here. It doesn't revoke the app's grants: that's Disconnect on Connected apps.
- **Dynamic client registration** (`POST /oauth/register`, RFC 7591, bam.useraccounts#113). Off until `OidcIssuerOptions.RegistrationResources` lists a resource; then it's mapped and advertised as `registration_endpoint`. The owner's policy is open self-registration with limits (threeheadz-tracker#84, Open Question 2):
  - **Public clients only.** `token_endpoint_auth_method` must be `none` or absent, and `dpop_bound_access_tokens` can't be false. No secret or registration access token is issued, and RFC 7592 management isn't offered.
  - **Redirect URIs:** 1 to 5, each https, or http on `127.0.0.1` or `[::1]` with a port. No wildcard, fragment, user info or custom scheme, and none listed twice.
  - **Only the code flow:** `grant_types` must include `authorization_code` and may add `refresh_token`. `response_types` may only be `code`. Without `refresh_token`, `offline_access` is dropped from the client's scopes, and a registration asking only for `offline_access` is refused.
  - **Refresh tokens for registered clients** (bam.useraccounts#170): `OidcIssuerOptions.RegistrationOfflineAccess`, default `true`, lets a registration keep `offline_access` with the `refresh_token` grant, so an MCP client stays connected between sessions; the refresh-token store limits (bam.useraccounts#159) bound one family, one person's use of a client, and the whole store. Set it to `false` to keep refresh tokens from every registered client without closing registration: new registrations lose `offline_access` and the `refresh_token` grant (the registration response lists neither, and one asking only for `offline_access` is refused), and clients that registered earlier lose `AllowOfflineAccess` at their next lookup, so their refresh tokens end at their next use (`invalid_grant`). An MCP client then signs in again when its access token or grant runs out. Turning it back on treats clients differently: one registered before it was turned off gets `AllowOfflineAccess` back (but no ended refresh token revives), while one registered while it was off had `offline_access` removed from its stored scopes and must register again to get it. Configured clients aren't affected. bam.sites reads it from `Oidc__RegistrationOfflineAccess` once bam.sites#277 lands.
  - **Scopes and resources:** the client may ask tokens only for `RegistrationResources`. Its scopes are the ones it registers, from the OpenID scopes and those resources' scopes. Without `scope`, it gets all of them.
  - **The name** is plain text of at most 100 characters: no control, format (bidirectional overrides and marks, zero-width characters), line or paragraph separator, private-use or unassigned characters. With no name it's "Unnamed app". The consent page always labels it **Not verified by Three Headz**, and nothing in the metadata can make a client verified. `logo_uri`, `client_uri`, `jwks` and other fields are ignored: never stored, shown or echoed.
  - **Limits:** 10 registrations per client address per day, and 100 a day from everyone (`AccountSiteOptions.RateLimits.OidcRegistrationsPerAddressPerDay` and `OidcRegistrationsPerDay`). Every attempt counts against its address; only accepted registrations count against everyone's limit, so junk posts can't close registration for others. Past either, the answer is 429 with `Retry-After: 86400`. Behind a proxy, the host's known networks must name the proxy, or every visitor shares one address count. The body is at most 16 KB of `application/json`. A refused registration gets 400 (413 when oversized) with `error` (`invalid_redirect_uri` or `invalid_client_metadata`) and `error_description`.
  - **Ids** are `dyn_` plus 128 random bits. A configured client's id always wins over a stored one.
  - **Unused clients:** a client that gets no code or token for `UnusedClientLifetime` (30 days) is treated as gone at once, and the next registration deletes it. Use is recorded at most once an hour.
  - **Blocking:** `IDynamicClientStore.SetBlocked` blocks a client, and a blocked client can't start an authorization. The owner's button for it is on whoiam.is `/admin` (bam.sites).
  - **Storage:** registered clients are kept by `PersistedDynamicClientStore` when the registry has an `IRepository`, else in memory, where a restart forgets them. A host may bind its own `IDynamicClientStore` first. With registration open, `MapOidc` refuses to start if the host replaced `IOidcClientStore`, since registered clients would never be found.
  - Registration answers any origin without credentials, including the CORS preflight, so a browser-based MCP client can register.
- `MapOidc` refuses to start without the account template, an `INamedKeyStorage` binding, or a usable P-256 key pair, and logs a warning whenever it creates a key. If the key is damaged after start, the JWKS answers 503 `no-store` once its cached copy expires.

## Known states and limits

- **Profile not written.** The passkey claims the handle before the profile is written. If that write fails the person is signed in anyway and `profileCreated` is false. The manage page then asks for their name and email again and saves them through `POST /profile`, under the same email rule as sign-up. Nothing is written until the person enters their details, so a host that requires email never gets a profile without one.
- **Removing the first passkey.** The first passkey is the handle's key set. When the host trusts the passkey rotation proof (see "Moving the key set to another passkey" in the repository README), removing it asks the person to confirm once with it, moves the key set to another of their passkeys, and then removes it. The browser module does this from the remove button. If the heir can't be used it tries another listed passkey, and if the key set can't move it asks before removing the passkey with `?keySet=keep`. Without the proof, or with `?keySet=keep`, the passkey stops working at once and its key stays registered in `bam.protocol` until it is revoked there.
- **Lost key-set passkey.** When no passkey holds the key set, the manage page offers to recover it with the passkey on this device, if that passkey is at least a week old. The key moves after 72 hours. Until then every sign-in lands on the manage page, which shows a banner with a cancel button on every signed-in device; sign-in and `GET /passkeys` return `pendingRecovery`; `keySetRecoverable` says when the offer applies. `keySetUnrecoverable` (left out when false, never sent with `keySetRecoverable`) says passkey recovery can't move the key set: the person has one, no passkey holds it, and it isn't a removed passkey's key. That is also true of a device key or a key support re-bound, so it isn't an error. The page shows a note saying where the key is, with support only if that was lost. A pending recovery settles on the next sign-in or list after it is due.
- **Sign out everywhere** isn't built. Removing a passkey ends that passkey's sessions; other sessions run until they expire.
- **Passkey prompts need a secure context**: https, or `http://localhost` in development.
