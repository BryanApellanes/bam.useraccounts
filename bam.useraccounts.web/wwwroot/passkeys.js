// bam.useraccounts.web passkey module.
//
// Runs the WebAuthn ceremonies for the account pages against the JSON endpoints under /account,
// and handles the data-account-action elements inside the account shell. The shell hands it the
// host's wording in a data-account-config attribute. Each exported function can also be called
// directly.
//
// A module is evaluated once per document, and Blazor's enhanced navigation swaps pages in
// without reloading it. So nothing here binds to page elements: one set of listeners on the
// document handles whatever page is showing.
//
// The module may load on every page of a host, next to content the host didn't write. So it
// takes nothing that decides where a request goes or where the browser navigates from the page:
// the prefix and the header are constants, an element counts only inside the shell the account
// pages render, and every redirect target must be a local path.

export const version = "3";

const prefix = "/account";
const header = "X-Bam-Account";
const shellSelector = "[data-account-config]";
const defaults = { availability: false, messages: {} };

// The shell whose action is running, for its wording. Null outside an action.
let activeShell = null;

function settingsOf(shell) {
    if (!shell) {
        return defaults;
    }
    try {
        const parsed = JSON.parse(shell.dataset.accountConfig);
        return {
            availability: parsed.availability === true,
            messages: parsed.messages && typeof parsed.messages === "object" ? parsed.messages : {}
        };
    } catch {
        return defaults;
    }
}

/** Whether a URL is a path on this site, by the same rule as the server's AccountRoutes.IsLocalPath. */
export function isLocalPath(url) {
    if (typeof url !== "string" || url.length === 0 || url[0] !== "/") {
        return false;
    }
    if (url.length > 1 && (url[1] === "/" || url[1] === "\\")) {
        return false;
    }
    return !/[\u0000-\u001f\u007f-\u009f\\]/.test(url);
}

function go(url, fallback) {
    location.assign(isLocalPath(url) ? url : fallback);
}

/** An endpoint refusal: a coarse code and the host's message for it. */
export class AccountError extends Error {
    constructor(code, message, status, interval) {
        super(message);
        this.name = "AccountError";
        this.code = code;
        this.status = status;
        // Seconds to wait before asking again, when the refusal says (a device link not approved yet).
        this.interval = typeof interval === "number" && interval > 0 ? interval : 0;
    }
}

function message(key, fallback) {
    const text = settingsOf(activeShell).messages[key];
    return typeof text === "string" && text ? text : fallback || "";
}

export function bytesToBase64Url(buffer) {
    const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    let binary = "";
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(text) {
    const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) {
        bytes[index] = binary.charCodeAt(index);
    }
    return bytes.buffer;
}

function descriptors(list) {
    return (list || []).map(item => Object.assign({}, item, { id: base64UrlToBytes(item.id) }));
}

function creationOptions(json) {
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function") {
        return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
        challenge: base64UrlToBytes(json.challenge),
        user: Object.assign({}, json.user, { id: base64UrlToBytes(json.user.id) }),
        excludeCredentials: descriptors(json.excludeCredentials)
    });
}

function requestOptions(json) {
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function") {
        return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
        challenge: base64UrlToBytes(json.challenge),
        allowCredentials: descriptors(json.allowCredentials)
    });
}

function credentialToJson(credential) {
    if (typeof credential.toJSON === "function") {
        return credential.toJSON();
    }
    const response = credential.response;
    const json = { id: credential.id, rawId: bytesToBase64Url(credential.rawId), type: credential.type, response: { clientDataJSON: bytesToBase64Url(response.clientDataJSON) } };
    if (response.attestationObject) {
        json.response.attestationObject = bytesToBase64Url(response.attestationObject);
        json.response.transports = typeof response.getTransports === "function" ? response.getTransports() : [];
    } else {
        json.response.authenticatorData = bytesToBase64Url(response.authenticatorData);
        json.response.signature = bytesToBase64Url(response.signature);
        if (response.userHandle && response.userHandle.byteLength > 0) {
            json.response.userHandle = bytesToBase64Url(response.userHandle);
        }
    }
    return json;
}

async function call(method, path, body) {
    const headers = { Accept: "application/json" };
    headers[header] = "1";
    const init = { method, headers, credentials: "same-origin" };
    if (body !== undefined) {
        headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(body);
    }
    const response = await fetch(prefix + path, init);
    const isJson = (response.headers.get("Content-Type") || "").startsWith("application/json");
    const payload = isJson ? await response.json() : null;
    if (response.ok) {
        return payload;
    }
    if (response.status === 429) {
        throw new AccountError("RateLimited", message("rateLimited", "Too many attempts."), 429);
    }
    throw new AccountError(payload && payload.error || "Failed", payload && payload.message || message("actionFailed", "That didn't work."), response.status, payload && payload.interval);
}

function requireSupport() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
        throw new AccountError("Unsupported", message("unsupported", "This browser doesn't support passkeys."), 0);
    }
}

// The browser reports a dismissed or timed-out prompt as NotAllowedError (or AbortError).
async function prompt(run) {
    try {
        const credential = await run();
        if (!credential) {
            throw new AccountError("Cancelled", message("cancelled", "The passkey prompt was dismissed."), 0);
        }
        return credential;
    } catch (error) {
        if (error instanceof AccountError) {
            throw error;
        }
        if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) {
            throw new AccountError("Cancelled", message("cancelled", "The passkey prompt was dismissed."), 0);
        }
        throw new AccountError("PasskeyFailed", message("actionFailed", "That didn't work."), 0);
    }
}

/**
 * Signs up: fields are { handle, displayName, email, inviteCode }. Resolves to { handle, displayName, nextUrl, profileCreated }.
 * A returnUrl on this site is where nextUrl points when no post-sign-up step names a page (bam.useraccounts#85).
 */
export async function register(fields, returnUrl) {
    requireSupport();
    const begun = await call("POST", "/passkey/registration/begin", fields);
    const credential = await prompt(() => navigator.credentials.create({ publicKey: creationOptions(begun.options) }));
    return call("POST", "/passkey/registration/complete", Object.assign({}, fields, { ceremonyId: begun.ceremonyId, credential: credentialToJson(credential), returnUrl: returnUrl || null }));
}

/**
 * Signs in. A blank handle lets the authenticator offer its passkeys. Resolves to { handle, displayName,
 * nextUrl, pendingRecovery }: while a recovery waits, pendingRecovery is set and nextUrl is the manage page,
 * which shows it with its cancel.
 */
export async function signIn(handle, returnUrl) {
    requireSupport();
    const begun = await call("POST", "/passkey/assertion/begin", { handle: handle || null });
    const credential = await prompt(() => navigator.credentials.get({ publicKey: requestOptions(begun.options) }));
    return call("POST", "/passkey/assertion/complete", { ceremonyId: begun.ceremonyId, credential: credentialToJson(credential), returnUrl: returnUrl || null });
}

/**
 * Asks the signed-in person for one of their own passkeys again, which renews the session's sign-in time
 * (bam.useraccounts#192). Resolves to { handle, displayName, nextUrl, pendingRecovery }, as signIn does.
 * When the confirmation is for removing a passkey, pass its credential id: that passkey isn't offered, so the
 * session isn't renewed on the passkey the removal then takes away (bam.useraccounts#203). Refused with code
 * LastPasskey when it is the account's only passkey.
 */
export async function confirmSignIn(removingCredentialId) {
    requireSupport();
    const begun = await call("POST", "/passkey/reauthentication/begin", removingCredentialId ? { removingCredentialId } : {});
    const credential = await prompt(() => navigator.credentials.get({ publicKey: requestOptions(begun.options) }));
    return call("POST", "/passkey/assertion/complete", { ceremonyId: begun.ceremonyId, credential: credentialToJson(credential), returnUrl: null });
}

// Runs a request that needs a recent sign-in. Refused with RecentSignInRequired, it asks for a passkey once and
// runs the request again, so the person carries on where they were. A removal names the passkey it removes, which
// the confirmation leaves out.
async function recently(run, removingCredentialId) {
    try {
        return await run();
    } catch (error) {
        if (!(error instanceof AccountError) || error.code !== "RecentSignInRequired") {
            throw error;
        }
        // Say why a passkey prompt is about to open: the host's wording for the refusal.
        if (activeShell) {
            status(activeShell, error.message, false);
        }
    }
    await confirmSignIn(removingCredentialId);
    return run();
}

/** Adds a passkey to the signed-in account, asking for a passkey first when the sign-in isn't recent. Resolves to { credentialId }. */
export function addPasskey(name) {
    return recently(async () => {
        requireSupport();
        const begun = await call("POST", "/passkey/additional/begin", {});
        const credential = await prompt(() => navigator.credentials.create({ publicKey: creationOptions(begun.options) }));
        return call("POST", "/passkey/additional/complete", { ceremonyId: begun.ceremonyId, credential: credentialToJson(credential), name: name || null });
    });
}

/** The values that pin one of the signed-in person's passkeys on another site (bam.useraccounts#54). */
export function pinSettings(credentialId) {
    return call("GET", "/passkeys/" + encodeURIComponent(credentialId) + "/pin");
}

/** Renames one of the signed-in person's passkeys. */
export function rename(credentialId, name) {
    return call("POST", "/passkeys/" + encodeURIComponent(credentialId) + "/name", { name: name || null });
}

/**
 * Removes one of the signed-in person's passkeys, asking for a passkey first when the sign-in isn't
 * recent. Resolves to { signedOut, nextUrl }. A passkey that holds the account's key set is refused
 * with code KeySetHandoverRequired: hand it over with handOver, or pass keepKeySet to remove it and
 * leave the key set where it is.
 */
export function remove(credentialId, keepKeySet) {
    return recently(() => call("DELETE", "/passkeys/" + encodeURIComponent(credentialId) + (keepKeySet ? "?keySet=keep" : "")), credentialId);
}

/**
 * Disconnects one of the signed-in person's connected apps (bam.useraccounts#112): the consent is
 * forgotten, every grant for the app is revoked, and the app asks again before it can reconnect.
 */
export function disconnect(appId) {
    return call("DELETE", "/connected-apps/" + encodeURIComponent(appId));
}

/**
 * Moves the key set from the passkey being removed to another of the person's passkeys (the one
 * this session signed in with unless heir is given), then removes it. The browser asks for the
 * passkey being removed. Resolves to { signedOut, nextUrl }.
 */
export async function handOver(credentialId, heir) {
    requireSupport();
    const path = "/passkeys/" + encodeURIComponent(credentialId) + "/handover";
    const begun = await call("POST", path + "/begin", { heir: heir || null });
    const credential = await prompt(() => navigator.credentials.get({ publicKey: requestOptions(begun.options) }));
    return call("POST", path + "/complete", { handoverId: begun.handoverId, credential: credentialToJson(credential) });
}

/**
 * Recovers the account key after the passkey that held it was lost (bam.protocol#85): the browser
 * asks for this session's passkey (or heir, when given), and the key moves to it after the host's
 * waiting period unless canceled. removes names the lost passkey when it hasn't been removed yet.
 * Resolves to { signedOut, nextUrl, effectiveUtc }.
 */
export async function recover(removes, heir) {
    requireSupport();
    const begun = await call("POST", "/keyset/recovery/begin", { removes: removes || null, heir: heir || null });
    const credential = await prompt(() => navigator.credentials.get({ publicKey: requestOptions(begun.options) }));
    return call("POST", "/keyset/recovery/complete", { recoveryId: begun.recoveryId, credential: credentialToJson(credential) });
}

/** Cancels a waiting recovery of the account key. Resolves to null (204). */
export function cancelRecovery(recoveryId) {
    return call("POST", "/keyset/recovery/" + encodeURIComponent(recoveryId) + "/cancel", {});
}

// The other passkeys listed in this shell, as heir candidates. The server checks the heir is the
// person's own registered passkey, so a listed id can't move the key set anywhere else.
function otherPasskeys(shell, credentialId) {
    const ids = [];
    for (const element of shell.querySelectorAll("[data-account-credential]")) {
        const id = element.dataset.accountCredential;
        if (element.dataset.accountAction === "remove" && id && id !== credentialId && !ids.includes(id)) {
            ids.push(id);
        }
    }
    return ids;
}

// Removes a passkey, asking to move the key set first when it holds it.
async function removeOrHandOver(credentialId, shell) {
    try {
        return await remove(credentialId);
    } catch (error) {
        if (!(error instanceof AccountError) || error.code !== "KeySetHandoverRequired") {
            throw error;
        }
    }
    if (window.confirm(message("keySetHandoverPrompt", "This passkey holds your account's key. Move it first?"))) {
        try {
            try {
                return await handOver(credentialId);
            } catch (error) {
                // This session signed in with the passkey being removed: hand the key set to another one.
                const heir = error instanceof AccountError && error.code === "InvalidHeir" ? otherPasskeys(shell, credentialId)[0] : undefined;
                if (!heir) {
                    throw error;
                }
                return await handOver(credentialId, heir);
            }
        } catch (error) {
            // The key can't be moved from here (no other passkey to take it, or this host can't
            // move it): fall through to removing it without the move. Anything else is a failure.
            if (!(error instanceof AccountError) || (error.code !== "InvalidHeir" && error.code !== "RotationUnavailable")) {
                throw error;
            }
        }
    }
    if (!window.confirm(message("keySetKeepConfirmation", "Remove this passkey anyway?"))) {
        return null;
    }
    return remove(credentialId, true);
}

/** Ends the session. Resolves to { signedOut, nextUrl }. */
/**
 * Answers the OpenID consent page (bam.sites#193): posts the authorize query it was shown and the
 * answer, and returns where to go next.
 */
export function decideConsent(query, approve) {
    return call("POST", "/consent/decision", { query, approve: approve === true });
}

/**
 * Answers the logout page (bam.useraccounts#161): posts the end-session query it was shown, signs out,
 * and returns where to go next.
 */
export function decideLogout(query) {
    return call("POST", "/logout/decision", { query });
}

export function signOut() {
    return call("POST", "/signout", {});
}

/** Finishes a profile that wasn't saved at sign-up: fields are { displayName, email }. */
export function completeProfile(fields) {
    return call("POST", "/profile", { displayName: fields.displayName || null, email: fields.email || null });
}

/** Asks whether a handle can be signed up with. Resolves to { handle, available, reason }. */
export function checkHandle(handle) {
    return call("GET", "/handle/" + encodeURIComponent(handle) + "/availability");
}

// ---- device linking (bam.useraccounts#70, #71) -------------------------------------------------
//
// A new device asks for a code (requestLink), shows it, and claims until the person approves it on a
// device where they're signed in (previewLink, approveLink or denyLink); then it creates its own
// passkey (finishLink). The link's secret lives only in this module's memory.

const linkPath = "/devices/link";

function linkWording(messages, code) {
    const text = messages["link." + code];
    return typeof text === "string" && text ? text : typeof messages.actionFailed === "string" && messages.actionFailed ? messages.actionFailed : "That didn't work.";
}

// Every device-link refusal shows the host's wording for its code, never the server's text.
async function linkCall(path, body, messages) {
    try {
        return await call("POST", linkPath + path, body);
    } catch (error) {
        if (error instanceof AccountError && error.code !== "RateLimited") {
            throw new AccountError(error.code, linkWording(messages || settingsOf(activeShell).messages, error.code), error.status, error.interval);
        }
        throw error;
    }
}

/** A coarse label for this browser ("Chrome on Windows"), from its user agent. */
export function deviceLabel(userAgent) {
    const agent = typeof userAgent === "string" ? userAgent : "";
    const browser = /Edg(iOS|A)?\//.test(agent) ? "Edge" : /(Firefox|FxiOS)\//.test(agent) ? "Firefox" : /(Chrome|CriOS)\//.test(agent) ? "Chrome" : /Safari\//.test(agent) ? "Safari" : "A browser";
    const system = /Android/.test(agent) ? "Android" : /iPhone|iPad|iPod/.test(agent) ? "iOS" : /Windows/.test(agent) ? "Windows" : /Macintosh|Mac OS X/.test(agent) ? "macOS" : /Linux/.test(agent) ? "Linux" : "";
    return system ? browser + " on " + system : browser;
}

/** Asks for a link code for this device. Resolves to { linkId, linkSecret, userCode, verificationUri, expiresIn, interval }. */
export function requestLink(deviceName, platform) {
    return linkCall("/request", { deviceName: deviceName || null, platform: platform || null });
}

/** What the device behind a typed code said it is. Resolves to { linkId, deviceName, platform, requestedUtc, warning, purpose }. */
export function previewLink(code) {
    return linkCall("/preview", { code: code || null });
}

/**
 * Approves the device behind a typed code with one of the signed-in person's passkeys, user verification required.
 * Given the previewed link's id, it asks for no passkey unless the code still names that link (bam.useraccounts#77).
 */
export async function approveLink(code, previewedLinkId) {
    requireSupport();
    const begun = await linkCall("/approve/begin", { code: code || null });
    if (previewedLinkId && begun.linkId !== previewedLinkId) {
        throw new AccountError("DeviceLinkChanged", linkWording(settingsOf(activeShell).messages, "DeviceLinkChanged"), 409);
    }
    const credential = await prompt(() => navigator.credentials.get({ publicKey: requestOptions(begun.options) }));
    return linkCall("/approve/complete", { linkId: begun.linkId, credential: credentialToJson(credential) });
}

/** Denies a previewed link, or takes back an approval this person gave. */
export function denyLink(linkId) {
    return linkCall("/deny", { linkId: linkId || null });
}

/**
 * Claims an approved link. Resolves to { options } once approved; until then it rejects with code
 * DeviceLinkPending and the interval to wait.
 */
export function claimLink(linkId, linkSecret, messages) {
    return linkCall("/claim", { linkId, linkSecret }, messages);
}

/**
 * Creates this device's passkey with a claim's options and signs in. Resolves to { handle, displayName, nextUrl,
 * pendingRecovery } (pendingRecovery null unless a key-set recovery waits, bam.useraccounts#98).
 * A returnUrl on this site is where nextUrl points (bam.useraccounts#96).
 */
export async function finishLink(linkId, linkSecret, options, name, messages, returnUrl) {
    requireSupport();
    const credential = await prompt(() => navigator.credentials.create({ publicKey: creationOptions(options) }));
    return linkCall("/finish", { linkId, linkSecret, credential: credentialToJson(credential), name: name || null, returnUrl: returnUrl || null }, messages);
}

// ---- page binding ---------------------------------------------------------------------------
//
// Everything below acts only on elements inside an account shell, and reads that shell's
// settings, never the first shell or form id in the document.

function shellOf(element) {
    return element ? element.closest(shellSelector) : null;
}

function status(shell, text, failed) {
    const element = shell.querySelector("[data-account-status]");
    if (element) {
        element.textContent = text || "";
        element.classList.toggle("account-status-error", Boolean(failed));
    }
}

function fields(shell, formId) {
    const values = {};
    const form = formId ? document.getElementById(formId) : null;
    if (form && shell.contains(form)) {
        for (const [name, value] of new FormData(form).entries()) {
            values[name] = typeof value === "string" ? value.trim() : value;
        }
    }
    return values;
}

const signedOutUrl = prefix + "/signedout";

function part(shell, name) {
    return shell.querySelector("[data-account-link-" + name + "]");
}

function show(element, text) {
    if (element) {
        if (text !== undefined) {
            element.textContent = text;
        }
        element.hidden = false;
    }
}

function hide(element) {
    if (element) {
        element.hidden = true;
    }
}

// What the device said it is: its name, with the platform in brackets when it named a different one; empty when it
// said nothing.
function claimedName(preview) {
    const device = preview.deviceName || "";
    const platform = preview.platform || "";
    return device && platform && device !== platform ? device + " (" + platform + ")" : device || platform;
}

// The site's sentence goes around the device's element, never inside it.  A page without the before and after
// elements (one cached from an older version) gets the whole sentence in the device's element, as it did before.
function showClaim(shell, messages, name) {
    const device = part(shell, "device");
    const before = part(shell, "claim-before");
    const after = part(shell, "claim-after");
    const template = messages.linkCallsItself || "It calls itself {0}.";
    if (!before || !after) {
        device.textContent = name ? fill(template, name) : messages.linkGaveNoName || "";
        return;
    }
    if (!name) {
        before.textContent = messages.linkGaveNoName || "";
        device.textContent = "";
        after.textContent = "";
        return;
    }
    const at = template.indexOf("{0}");
    before.textContent = at < 0 ? template + " " : template.slice(0, at);
    device.textContent = name;
    after.textContent = at < 0 ? "" : template.slice(at + 3);
}

function fill(template, value) {
    return typeof template === "string" ? template.replace("{0}", () => String(value)) : String(value);
}

// The code being approved on the manage page: { code, linkId } after a preview.
let approving = null;

// The link this page approved, which it can still take back until the device finishes: { linkId }.
let approved = null;

// Device-link refusals that end a link; anything else while waiting (a dropped connection, a 5xx
// during a deploy) is tried again until the code runs out.
const finalRefusals = new Set(["DeviceLinkExpired", "DeviceLinkDenied", "DeviceLinkLocked", "DeviceLinkUsed", "DeviceLinkCodeInvalid", "BadRequest"]);

// Refusals of a take-back that still mean the approval is gone.
const takenBackRefusals = new Set(["DeviceLinkExpired", "DeviceLinkDenied", "DeviceLinkLocked"]);

// A server time with no zone is UTC.
function utc(text) {
    return typeof text === "string" && !/(Z|[+-]\d\d:?\d\d)$/.test(text) ? Date.parse(text + "Z") : Date.parse(text);
}

// This device's link on the sign-in page: { shell, linkId, linkSecret, deadline, interval, options, timer, ticker }.
let link = null;

function endLink() {
    if (link) {
        clearTimeout(link.timer);
        clearInterval(link.ticker);
        hide(part(link.shell, "countdown"));
    }
    link = null;
}

function tick(current) {
    const left = Math.max(0, Math.ceil((current.deadline - Date.now()) / 1000));
    const clock = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
    show(part(current.shell, "countdown"), fill(settingsOf(current.shell).messages.linkExpiresIn, clock));
}

function claimLater(current, seconds) {
    current.timer = setTimeout(() => claim(current), Math.max(0, seconds) * 1000);
}

async function claim(current) {
    if (link !== current) {
        return;
    }
    const messages = settingsOf(current.shell).messages;
    try {
        const claimed = await claimLink(current.linkId, current.linkSecret, messages);
        if (link !== current) {
            return;
        }
        current.options = claimed.options;
        clearInterval(current.ticker);
        hide(part(current.shell, "countdown"));
        // Name the account before this device joins it (#72 review, T4): someone who approved
        // the code with their own passkey can't quietly sign this device into their account.
        const handle = current.options && current.options.user && typeof current.options.user.name === "string" ? current.options.user.name : "";
        show(part(current.shell, "joining"), fill(messages.linkJoining, handle));
        show(part(current.shell, "finish"));
        status(current.shell, "", false);
    } catch (error) {
        if (link !== current) {
            return;
        }
        if (error instanceof AccountError && finalRefusals.has(error.code)) {
            endLink();
            status(current.shell, error.message, true);
        } else if (Date.now() >= current.deadline) {
            // The server answered "not yet" (or not at all) after the code ran out: it's over.
            endLink();
            status(current.shell, linkWording(messages, "DeviceLinkExpired"), true);
        } else if (error instanceof AccountError && error.code === "DeviceLinkPending") {
            current.misses = 0;
            claimLater(current, error.interval || current.interval);
        } else {
            // Rate limited, a dropped connection or a server error: wait longer and ask again.
            current.misses = (current.misses || 0) + 1;
            claimLater(current, current.interval * Math.min(2 ** current.misses, 8));
        }
    }
}

const actions = {
    async consentapprove(button) {
        const done = await decideConsent(button.dataset.accountQuery || "", true);
        // Back to the same authorize request on this site, which now issues the code.
        go(done && done.nextUrl, prefix);
    },
    async consentdeny(button) {
        const done = await decideConsent(button.dataset.accountQuery || "", false);
        // The client's registered redirect URI, which the server checked against the client.
        const next = done && done.nextUrl;
        if (typeof next === "string" && /^https?:\/\//i.test(next)) {
            location.assign(next);
            return;
        }
        go(next, prefix);
    },
    async logoutconfirm(button) {
        const done = await decideLogout(button.dataset.accountQuery || "");
        // The client's registered post-logout redirect URI, which the server checked, or the signed-out page.
        const next = done && done.nextUrl;
        if (typeof next === "string" && /^https?:\/\//i.test(next)) {
            location.assign(next);
            return;
        }
        go(next, signedOutUrl);
    },
    async register(button, shell) {
        const done = await register(fields(shell, button.dataset.accountForm), button.dataset.accountReturn);
        go(done && done.nextUrl, prefix);
    },
    async signin(button, shell) {
        const done = await signIn(fields(shell, button.dataset.accountForm).handle, button.dataset.accountReturn);
        go(done && done.nextUrl, prefix);
    },
    async add(button, shell) {
        await addPasskey(fields(shell, button.dataset.accountForm).name);
        location.reload();
    },
    async rename(button, shell) {
        await rename(button.dataset.accountCredential, fields(shell, button.dataset.accountForm).name);
        location.reload();
    },
    async remove(button, shell) {
        if (!window.confirm(message("removeConfirmation", "Remove this passkey?"))) {
            return;
        }
        const done = await removeOrHandOver(button.dataset.accountCredential, shell);
        if (!done) {
            return;
        }
        if (done.signedOut) {
            go(done.nextUrl, signedOutUrl);
        } else {
            location.reload();
        }
    },
    async recover(button, shell) {
        if (!window.confirm(message("recoveryConfirmation", "Move your account key to this passkey?"))) {
            return;
        }
        const done = await recover();
        if (done && done.signedOut) {
            go(done.nextUrl, signedOutUrl);
        } else {
            location.reload();
        }
    },
    async pin(button, shell) {
        const settings = await pinSettings(button.dataset.accountCredential);
        const text = JSON.stringify(settings, null, 2);
        const row = button.closest(".account-pin");
        const output = row ? row.querySelector("[data-account-pin-output]") : null;
        if (output) {
            output.textContent = text;
            output.hidden = false;
        }
        try {
            await navigator.clipboard.writeText(text);
            status(shell, message("pinCopied", "Pin settings copied."), false);
        } catch {
            status(shell, message("pinShown", "Copy the pin settings below."), false);
        }
    },
    async disconnect(button) {
        await disconnect(button.dataset.accountApp);
        location.reload();
    },
    async cancelrecovery(button) {
        await cancelRecovery(button.dataset.accountRecovery);
        location.reload();
    },
    async profile(button, shell) {
        await completeProfile(fields(shell, button.dataset.accountForm));
        location.reload();
    },
    async signout() {
        const done = await signOut();
        go(done && done.nextUrl, signedOutUrl);
    },
    async linkpreview(button, shell) {
        approving = null;
        hide(part(shell, "preview"));
        const code = fields(shell, button.dataset.accountForm).code;
        const preview = await previewLink(code);
        const messages = settingsOf(shell).messages;
        const minutes = Math.floor((Date.now() - utc(preview.requestedUtc)) / 60000);
        const name = claimedName(preview);
        // The name and platform are what the device sent: shown as its own claim, beside the warning (#197), and kept
        // in their own element so the site's words around them can't be continued by a name.
        showClaim(shell, messages, name);
        part(shell, "asked").textContent = minutes >= 1 ? fill(messages.linkAskedMinutesAgo, minutes) : messages.linkAskedJustNow || "";
        // A pairing link (bam.useraccounts#213) is approved only from the app, which can sign the account's chain: the
        // page says so and offers no approve button, only a deny.
        const pairing = typeof preview.purpose === "string" && preview.purpose.toLowerCase() === "pair";
        part(shell, "warning").textContent = pairing ? messages.linkPairInApp || "" : preview.warning;
        const approve = part(shell, "preview").querySelector("[data-account-action='linkapprove']");
        if (approve) {
            approve.hidden = pairing;
        }
        approving = { code, linkId: preview.linkId, name: name || code, pairing };
        show(part(shell, "preview"));
    },
    async linkapprove(button, shell) {
        if (!approving || approving.pairing) {
            return;
        }
        const linkId = approving.linkId;
        const name = approving.name;
        await approveLink(approving.code, linkId);
        approving = null;
        hide(part(shell, "preview"));
        // Until the device finishes, the approval can be taken back (#75 review, C1).
        approved = { linkId };
        // Name the device on the take-back, so it isn't mistaken for a newer preview's deny (#75 review N11).
        const label = part(shell, "approved-name");
        if (label) {
            label.textContent = fill(settingsOf(shell).messages.linkApprovedDevice, name);
        }
        show(part(shell, "approved"));
        status(shell, settingsOf(shell).messages.linkApproved, false);
    },
    async linktakeback(button, shell) {
        if (!approved) {
            return;
        }
        const messages = settingsOf(shell).messages;
        try {
            await denyLink(approved.linkId);
            status(shell, messages.linkTakenBack, false);
        } catch (error) {
            // Used: the device got there first. Expired, denied or locked: the approval is gone either way.
            // Anything else (CodeInvalid from another account's session, a bad request) keeps the button.
            if (!(error instanceof AccountError) || !takenBackRefusals.has(error.code) && error.code !== "DeviceLinkUsed") {
                throw error;
            }
            if (error.code === "DeviceLinkUsed") {
                status(shell, messages.linkTooLate || error.message, true);
            } else {
                status(shell, messages.linkTakenBack, false);
            }
        }
        approved = null;
        hide(part(shell, "approved"));
    },
    async linkdeny(button, shell) {
        if (!approving) {
            return;
        }
        await denyLink(approving.linkId);
        approving = null;
        hide(part(shell, "preview"));
        status(shell, settingsOf(shell).messages.linkDenied, false);
    },
    async linkdevice(button, shell) {
        endLink();
        hide(part(shell, "joining"));
        hide(part(shell, "finish"));
        requireSupport();
        const label = deviceLabel(navigator.userAgent);
        const opened = await requestLink(label, label);
        const current = {
            shell,
            linkId: opened.linkId,
            linkSecret: opened.linkSecret,
            deadline: Date.now() + opened.expiresIn * 1000,
            interval: opened.interval > 0 ? opened.interval : 5,
            options: null
        };
        link = current;
        show(part(shell, "panel"));
        part(shell, "code").textContent = opened.userCode;
        tick(current);
        current.ticker = setInterval(() => tick(current), 1000);
        claimLater(current, current.interval);
    },
    async linkfinish(button, shell) {
        const current = link;
        if (!current || !current.options || current.shell !== shell) {
            return;
        }
        let done;
        try {
            done = await finishLink(current.linkId, current.linkSecret, current.options, null, settingsOf(shell).messages, button.dataset.accountReturn);
        } catch (error) {
            // A dismissed prompt can be tried again; a refused link is over.
            if (!(error instanceof AccountError) || error.code !== "Cancelled") {
                endLink();
                hide(part(shell, "finish"));
            }
            throw error;
        }
        endLink();
        go(done && done.nextUrl, prefix);
    }
};

const ceremonies = new Set(["register", "signin", "add", "recover", "linkapprove", "linkfinish"]);

// Actions only the manage page renders: those that change a signed-in account, and pin, which reads one.
const manageActions = new Set(["add", "rename", "remove", "profile", "recover", "cancelrecovery", "pin", "disconnect", "linkpreview", "linkapprove", "linkdeny", "linktakeback"]);

// Actions only the sign-in page renders: a device linking itself.
const signInActions = new Set(["linkdevice", "linkfinish"]);

// Actions only the consent page renders.
const consentActions = new Set(["consentapprove", "consentdeny"]);

// Actions only the logout page renders.
const logoutActions = new Set(["logoutconfirm"]);

function onAccountPage(path) {
    return path === prefix || path.startsWith(prefix + "/");
}

function onManagePage(path) {
    return path === prefix || path === prefix + "/";
}

// Real shells are rendered only by the account pages, one per page. An action elsewhere, an
// account-changing action off the manage page, or a page with a second shell (markup injected
// next to the real one) is refused rather than guessed at.
function allowed(name) {
    const path = location.pathname || "";
    if (!onAccountPage(path) || (manageActions.has(name) && !onManagePage(path)) || (signInActions.has(name) && path !== prefix + "/signin" && path !== prefix + "/signin/")
        || (consentActions.has(name) && path !== prefix + "/consent")
        || (logoutActions.has(name) && path !== prefix + "/logout")) {
        return false;
    }
    return document.querySelectorAll(shellSelector).length === 1;
}

async function run(button) {
    const shell = shellOf(button);
    const name = button.dataset.accountAction;
    const action = Object.prototype.hasOwnProperty.call(actions, name) ? actions[name] : null;
    if (!shell || !action || button.disabled || !allowed(name)) {
        return;
    }
    button.disabled = true;
    activeShell = shell;
    status(shell, ceremonies.has(button.dataset.accountAction) ? message("working") : "", false);
    try {
        await action(button, shell);
    } catch (error) {
        status(shell, error instanceof AccountError ? error.message : message("actionFailed", "That didn't work."), true);
    } finally {
        button.disabled = false;
        activeShell = null;
    }
}

async function checkAvailability(input) {
    const shell = shellOf(input);
    const hint = shell ? shell.querySelector("[data-account-handle-hint]") : null;
    if (!hint || !allowed("check") || !settingsOf(shell).availability) {
        return;
    }
    if (hint.dataset.accountHelp === undefined) {
        hint.dataset.accountHelp = hint.textContent;
    }
    const help = hint.dataset.accountHelp;
    const handle = input.value.trim().toLowerCase();
    if (!handle) {
        hint.textContent = help;
        return;
    }
    const messages = settingsOf(shell).messages;
    try {
        const answer = await checkHandle(handle);
        const key = answer.available ? "handleAvailable" : answer.reason === "Taken" ? "handleTaken" : answer.reason === "Invalid" ? "handleInvalid" : null;
        hint.textContent = key && typeof messages[key] === "string" ? messages[key] : help;
    } catch {
        hint.textContent = help;
    }
}

function targetOf(event, selector) {
    const element = event.target instanceof Element ? event.target.closest(selector) : null;
    return element && shellOf(element) ? element : null;
}

document.addEventListener("click", event => {
    const button = targetOf(event, "[data-account-action]");
    if (button) {
        event.preventDefault();
        run(button);
    }
});

// Enter in a field runs the form's first action instead of submitting the form.
document.addEventListener("submit", event => {
    const form = targetOf(event, ".account-form, .account-passkey-form");
    if (form) {
        event.preventDefault();
        const button = form.querySelector("[data-account-action]");
        if (button) {
            run(button);
        }
    }
});

document.addEventListener("change", event => {
    const input = targetOf(event, "[data-account-handle]");
    if (input) {
        checkAvailability(input);
    }
});
