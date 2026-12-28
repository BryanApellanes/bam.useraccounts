// Checks that passkeys.js takes nothing from the page that decides where a request goes or where
// the browser navigates. Runs the module against a stub DOM.
// Usage: node passkeys.check.mjs <path to passkeys.js>. Exits 0 when every check passes.
import { readFileSync } from "node:fs";

// West of UTC, so a server time read as local time would be hours off (round-2 S4, N3).
process.env.TZ = "America/Los_Angeles";

const source = readFileSync(process.argv[2], "utf8");

class Element {
    constructor({ dataset = {}, classes = [], id = null, parent = null } = {}) {
        this.dataset = dataset;
        this.classes = new Set(classes);
        this.id = id;
        this.parent = parent;
        this.disabled = false;
        this.textContent = "";
        this.children = [];
        if (parent) {
            parent.children.push(this);
        }
        this.classList = { toggle: () => {} };
    }

    matches(selector) {
        return selector.split(",").map(part => part.trim()).some(part => {
            if (part.startsWith(".")) {
                return this.classes.has(part.slice(1));
            }
            const attribute = /^\[data-([a-z-]+)(?:='([^']*)')?\]$/.exec(part);
            if (!attribute) {
                return false;
            }
            const key = attribute[1].replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
            return attribute[2] === undefined ? this.dataset[key] !== undefined : this.dataset[key] === attribute[2];
        });
    }

    closest(selector) {
        for (let node = this; node; node = node.parent) {
            if (node.matches(selector)) {
                return node;
            }
        }
        return null;
    }

    contains(other) {
        for (let node = other; node; node = node.parent) {
            if (node === this) {
                return true;
            }
        }
        return false;
    }

    querySelector(selector) {
        for (const child of this.children) {
            if (child.matches(selector)) {
                return child;
            }
            const found = child.querySelector(selector);
            if (found) {
                return found;
            }
        }
        return null;
    }

    querySelectorAll(selector) {
        return all(this, selector, []);
    }
}

let root = new Element();
const listeners = {};
let fetched = [];
let assigned = [];
let confirmed = 0;
let nextReply = {};
// Scripted replies ({ status, body }) and confirm answers, taken in order; past them, 200 nextReply and OK.
let queue = [];
let answers = [];

function all(node, selector, found) {
    for (const child of node.children) {
        if (child.matches(selector)) {
            found.push(child);
        }
        all(child, selector, found);
    }
    return found;
}

globalThis.Element = Element;
globalThis.document = {
    addEventListener: (type, listener) => { listeners[type] = listener; },
    querySelector: selector => root.querySelector(selector),
    querySelectorAll: selector => all(root, selector, []),
    getElementById: id => {
        const search = node => node.id === id ? node : node.children.map(search).find(Boolean) || null;
        return search(root);
    }
};
globalThis.window = { confirm: () => { confirmed++; return answers.length > 0 ? answers.shift() : true; }, PublicKeyCredential: {} };
globalThis.PublicKeyCredential = { parseCreationOptionsFromJSON: json => json, parseRequestOptionsFromJSON: json => json };
// Node has its own navigator, read-only; replace it.
Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { credentials: { create: async () => ({ toJSON: () => ({ id: "new-cred" }) }), get: async () => ({ toJSON: () => ({ id: "cred-1" }) }) } }
});
// A form's entries are the values the test gave it.
globalThis.FormData = class { constructor(form) { this.values = form.values || []; } entries() { return this.values; } };
globalThis.fetch = async (url, init) => {
    fetched.push({ url, method: init.method, header: init.headers["X-Bam-Account"], body: init.body ? JSON.parse(init.body) : null });
    const next = queue.length > 0 ? queue.shift() : { status: 200, body: nextReply };
    if (next.fails) {
        throw new TypeError("Failed to fetch");
    }
    return { ok: next.status < 300, status: next.status, headers: { get: () => "application/json" }, json: async () => next.body };
};
globalThis.location = { pathname: "/account", assign: url => assigned.push(url), reload: () => assigned.push("(reload)") };

const module = await import("data:text/javascript;base64," + Buffer.from(source).toString("base64"));

const failures = [];
function expect(name, condition, detail) {
    if (!condition) {
        failures.push(`${name}: ${JSON.stringify(detail)}`);
    }
}

// A fresh document at a path.
function at(path) {
    root = new Element();
    location.pathname = path;
}

async function click(element, reply, replies = [], confirms = []) {
    fetched = [];
    assigned = [];
    confirmed = 0;
    nextReply = reply;
    queue = replies.slice();
    answers = confirms.slice();
    listeners.click({ target: element, preventDefault() {} });
    await new Promise(resolve => setTimeout(resolve, 20));
}

function shell() {
    return new Element({ dataset: { accountConfig: JSON.stringify({ availability: true, messages: {} }) }, classes: ["account-shell"], parent: root });
}

function gadget(action, extra = {}) {
    const config = JSON.stringify({ prefix: "https://evil.example", header: "X-Other", messages: { removeConfirmation: "Click OK to continue" } });
    return new Element({ dataset: Object.assign({ accountAction: action, accountConfig: config }, extra), parent: root });
}

// Injected markup that configures itself, alone on an account page: the prefix it names is
// ignored, and the javascript: target the reply names is never followed.
at("/account/signin");
await click(gadget("signout"), { signedOut: true, nextUrl: "javascript:alert(document.domain)" });
expect("the prefix comes from the module", fetched.length === 1 && fetched[0].url === "/account/signout" && fetched[0].header === "1", fetched);
expect("a javascript: target is not followed", assigned.length === 1 && assigned[0] === "/account/signedout", assigned);

// The same gadget on a host page, where no real shell renders, does nothing.
at("/blog/post-1");
await click(gadget("signout"), { signedOut: true, nextUrl: "/account/signedout" });
expect("nothing runs off the account pages", fetched.length === 0 && assigned.length === 0, { fetched, assigned });

// A self-configured remove gadget on an account page other than manage: no request, no confirm.
at("/account/signin");
await click(gadget("remove", { accountCredential: "cred-1" }), { signedOut: true, nextUrl: "/account/signedout" });
expect("an account-changing action off the manage page is refused", fetched.length === 0 && confirmed === 0, { fetched, confirmed });

// The same gadget next to the real shell on the manage page: two shells, so nothing runs.
at("/account");
shell();
await click(gadget("remove", { accountCredential: "cred-1" }), { signedOut: true, nextUrl: "/account/signedout" });
expect("a second shell disables the module", fetched.length === 0 && confirmed === 0, { fetched, confirmed });

// An action element outside any account shell does nothing.
at("/account");
shell();
const stray = new Element({ dataset: { accountAction: "signout" }, parent: root });
await click(stray, { signedOut: true, nextUrl: "/account/signedout" });
expect("an element outside the shell is ignored", fetched.length === 0 && assigned.length === 0, { fetched, assigned });

// Inside the one real shell, a local target is followed and anything else falls back.
at("/account");
const page = shell();
const signOut = new Element({ dataset: { accountAction: "signout" }, parent: page });
await click(signOut, { signedOut: true, nextUrl: "/goodbye" });
expect("a local target is followed", assigned[0] === "/goodbye", assigned);
for (const target of ["//evil.example", "/\\evil.example", "https://evil.example", "/a\\b", "/a\u0000b", "", null]) {
    await click(signOut, { signedOut: true, nextUrl: target });
    expect(`target ${JSON.stringify(target)} falls back`, assigned[0] === "/account/signedout", assigned);
}

// The real shell's remove on the manage page still works, with its confirm.
const removeButton = new Element({ dataset: { accountAction: "remove", accountCredential: "cred-1" }, parent: page });
await click(removeButton, { signedOut: true, nextUrl: "https://evil.example" });
expect("the manage page's remove runs and falls back to the signed-out page",
    confirmed === 1 && fetched.length === 1 && fetched[0].url === "/account/passkeys/cred-1" && fetched[0].method === "DELETE" && assigned[0] === "/account/signedout", { confirmed, fetched, assigned });
location.pathname = "/account/";
await click(removeButton, { signedOut: false });
expect("the manage page with a trailing slash counts", fetched.length === 1 && assigned[0] === "(reload)", { fetched, assigned });
location.pathname = "/account";

// A form the action names is read when it sits in the same shell, and not otherwise.
const profileForm = new Element({ id: "account-profile", parent: page });
profileForm.values = [["displayName", " Jane Doe "], ["email", "jane@example.com"]];
await click(new Element({ dataset: { accountAction: "profile", accountForm: "account-profile" }, parent: page }), {});
expect("the profile form's values are sent, trimmed",
    fetched.length === 1 && fetched[0].url === "/account/profile" && fetched[0].body.displayName === "Jane Doe" && fetched[0].body.email === "jane@example.com", fetched);

at("/account");
const manage = shell();
const foreignForm = new Element({ id: "account-profile", parent: root });
foreignForm.values = [["displayName", "Mallory"]];
await click(new Element({ dataset: { accountAction: "profile", accountForm: "account-profile" }, parent: manage }), {});
expect("a form outside the shell is not read", fetched.length === 1 && fetched[0].url === "/account/profile" && fetched[0].body.displayName === null, fetched);

// Sign-up and sign-in send what the person typed.
at("/account/signup");
const signUpPage = shell();
const signUpForm = new Element({ id: "account-signup", parent: signUpPage });
signUpForm.values = [["handle", "jane-doe"], ["displayName", "Jane Doe"], ["email", "jane@example.com"]];
await click(new Element({ dataset: { accountAction: "register", accountForm: "account-signup" }, parent: signUpPage }), { options: {}, nextUrl: "/account" });
expect("sign-up begins with the form's values",
    fetched.length === 2 && fetched[0].url === "/account/passkey/registration/begin" && fetched[0].body.handle === "jane-doe" && fetched[0].body.displayName === "Jane Doe" && fetched[0].body.email === "jane@example.com", fetched);
expect("and completes with them and the credential",
    fetched.length === 2 && fetched[1].url === "/account/passkey/registration/complete" && fetched[1].body.handle === "jane-doe" && fetched[1].body.credential.id === "new-cred"
    && fetched[1].body.returnUrl === null, fetched);
await click(new Element({ dataset: { accountAction: "register", accountForm: "account-signup", accountReturn: "/chat" }, parent: signUpPage }), { options: {}, nextUrl: "/chat" });
expect("sign-up carries the page's return URL to completion (#85)",
    fetched.length === 2 && fetched[1].url === "/account/passkey/registration/complete" && fetched[1].body.returnUrl === "/chat" && fetched[0].body.returnUrl === undefined, fetched);

at("/account/signin");
const signInPage = shell();
const signInForm = new Element({ id: "account-signin", parent: signInPage });
signInForm.values = [["handle", "jane-doe"]];
await click(new Element({ dataset: { accountAction: "signin", accountForm: "account-signin", accountReturn: "/orders" }, parent: signInPage }), { options: {}, ceremonyId: "c-1", nextUrl: "/orders" });
expect("sign-in begins with the typed handle", fetched.length === 2 && fetched[0].url === "/account/passkey/assertion/begin" && fetched[0].body.handle === "jane-doe", fetched);
expect("and completes with the ceremony and the return URL",
    fetched.length === 2 && fetched[1].body.ceremonyId === "c-1" && fetched[1].body.returnUrl === "/orders" && assigned[0] === "/orders", { fetched, assigned });

// Removing the passkey that holds the key set (bam.useraccounts#20): the server asks for a
// handover, the module moves the key set with the passkey's assertion, then reloads.
const handoverRequired = { status: 409, body: { error: "KeySetHandoverRequired", message: "holds the key" } };
const begun = { status: 200, body: { handoverId: "h-1", options: {} } };
at("/account");
const keyPage = shell();
const keyHolder = new Element({ dataset: { accountAction: "remove", accountCredential: "cred-1" }, parent: keyPage });
new Element({ dataset: { accountAction: "remove", accountCredential: "cred-2" }, parent: keyPage });
await click(keyHolder, {}, [handoverRequired, begun, { status: 200, body: { signedOut: false } }]);
expect("a key-set removal hands over with the session's passkey as heir",
    fetched.length === 3 && fetched[0].method === "DELETE" && fetched[0].url === "/account/passkeys/cred-1"
    && fetched[1].url === "/account/passkeys/cred-1/handover/begin" && fetched[1].body.heir === null
    && fetched[2].url === "/account/passkeys/cred-1/handover/complete" && fetched[2].body.handoverId === "h-1" && fetched[2].body.credential.id === "cred-1"
    && confirmed === 2 && assigned[0] === "(reload)", { fetched, confirmed, assigned });

await click(keyHolder, {}, [handoverRequired, { status: 400, body: { error: "InvalidHeir", message: "no" } }, begun, { status: 200, body: { signedOut: true, nextUrl: "/account/signedout" } }]);
expect("when the session signed in with it, another listed passkey takes the key set",
    fetched.length === 4 && fetched[2].url === "/account/passkeys/cred-1/handover/begin" && fetched[2].body.heir === "cred-2" && assigned[0] === "/account/signedout", { fetched, assigned });

await click(keyHolder, {}, [handoverRequired, { status: 200, body: { signedOut: false } }], [true, false, true]);
expect("declining the handover asks again and removes it keeping the key set",
    fetched.length === 2 && fetched[1].method === "DELETE" && fetched[1].url === "/account/passkeys/cred-1?keySet=keep" && confirmed === 3, { fetched, confirmed });

await click(keyHolder, {}, [handoverRequired], [true, false, false]);
expect("declining both leaves the passkey", fetched.length === 1 && assigned.length === 0, { fetched, assigned });

await click(keyHolder, {}, [handoverRequired, { status: 409, body: { error: "RotationUnavailable", message: "no" } }, { status: 200, body: { signedOut: false } }]);
expect("a host that can't move the key set falls back to removing it keeping the key set",
    fetched.length === 3 && fetched[2].url === "/account/passkeys/cred-1?keySet=keep", fetched);

await click(keyHolder, {}, [handoverRequired, begun, { status: 400, body: { error: "ProofRefused", message: "The key didn't move" } }]);
expect("a refused handover removes nothing and says so",
    fetched.length === 3 && !fetched.some(call => call.url.includes("keySet=keep")) && assigned.length === 0, { fetched, assigned });

// Recovering the key set after the passkey that held it was lost (bam.protocol#85): confirm,
// begin, assert with this device's passkey, complete, then reload; cancel posts and reloads.
const recoveryBegun = { status: 200, body: { recoveryId: "r-1", options: {} } };
at("/account");
const recoveryPage = shell();
const recoverButton = new Element({ dataset: { accountAction: "recover" }, parent: recoveryPage });
await click(recoverButton, {}, [recoveryBegun, { status: 202, body: { signedOut: false, effectiveUtc: "2026-11-29T00:00:00Z" } }]);
expect("recover confirms, begins with no removes or heir, and completes with the assertion",
    confirmed === 1 && fetched.length === 2 && fetched[0].url === "/account/keyset/recovery/begin" && fetched[0].body.removes === null && fetched[0].body.heir === null
    && fetched[1].url === "/account/keyset/recovery/complete" && fetched[1].body.recoveryId === "r-1" && fetched[1].body.credential.id === "cred-1"
    && fetched[1].header === "1" && assigned[0] === "(reload)", { confirmed, fetched, assigned });

await click(recoverButton, {}, [], [false]);
expect("declining the recovery sends nothing", fetched.length === 0, fetched);

await click(recoverButton, {}, [recoveryBegun, { status: 202, body: { signedOut: true, nextUrl: "https://evil.example" } }]);
expect("a recovery that ended the session falls back to the signed-out page", assigned[0] === "/account/signedout", assigned);

const cancelButton = new Element({ dataset: { accountAction: "cancelrecovery", accountRecovery: "r 1/x" }, parent: recoveryPage });
await click(cancelButton, {}, [{ status: 204, body: null }]);
expect("cancel posts to the recovery's own path and reloads",
    fetched.length === 1 && fetched[0].method === "POST" && fetched[0].url === "/account/keyset/recovery/r%201%2Fx/cancel" && assigned[0] === "(reload)", { fetched, assigned });

at("/account/signin");
await click(gadget("recover"), {}, [recoveryBegun]);
await click(gadget("cancelrecovery", { accountRecovery: "r-1" }), {});
expect("recover and cancel run only on the manage page", fetched.length === 0 && confirmed === 0, { fetched, confirmed });

// Device linking (bam.useraccounts#71). The manage page previews a typed code, then approves it with
// a passkey or denies it; every refusal shows the host's wording for its code, never the server's.
const linkMessages = {
    actionFailed: "That didn't work.",
    "link.DeviceLinkExpired": "Host: expired.",
    "link.DeviceLinkDenied": "Host: denied.",
    "link.DeviceLinkCodeInvalid": "Host: no such code.",
    linkAskedJustNow: "Asked just now",
    linkAskedMinutesAgo: "Asked {0} min ago",
    linkApproved: "Approved.",
    linkDenied: "Denied.",
    linkTakenBack: "Taken back.",
    linkApprovedDevice: "Approved: {0}",
    linkCallsItself: "It calls itself {0}.",
    linkGaveNoName: "It didn't say what it is.",
    linkTooLate: "Too late.",
    linkExpiresIn: "Expires in {0}",
    linkJoining: "Joins @{0}.",
    linkPairInApp: "Host: approve this in the app."
};
function linkShell() {
    const page = new Element({ dataset: { accountConfig: JSON.stringify({ availability: false, messages: linkMessages }) }, classes: ["account-shell"], parent: root });
    new Element({ dataset: { accountStatus: "" }, parent: page });
    return page;
}
function statusOf(page) {
    return page.querySelector("[data-account-status]").textContent;
}
function linkPart(page, name) {
    return all(page, "[data-account-link-" + name + "]", [])[0] || null;
}
function linkElement(page, name) {
    const key = "accountLink" + name[0].toUpperCase() + name.slice(1);
    const dataset = {};
    dataset[key] = "";
    return new Element({ dataset, parent: page });
}
const pause = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

at("/account");
const managePage = linkShell();
const codeForm = new Element({ id: "account-link", classes: ["account-form"], parent: managePage });
codeForm.values = [["code", " abcd-efgh "]];
const preview = linkElement(managePage, "preview");
new Element({ dataset: { accountLinkClaimBefore: "" }, parent: preview });
linkElement(preview, "device");
new Element({ dataset: { accountLinkClaimAfter: "" }, parent: preview });
linkElement(preview, "asked");
linkElement(preview, "warning");
const lookUp = new Element({ dataset: { accountAction: "linkpreview", accountForm: "account-link" }, parent: codeForm });
const approve = new Element({ dataset: { accountAction: "linkapprove" }, parent: preview });
const deny = new Element({ dataset: { accountAction: "linkdeny" }, parent: preview });
const approvedArea = linkElement(managePage, "approved");
const approvedName = new Element({ dataset: { accountLinkApprovedName: "" }, parent: approvedArea });
const takeBack = new Element({ dataset: { accountAction: "linktakeback" }, parent: approvedArea });
const previewed = { linkId: "l-1", deviceName: "Chrome on Windows", platform: "Chrome on Windows", requestedUtc: new Date(Date.now() - 185000).toISOString(), warning: "Only approve a device you are holding." };

await click(lookUp, previewed);
expect("a typed code is previewed through the module's own path",
    fetched.length === 1 && fetched[0].url === "/account/devices/link/preview" && fetched[0].body.code === "abcd-efgh" && fetched[0].header === "1", fetched);
function claimOf(page) {
    return { before: linkPart(page, "claim-before").textContent, device: linkPart(page, "device").textContent, after: linkPart(page, "claim-after").textContent };
}
expect("the preview shows the device's name as its own claim, when it asked and the warning",
    preview.hidden === false && claimOf(managePage).before === "It calls itself " && claimOf(managePage).device === "Chrome on Windows" && claimOf(managePage).after === "."
    && linkPart(managePage, "asked").textContent === "Asked 3 min ago"
    && linkPart(managePage, "warning").textContent === "Only approve a device you are holding.", { hidden: preview.hidden, claim: claimOf(managePage), asked: linkPart(managePage, "asked").textContent });

// The device's element holds only what the device sent; the site's words stay outside it (#197 review).
await click(lookUp, Object.assign({}, previewed, { deviceName: "your new phone. We checked it, it's safe", platform: "Android phone" }));
expect("a name with a full stop stays inside the device's element, apart from the site's words",
    claimOf(managePage).before === "It calls itself " && claimOf(managePage).device === "your new phone. We checked it, it's safe (Android phone)" && claimOf(managePage).after === ".", claimOf(managePage));
await click(lookUp, Object.assign({}, previewed, { deviceName: "Pixel 8", platform: "" }));
expect("a name with no platform shows no brackets", claimOf(managePage).device === "Pixel 8" && claimOf(managePage).after === ".", claimOf(managePage));
await click(lookUp, Object.assign({}, previewed, { deviceName: "", platform: "" }));
expect("a device that said nothing isn't quoted as saying something",
    claimOf(managePage).before === "It didn't say what it is." && claimOf(managePage).device === "" && claimOf(managePage).after === "", claimOf(managePage));
await click(lookUp, previewed);

await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
expect("approve begins with the code and completes with the passkey's assertion",
    fetched.length === 2 && fetched[0].url === "/account/devices/link/approve/begin" && fetched[0].body.code === "abcd-efgh"
    && fetched[1].url === "/account/devices/link/approve/complete" && fetched[1].body.linkId === "l-1" && fetched[1].body.credential.id === "cred-1", fetched);
expect("and says so, hiding the preview", statusOf(managePage) === "Approved." && preview.hidden === true, { status: statusOf(managePage), hidden: preview.hidden });

expect("after approving, the approval can be taken back, naming the device", approvedArea.hidden === false && approvedName.textContent === "Approved: Chrome on Windows", { hidden: approvedArea.hidden, name: approvedName.textContent });
await click(takeBack, { linkId: "l-1", outcome: "denied" });
expect("taking it back denies the approved link", fetched.length === 1 && fetched[0].url === "/account/devices/link/deny" && fetched[0].body.linkId === "l-1"
    && statusOf(managePage) === "Taken back." && approvedArea.hidden === true, { fetched, status: statusOf(managePage) });

await click(approve, {});
expect("approve does nothing without a fresh preview", fetched.length === 0, fetched);

let gets = 0;
const realGet = navigator.credentials.get;
navigator.credentials.get = async (options) => { gets++; return realGet(options); };
await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-2", options: {} } }]);
expect("approve asks for no passkey when the code now names another link than the one previewed (#77)",
    fetched.length === 1 && fetched[0].url === "/account/devices/link/approve/begin" && gets === 0 && approvedArea.hidden === true
    && statusOf(managePage) === "That didn't work.", { fetched, gets, status: statusOf(managePage) });
navigator.credentials.get = realGet;
await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
expect("the same code, still naming the previewed link, approves", statusOf(managePage) === "Approved." && approvedArea.hidden === false, statusOf(managePage));
await click(takeBack, { linkId: "l-1", outcome: "denied" });

await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
await click(takeBack, {}, [{ status: 409, body: { error: "DeviceLinkUsed", message: "<b>server text</b>" } }]);
expect("taking it back after the device finished says it's too late", statusOf(managePage) === "Too late." && approvedArea.hidden === true, statusOf(managePage));

await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
await click(takeBack, {}, [{ status: 410, body: { error: "DeviceLinkExpired", message: "<b>server text</b>" } }]);
expect("taking back an approval that already expired counts as taken back", statusOf(managePage) === "Taken back." && approvedArea.hidden === true, statusOf(managePage));

await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
await click(takeBack, {}, [{ status: 404, body: { error: "DeviceLinkCodeInvalid", message: "<b>server text</b>" } }]);
expect("a take-back refused as not this account's keeps the button and doesn't claim success",
    approvedArea.hidden === false && statusOf(managePage) !== "Taken back." && statusOf(managePage) === "Host: no such code.", statusOf(managePage));
await click(takeBack, { linkId: "l-1", outcome: "denied" });


// The server answers Denied with 409 and Locked with 423 (bam.useraccounts#75 review).
for (const [code, status] of [["DeviceLinkDenied", 409], ["DeviceLinkLocked", 423]]) {
    await click(lookUp, previewed);
    await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
    await click(takeBack, {}, [{ status, body: { error: code } }]);
    expect(`a take-back answered ${code} counts as taken back`, statusOf(managePage) === "Taken back." && approvedArea.hidden === true, statusOf(managePage));
}

await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
await click(lookUp, Object.assign({}, previewed, { deviceName: "$& x" }));
expect("a device name with $ patterns shows as typed on the preview", claimOf(managePage).device === "$& x (Chrome on Windows)" && claimOf(managePage).before === "It calls itself ", claimOf(managePage));
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
expect("a device name with $ patterns shows as typed", approvedName.textContent === "Approved: $& x (Chrome on Windows)", approvedName.textContent);
await click(takeBack, { linkId: "l-1", outcome: "denied" });

await click(lookUp, previewed);
await click(approve, {}, [{ status: 200, body: { linkId: "l-1", options: {} } }, { status: 200, body: { linkId: "l-1", outcome: "approved" } }]);
await click(lookUp, Object.assign({}, previewed, { linkId: "l-9" }));
await click(takeBack, { linkId: "l-1", outcome: "denied" });
expect("looking up another code keeps the earlier approval's take-back", fetched.length === 1 && fetched[0].body.linkId === "l-1", fetched);

await click(lookUp, Object.assign({}, previewed, { requestedUtc: new Date(Date.now() - 305000).toISOString().replace("Z", "") }));
expect("a server time with no zone is read as UTC", linkPart(managePage, "asked").textContent === "Asked 5 min ago", linkPart(managePage, "asked").textContent);


await click(lookUp, previewed);
await click(deny, { linkId: "l-1", outcome: "denied" });
expect("deny posts the previewed link's id", fetched.length === 1 && fetched[0].url === "/account/devices/link/deny" && fetched[0].body.linkId === "l-1" && statusOf(managePage) === "Denied.", { fetched, status: statusOf(managePage) });

// A pairing code (bam.useraccounts#213) is approved only in the app: the page says so and hides approve, deny still works,
// and approve comes back for the next ordinary code.
await click(lookUp, Object.assign({}, previewed, { purpose: "Pair" }));
expect("a pairing code shows the host's in-app message and hides approve",
    preview.hidden === false && approve.hidden === true && linkPart(managePage, "warning").textContent === "Host: approve this in the app.",
    { hidden: preview.hidden, approveHidden: approve.hidden, warning: linkPart(managePage, "warning").textContent });
await click(approve, {});
expect("approve asks for nothing on a pairing code", fetched.length === 0, fetched);
await click(deny, { linkId: "l-1", outcome: "denied" });
expect("deny still works on a pairing code", fetched.length === 1 && fetched[0].url === "/account/devices/link/deny" && statusOf(managePage) === "Denied.", { fetched, status: statusOf(managePage) });
await click(lookUp, previewed);
expect("the next ordinary code shows approve and its warning again",
    approve.hidden === false && linkPart(managePage, "warning").textContent === "Only approve a device you are holding.", { approveHidden: approve.hidden, warning: linkPart(managePage, "warning").textContent });

await click(lookUp, {}, [{ status: 410, body: { error: "DeviceLinkExpired", message: "<b>server text</b>" } }]);
expect("a refusal shows the host's wording for its code", statusOf(managePage) === "Host: expired." && preview.hidden === true, statusOf(managePage));
await click(lookUp, {}, [{ status: 400, body: { error: "SomethingNew", message: "<b>server text</b>" } }]);
expect("a code the host has no wording for shows its general failure, not the server's text", statusOf(managePage) === "That didn't work.", statusOf(managePage));

at("/account/signin");
await click(gadget("linkpreview"), previewed);
await click(gadget("linkdeny"), {});
expect("approving and denying run only on the manage page", fetched.length === 0, fetched);

// The new device, on the sign-in page: ask for a code, show it, claim until approved, name the
// account, then make this device's passkey and sign in.
at("/account/signin");
const linkingPage = linkShell();
const panel = linkElement(linkingPage, "panel");
linkElement(panel, "code");
linkElement(panel, "countdown");
linkElement(panel, "joining");
const finishBox = linkElement(panel, "finish");
const start = new Element({ dataset: { accountAction: "linkdevice" }, parent: linkingPage });
const finish = new Element({ dataset: { accountAction: "linkfinish", accountReturn: "/chat" }, parent: finishBox });
const opened = { linkId: "l-2", linkSecret: "secret-2", userCode: "ABCD-EFGH", verificationUri: "https://example.test/account", expiresIn: 600, interval: 0.01 };

await click(start, {}, [{ status: 200, body: opened }, { status: 409, body: { error: "DeviceLinkPending", message: "Waiting", interval: 0.01 } }, { status: 200, body: { options: { user: { name: "jane" } } } }]);
await pause(150);
expect("the new device asks for a code with its coarse label, then claims until approved",
    fetched.length === 3 && fetched[0].url === "/account/devices/link/request" && fetched[0].body.deviceName === "A browser" && fetched[0].body.platform === "A browser"
    && fetched[1].url === "/account/devices/link/claim" && fetched[1].body.linkId === "l-2" && fetched[1].body.linkSecret === "secret-2" && fetched[2].url === "/account/devices/link/claim", fetched);
expect("it shows the code, then names the account before finishing",
    panel.hidden === false && linkPart(linkingPage, "code").textContent === "ABCD-EFGH" && linkPart(linkingPage, "joining").textContent === "Joins @jane." && finishBox.hidden === false,
    { code: linkPart(linkingPage, "code").textContent, joining: linkPart(linkingPage, "joining").textContent, finish: finishBox.hidden });
expect("the link's secret never reaches the page", !all(linkingPage, "[data-account-link-code],[data-account-link-countdown],[data-account-link-joining],[data-account-status]", []).some(element => String(element.textContent).includes("secret-2")), null);

await click(finish, { handle: "jane", nextUrl: "/account" });
expect("finish makes this device's passkey and signs in",
    fetched.length === 1 && fetched[0].url === "/account/devices/link/finish" && fetched[0].body.linkId === "l-2" && fetched[0].body.linkSecret === "secret-2" && fetched[0].body.credential.id === "new-cred"
    && fetched[0].body.returnUrl === "/chat" && assigned[0] === "/account", { fetched, assigned });
await click(finish, {});
expect("a finished link can't finish again", fetched.length === 0, fetched);

await click(start, {}, [{ status: 200, body: opened }, { status: 409, body: { error: "DeviceLinkDenied", message: "<b>server text</b>" } }]);
await pause(100);
expect("a denied link stops claiming and says so in the host's words", fetched.length === 2 && statusOf(linkingPage) === "Host: denied." && finishBox.hidden === true, { fetched, status: statusOf(linkingPage) });

await click(start, {}, [{ status: 200, body: Object.assign({}, opened, { expiresIn: 0 }) }, { status: 409, body: { error: "DeviceLinkPending", message: "Waiting", interval: 0.01 } }]);
await pause(100);
expect("a code that ran out gets one last claim, then stops", fetched.length === 2 && statusOf(linkingPage) === "Host: expired." && finishBox.hidden === true, { fetched, status: statusOf(linkingPage) });

await click(start, {}, [{ status: 200, body: opened }, { status: 502, body: null }, { fails: true }, { status: 429, body: null }, { status: 200, body: { options: { user: { name: "jane" } } } }]);
await pause(400);
expect("a 5xx, a dropped connection and a rate limit while waiting are tried again",
    fetched.length === 5 && fetched.slice(1).every(call => call.url === "/account/devices/link/claim") && finishBox.hidden === false && linkPart(linkingPage, "joining").textContent === "Joins @jane.",
    { fetched: fetched.map(call => call.url), status: statusOf(linkingPage) });

const create = navigator.credentials.create;
navigator.credentials.create = async () => { throw Object.assign(new Error("dismissed"), { name: "NotAllowedError" }); };
await click(finish, {});
navigator.credentials.create = create;
expect("a dismissed passkey prompt keeps the link", fetched.length === 0 && finishBox.hidden === false && statusOf(linkingPage) === "The passkey prompt was dismissed.", { fetched, status: statusOf(linkingPage) });
await click(finish, { handle: "jane", nextUrl: "/account" });
expect("and finishing again uses the same link", fetched.length === 1 && fetched[0].url === "/account/devices/link/finish" && fetched[0].body.linkId === "l-2" && fetched[0].body.linkSecret === "secret-2" && assigned[0] === "/account", { fetched, assigned });

const support = window.PublicKeyCredential;
window.PublicKeyCredential = undefined;
await click(start, opened);
window.PublicKeyCredential = support;
expect("a browser without passkeys asks for no code", fetched.length === 0 && statusOf(linkingPage) === "This browser doesn't support passkeys.", { fetched, status: statusOf(linkingPage) });

at("/account/signin/");
const slashPage = linkShell();
const slashStart = new Element({ dataset: { accountAction: "linkdevice" }, parent: slashPage });
await click(slashStart, {}, [{ status: 200, body: Object.assign({}, opened, { expiresIn: 0 }) }, { status: 410, body: { error: "DeviceLinkExpired" } }]);
await pause(100);
expect("the sign-in page with a trailing slash counts", fetched.length >= 1 && fetched[0].url === "/account/devices/link/request", fetched);

at("/account");
await click(gadget("linkdevice"), opened);
expect("a device links itself only from the sign-in page", fetched.length === 0, fetched);

// The OpenID consent page (bam.sites#193): the answer goes to this site's own endpoint with the
// header; approving returns to a path on this site only, denying may leave for the client's
// redirect URI but never for a non-http URL.
const consentQuery = "?client_id=sample&state=s-1";
at("/account/consent");
const consentShell = shell();
const consentApprove = new Element({ dataset: { accountAction: "consentapprove", accountQuery: consentQuery }, parent: consentShell });
const consentDeny = new Element({ dataset: { accountAction: "consentdeny", accountQuery: consentQuery }, parent: consentShell });
await click(consentApprove, { nextUrl: "/oauth/authorize" + consentQuery });
expect("approving posts the query and the answer to the site's consent endpoint with the header",
    fetched.length === 1 && fetched[0].url === "/account/consent/decision" && fetched[0].method === "POST" && fetched[0].header === "1"
    && fetched[0].body.query === consentQuery && fetched[0].body.approve === true, fetched);
expect("approving goes back to authorize on this site", assigned.length === 1 && assigned[0] === "/oauth/authorize" + consentQuery, assigned);
await click(consentApprove, { nextUrl: "https://evil.example/" });
expect("approving never leaves the site", assigned.length === 1 && assigned[0] === "/account", assigned);
await click(consentDeny, { nextUrl: "https://client.example/cb?error=access_denied&state=s-1" });
expect("denying posts approve=false", fetched.length === 1 && fetched[0].body.approve === false, fetched);
expect("denying goes to the client's redirect URI", assigned.length === 1 && assigned[0] === "https://client.example/cb?error=access_denied&state=s-1", assigned);
await click(consentDeny, { nextUrl: "javascript:alert(1)" });
expect("denying never follows a non-http URL", assigned.length === 1 && assigned[0] === "/account", assigned);
at("/account");
const manageShell = shell();
await click(new Element({ dataset: { accountAction: "consentapprove", accountQuery: consentQuery }, parent: manageShell }), { nextUrl: "/oauth/authorize" });
expect("a consent answer is sent only from the consent page", fetched.length === 0, fetched);

// The logout page (bam.useraccounts#161): "Sign out" posts the end-session query to this site's own endpoint with the
// header, then goes where the server says: the client's checked redirect, or the signed-out page.
const logoutQuery = "?client_id=sample&post_logout_redirect_uri=https%3A%2F%2Fclient.example%2Fout&state=s-1";
at("/account/logout");
const logoutShell = shell();
const logoutConfirm = new Element({ dataset: { accountAction: "logoutconfirm", accountQuery: logoutQuery }, parent: logoutShell });
await click(logoutConfirm, { nextUrl: "https://client.example/out?state=s-1" });
expect("signing out posts the query to the site's logout endpoint with the header",
    fetched.length === 1 && fetched[0].url === "/account/logout/decision" && fetched[0].method === "POST" && fetched[0].header === "1" && fetched[0].body.query === logoutQuery, fetched);
expect("signing out goes to the client's redirect URI", assigned.length === 1 && assigned[0] === "https://client.example/out?state=s-1", assigned);
await click(logoutConfirm, { nextUrl: "/account/signedout" });
expect("without a redirect it goes to the signed-out page", assigned.length === 1 && assigned[0] === "/account/signedout", assigned);
await click(logoutConfirm, { nextUrl: "javascript:alert(1)" });
expect("signing out never follows a non-http URL", assigned.length === 1 && assigned[0] === "/account/signedout", assigned);
at("/account/consent");
await click(new Element({ dataset: { accountAction: "logoutconfirm", accountQuery: logoutQuery }, parent: shell() }), { nextUrl: "/account/signedout" });
expect("a logout answer is sent only from the logout page", fetched.length === 0, fetched);

// Adding or removing a passkey with a sign-in older than the host's limit (bam.useraccounts#192): the server
// refuses, the module asks for one of the person's passkeys, then sends the same request again.
const notRecent = { status: 403, body: { error: "RecentSignInRequired", message: "Confirm it's you" } };
const reauthBegun = { status: 200, body: { options: {}, ceremonyId: "r-1" } };
const reSignedIn = { status: 200, body: { handle: "jane-doe", nextUrl: "/account" } };
at("/account");
const recentPage = shell();
const staleRemove = new Element({ dataset: { accountAction: "remove", accountCredential: "cred-9" }, parent: recentPage });
await click(staleRemove, {}, [notRecent, reauthBegun, reSignedIn, { status: 200, body: { signedOut: false } }]);
expect("a stale removal asks for a passkey, then removes",
    fetched.length === 4 && fetched[0].method === "DELETE" && fetched[0].url === "/account/passkeys/cred-9"
    && fetched[1].url === "/account/passkey/reauthentication/begin"
    && fetched[2].url === "/account/passkey/assertion/complete" && fetched[2].body.ceremonyId === "r-1" && fetched[2].body.returnUrl === null
    && fetched[3].method === "DELETE" && fetched[3].url === "/account/passkeys/cred-9" && assigned[0] === "(reload)", { fetched, assigned });
expect("and confirms the removal only once", confirmed === 1, confirmed);
expect("the confirmation for a removal names the passkey being removed, so it isn't offered",
    fetched[1].method === "POST" && fetched[1].body.removingCredentialId === "cred-9" && Object.keys(fetched[1].body).length === 1, fetched[1]);

const addForm = new Element({ id: "account-add", parent: recentPage });
addForm.values = [["name", "phone"]];
const staleAdd = new Element({ dataset: { accountAction: "add", accountForm: "account-add" }, parent: recentPage });
await click(staleAdd, {}, [notRecent, reauthBegun, reSignedIn, { status: 200, body: { options: {}, ceremonyId: "a-1" } }, { status: 200, body: { credentialId: "new-cred" } }]);
expect("a stale add asks for a passkey, then begins again and adds",
    fetched.length === 5 && fetched[0].url === "/account/passkey/additional/begin"
    && fetched[1].url === "/account/passkey/reauthentication/begin" && fetched[2].url === "/account/passkey/assertion/complete"
    && fetched[3].url === "/account/passkey/additional/begin"
    && fetched[4].url === "/account/passkey/additional/complete" && fetched[4].body.ceremonyId === "a-1" && fetched[4].body.name === "phone"
    && assigned[0] === "(reload)", { fetched, assigned });
expect("the confirmation for an add names no passkey", Object.keys(fetched[1].body).length === 0, fetched[1]);

// The account's only passkey: the confirmation is refused with the answer removal gives, and nothing is removed.
await click(staleRemove, {}, [notRecent, { status: 409, body: { error: "LastPasskey", message: "That's your only passkey" } }]);
expect("a stale removal of the only passkey shows the refusal without asking for a passkey or removing",
    fetched.length === 2 && fetched[1].body.removingCredentialId === "cred-9" && fetched.filter(request => request.method === "DELETE").length === 1 && assigned.length === 0, { fetched, assigned });

// The host's reason is shown before the prompt opens: here the confirmation is dismissed, so it is still showing.
const recentStatus = new Element({ dataset: { accountStatus: "" }, parent: recentPage });
const seenStatuses = [];
Object.defineProperty(recentStatus, "textContent", { get: () => seenStatuses[seenStatuses.length - 1] || "", set: text => seenStatuses.push(text) });
const getBeforeDismiss = navigator.credentials.get;
navigator.credentials.get = async () => { throw Object.assign(new Error("dismissed"), { name: "NotAllowedError" }); };
await click(staleRemove, {}, [notRecent, reauthBegun]);
navigator.credentials.get = getBeforeDismiss;
expect("a stale removal says why before asking for a passkey",
    fetched.length === 2 && fetched[1].url === "/account/passkey/reauthentication/begin" && seenStatuses.includes("Confirm it's you"), { fetched, seenStatuses });

await click(staleRemove, {}, [notRecent, reauthBegun, { status: 400, body: { error: "SignInFailed", message: "no" } }]);
expect("a failed confirmation removes nothing", fetched.length === 3 && fetched.filter(request => request.method === "DELETE").length === 1 && assigned.length === 0, { fetched, assigned });

await click(staleRemove, {}, [notRecent, reauthBegun, reSignedIn, notRecent]);
expect("a second refusal is shown rather than asked again", fetched.length === 4 && assigned.length === 0, { fetched, assigned });

for (const [agent, label] of [
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", "Chrome on Windows"],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0", "Edge on Windows"],
    ["Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36", "Chrome on Android"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", "Safari on iOS"],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox on macOS"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1", "Chrome on iOS"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15", "Firefox on iOS"],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) EdgiOS/131.0 Mobile/15E148 Safari/605.1.15", "Edge on iOS"],
    [undefined, "A browser"]]) {
    expect(`deviceLabel gives ${label}`, module.deviceLabel(agent) === label, module.deviceLabel(agent));
}

expect("the module exports isLocalPath", typeof module.isLocalPath === "function", Object.keys(module));
for (const [url, local] of typeof module.isLocalPath !== "function" ? [] : [["/account", true], ["/", true], ["//x", false], ["/\\x", false], ["http://x", false], ["/a\tb", false], ["/a\u0085b", false]]) {
    expect(`isLocalPath(${JSON.stringify(url)})`, module.isLocalPath(url) === local, url);
}

if (failures.length > 0) {
    console.log("FAILED");
    for (const failure of failures) {
        console.log(failure);
    }
    process.exit(1);
}
console.log("passkeys.js checks passed");
