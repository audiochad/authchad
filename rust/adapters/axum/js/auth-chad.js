// Passkeys in the browser. Every function returns a promise and throws an Error with `code`.
const BASE = new URL(".", import.meta.url).pathname;

const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export class AuthError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export async function call(method, path, body, headers = {}) {
  const res = await fetch(BASE + path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? headers : { ...headers, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204 || res.status === 201 || res.status === 202) return null;
  const answer = await res.json().catch(() => ({}));
  if (!res.ok) throw new AuthError(answer.error ?? "unavailable");
  return answer;
}

async function prompt(kind, publicKey) {
  try {
    return await navigator.credentials[kind]({ publicKey });
  } catch (e) {
    throw new AuthError(e.name === "InvalidStateError" ? "already_registered" : "cancelled");
  }
}

async function create(o) {
  const c = await prompt("create", {
    challenge: dec(o.challenge),
    rp: { id: o.rp_id, name: o.rp_name },
    user: { id: dec(o.user_id), name: o.user_name, displayName: o.display_name },
    pubKeyCredParams: o.algorithms.map((alg) => ({ type: "public-key", alg })),
    excludeCredentials: o.exclude.map((id) => ({ type: "public-key", id: dec(id) })),
    attestation: "none",
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
  });
  const r = c.response;
  const credential = { id: enc(c.rawId), client_data_json: enc(r.clientDataJSON), attestation_object: enc(r.attestationObject) };
  return { ceremony: o.ceremony, credential };
}

async function get(o) {
  const c = await prompt("get", { challenge: dec(o.challenge), rpId: o.rp_id, userVerification: "required" });
  const r = c.response;
  const credential = {
    id: enc(c.rawId),
    user_handle: enc(r.userHandle),
    client_data_json: enc(r.clientDataJSON),
    authenticator_data: enc(r.authenticatorData),
    signature: enc(r.signature),
  };
  return { ceremony: o.ceremony, credential };
}

// Creates an account. Call it from a click. When the policy needs a recovery key, the answer has `recovery_key`: its
// text, which the server never sees. Show it once. `captcha`, here and in the calls that mail: the answer of the
// application's CAPTCHA, if it has one.
export async function signup({ displayName, identifier, invite, external, captcha }) {
  const options = await call("POST", "signup/start", { display_name: displayName, identifier, invite, external, captcha });
  return finishNew("signup/finish", options);
}

async function finishNew(path, options) {
  if (!options.recovery_key) return call("POST", path, await create(options));
  // The verifier comes before the passkey: a failure here leaves no passkey without an account.
  const key = crypto.getRandomValues(new Uint8Array(32));
  try {
    const { verifier, verifier_mldsa } = await verifiers(options.namespace, key);
    const text = await keyText(key);
    const body = await create(options);
    const answer = await call("POST", path, { ...body, recovery_verifier: verifier, recovery_verifier_mldsa: verifier_mldsa });
    return { ...answer, recovery_key: text };
  } finally {
    key.fill(0);
  }
}

// Logs in. Call it from a click.
export async function login() {
  return call("POST", "login/finish", await get(await call("POST", "login/start", {})));
}

// Proves the user again, for one named action. Call it from a click.
export async function stepUp(action) {
  const answer = await get(await call("POST", "step-up/start", { action }));
  return call("POST", "step-up/finish", { action, ...answer });
}

// Adds a passkey. Needs a recent passkey. The first one of an account takes `proof`, the `{ state, code }` of
// `confirmByEmail("add_passkey")`, or `{ external: true }` after `confirmWithProvider`. A new session then replaces this
// one, and the answer can have a `recovery_key` to show once, as at a signup.
export async function addPasskey({ userName, displayName, proof }) {
  const options = await call("POST", "passkeys/start", { user_name: userName, display_name: displayName }, proofHeaders(proof));
  return finishNew("passkeys", options);
}

// Sign-in by email link, if the application has it. The answer has a `state`, the same for every address: keep it for the
// next step, for example in `localStorage`. `link` is the name of the login at another provider that waits in this browser
// (`waitingLogin()`), if the person wants to link it. Without it, the login that waits ends.
export const signInByEmail = (address, { link, captcha } = {}) => call("POST", "sign-in/email", { address, link, captcha });

// The masked address of a link, `{ address: "j•••@example.com" }`, while the server has `EmailLinks::confirm_by_press`. It
// uses nothing up, so the page of the link may call it when it opens. An unknown, used or expired link is
// `ceremony_invalid`; without the setting, `not_found`.
export const peekLink = (token) => call("POST", "sign-in/email/peek", { token });

// Uses the link of the mail. Call it from a click, not when the page opens: mail scanners open links. Without the `state`
// of this browser, and after `unconfirmed`, let the person type the `address`. Never take it from the link. With
// `confirm_by_press`, another browser shows the address of `peekLink` with a button, and sends the token alone. `link`:
// the person agreed to link the login that the page showed. The answer then has `link`: `linked`, or why not.
export const signInWithLink = ({ token, state, address, app, link }) => call("POST", "sign-in/email/finish", { token, state, address, app, link });

// Uses the code of the mail, where the person asked for it. A wrong code uses the state up.
export const signInWithCode = ({ state, code, app, link }) => call("POST", "sign-in/email/finish", { state, code, app, link });

// The login at another provider that waits in this browser for a sign-in by email link, or null: `{ provider, email,
// private_relay, link }`. Show it, and send `link` only if the person agrees.
export const waitingLogin = () => call("GET", "external/waiting");

// Why the page must warn before the person agrees to link the login that waits, or null. A session at the provider in this
// browser can be of somebody else, and linking it gives them the account. "private_relay": Apple hides the address, so the
// person cannot see whose account it is. "no_address": the provider verified no address. "other_address": `address`, of
// the account that the mail opens, is not the provider's. Show the provider's address, the warning, and a way to say no.
export const linkWarning = (waiting, address) => {
  if (waiting.private_relay) return "private_relay";
  if (!waiting.email) return "no_address";
  const same = (a) => a.trim().toLowerCase();
  return same(waiting.email) === same(address) ? null : "other_address";
};

// Mails a code that confirms one action, for a person without a passkey. The answer has a `state`.
export const confirmByEmail = (action) => call("POST", "confirm/email", { action });

// Mails a code for a new API key, for a person without a passkey: the mail names the key and its scopes. Send the code
// with `newApiKey({ name, scopes, days, proof: { state, code } })`.
export const confirmApiKey = ({ name, scopes, days }) =>
  call("POST", "confirm/email", { api_key: { name, scopes, lifetime: days * 86400 } });

// `confirmApiKey` for a new API key of the tenant with this name. Send the code with `newTenantKey`.
export const confirmTenantKey = (tenant, { name, scopes, days }) =>
  call("POST", "confirm/email", { tenant_key: { tenant, name, scopes, lifetime: days * 86400 } });

// `confirmApiKey` for a new API key of the owner with this ID. Send the code with `newOwnerKey`.
export const confirmOwnerKey = (owner, { label, name, scopes, days }) =>
  call("POST", "confirm/email", { owner_key: { owner, label, name, scopes, lifetime: days * 86400 } });

// Mails a code for a new secret, or for a new end, of an API key. `tenant` is the name of the tenant and `owner` the ID of
// the owner that has the key; without both, it is a key of this person. Send the code with the same overlap or days.
export const confirmKeyRotation = ({ id, overlapDays, tenant, owner }) =>
  call("POST", "confirm/email", { rotate_key: { id, overlap: overlapSeconds(overlapDays), tenant, owner } });
export const confirmKeyRenewal = ({ id, days, tenant, owner }) =>
  call("POST", "confirm/email", { renew_key: { id, lifetime: days * 86400, tenant, owner } });

// Mails a code for a consent with write scopes, for a person without a passkey: the mail names the app and the scopes.
// `request` is the ID of the consent page, or `userCode` the code of the device page. `scopes` are the granted ones.
export const confirmConsent = ({ request, userCode, scopes }) =>
  call("POST", "confirm/email", { connect_app: { request, user_code: userCode, scopes } });

// Mails a code for a program that waits for its approval as a machine, for a person without a passkey: the mail names the
// program, the code and the fingerprint. `fingerprint` is the one that the page shows. Send the code with `proofHeaders` to
// `device/<code>/approve`, with the body `{ machine: true }`.
export const confirmMachine = async ({ userCode, fingerprint }) =>
  call("POST", "confirm/email", { action: await machineAction(userCode, fingerprint), approve_machine: { user_code: userCode } });

// The name of an action with its details, for `confirmByEmail` and `confirmWithProvider`: the proof then confirms only
// these details. `kind`, `_`, and 32 hexadecimal digits of SHA-256 of `kind` and the parts, each after a line feed.
export async function actionFor(kind, parts) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode([kind, ...parts].join("\n")));
  return `${kind}_${[...new Uint8Array(digest).slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

// ASCII whitespace (spec 04): space, tab, line feed, form feed and carriage return. Other whitespace is a character.
const ASCII_EDGES = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g;
// The order of UTF-8 bytes, as Rust sorts: the UTF-16 order of `sort()` differs above U+FFFF.
function utf8Order(a, b) {
  const [x, y] = [new TextEncoder().encode(a), new TextEncoder().encode(b)];
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

const sorted = (scopes) => [...new Set(scopes)].sort(utf8Order).join(" ");

// The action that a person without a passkey confirms for a new API key.
export const apiKeyAction = ({ name, scopes, days }) => actionFor("api_key", [name.replace(ASCII_EDGES, ""), sorted(scopes), String(days * 86400)]);

// The action that a person without a passkey confirms for a new API key of a tenant. `tenant` is its ID, not its name.
export const tenantKeyAction = (tenant, { name, scopes, days }) =>
  actionFor("tenant_key", [tenant, name.replace(ASCII_EDGES, ""), sorted(scopes), String(days * 86400)]);

// The action that a person without a passkey confirms for a new API key of an owner: the application's ID of the account.
export const ownerKeyAction = (owner, { label, name, scopes, days }) =>
  actionFor("owner_key", [owner, label, name.replace(ASCII_EDGES, ""), sorted(scopes), String(days * 86400)]);

// The actions for a new secret and for a new end of an API key of any kind. `overlapSeconds` has the seconds of the days.
export const rotateKeyAction = (id, overlap) => actionFor("rotate_key", [id, String(overlap)]);
export const renewKeyAction = (id, days) => actionFor("renew_key", [id, String(days * 86400)]);
export const overlapSeconds = (overlapDays) => Math.round(overlapDays * 86400);

// The action that a person without a passkey confirms for a consent with write scopes: `request` is the ID of the consent
// page. `scopes` are the ones that the person grants.
export const consentAction = (request, scopes) => actionFor("connect_app", [request, sorted(scopes)]);

// `consentAction` for a device code, in any spelling: without `-` and ASCII whitespace, in capital letters. A text that is
// then no user code fails with `malformed`.
export async function deviceConsentAction(userCode, scopes) {
  return consentAction(canonicalCode(userCode), scopes);
}

function canonicalCode(userCode) {
  const code = userCode.replace(/[-\t\n\f\r ]/g, "").replace(/[a-z]/g, (c) => c.toUpperCase());
  if (!/^[BCDFGHJKLMNPQRSTVWXZ]{8}$/.test(code)) throw new AuthError("malformed");
  return code;
}

// The action that a person without a passkey confirms to approve a program as a machine: its code, in any spelling, and the
// fingerprint that the page shows and the person compared.
export async function machineAction(userCode, fingerprint) {
  return actionFor("approve_machine", [canonicalCode(userCode), fingerprint]);
}

// The headers that carry a proof to the route of its action, for `fetch`. It works once. `proof` has the `state` and `code`
// of a mail, or `external: true` after `confirmWithProvider`, or all of them.
export const proofHeaders = (proof) => ({
  ...(proof?.code === undefined ? {} : { "email-proof": `${proof.state}:${proof.code.replace(/[^0-9A-Za-z]/g, "")}` }),
  ...(proof?.external ? { "external-proof": "cookie" } : {}),
});

// Deletes the account, if the application has it. `confirm` is the identifier as the person typed it. Needs a recent
// passkey, or the `proof` of `confirmByEmail("delete_account")` or `confirmWithProvider` if the application accepts it.
export const deleteAccount = ({ confirm, app, proof }) => call("POST", "me/delete", { confirm, app }, proofHeaders(proof));

// The logged-in user, or null.
export async function session() {
  try {
    return await call("GET", "session");
  } catch (e) {
    if (e.code === "unauthenticated") return null;
    throw e;
  }
}

export const logout = () => call("DELETE", "session");

// Recovery: what the owner sees. `ready_at` is a recovery that someone started.
export const recovery = () => call("GET", "recovery");
export const cancelRecovery = () => call("POST", "recovery/cancel");
export const undoRecovery = () => call("POST", "recovery/undo");

// Asks for a link by email. The answer is the same if there is no account.
export const recoverByEmail = (address, captcha) => call("POST", "recovery/email", { address, captcha });

// Uses a link. Call it from a click, not when the page opens: mail scanners open links.
export async function recoverWithLink({ token, userName, displayName }) {
  const options = await call("POST", "recovery/link/start", { token, user_name: userName, display_name: displayName });
  return call("POST", "recovery/link/finish", await create(options));
}

const DIGITS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function digits(bytes) {
  let acc = 0, bits = 0, out = "";
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    for (bits += 8; bits >= 5; ) out += DIGITS[(acc >> (bits -= 5)) & 31];
  }
  return bits ? out + DIGITS[(acc << (5 - bits)) & 31] : out;
}

function undigits(text, length) {
  const out = [];
  let acc = 0, bits = 0;
  for (const c of text) {
    acc = ((acc << 5) | DIGITS.indexOf(c)) & 0xfff;
    if ((bits += 5) >= 8) out.push((acc >> (bits -= 8)) & 255);
  }
  if (out.length !== length || acc & ((1 << bits) - 1)) throw new AuthError("recovery_key_invalid");
  return Uint8Array.from(out);
}

const checksum = async (key) => new Uint8Array(await crypto.subtle.digest("SHA-256", key)).slice(0, 2);

async function parseKey(text) {
  const clean = text.toUpperCase().replace(/[-\s]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (clean.length !== 56 || [...clean].some((c) => !DIGITS.includes(c))) throw new AuthError("recovery_key_invalid");
  const key = undigits(clean.slice(0, 52), 32);
  if (digits(await checksum(key)) !== clean.slice(52)) throw new AuthError("recovery_key_invalid");
  return key;
}

const utf8 = (t) => new TextEncoder().encode(t);

function joined(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (out.set(p, at), at + p.length), 0);
  return out;
}

const PKCS8 = Uint8Array.from([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]);

// `label || for each part: u32_be(len) || part` (spec 00, "Labels").
function labelled(label, ...parts) {
  const length = (b) => Uint8Array.from([b.length >>> 24, (b.length >>> 16) & 255, (b.length >>> 8) & 255, b.length & 255]);
  return joined(utf8(label), ...parts.flatMap((b) => [length(b), b]));
}

async function derive(namespace, key, purpose) {
  const ikm = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
  const info = utf8(namespace + purpose);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, ikm, 256));
}

// The Ed25519 key of a recovery key: HKDF-SHA256 with the info `<namespace>/recovery-key` (spec 06).
async function signer(namespace, key) {
  const seed = await derive(namespace, key, "/recovery-key");
  const der = joined(PKCS8, seed);
  try {
    return await crypto.subtle.importKey("pkcs8", der, "Ed25519", true, ["sign"]);
  } finally {
    seed.fill(0);
    der.fill(0);
  }
}

// WebCrypto has no ML-DSA. `mldsa65.js` next to this script is the ML-DSA-65 of `@noble/post-quantum`, loaded on first
// use (see its header).
let mldsa;
function mldsa65() {
  mldsa ??= import(new URL("mldsa65.js", import.meta.url).href).then(
    (m) => m.ml_dsa65,
    () => {
      mldsa = undefined;
      throw new AuthError("unavailable");
    },
  );
  return mldsa;
}

// The ML-DSA-65 key pair of a recovery key: FIPS 204 key generation from the seed HKDF-SHA256 with the info
// `<namespace>/recovery-key-mldsa` (spec 06).
async function mldsaKeys(namespace, key) {
  const ml = await mldsa65();
  const seed = await derive(namespace, key, "/recovery-key-mldsa");
  try {
    return ml.keygen(seed);
  } finally {
    seed.fill(0);
  }
}

// The composite verifier of a recovery key: the Ed25519 and the ML-DSA-65 public keys, base64url.
async function verifiers(namespace, key) {
  const { publicKey, secretKey } = await mldsaKeys(namespace, key);
  secretKey.fill(0);
  const verifier = (await crypto.subtle.exportKey("jwk", await signer(namespace, key))).x;
  return { verifier, verifier_mldsa: enc(publicKey) };
}

// A composite proof with the recovery key over `message`: both signatures (ML-DSA-65 pure, empty context, hedged) and
// the ML-DSA-65 public key.
async function proof(namespace, key, message) {
  const ml = await mldsa65();
  const { publicKey, secretKey } = await mldsaKeys(namespace, key);
  try {
    const signature = enc(await crypto.subtle.sign("Ed25519", await signer(namespace, key), message));
    return { signature, verifier_mldsa: enc(publicKey), signature_mldsa: enc(ml.sign(message, secretKey)) };
  } finally {
    secretKey.fill(0);
  }
}

// Makes a recovery key, and returns its text. Show it once. The server never sees it. Needs a recent passkey.
export async function newRecoveryKey() {
  const { namespace } = await recovery();
  const key = crypto.getRandomValues(new Uint8Array(32));
  try {
    await call("PUT", "recovery/key", await verifiers(namespace, key));
    return await keyText(key);
  } finally {
    key.fill(0);
  }
}

const keyText = async (key) => (digits(key) + digits(await checksum(key))).match(/.{4}/g).join("-");

// Makes the stored verifier the composite of ML-DSA-65 and Ed25519: the person types the recovery key once. Needs a
// recent passkey. Ask for it when `recovery()` answers `has_key` and not `key_composite`.
export async function upgradeRecoveryKey(text) {
  const key = await parseKey(text);
  try {
    const { namespace } = await recovery();
    const started = await call("POST", "recovery/key/upgrade/start");
    const message = labelled(namespace + "/recovery-upgrade", dec(started.challenge), dec(started.user));
    return await call("POST", "recovery/key/upgrade/finish", { ceremony: started.ceremony, ...(await proof(namespace, key, message)) });
  } finally {
    key.fill(0);
  }
}

// Makes a new passkey with the recovery key. Call it from a click.
export async function recoverWithKey({ identifier, displayName, key }) {
  const secret = await parseKey(key);
  try {
    const options = await call("POST", "recovery/key/start", { identifier, display_name: displayName });
    // The proof comes before the passkey: a failure here leaves no passkey that the server never registers.
    const message = labelled(options.namespace + "/recovery-proof", dec(options.challenge), dec(options.user_id));
    const signed = await proof(options.namespace, secret, message);
    return await call("POST", "recovery/key/finish", { ...(await create(options)), ...signed });
  } finally {
    secret.fill(0);
  }
}

// Goes to another provider. `purpose` is "signup", "link", "refresh" or "sign_in". The browser comes back to the page of
// `with_external`, with `?purpose=` or `?error=`.
export async function external(provider, purpose) {
  const { redirect } = await call("POST", `external/${provider}/start`, { purpose });
  location.assign(redirect);
}

// Sign-in with another provider, if the application has it: the browser comes back with `?purpose=sign_in`.
export const signInWithProvider = (provider) => external(provider, "sign_in");

// Opens the session after `?purpose=sign_in`. The page can do it when it opens. An application that knows the person can
// refuse: after a proof of the account, `linkExternal` links the same login to it.
export const finishSignIn = (app) => call("POST", "sign-in/external", { app });

// A new login at a provider that confirms one action, for a person without a passkey and without an address. The browser comes back
// with `?purpose=confirm`; then call the route of the action with the proof `{ external: true }`. It is also how a deletion
// revokes the permission at the provider. The answer is `false`, and the browser stays, if the login would not be the
// proof: the account has a passkey or an address for that. `anyway` goes there too, for the revocation.
export async function confirmWithProvider(provider, action, { anyway = false } = {}) {
  const { redirect, proves } = await call("POST", `external/${provider}/start`, { purpose: "confirm", action });
  if (!proves && !anyway) return false;
  location.assign(redirect);
  return true;
}

// Links the login of `?purpose=link`, or of a sign-in that the application refused. Needs a recent passkey, or a `proof` of
// "link_identity". `link` names a login that waited for a mail, as `waitingLogin()` showed it.
export const linkExternal = (proof, link) => call("POST", "external/link", link === undefined ? undefined : { link }, proofHeaders(proof));
export const externals = () => call("GET", "external");
// Needs a recent passkey, or a `proof` of "unlink_identity". `last_sign_in`: it is the only way into the account.
export const unlinkExternal = (issuer, subject, proof) =>
  call("POST", "external/unlink", { issuer, subject }, proofHeaders(proof));

// Sees the application as another user, for support. Needs a recent passkey. `session()` then has `view`: show it.
export const viewAs = (user) => call("POST", "view", { user });

// Back to your own session. Also after `view_ended`.
export const endView = () => call("DELETE", "view");

// API keys, if the application has them. `secret` is in the answer once: show it, and keep it nowhere.
export const apiKeys = () => call("GET", "keys");
// Needs a recent passkey, or the `proof` of `apiKeyAction` with the same details, if the application accepts it.
export const newApiKey = ({ name, scopes, days, proof }) =>
  call("POST", "keys", { name, scopes, lifetime: days * 86400 }, proofHeaders(proof));
export const endApiKey = (id) => call("DELETE", `keys/${id}`);

// API keys of the tenant with this name, if the application has them and lets this person manage them. A key acts as the
// tenant, not as this person. `newTenantKey` needs a recent passkey, or the `proof` of `tenantKeyAction`.
export const tenantKeys = (tenant) => call("GET", `tenants/${encodeURIComponent(tenant)}/keys`);
export const newTenantKey = (tenant, { name, scopes, days, proof }) =>
  call("POST", `tenants/${encodeURIComponent(tenant)}/keys`, { name, scopes, lifetime: days * 86400 }, proofHeaders(proof));
export const endTenantKey = (tenant, id) => call("DELETE", `tenants/${encodeURIComponent(tenant)}/keys/${id}`);

// API keys of an owner: an account that the application knows by its own ID, if it has them and lets this person manage
// them. `label` is one that the application offers. `newOwnerKey` needs a recent passkey, or the `proof` of `ownerKeyAction`.
export const ownerKeys = (owner) => call("GET", `owners/${encodeURIComponent(owner)}/keys`);
export const newOwnerKey = (owner, { label, name, scopes, days, proof }) =>
  call("POST", `owners/${encodeURIComponent(owner)}/keys`, { label, name, scopes, lifetime: days * 86400 }, proofHeaders(proof));
export const endOwnerKey = (owner, id) => call("DELETE", `owners/${encodeURIComponent(owner)}/keys/${id}`);

// A new secret for a key, once in the answer: the ID and the end stay. The older secrets work for `overlapDays` more, at most
// 30; 0 ends them now, for a secret that leaked. `renew…` gives a key a new end, in `days` from now. Both need a recent
// passkey, or the `proof` of `rotateKeyAction` or `renewKeyAction`.
const changeKey = (of, id, what, body, proof) => call("POST", `${of}keys/${id}/${what}`, body, proofHeaders(proof));
const rotateKey = (of, id, { overlapDays, proof }) => changeKey(of, id, "rotate", { overlap: overlapSeconds(overlapDays) }, proof);
const renewKey = (of, id, { days, proof }) => changeKey(of, id, "renew", { lifetime: days * 86400 }, proof);
const ofTenant = (tenant) => `tenants/${encodeURIComponent(tenant)}/`;
const ofOwner = (owner) => `owners/${encodeURIComponent(owner)}/`;
export const rotateApiKey = (id, ask) => rotateKey("", id, ask);
export const renewApiKey = (id, ask) => renewKey("", id, ask);
export const rotateTenantKey = (tenant, id, ask) => rotateKey(ofTenant(tenant), id, ask);
export const renewTenantKey = (tenant, id, ask) => renewKey(ofTenant(tenant), id, ask);
export const rotateOwnerKey = (owner, id, ask) => rotateKey(ofOwner(owner), id, ask);
export const renewOwnerKey = (owner, id, ask) => renewKey(ofOwner(owner), id, ask);
