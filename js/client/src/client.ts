import { prove, newSessionKey } from "./dpop.js";
import { type Bytes, b64, random } from "./encoding.js";
import { AuthError, refusal } from "./errors.js";
import { type DeviceSuite, deviceFingerprint } from "./fingerprint.js";
import { browserPasskeys, type CreationOptions, type Passkeys, type RequestOptions } from "./passkeys.js";
import { compositeProof, newRecoveryKeyBytes, parseRecoveryKey, recoveryKeyText, recoveryMessage, recoveryVerifier, recoveryVerifierMldsa, upgradeMessage } from "./recovery.js";
import { type KeyValueStore, memoryStore, update } from "./store.js";

/** How the browser proves its session (spec 04). */
export type Binding = "cookie" | "dpop";

export interface ClientConfig {
  /** The server's origin, for example `https://api.example.com`. The default is the page's origin. */
  baseUrl?: string;
  /** Where the server mounted the account API. The default is `/auth`. */
  mount?: string;
  /** `cookie` for a page on the server's own origin, `dpop` for a page on another origin. The default is `cookie` when
   * `baseUrl` is the page's origin, else `dpop`. */
  binding?: Binding;
  /** The server's `Config` namespace. The e2ee entry point needs it. */
  namespace?: string;
  /** The passkeys to use. The default is `navigator.credentials`. */
  passkeys?: Passkeys;
  /** Where a `dpop` session is kept. The default keeps it in memory, so it ends with the page. */
  store?: KeyValueStore;
  /** The `fetch` to use. The default is the global one. */
  fetch?: typeof fetch;
  /** The text of a user in the identity key's envelopes. The default is the user ID. */
  label?: (user: string) => string;
}

/** A session that a login, a signup or a recovery opened. */
export interface Session {
  user: string;
  session: string;
  /** Seconds until the access token (`dpop`) or the cookie ends. */
  expiresIn: number;
  /** After a sign-in by email link that should link a login at another provider: `linked`, or the code of the refusal
   * (`taken`, `step_up_required`, `ceremony_invalid`). */
  link?: string;
}

/** The logged-in user, as `GET /session` answers. */
export interface Me {
  user: string;
  tenant: string;
  session: string | null;
  /** When the user last used a passkey in this session. */
  provedAt: number | null;
  /** How the session was opened; `null` for a device, a view, and a server from before this field. */
  method: SessionMethod | null;
  /** Someone views as this user: show it on every page. */
  view?: { by: string; readOnly: boolean };
  /** A password session of an account without TOTP, while the server requires TOTP: show the enrolment. */
  totpMissing?: boolean;
}

export interface SignupAsk {
  displayName: string;
  /** The account's name, for example an address. */
  identifier?: string;
  /** An invite token. Without one, the server's open signup decides. */
  invite?: string;
  /** A login at an external provider gives the permission. */
  external?: boolean;
  /** The tenant whose invite this is. */
  tenant?: string;
  /** The application's own data, for its signup hook. */
  app?: unknown;
  /** The answer of the application's CAPTCHA, if it has one. */
  captcha?: string;
}

export interface SignedUp {
  session: Session;
  /** The recovery key's text, when the server's policy needs one. Show it once: the server never sees it. */
  recoveryKey?: string;
}

export interface PasskeyRow {
  id: string;
  created: number;
  lastUsed: number | null;
  /** The passkey can sync to the person's other devices. */
  syncs: boolean;
}

export interface SessionRow {
  id: string;
  tenant: string;
  kind: string;
  created: number;
  renewed: number;
  current: boolean;
  view: boolean;
  /** `null` for a view, and from a server from before this field. */
  method: SessionMethod | null;
  passkey?: string;
  /** The provider that signed the person in, with the method `external`. */
  provider?: string;
}

/** A device request, as the approving person sees it. `fingerprint` comes from the device's keys, computed here. */
export interface WaitingDevice {
  device: string;
  name: string;
  /** Compare it with the one on the device before approving. */
  fingerprint: string;
  publicKey: string;
  /** The device's public encryption key, if it asked for the identity key. */
  encKey?: string;
  /** The suite of `encKey`. A server from before the suites names none: `x25519`. */
  encSuite?: DeviceSuite;
  /** The request approves an existing device again, with a new encryption key: its old envelope is replaced. */
  again: boolean;
  scope: string;
  data: string;
  ip: string | null;
  created: number;
  /** What an approval with the same `machine` makes. `null`: the application refuses it. Only from a server that has
   * `with_machine_proofs` on. */
  kind?: "user" | "machine" | null;
  /** The approval as `kind` needs {@link AuthClient.stepUp} now. As a machine, a person without a passkey uses a proof
   * instead. Only from a server that has `with_machine_proofs` on: another one always needs a fresh login. */
  needsFresh?: boolean;
}

export interface DeviceRow {
  id: string;
  name: string;
  kind: "user" | "machine";
  scope: string;
  publicKey: string;
  data: string;
  created: number;
  revoked: boolean;
}

/** An emailed code's state. Keep it for the second step. */
export interface CodeSent {
  state: string;
  minutes: number;
  /** In a native app: the login at another provider that now waits for this mail. It replaces the one that it had. */
  identity?: string;
}

/** A login at another provider that waits in this browser for a sign-in by email link. */
export interface WaitingLogin {
  provider: string | null;
  /** The address, if the provider calls it verified. Show it, and fill the address field with it unless the person types
   * another one. */
  email: string | null;
  privateRelay: boolean;
  /** Its name: send it if the person agrees to link it. */
  link: string;
}

/** Why the page must warn before the person agrees to link a login that waits. */
export type LinkWarning = "private_relay" | "no_address" | "other_address";

/** The warning for the question "link this account?", or `null`. A session at the provider in this browser can be of
 * somebody else, and linking it gives them the account. `private_relay`: Apple hides the address, so the person cannot see
 * whose account it is. `no_address`: the provider verified no address. `other_address`: the address of the account that
 * the mail opens is not the provider's. Show the provider's address, the warning, and a way to sign in without the link. */
export function linkWarning(waiting: WaitingLogin, address: string): LinkWarning | null {
  if (waiting.privateRelay) return "private_relay";
  if (!waiting.email) return "no_address";
  const same = (a: string) => a.trim().toLowerCase();
  return same(waiting.email) === same(address) ? null : "other_address";
}

/** The login to link in a sign-in by email link: `link` of {@link WaitingLogin} in a browser, the `identity` of
 * {@link AuthClient.providerToken} in a native app. Send it only after the person agreed. */
export interface LinkLogin {
  link?: string;
  identity?: string;
}

/** The code of a mail that {@link AuthClient.confirmByEmail} sent, with its state. It confirms one action, once. */
export interface EmailProof {
  state: string;
  code: string;
}

/** A new login at another provider that confirms one action, once. `true` after {@link AuthClient.confirmWithProvider}: the
 * browser has it in a cookie. In a native app: the identity of {@link AuthClient.providerToken}. It can go with an
 * emailed proof, so that the action also revokes the permission at the provider. */
export interface ProviderProof extends Partial<EmailProof> {
  external: true | string;
}

/** A password that confirms one action, once, in this session: the answer of {@link AuthClient.confirmWithPassword}. */
export interface PasswordProof {
  passwordProof: string;
}

/** A proof without a passkey of one named action: by email, by another provider or by the password. */
export type ActionProof = EmailProof | ProviderProof | PasswordProof;

/** The name of an action with its details, for {@link AuthClient.confirmByEmail} and {@link AuthClient.confirmWithProvider}:
 * the proof then confirms only these details. `kind`, `_`, and 32 hexadecimal digits of SHA-256 of `kind` and the parts,
 * each after a line feed. */
export async function actionFor(kind: string, parts: string[]): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode([kind, ...parts].join("\n")));
  return `${kind}_${[...new Uint8Array(digest).slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** ASCII whitespace (spec 04): space, tab, line feed, form feed and carriage return. Other whitespace is a character. */
const ASCII_EDGES = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g;
const utf8 = new TextEncoder();

/** The order of UTF-8 bytes, as Rust sorts: the UTF-16 order of `sort()` differs above U+FFFF. */
function utf8Order(a: string, b: string): number {
  const [x, y] = [utf8.encode(a), utf8.encode(b)];
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

const sortedScopes = (scopes: string[]) => [...new Set(scopes)].sort(utf8Order).join(" ");

/** The action that a person without a passkey confirms for a new API key. */
export function apiKeyAction(ask: { name: string; scopes: string[]; days: number }): Promise<string> {
  return actionFor("api_key", [ask.name.replace(ASCII_EDGES, ""), sortedScopes(ask.scopes), String(ask.days * 86400)]);
}

/** The action that a person without a passkey confirms for a new API key of a tenant. `tenant` is its ID, not its name. */
export function tenantKeyAction(tenant: string, ask: { name: string; scopes: string[]; days: number }): Promise<string> {
  return actionFor("tenant_key", [tenant, ask.name.replace(ASCII_EDGES, ""), sortedScopes(ask.scopes), String(ask.days * 86400)]);
}

/** The action that a person without a passkey confirms for a new API key of an owner. `owner` is the application's own ID
 * of the account. */
export function ownerKeyAction(owner: string, ask: { label: string; name: string; scopes: string[]; days: number }): Promise<string> {
  const { label, name, scopes, days } = ask;
  return actionFor("owner_key", [owner, label, name.replace(ASCII_EDGES, ""), sortedScopes(scopes), String(days * 86400)]);
}

/** The action that a person without a passkey confirms for a new secret of an API key of any kind. `overlapSeconds` is the
 * time that the older secrets still work: {@link overlapSeconds} of the days. */
export function rotateKeyAction(id: string, overlapSeconds: number): Promise<string> {
  return actionFor("rotate_key", [id, String(overlapSeconds)]);
}

/** The action that a person without a passkey confirms for a new end of an API key of any kind, in `days` from now. */
export function renewKeyAction(id: string, days: number): Promise<string> {
  return actionFor("renew_key", [id, String(days * 86400)]);
}

/** Days as whole seconds, as the client sends the overlap of a rotation. A part of a day is fine: `1 / 24` is an hour. */
export const overlapSeconds = (overlapDays: number): number => Math.round(overlapDays * 86400);

/** The action that a person without a passkey confirms for a consent with write scopes: `request` is the ID of the consent
 * page. `scopes` are the ones that the person grants. */
export function consentAction(request: string, scopes: string[]): Promise<string> {
  return actionFor("connect_app", [request, sortedScopes(scopes)]);
}

/** {@link consentAction} for a device code, in any spelling: without `-` and ASCII whitespace, in capital letters. A text
 * that is then no user code fails with `malformed`. */
export async function deviceConsentAction(userCode: string, scopes: string[]): Promise<string> {
  return consentAction(canonicalCode(userCode), scopes);
}

function canonicalCode(userCode: string): string {
  const code = userCode.replace(/[-\t\n\f\r ]/g, "").replace(/[a-z]/g, (c) => c.toUpperCase());
  if (!/^[BCDFGHJKLMNPQRSTVWXZ]{8}$/.test(code)) throw new AuthError("malformed");
  return code;
}

/** The action that a person without a passkey confirms to approve a program as a machine. `fingerprint` is the one of
 * {@link AuthClient.waitingDevice}, which the person compared. The code can have any spelling. */
export async function machineAction(userCode: string, fingerprint: string): Promise<string> {
  return actionFor("approve_machine", [canonicalCode(userCode), fingerprint]);
}

/** Whose API key a confirmation names: of the tenant with this name, or of the owner with this ID. Neither: of the person. */
export type KeyOf = { tenant?: string; owner?: undefined } | { owner?: string; tenant?: undefined };

/** The new secret of an API key, once. The ID and the end of the key stay. `overlap_until`: the end of the older secrets, in
 * Unix seconds, or `null` when they ended at once. */
export interface RotatedKey {
  id: string;
  secret: string;
  expires: number;
  overlap_until: number | null;
}

/** The headers that carry a proof, for {@link AuthClient.fetch} to the application's own route. */
export function proofHeaders(proof?: ActionProof): Record<string, string> {
  const headers: Record<string, string> = {};
  if (proof && "passwordProof" in proof) {
    headers["password-proof"] = proof.passwordProof;
    return headers;
  }
  if (proof?.state !== undefined && proof.code !== undefined) headers["email-proof"] = `${proof.state}:${proof.code.replace(/[^0-9A-Za-z]/g, "")}`;
  if (proof && "external" in proof) headers["external-proof"] = proof.external === true ? "cookie" : proof.external;
  return headers;
}

/** What a login at another provider is for. `confirm` needs the action. */
export type ProviderPurpose = "signup" | "link" | "refresh" | "sign_in" | "confirm";

/** Where the browser goes at the provider for {@link AuthClient.providerRedirect}. */
export interface ProviderPage {
  /** The provider's authorization endpoint, for example `https://accounts.google.com/o/oauth2/v2/auth`. */
  endpoint: string;
  /** The client ID of this page at the provider. The server needs it among its `native_client_ids`. */
  clientId: string;
  /** The page that calls {@link AuthClient.providerReturn}, as registered at the provider. */
  redirectUri: string;
  /** More parameters, for example `prompt`. They replace the defaults `response_type=id_token`,
   * `response_mode=fragment` and `scope=openid email`, and never the client, the address, the state or the nonce. */
  params?: Record<string, string>;
}

/** A login at a provider that came back to this page, checked by the server. */
export interface ProviderReturn {
  provider: string;
  purpose: "sign_in" | "link" | "confirm";
  /** Works once, for five minutes, with this client: for {@link AuthClient.signInWithProvider} or
   * {@link AuthClient.linkExternal}, or as the proof `{ external: identity }`. */
  identity: string;
}

/** An identity at another provider that is linked to the account. */
export interface ExternalRow {
  /** The provider's word in the configuration, or `null` if it is not there any more. */
  provider: string | null;
  issuer: string;
  subject: string;
  email: string | null;
  linked: number;
  signsIn: boolean;
}

/** How a person opened a session. */
export type SessionMethod = "passkey" | "email_link" | "external" | "carried_over" | "password" | "password_totp";

export type Json = Record<string, unknown>;

/** The answer of a session as the server sends it. */
export interface SessionBody {
  user: string;
  session: string;
  access_token?: string;
  expires_in: number;
  envelope?: Json;
  link?: string;
  /** After a sign-in with a password, with the binding `dpop`: the device token for the next sign-ins of the identifier. */
  device_token?: string;
}

/** A right password of an account with TOTP: no session yet. Send a code of the authenticator app with `state` to
 * {@link AuthClient.signInWithTotp} within `expiresIn` seconds. */
export interface TotpRequired {
  totpRequired: true;
  state: string;
  expiresIn: number;
}

/** The TOTP of the account: `confirmed` is `null` while it waits for its first code. */
export interface TotpStatus {
  created: number;
  confirmed: number | null;
}

/** A new TOTP secret, once: show `uri` as a QR code, and `secret` for the people who type it. */
export interface TotpEnrolment {
  uri: string;
  secret: string;
}

type PasswordAnswer = SessionBody | { totp_required: true; state: string; expires_in: number; device_token?: string };

/** The device tokens of the identifiers that signed in with a password here, at most this many. */
const DEVICE_TOKENS = 8;

/** The key of an identifier in the map of device tokens: SHA-256 of the form of a lookup. An address (ASCII, one `@`, a
 * dot in the domain) is trimmed and in lower case, as a server with email identity looks it up; other text stays as
 * typed. The store keeps no identifier. */
async function deviceKey(identifier: string): Promise<string> {
  const trimmed = identifier.trim();
  const at = trimmed.indexOf("@");
  const address = at > 0 && at === trimmed.lastIndexOf("@") && trimmed.slice(at + 1).includes(".") && /^[\x21-\x7e]+$/.test(trimmed);
  const form = address ? trimmed.toLowerCase() : identifier;
  return b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(form)));
}

/** A token is renewed when it ends within this many seconds. */
const RENEW_MARGIN = 30;

/** A token is renewed at most this many times for one call: once more after `conflict`, or with a token that another
 * part of the application saved. */
const RENEW_TRIES = 2;

/** The client forgets a redirect to a provider after this many seconds. The server's own limit is shorter. */
const REDIRECT_SECS = 600;

/** A redirect to a provider that has not come back, in the store. */
interface Redirected {
  /** The `state` in the address: the answer belongs to this redirect. */
  state: string;
  /** The server's sealed state of the nonce. It works with one key only. */
  sealed: string;
  provider: string;
  purpose: ProviderReturn["purpose"];
  /** For `sign_in`: the key of the nonce and of the new session. The other purposes use the key of the session. */
  keys?: CryptoKeyPair;
  expires: number;
}

interface Saved {
  keys: CryptoKeyPair;
  wrap: CryptoKey;
  iv: Bytes;
  token: ArrayBuffer;
  expires: number;
  /** The account and the session of the token. A value from before these fields has neither. */
  user?: string;
  session?: string;
}

/** A session that the store holds, with its token in clear. */
interface Stored {
  keys: CryptoKeyPair;
  token: string;
  expires: number;
  user: string | undefined;
  session: string | undefined;
  /** The IV of the stored value: each save draws a new one, so the same IV means that nobody saved since. */
  iv: Bytes;
}

const sameBytes = (a: unknown, b: unknown) =>
  a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((x, i) => x === b[i]);

type Body = BodyInit | null | undefined;

const now = () => Math.floor(Date.now() / 1000);
const pageOrigin = () => (typeof location === "undefined" ? undefined : location.origin);

function session(b: SessionBody): Session {
  if (typeof b?.user !== "string" || typeof b.session !== "string") throw new AuthError("malformed");
  const out: Session = { user: b.user, session: b.session, expiresIn: b.expires_in };
  if (typeof b.link === "string") out.link = b.link;
  return out;
}

/** One person's connection to one authchad server, from a browser. */
export class AuthClient {
  readonly origin: string;
  readonly mount: string;
  readonly binding: Binding;
  readonly namespace: string | undefined;
  readonly passkeys: Passkeys;
  readonly label: (user: string) => string;
  /** Where the client keeps a `dpop` session; the e2ee entry point keeps a saved identity there too. */
  readonly store: KeyValueStore;
  /** The application gave a store, so a redirect can come back to the same key. */
  readonly #lasting: boolean;
  readonly #fetch: typeof fetch;
  #keys: CryptoKeyPair | undefined;
  #token: { value: string; expires: number } | undefined;
  /** The account and the session of `#token`. */
  #owner: { user: string | undefined; session: string | undefined } | undefined;
  #nonce: string | undefined;
  #loaded: Promise<void> | undefined;
  /** The renewal that runs now: other callers wait for it. */
  #renewing: Promise<void> | undefined;
  /** The IV of the stored value that this client read or saved last. */
  #iv: Bytes | undefined;

  constructor(config: ClientConfig = {}) {
    const origin = config.baseUrl ?? pageOrigin();
    if (!origin) throw new AuthError("unsupported");
    this.origin = new URL(origin).origin;
    this.mount = (config.mount ?? "/auth").replace(/\/+$/, "");
    this.binding = config.binding ?? (this.origin === pageOrigin() ? "cookie" : "dpop");
    this.namespace = config.namespace;
    this.passkeys = config.passkeys ?? browserPasskeys;
    this.label = config.label ?? ((user) => user);
    this.#fetch = config.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.store = config.store ?? memoryStore();
    this.#lasting = config.store !== undefined;
  }

  /** The key of one kind of value in the store, for this server and mount, so that clients of two servers can share a
   * store. */
  storageKey(kind: "session" | "identity" | "device" | "redirect"): string {
    return `auth-chad/${kind}/${this.origin}${this.mount}`;
  }

  // ---- transport ----

  async #load(): Promise<void> {
    if (this.binding !== "dpop") return;
    this.#loaded ??= (async () => {
      const stored = await this.#stored();
      if (stored === null) await this.store.delete(this.storageKey("session")).catch(() => undefined);
      if (stored) this.#use(stored);
    })();
    return this.#loaded;
  }

  /** The session in the store: `undefined` if there is none, `null` if its token does not open. */
  async #stored(): Promise<Stored | null | undefined> {
    return this.#open(await this.store.get(this.storageKey("session")).catch(() => undefined));
  }

  async #open(value: unknown): Promise<Stored | null | undefined> {
    const saved = value as Saved | undefined;
    if (!saved?.keys || !saved.wrap) return undefined;
    try {
      const token = await crypto.subtle.decrypt({ name: "AES-GCM", iv: saved.iv }, saved.wrap, saved.token);
      return { keys: saved.keys, token: new TextDecoder().decode(token), expires: saved.expires, user: saved.user, session: saved.session, iv: saved.iv };
    } catch {
      return null;
    }
  }

  #use(stored: Stored): void {
    this.#keys = stored.keys;
    this.#token = { value: stored.token, expires: stored.expires };
    this.#owner = { user: stored.user, session: stored.session };
    this.#iv = stored.iv;
  }

  /** Saves the session. `guarded`, for a renewal: the save happens in one step with a read of the store, and only if
   * the store holds no session of another account or another session (spec 04). The answer is `false` if it did not
   * save. */
  async #save(guarded = false): Promise<boolean> {
    if (!this.#keys || !this.#token) return false;
    const wrap = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = random(12);
    const token = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrap, new TextEncoder().encode(this.#token.value));
    const owner = this.#owner;
    const saved: Saved = { keys: this.#keys, wrap, iv, token, expires: this.#token.expires, user: owner?.user, session: owner?.session };
    const [seen, key] = [this.#iv, this.storageKey("session")];
    const mine = (current: unknown) => {
      const c = current as Partial<Saved> | undefined;
      if (!c?.keys || !c.wrap || sameBytes(c.iv, seen)) return true;
      return c.user !== undefined && c.user === owner?.user && c.session === owner?.session;
    };
    const wrote = await update(this.store, key, (current) => (!guarded || mine(current) ? saved : undefined)).catch(() => !guarded);
    if (wrote) this.#iv = iv;
    return wrote;
  }

  /** Reads the store again before a renewal or a forget, because other parts of the application share it (spec 04).
   * A newer token of this account replaces this client's token: the answer is then `true`. A session of another account
   * ends this client's session without a change to the store, with `unauthenticated`. */
  async #reread(): Promise<boolean> {
    const [mine, owner] = [this.#token, this.#owner];
    if (this.binding !== "dpop" || !mine || !owner) return false;
    const stored = await this.#stored();
    if (!stored || stored.token === mine.value) return false;
    if (stored.user === undefined || stored.user !== owner.user) {
      this.#drop();
      throw new AuthError("unauthenticated", 401);
    }
    if (stored.session === owner.session && stored.expires < mine.expires) return false;
    this.#use(stored);
    return true;
  }

  #drop(): void {
    this.#token = undefined;
    this.#keys = undefined;
    this.#owner = undefined;
  }

  /** Forgets the session, and an identity that the e2ee entry point saved in the same store. Another session in the
   * store, which another part of the application saved, stays. */
  async #forget(): Promise<void> {
    const [token, session] = [this.#token?.value, this.#owner?.session];
    this.#drop();
    const key = this.storageKey("session");
    const value = (await this.store.get(key).catch(() => undefined)) as Saved | undefined;
    const stored = await this.#open(value);
    if (stored && stored.token !== token && (stored.session === undefined || stored.session !== session)) return;
    const unchanged = (current: unknown) => current === undefined || sameBytes((current as Partial<Saved>).iv, value?.iv);
    const deleted = await update(this.store, key, (current) => (unchanged(current) ? null : undefined)).catch(() => false);
    if (deleted) await this.store.delete(this.storageKey("identity")).catch(() => undefined);
  }

  /** The URL of a path or URL on the server's origin. Another origin is refused, so that no token or cookie goes
   * there. */
  #url(path: string): URL {
    const url = new URL(path, this.origin);
    if (url.origin !== this.origin) throw new AuthError("other_origin");
    return url;
  }

  /** Sends one request. With `dpop`, it adds a proof and the token, and retries once with the server's nonce. `keys`
   * makes the proof instead of this client's key. */
  async #send(method: string, path: string, init: { headers?: HeadersInit; body?: Body; token?: string; keys?: CryptoKeyPair }): Promise<Response> {
    const target = this.#url(path);
    const url = target.href;
    const headers = new Headers(init.headers);
    if (this.binding === "cookie") {
      return this.#transport(url, { method, headers, body: init.body ?? null, credentials: "same-origin" });
    }
    await this.#load();
    this.#keys ??= await newSessionKey();
    const htu = target.origin + target.pathname;
    let res: Response | undefined;
    for (let attempt = 0; attempt < 2; attempt++) {
      headers.set("dpop", await prove(init.keys ?? this.#keys, method, htu, this.#nonce, init.token));
      if (init.token !== undefined) headers.set("authorization", `DPoP ${init.token}`);
      res = await this.#transport(url, { method, headers, body: init.body ?? null, credentials: "omit", redirect: "error" });
      const nonce = res.headers.get("dpop-nonce");
      if (nonce) this.#nonce = nonce;
      if (res.status < 400 || (await code(res)) !== "use_dpop_nonce") break;
    }
    if (!res) throw new AuthError("network");
    return res;
  }

  async #transport(url: string, init: RequestInit): Promise<Response> {
    try {
      return await this.#fetch(url, init);
    } catch {
      throw new AuthError("network");
    }
  }

  /** Replaces the token `stale`: the token that ends soon, or the one that the server refused. One renewal runs at a
   * time; a caller that comes during one waits for it. */
  #renew(stale: string | undefined): Promise<void> {
    this.#renewing ??= this.#renewal(stale).finally(() => (this.#renewing = undefined));
    return this.#renewing;
  }

  /** `shared`: the renewal reads the store and saves its token there. Without it, for the end of this client's own
   * session, the new token stays in this client. */
  async #renewal(stale: string | undefined, shared = true): Promise<void> {
    await this.#load();
    if (shared) await this.#reread();
    for (let tries = 0; ; tries++) {
      const token = this.#token?.value;
      if (!token) throw new AuthError("unauthenticated", 401);
      if (token !== stale && this.#token!.expires > now() + RENEW_MARGIN) return;
      if (tries === RENEW_TRIES) throw new AuthError("unauthenticated", 401);
      const res = await this.#send("POST", this.mount + "/session", { token });
      if (res.ok) {
        const body = (await res.json().catch(() => null)) as SessionBody;
        const renewed = session(body);
        if (typeof body.access_token !== "string") throw new AuthError("malformed");
        this.#token = { value: body.access_token, expires: now() + body.expires_in };
        this.#owner = { user: renewed.user, session: renewed.session };
        if (shared && !(await this.#save(true))) await this.#reread();
        return;
      }
      if (res.status === 401 || res.status === 403) {
        if (shared && (await this.#reread())) continue;
        if (shared) await this.#forget();
        throw new AuthError("unauthenticated", res.status);
      }
      if (res.status !== 409 || (await code(res)) !== "conflict" || tries + 1 === RENEW_TRIES) throw await refusal(res);
      if (shared) await this.#reread();
    }
  }

  /** Ends this client's own session at the server with `DELETE` on `path`, with the token that this client holds. It
   * neither reads nor writes the store: another part of the application may have saved another session there. */
  async #end(path: string): Promise<void> {
    if (this.binding === "cookie") return void (await this.call("DELETE", path));
    await this.store.delete(this.storageKey("redirect")).catch(() => undefined);
    await this.#load();
    const token = this.#token?.value;
    if (!token) throw new AuthError("unauthenticated", 401);
    if (this.#token!.expires <= now() + RENEW_MARGIN) await this.#renewal(token, false).catch(() => undefined);
    await answer(await this.#send("DELETE", this.mount + path, { token: this.#token?.value ?? token }));
  }

  async #current(): Promise<string> {
    await this.#load();
    if (!this.#token || this.#token.expires <= now() + RENEW_MARGIN) await this.#renew(this.#token?.value);
    if (!this.#token) throw new AuthError("unauthenticated", 401);
    return this.#token.value;
  }

  /** Keeps the token of a session answer (`dpop`), and returns the session. The e2ee entry point uses it. */
  async adopt(body: SessionBody): Promise<Session> {
    const opened = session(body);
    if (this.binding === "dpop") {
      if (typeof body.access_token !== "string") throw new AuthError("malformed");
      this.#token = { value: body.access_token, expires: now() + body.expires_in };
      this.#owner = { user: opened.user, session: opened.session };
      await this.#save();
    }
    return opened;
  }

  /** Is there a `dpop` session here? Always `true` with `cookie`: only the server knows. */
  async hasSession(): Promise<boolean> {
    await this.#load();
    return this.binding === "cookie" || this.#token !== undefined;
  }

  /** An authorized request to any route of the server, for example the application's own API. `input` is a path or a
   * URL on the server's origin. With `dpop` it adds the token and a proof, renews the token when needed, and sends the
   * request again after a renewal; a body that is a stream cannot be sent twice. With `cookie` the browser sends the
   * cookie. A URL on another origin is refused with `other_origin`. A refusal of the server is in the answer:
   * `step_up_required` means {@link stepUp} first. */
  async fetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
    const path = typeof input === "string" ? input : input.href;
    const method = (init.method ?? "GET").toUpperCase();
    if (this.binding === "cookie") {
      return this.#transport(this.#url(path).href, { ...init, method, credentials: init.credentials ?? "same-origin" });
    }
    const send = (token: string) => this.#send(method, path, { headers: init.headers ?? {}, body: init.body, token });
    const token = await this.#current();
    const res = await send(token);
    if (res.status !== 401 || (await code(res)) === "step_up_required") return res;
    await this.#renew(token);
    return send(await this.#current());
  }

  /** An authorized call to the account API: `path` is below the mount, for example `/sessions`. The answer is its JSON,
   * or `null` for an empty answer. A refusal throws an {@link AuthError}. */
  async call<T = unknown>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    const init: RequestInit = { method, headers };
    if (body !== undefined) {
      init.headers = { ...headers, "content-type": "application/json" };
      init.body = JSON.stringify(body);
    }
    return answer<T>(await this.fetch(this.mount + path, init));
  }

  /** A call to the account API without a login: signup, login and recovery steps. With `dpop`, its proof binds the
   * session that the call opens to this client's key. */
  async publicCall<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    const json = body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
    return answer<T>(await this.#send(method, this.mount + path, json));
  }

  /** {@link publicCall} with a key that is not this client's own yet. */
  async #postWith<T>(keys: CryptoKeyPair, path: string, body: unknown): Promise<T> {
    const init = { headers: { "content-type": "application/json" }, body: JSON.stringify(body), keys };
    return answer<T>(await this.#send("POST", this.mount + path, init));
  }

  // ---- passkeys and sessions ----

  /** Creates an account with a new passkey. Call it from a click. With the policy `recovery_key_required` (the
   * default), it makes a recovery key and returns its text: show it once. */
  async signup(ask: SignupAsk): Promise<SignedUp> {
    const start = { display_name: ask.displayName, identifier: ask.identifier, invite: ask.invite, external: ask.external, tenant: ask.tenant, captcha: ask.captcha };
    const options = await this.publicCall<CreationOptions & { recovery_key?: boolean; namespace?: string }>("POST", "/signup/start", start);
    const made = await this.passkeys.create(options);
    const body: Json = { ceremony: options.ceremony, credential: made.credential, app: ask.app ?? null, tenant: ask.tenant };
    const recoveryKey = options.recovery_key ? await this.#addRecoveryKey(body, options.namespace) : undefined;
    const opened = await this.adopt(await this.publicCall<SessionBody>("POST", "/signup/finish", body));
    return recoveryKey === undefined ? { session: opened } : { session: opened, recoveryKey };
  }

  /** Puts the verifiers of a new recovery key into `body`, and returns the key's text. */
  async #addRecoveryKey(body: Json, named?: string): Promise<string> {
    const namespace = named ?? this.namespace;
    if (!namespace) throw new AuthError("malformed");
    const key = newRecoveryKeyBytes();
    body.recovery_verifier = await recoveryVerifier(namespace, key);
    body.recovery_verifier_mldsa = await recoveryVerifierMldsa(namespace, key);
    return recoveryKeyText(key);
  }

  /** Logs in with a passkey. Call it from a click. The login page asks for no name: the passkey knows the account. */
  async login(): Promise<Session> {
    const options = await this.publicCall<RequestOptions>("POST", "/login/start", {});
    const used = await this.passkeys.get(options);
    return this.adopt(await this.publicCall<SessionBody>("POST", "/login/finish", { ceremony: options.ceremony, credential: used.credential }));
  }

  /** Uses the passkey again for one named action, which then works for a few minutes (a fresh login). Call it from a
   * click, for example after a call refused with `step_up_required`. */
  async stepUp(action: string): Promise<void> {
    const options = await this.call<RequestOptions>("POST", "/step-up/start", { action });
    const used = await this.passkeys.get(options);
    await this.call("POST", "/step-up/finish", { action, ceremony: options.ceremony, credential: used.credential });
  }

  /** Runs `f`; if the server asks for a fresh login, uses the passkey for `action` and runs `f` again. Call it from a
   * click: the passkey prompt needs one. `f` must not open a passkey prompt itself (spec 03, "Client rule"). */
  async withStepUp<T>(action: string, f: () => Promise<T>): Promise<T> {
    try {
      return await f();
    } catch (e) {
      if (!(e instanceof AuthError) || e.code !== "step_up_required") throw e;
      await this.stepUp(action);
      return f();
    }
  }

  /** The logged-in user, or `null`. */
  async session(): Promise<Me | null> {
    if (!(await this.hasSession())) return null;
    try {
      const me = await this.call<{ user: string; tenant: string; session: string | null; proved_at: number | null; method?: SessionMethod | null; view?: { by: string; read_only: boolean }; totp_missing?: boolean }>("GET", "/session");
      const out: Me = { user: me.user, tenant: me.tenant, session: me.session, provedAt: me.proved_at, method: me.method ?? null };
      if (me.view) out.view = { by: me.view.by, readOnly: me.view.read_only };
      if (me.totp_missing === true) out.totpMissing = true;
      return out;
    } catch (e) {
      if (e instanceof AuthError && e.code === "unauthenticated") return null;
      throw e;
    }
  }

  /** Ends this session. */
  async logout(): Promise<void> {
    try {
      await this.#end("/session");
    } finally {
      await this.#forget();
    }
  }

  /** Ends every session, token, connected-app grant and API key of the user. */
  async logoutEverywhere(): Promise<void> {
    try {
      await this.#end("/sessions");
    } finally {
      await this.#forget();
    }
  }

  async sessions(): Promise<SessionRow[]> {
    const rows = await this.call<Array<SessionRow & Json>>("GET", "/sessions");
    return rows.map((r) => {
      const row: SessionRow = { id: r.id, tenant: r.tenant, kind: r.kind, created: r.created, renewed: r.renewed, current: r.current, view: r.view, method: r.method ?? null };
      if (r.passkey) row.passkey = r.passkey;
      if (r.provider) row.provider = r.provider;
      return row;
    });
  }

  async endSession(id: string): Promise<void> {
    await this.call("DELETE", `/sessions/${encodeURIComponent(id)}`);
  }

  async passkeyList(): Promise<PasskeyRow[]> {
    const rows = await this.call<Array<{ id: string; created: number; last_used: number | null; syncs: boolean }>>("GET", "/passkeys");
    return rows.map((r) => ({ id: r.id, created: r.created, lastUsed: r.last_used, syncs: r.syncs }));
  }

  /** Adds a passkey. Call it from a click. Needs a fresh login: call {@link stepUp} from an earlier click, because a
   * browser may refuse a second prompt from one click. The first passkey of an account takes the `proof` of
   * {@link confirmByEmail} or {@link confirmWithProvider} with the action `add_passkey` instead, and a new session replaces
   * this one. Its answer has `recoveryKey` when the server's policy needs one: show it once. */
  async addPasskey(names: { userName: string; displayName: string; proof?: ActionProof }): Promise<{ recoveryKey?: string }> {
    const options = await this.call<CreationOptions & { recovery_key?: boolean; namespace?: string }>("POST", "/passkeys/start", { user_name: names.userName, display_name: names.displayName }, proofHeaders(names.proof));
    const made = await this.passkeys.create(options);
    const body: Json = { ceremony: options.ceremony, credential: made.credential };
    const recoveryKey = options.recovery_key ? await this.#addRecoveryKey(body, options.namespace) : undefined;
    const opened = await this.call<SessionBody | null>("POST", "/passkeys", body);
    if (opened) await this.adopt(opened);
    return recoveryKey === undefined ? {} : { recoveryKey };
  }

  /** Removes a passkey by its ID from {@link passkeyList}. Needs a fresh login. */
  async removePasskey(id: string): Promise<void> {
    await this.call("DELETE", `/passkeys/${encodeURIComponent(id)}`);
  }

  // ---- recovery ----

  /** The recovery state of the account: a recovery that someone started has `ready_at`. */
  recovery(): Promise<Json> {
    return this.call("GET", "/recovery");
  }

  cancelRecovery(): Promise<null> {
    return this.call("POST", "/recovery/cancel");
  }

  undoRecovery(): Promise<null> {
    return this.call("POST", "/recovery/undo");
  }

  /** Makes a new recovery key and returns its text: show it once. Needs a fresh login. */
  async newRecoveryKey(): Promise<string> {
    const namespace = this.namespace ?? (await this.recovery()).namespace;
    if (typeof namespace !== "string") throw new AuthError("malformed");
    const key = newRecoveryKeyBytes();
    await this.call("PUT", "/recovery/key", { verifier: await recoveryVerifier(namespace, key), verifier_mldsa: await recoveryVerifierMldsa(namespace, key) });
    return recoveryKeyText(key);
  }

  /** Makes the verifier of the recovery key the composite of ML-DSA-65 and Ed25519: the person types the key once.
   * Needs a fresh login. Ask for it when `recovery()` answers `has_key` and not `key_composite`. */
  async upgradeRecoveryKey(text: string): Promise<null> {
    const key = await parseRecoveryKey(text);
    const namespace = this.namespace ?? (await this.recovery()).namespace;
    if (typeof namespace !== "string") throw new AuthError("malformed");
    const started = await this.call<{ ceremony: string; challenge: string; user: string }>("POST", "/recovery/key/upgrade/start");
    const proof = await compositeProof(namespace, key, upgradeMessage(namespace, started.challenge, started.user));
    return this.call("POST", "/recovery/key/upgrade/finish", { ceremony: started.ceremony, ...proof });
  }

  /** Makes a new passkey with the recovery key, and logs in. All other sessions end. Call it from a click. */
  async recoverWithKey(ask: { identifier: string; displayName: string; key: string }): Promise<Session> {
    const key = await parseRecoveryKey(ask.key);
    const options = await this.publicCall<CreationOptions & { namespace: string; envelope?: Json }>("POST", "/recovery/key/start", { identifier: ask.identifier, display_name: ask.displayName });
    if (options.envelope) throw new AuthError("unsupported");
    const made = await this.passkeys.create(options);
    const proof = await compositeProof(options.namespace, key, recoveryMessage(options.namespace, options.challenge, options.user_id));
    return this.adopt(await this.publicCall<SessionBody>("POST", "/recovery/key/finish", { ceremony: options.ceremony, credential: made.credential, ...proof }));
  }

  /** Asks for a recovery link by email. The answer is the same if there is no account. `captcha` is the answer of the
   * application's CAPTCHA, if it has one. */
  recoverByEmail(address: string, captcha?: string): Promise<null> {
    return this.publicCall("POST", "/recovery/email", { address, captcha });
  }

  /** Uses a recovery link's token: makes a new passkey. Call it from a click, not when the page opens: mail scanners
   * open links. */
  async recoverWithLink(ask: { token: string; userName: string; displayName: string }): Promise<Session> {
    const options = await this.publicCall<CreationOptions>("POST", "/recovery/link/start", { token: ask.token, user_name: ask.userName, display_name: ask.displayName });
    const made = await this.passkeys.create(options);
    return this.adopt(await this.publicCall<SessionBody>("POST", "/recovery/link/finish", { ceremony: options.ceremony, credential: made.credential }));
  }

  // ---- devices ----

  /** A device request by the code that the person typed. The fingerprint is computed here from the device's keys, so
   * that a server cannot show the fingerprint of other keys; a server that sends a different one is refused. Send
   * `machine` as for {@link approveDevice}: `kind` and `needsFresh` say what that approval makes and needs. */
  async waitingDevice(userCode: string, options: { machine?: boolean } = {}): Promise<WaitingDevice> {
    const w = await this.call<{ device: string; name: string; fingerprint?: string; public_key: string; enc_key?: string; enc_suite?: DeviceSuite; again?: boolean; scope: string; data: string; ip?: string | null; created: number; kind?: "user" | "machine" | null; needs_fresh?: boolean }>("GET", `/device/${encodeURIComponent(userCode)}${options.machine ? "?machine=true" : ""}`);
    const fingerprint = await deviceFingerprint(w.public_key, w.enc_key, w.enc_suite);
    if (w.fingerprint !== undefined && w.fingerprint !== fingerprint) throw new AuthError("fingerprint_mismatch");
    const out: WaitingDevice = { device: w.device, name: w.name, fingerprint, publicKey: w.public_key, scope: w.scope, data: w.data, ip: w.ip ?? null, created: w.created, again: w.again ?? false };
    if (w.enc_key) {
      out.encKey = w.enc_key;
      out.encSuite = w.enc_suite ?? "x25519";
    }
    if (w.kind !== undefined) out.kind = w.kind;
    if (w.needs_fresh !== undefined) out.needsFresh = w.needs_fresh;
    return out;
  }

  /** Approves a device after the person compared the fingerprint. Needs a fresh login. A device that asked for the
   * identity key needs `approveUserDevice` of the e2ee entry point instead. As a machine, a person without a passkey can
   * send the `proof` of {@link machineAction}, if the application accepts it. A user device never takes one. */
  async approveDevice(userCode: string, options: { machine?: boolean; app?: unknown; proof?: ActionProof } = {}): Promise<void> {
    await this.call("POST", `/device/${encodeURIComponent(userCode)}/approve`, { machine: options.machine ?? false, app: options.app ?? null }, proofHeaders(options.proof));
  }

  async denyDevice(userCode: string): Promise<void> {
    await this.call("POST", `/device/${encodeURIComponent(userCode)}/deny`);
  }

  async devices(kind?: "user" | "machine"): Promise<DeviceRow[]> {
    const rows = await this.call<Array<Omit<DeviceRow, "publicKey"> & { public_key: string }>>("GET", kind ? `/devices?kind=${kind}` : "/devices");
    return rows.map(({ public_key, ...r }) => ({ ...r, publicKey: public_key }));
  }

  async revokeDevice(id: string): Promise<void> {
    await this.call("DELETE", `/devices/${encodeURIComponent(id)}`);
  }

  /** Gives one of the account's devices a new name: trimmed, not blank, at most 64 characters, no control, format (Cf) or
   * separator (Zl, Zp) characters. */
  async renameDevice(id: string, name: string): Promise<void> {
    await this.call("PATCH", `/devices/${encodeURIComponent(id)}`, { name });
  }

  // ---- email identity ----

  /** Sends a code to a new address for the account. Needs a fresh login. */
  changeIdentifierStart(address: string): Promise<CodeSent> {
    return this.call("POST", "/me/identifier/start", { address });
  }

  /** Checks the code; the address becomes the account's identifier. A wrong code uses the state up. */
  async changeIdentifier(state: string, code: string): Promise<string> {
    return (await this.call<{ identifier: string }>("POST", "/me/identifier", { state, code })).identifier;
  }

  /** Open signup with email: sends a code to the address. `captcha` is the answer of the application's CAPTCHA, if it has
   * one. */
  signupCodeStart(address: string, captcha?: string): Promise<CodeSent> {
    return this.publicCall("POST", "/signup/code/start", { address, captcha });
  }

  /** Checks the code, and gives an invite for {@link signup}. */
  signupCode(state: string, code: string): Promise<{ invite: string; minutes: number }> {
    return this.publicCall("POST", "/signup/code", { state, code });
  }

  // ---- email links ----

  /** Asks for a mail with a link and a code that sign in without a passkey, if the server has this. The answer is the
   * same for every address. Keep the `state`, for example in `localStorage`. `login` names a login at another provider
   * that waits here, if the person wants to link it; without it, a login that waits in the browser ends. In a native app,
   * keep the `identity` of the answer for the sign-in. `captcha` is the answer of the application's CAPTCHA, if it has
   * one. */
  signInByEmail(address: string, login: LinkLogin & { captcha?: string } = {}): Promise<CodeSent> {
    return this.publicCall("POST", "/sign-in/email", { address, ...login });
  }

  /** The masked address that a link was mailed to, for example `j•••@example.com`, while the server has
   * `EmailLinks::confirm_by_press`. It uses nothing up, so the page of the link may call it when it opens. An unknown,
   * used or expired link is `ceremony_invalid`; without the setting, `not_found`. */
  async peekLink(token: string): Promise<string> {
    return (await this.publicCall<{ address: string }>("POST", "/sign-in/email/peek", { token })).address;
  }

  /** Uses the link's token. Call it from a click, not when the page opens: mail scanners open links. `state` shows that
   * this browser asked. Without it, and after `unconfirmed`, let the person type the `address`; never take it from the
   * link, because the typed address is what stops a link of somebody else's account. With `confirm_by_press`, another
   * browser shows the address of {@link peekLink} with a button and sends the token alone: say "Only continue if you
   * asked to sign in". `link` or `identity`: the person agreed to link that login. The session's `link` says if it
   * worked. */
  async signInWithLink(ask: { token: string; state?: string; address?: string; app?: unknown } & LinkLogin): Promise<Session> {
    return this.adopt(await this.publicCall<SessionBody>("POST", "/sign-in/email/finish", { ...ask, app: ask.app ?? null }));
  }

  /** Uses the code of the mail, in the client that asked for it. A wrong code uses the state up. */
  async signInWithCode(ask: { state: string; code: string; app?: unknown } & LinkLogin): Promise<Session> {
    return this.adopt(await this.publicCall<SessionBody>("POST", "/sign-in/email/finish", { ...ask, app: ask.app ?? null }));
  }

  /** The login at another provider that waits in this browser for a sign-in by email link, or `null`. For the binding
   * `cookie`: a native app has the identity itself. */
  async waitingLogin(): Promise<WaitingLogin | null> {
    const w = await this.publicCall<{ provider: string | null; email: string | null; private_relay?: boolean; link: string } | null>("GET", "/external/waiting");
    return w && { provider: w.provider, email: w.email, privateRelay: w.private_relay === true, link: w.link };
  }

  /** Mails a code that confirms one named action of this session, for a person without a passkey. An account with a
   * passkey is refused with `step_up_required`: use {@link stepUp}. Send the code with {@link proofHeaders}. */
  confirmByEmail(action: string): Promise<CodeSent> {
    return this.call("POST", "/confirm/email", { action });
  }

  /** {@link confirmByEmail} for a new API key: the mail names the key and its scopes. Send the code to {@link newApiKey}. */
  confirmApiKey(ask: { name: string; scopes: string[]; days: number }): Promise<CodeSent> {
    return this.call("POST", "/confirm/email", { api_key: { name: ask.name, scopes: ask.scopes, lifetime: ask.days * 86400 } });
  }

  /** {@link confirmByEmail} for a new API key of the tenant with this name. Send the code to {@link newTenantKey}. */
  confirmTenantKey(tenant: string, ask: { name: string; scopes: string[]; days: number }): Promise<CodeSent> {
    return this.call("POST", "/confirm/email", { tenant_key: { tenant, name: ask.name, scopes: ask.scopes, lifetime: ask.days * 86400 } });
  }

  /** {@link confirmByEmail} for a new API key of the owner with this ID. Send the code to {@link newOwnerKey}. */
  confirmOwnerKey(owner: string, ask: { label: string; name: string; scopes: string[]; days: number }): Promise<CodeSent> {
    const { label, name, scopes, days } = ask;
    return this.call("POST", "/confirm/email", { owner_key: { owner, label, name, scopes, lifetime: days * 86400 } });
  }

  /** {@link confirmByEmail} for a new secret of an API key: the mail names the key and its scopes. `tenant` is the name of the
   * tenant and `owner` the ID of the owner that has the key; without both, it is a key of this person. Send the code to
   * {@link rotateApiKey}, {@link rotateTenantKey} or {@link rotateOwnerKey} with the same overlap. */
  confirmKeyRotation(ask: { id: string; overlapDays: number } & KeyOf): Promise<CodeSent> {
    const { id, overlapDays, tenant, owner } = ask;
    return this.call("POST", "/confirm/email", { rotate_key: { id, overlap: overlapSeconds(overlapDays), tenant, owner } });
  }

  /** {@link confirmKeyRotation} for a new end of an API key. Send the code to {@link renewApiKey}, {@link renewTenantKey} or
   * {@link renewOwnerKey} with the same days. */
  confirmKeyRenewal(ask: { id: string; days: number } & KeyOf): Promise<CodeSent> {
    const { id, days, tenant, owner } = ask;
    return this.call("POST", "/confirm/email", { renew_key: { id, lifetime: days * 86400, tenant, owner } });
  }

  /** {@link confirmByEmail} for a consent with write scopes: the mail names the app and the granted `scopes`. Give the
   * `request` of the consent page, or the `userCode` of the device page. */
  confirmConsent(ask: { request?: string; userCode?: string; scopes: string[] }): Promise<CodeSent> {
    return this.call("POST", "/confirm/email", { connect_app: { request: ask.request, user_code: ask.userCode, scopes: ask.scopes } });
  }

  /** {@link confirmByEmail} for a program that waits for its approval as a machine: the mail names the program, the code and
   * the fingerprint. `fingerprint` is the one of {@link waitingDevice}: a server that has other keys for the code refuses.
   * Send the code to {@link approveDevice}. */
  async confirmMachine(ask: { userCode: string; fingerprint: string }): Promise<CodeSent> {
    const action = await machineAction(ask.userCode, ask.fingerprint);
    return this.call("POST", "/confirm/email", { action, approve_machine: { user_code: ask.userCode } });
  }

  // ---- passwords ----

  /** Signs in with an identifier and a password, if the server has turned passwords on (not recommended: passkeys stay
   * the default). A wrong password, an unknown identifier and an account that cannot sign in this way all answer
   * `wrong_credentials`; too many tries answer `rate_limited`. A good sign-in gives this device a device token of the
   * identifier, so that tries of others for the same identifier do not block it: a page keeps it in a cookie, and with
   * the binding `dpop` the client keeps it in its store. */
  async signInWithPassword(ask: { identifier: string; password: string }): Promise<Session | TotpRequired> {
    const tokens = this.binding === "dpop" ? await this.#deviceTokens() : {};
    const key = await deviceKey(ask.identifier);
    const body = { identifier: ask.identifier, password: ask.password, device_token: tokens[key] };
    const opened = await this.publicCall<PasswordAnswer>("POST", "/sign-in/password", body);
    const token = opened.device_token;
    if (token) {
      const kept = Object.entries(tokens).filter(([other]) => other !== key).slice(-(DEVICE_TOKENS - 1));
      await this.store.set(this.storageKey("device"), Object.fromEntries([...kept, [key, token]])).catch(() => undefined);
    }
    if ("totp_required" in opened) {
      if (opened.totp_required !== true || typeof opened.state !== "string") throw new AuthError("malformed");
      return { totpRequired: true, state: opened.state, expiresIn: opened.expires_in };
    }
    return this.adopt(opened);
  }

  /** The second step after {@link signInWithPassword} answered {@link TotpRequired}: the six digits of the authenticator
   * app open the session. `wrong_totp`: try again with the same `state`, a few times; `ceremony_invalid`: sign in with
   * the password again. */
  async signInWithTotp(state: string, code: string): Promise<Session> {
    return this.adopt(await this.publicCall<SessionBody>("POST", "/sign-in/totp", { state, code }));
  }

  /** The TOTP of the account, or `null` without one or while TOTP is off. */
  async totpStatus(): Promise<TotpStatus | null> {
    try {
      return await this.call("GET", "/me/totp");
    } catch (e) {
      if (e instanceof AuthError && e.code === "not_found") return null;
      throw e;
    }
  }

  /** Starts TOTP for an account with a password: a new secret, shown once. Needs a fresh login, or a `proof` of the action
   * `set_totp`. It takes effect after {@link confirmTotp}; until then a new start replaces it. */
  async startTotp(proof?: ActionProof): Promise<TotpEnrolment> {
    const got = await this.call<{ uri: string; secret: string }>("POST", "/me/totp", undefined, proofHeaders(proof));
    return { uri: got.uri, secret: got.secret };
  }

  /** Confirms the secret of {@link startTotp} with a code of the app. From then on a password sign-in asks for a code,
   * and the other sessions that a password opened end. A session that a password opened is replaced by a session of the
   * method `password_totp`, which this client adopts. */
  async confirmTotp(code: string): Promise<void> {
    const opened = await this.call<SessionBody | null>("PUT", "/me/totp", { code });
    if (opened) await this.adopt(opened);
  }

  /** Removes TOTP. Needs a fresh login, or a `proof` of the action `remove_totp`: an emailed proof works without the
   * device. The other sessions that a password opened end. */
  async removeTotp(proof?: ActionProof): Promise<void> {
    await this.call("DELETE", "/me/totp", undefined, proofHeaders(proof));
  }

  /** Forgets the device token of `identifier` in the store, or every device token without one: the next sign-in with a
   * password from here counts as one from a new device. A logout keeps them, because that is their purpose. With the
   * binding `cookie` the browser keeps its `HttpOnly` cookie until it ends or the site data is cleared. */
  async forgetDevice(identifier?: string): Promise<void> {
    const place = this.storageKey("device");
    if (identifier === undefined) {
      await this.store.delete(place).catch(() => undefined);
      return;
    }
    const key = await deviceKey(identifier);
    const kept = Object.entries(await this.#deviceTokens()).filter(([other]) => other !== key);
    await this.store.set(place, Object.fromEntries(kept)).catch(() => undefined);
  }

  async #deviceTokens(): Promise<Record<string, string>> {
    const found = await this.store.get(this.storageKey("device")).catch(() => undefined);
    if (typeof found !== "object" || found === null) return {};
    return Object.fromEntries(Object.entries(found).filter((e): e is [string, string] => typeof e[1] === "string"));
  }

  /** A new account with a password, while the server lets new accounts choose one. A password that is too short, or
   * that the application refuses, is `weak_password`. */
  async signUpWithPassword(ask: { identifier?: string; displayName: string; password: string; invite?: string; tenant?: string; app?: unknown; captcha?: string }): Promise<Session> {
    const body = { identifier: ask.identifier, display_name: ask.displayName, password: ask.password, invite: ask.invite, tenant: ask.tenant, app: ask.app ?? null, captcha: ask.captcha };
    return this.adopt(await this.publicCall<SessionBody>("POST", "/signup/password", body));
  }

  /** The password confirms one named action of this session, for a person without a passkey. Send the answer with
   * {@link proofHeaders}, or as the `proof` of a call that takes one. An account with a passkey gets `step_up_required`. */
  async confirmWithPassword(action: string, password: string): Promise<PasswordProof> {
    const got = await this.call<{ proof: string }>("POST", "/confirm/password", { action, password });
    return { passwordProof: got.proof };
  }

  /** When the account's password was set and last changed, or `null` without one. */
  async passwordStatus(): Promise<{ created: number; changed: number } | null> {
    try {
      return await this.call("GET", "/me/password");
    } catch (e) {
      if (e instanceof AuthError && e.code === "not_found") return null;
      throw e;
    }
  }

  /** Adds or changes the password. Needs a fresh login, or a `proof` of the action `set_password`, for example the
   * current password with {@link confirmWithPassword}. The other sessions that a password opened end. */
  async setPassword(password: string, proof?: ActionProof): Promise<void> {
    await this.call("PUT", "/me/password", { password }, proofHeaders(proof));
  }

  /** Removes the password. Needs a fresh login, or a `proof` of the action `remove_password`. `last_sign_in`: it is the
   * only way into the account. Every session that a password opened ends, this one too: then the client forgets it. */
  async removePassword(proof?: ActionProof): Promise<void> {
    const got = await this.call<{ session_ended: boolean }>("DELETE", "/me/password", undefined, proofHeaders(proof));
    if (got.session_ended) await this.#forget();
  }

  // ---- other providers ----

  /** Where the browser must go for a login at another provider: `location.assign(redirect)`. It comes back to the server's
   * page with `?purpose=` or `?error=`. For the binding `cookie` only: the checked login is in a cookie. */
  async externalStart(provider: string, purpose: ProviderPurpose, action?: string): Promise<{ redirect: string; proves?: boolean }> {
    if (this.binding !== "cookie") throw new AuthError("unsupported");
    return this.call("POST", `/external/${encodeURIComponent(provider)}/start`, { purpose, action });
  }

  /** Opens the session after `?purpose=sign_in`, or in a native app with the `identity` of {@link providerToken}. An
   * application that knows the person can refuse: after a proof of the account, {@link linkExternal} links the same
   * login to it. */
  async signInWithProvider(ask: { identity?: string; app?: unknown } = {}): Promise<Session> {
    return this.adopt(await this.publicCall<SessionBody>("POST", "/sign-in/external", { identity: ask.identity, app: ask.app ?? null }));
  }

  /** A new login at a provider that confirms one action of this session, for a person without a passkey and without an
   * address. Go to `redirect`; after `?purpose=confirm`, send the proof `{ external: true }`. `proves` is `false` if the
   * account has a passkey or an address for that: then the login only lets the action revoke the permission. */
  async confirmWithProvider(provider: string, action: string): Promise<{ redirect: string; proves: boolean }> {
    const started = await this.externalStart(provider, "confirm", action);
    return { redirect: started.redirect, proves: started.proves === true };
  }

  /** Native apps, with the binding `dpop`: the nonce for the system's login. Give it to the system as it is, and keep the
   * `state`. `link` and `confirm` need the session. */
  async providerNonce(provider: string, purpose: "sign_in" | "link" | "confirm", action?: string): Promise<{ state: string; nonce: string; proves?: boolean }> {
    const [path, body] = [`/external/${encodeURIComponent(provider)}/nonce`, { purpose, action }];
    return purpose === "sign_in" ? this.publicCall("POST", path, body) : this.call("POST", path, body);
  }

  /** Native apps: the server checks the ID token of the system. The `identity` works once, for five minutes, with this
   * client's key. `name` is the one that the system gave. Send the authorization `code` only to confirm a deletion or
   * an unlink, so that the server can revoke the permission. */
  async providerToken(provider: string, ask: { state: string; idToken: string; name?: string; code?: string }): Promise<string> {
    const body = { state: ask.state, id_token: ask.idToken, name: ask.name, code: ask.code };
    const checked = await this.publicCall<{ identity: string }>("POST", `/external/${encodeURIComponent(provider)}/token`, body);
    return checked.identity;
  }

  /** A login at a provider in the same tab, for a page with the binding `dpop`: `location.assign(redirect)`. The page at
   * `redirectUri` then calls {@link providerReturn}. The client keeps its key in the store until then, so it needs a
   * `store` that outlives the page, such as `indexedDbStore()`; without one, `unsupported`. One redirect waits at a time:
   * a new one replaces it, also from another tab. `proves` is as in {@link confirmWithProvider}. */
  async providerRedirect(provider: string, purpose: ProviderReturn["purpose"], page: ProviderPage, action?: string): Promise<{ redirect: string; proves?: boolean }> {
    if (this.binding !== "dpop" || !this.#lasting) throw new AuthError("unsupported");
    const url = new URL(page.endpoint);
    // A new key: a renewal or another tab can change this client's key while the nonce is on its way.
    const keys = purpose === "sign_in" ? await newSessionKey() : undefined;
    const started = keys
      ? await this.#postWith<{ state: string; nonce: string; proves?: boolean }>(keys, `/external/${encodeURIComponent(provider)}/nonce`, { purpose })
      : await this.providerNonce(provider, purpose, action);
    const state = b64(random(32));
    const waits: Redirected = { state, sealed: started.state, provider, purpose, expires: now() + REDIRECT_SECS };
    if (keys) waits.keys = keys;
    await this.store.set(this.storageKey("redirect"), waits);
    const own = { client_id: page.clientId, redirect_uri: page.redirectUri, state, nonce: started.nonce };
    const all = { response_type: "id_token", response_mode: "fragment", scope: "openid email", ...page.params, ...own };
    for (const [name, value] of Object.entries(all)) url.searchParams.set(name, value);
    url.search = url.search.replaceAll("+", "%20");
    return started.proves === undefined ? { redirect: url.href } : { redirect: url.href, proves: started.proves };
  }

  /** The login of {@link providerRedirect}, on the page that it comes back to: call it when the page opens, before a
   * router reads the address. `null`: the address has no answer of a provider. It takes the answer out of the address and
   * the history first. `ceremony_invalid`: this browser did not start this login, or it is too old; `access_denied`: the
   * person cancelled. With `sign_in`, this client leaves the session that it had, if any; the store keeps it until
   * {@link signInWithProvider} replaces it. */
  async providerReturn(): Promise<ProviderReturn | null> {
    if (this.binding !== "dpop" || !this.#lasting) throw new AuthError("unsupported");
    if (typeof location === "undefined") return null;
    const answer = new URLSearchParams(location.hash.slice(1));
    const [state, idToken, error] = [answer.get("state"), answer.get("id_token"), answer.get("error")];
    if (!state || (!idToken && !error)) {
      await update(this.store, this.storageKey("redirect"), (value) => (value && (value as Redirected).expires <= now() ? null : undefined)).catch(() => false);
      return null;
    }
    history.replaceState(history.state, "", location.pathname + location.search);
    let found: Redirected | undefined;
    await update(this.store, this.storageKey("redirect"), (value) => {
      const waits = value as Redirected | undefined;
      found = waits?.state === state ? waits : undefined;
      return found ? null : undefined;
    });
    if (!found || found.expires <= now()) throw new AuthError("ceremony_invalid");
    if (!idToken) throw new AuthError(error === "access_denied" ? "access_denied" : "external_identity_refused");
    const { provider, purpose, sealed, keys } = found;
    if (!keys) return { provider, purpose, identity: await this.providerToken(provider, { state: sealed, idToken }) };
    const { identity } = await this.#postWith<{ identity: string }>(keys, `/external/${encodeURIComponent(provider)}/token`, { state: sealed, id_token: idToken });
    await this.#load();
    await this.#renewing?.catch(() => undefined);
    this.#drop();
    this.#keys = keys;
    return { provider, purpose, identity };
  }

  async externals(): Promise<ExternalRow[]> {
    const rows = await this.call<Array<Omit<ExternalRow, "signsIn"> & { signs_in?: boolean }>>("GET", "/external");
    return rows.map((r) => ({ provider: r.provider, issuer: r.issuer, subject: r.subject, email: r.email, linked: r.linked, signsIn: r.signs_in === true }));
  }

  /** Links the login of `?purpose=link`, of a sign-in that the application refused, or the `identity` of a native app.
   * Needs a fresh login, or a `proof` of the action `link_identity`. `link` names a login that waited for a mail, as
   * {@link waitingLogin} showed it. */
  async linkExternal(ask: { identity?: string; proof?: ActionProof; link?: string } = {}): Promise<void> {
    await this.call("POST", "/external/link", { identity: ask.identity, link: ask.link }, proofHeaders(ask.proof));
  }

  /** Needs a fresh login, or a `proof` of the action `unlink_identity`. `last_sign_in`: it is the only way into the
   * account. The sessions that it opened end. */
  async unlinkExternal(issuer: string, subject: string, proof?: ActionProof): Promise<void> {
    await this.call("POST", "/external/unlink", { issuer, subject }, proofHeaders(proof));
  }

  // ---- invites ----

  invites(): Promise<Array<{ id: string; identifier: string | null; data: string; expires: number }>> {
    return this.call("GET", "/invites");
  }

  /** Creates an invite. Its token is in the answer once. */
  createInvite(ask: { identifier?: string; data?: string } = {}): Promise<Json> {
    return this.call("POST", "/invites", ask);
  }

  /** Is this invite token valid? */
  async checkInvite(token: string): Promise<boolean> {
    try {
      await this.publicCall("GET", `/invites/${encodeURIComponent(token)}`);
      return true;
    } catch (e) {
      if (e instanceof AuthError && e.status !== undefined && e.status < 500) return false;
      throw e;
    }
  }

  async cancelInvite(id: string): Promise<void> {
    await this.call("DELETE", `/invites/${encodeURIComponent(id)}`);
  }

  // ---- the account ----

  /** Deletes the account. `confirm` is the identifier as the person typed it, or `delete` for an account without one.
   * Needs a fresh login, or the `proof` of {@link confirmByEmail} or {@link confirmWithProvider} with the action
   * `delete_account` if the server accepts it. A login at the provider also lets the server revoke its permission there. */
  async deleteAccount(confirm: string, app?: unknown, proof?: ActionProof): Promise<void> {
    await this.call("POST", "/me/delete", { confirm, app: app ?? null }, proofHeaders(proof));
    await this.#forget();
  }

  /** What the server knows about the account, and the application's part. */
  exportAccount(): Promise<Json> {
    return this.call("GET", "/me/export");
  }

  events(): Promise<Json[]> {
    return this.call("GET", "/events");
  }

  /** The connected apps that the user allowed. */
  apps(): Promise<Json[]> {
    return this.call("GET", "/apps");
  }

  async endApp(id: string): Promise<void> {
    await this.call("DELETE", `/apps/${encodeURIComponent(id)}`);
  }

  apiKeys(): Promise<Json[]> {
    return this.call("GET", "/keys");
  }

  /** Creates an API key. Its secret is in the answer once: show it, and keep it nowhere. Needs a fresh login, or the
   * `proof` of {@link apiKeyAction} with the same details, if the application accepts it. */
  newApiKey(ask: { name: string; scopes: string[]; days: number }, proof?: ActionProof): Promise<Json> {
    return this.call("POST", "/keys", { name: ask.name, scopes: ask.scopes, lifetime: ask.days * 86400 }, proofHeaders(proof));
  }

  async endApiKey(id: string): Promise<void> {
    await this.call("DELETE", `/keys/${encodeURIComponent(id)}`);
  }

  /** Gives an API key a new secret, once in the answer. The key keeps its ID, name, scopes and end. The older secrets work
   * for `overlapDays` more, at most 30; 0 ends them now, for a secret that leaked. Needs a fresh login, or the `proof` of
   * {@link rotateKeyAction} with the same overlap, if the application accepts it. */
  rotateApiKey(id: string, ask: { overlapDays: number }, proof?: ActionProof): Promise<RotatedKey> {
    return this.#rotateKey("", id, ask, proof);
  }

  /** Gives an API key a new end, in `days` from now, with the limit of a new key. The secret stays. Needs a fresh login, or
   * the `proof` of {@link renewKeyAction} with the same days, if the application accepts it. */
  renewApiKey(id: string, ask: { days: number }, proof?: ActionProof): Promise<{ id: string; expires: number }> {
    return this.#renewKey("", id, ask, proof);
  }

  /** `of` is the path of whoever has the key: empty for this person. */
  #rotateKey(of: string, id: string, ask: { overlapDays: number }, proof?: ActionProof): Promise<RotatedKey> {
    const body = { overlap: overlapSeconds(ask.overlapDays) };
    return this.call("POST", `${of}/keys/${encodeURIComponent(id)}/rotate`, body, proofHeaders(proof));
  }

  #renewKey(of: string, id: string, ask: { days: number }, proof?: ActionProof): Promise<{ id: string; expires: number }> {
    return this.call("POST", `${of}/keys/${encodeURIComponent(id)}/renew`, { lifetime: ask.days * 86400 }, proofHeaders(proof));
  }

  /** The API keys of the tenant with this name, if the application has them and lets this person manage them. */
  tenantKeys(tenant: string): Promise<Json[]> {
    return this.call("GET", `/tenants/${encodeURIComponent(tenant)}/keys`);
  }

  /** Creates an API key of a tenant: it acts as the tenant, not as this person. Its secret is in the answer once. Needs a
   * fresh login, or the `proof` of {@link tenantKeyAction} with the same details, if the application accepts it. */
  newTenantKey(tenant: string, ask: { name: string; scopes: string[]; days: number }, proof?: ActionProof): Promise<Json> {
    const body = { name: ask.name, scopes: ask.scopes, lifetime: ask.days * 86400 };
    return this.call("POST", `/tenants/${encodeURIComponent(tenant)}/keys`, body, proofHeaders(proof));
  }

  async endTenantKey(tenant: string, id: string): Promise<void> {
    await this.call("DELETE", `/tenants/${encodeURIComponent(tenant)}/keys/${encodeURIComponent(id)}`);
  }

  /** {@link rotateApiKey} for a key of the tenant with this name. */
  rotateTenantKey(tenant: string, id: string, ask: { overlapDays: number }, proof?: ActionProof): Promise<RotatedKey> {
    return this.#rotateKey(`/tenants/${encodeURIComponent(tenant)}`, id, ask, proof);
  }

  /** {@link renewApiKey} for a key of the tenant with this name. */
  renewTenantKey(tenant: string, id: string, ask: { days: number }, proof?: ActionProof): Promise<{ id: string; expires: number }> {
    return this.#renewKey(`/tenants/${encodeURIComponent(tenant)}`, id, ask, proof);
  }

  /** The API keys of an owner, by the application's own ID of the account, if the application has them and lets this person
   * manage them. */
  ownerKeys(owner: string): Promise<Json[]> {
    return this.call("GET", `/owners/${encodeURIComponent(owner)}/keys`);
  }

  /** Creates an API key of an owner: it acts as the owner, not as this person. `label` is one that the application offers, for
   * example `live` or `test`. Its secret is in the answer once. Needs a fresh login, or the `proof` of {@link ownerKeyAction}
   * with the same details, if the application accepts it. */
  newOwnerKey(owner: string, ask: { label: string; name: string; scopes: string[]; days: number }, proof?: ActionProof): Promise<Json> {
    const body = { label: ask.label, name: ask.name, scopes: ask.scopes, lifetime: ask.days * 86400 };
    return this.call("POST", `/owners/${encodeURIComponent(owner)}/keys`, body, proofHeaders(proof));
  }

  async endOwnerKey(owner: string, id: string): Promise<void> {
    await this.call("DELETE", `/owners/${encodeURIComponent(owner)}/keys/${encodeURIComponent(id)}`);
  }

  /** {@link rotateApiKey} for a key of an owner. */
  rotateOwnerKey(owner: string, id: string, ask: { overlapDays: number }, proof?: ActionProof): Promise<RotatedKey> {
    return this.#rotateKey(`/owners/${encodeURIComponent(owner)}`, id, ask, proof);
  }

  /** {@link renewApiKey} for a key of an owner. */
  renewOwnerKey(owner: string, id: string, ask: { days: number }, proof?: ActionProof): Promise<{ id: string; expires: number }> {
    return this.#renewKey(`/owners/${encodeURIComponent(owner)}`, id, ask, proof);
  }

  /** Sees the application as another user, for support, with `cookie`: the server sets a view cookie beside the
   * session's. Needs a fresh login. {@link session} then has `view`: show it. */
  async viewAs(user: string): Promise<Session> {
    return session(await this.call<SessionBody>("POST", "/view", { user }));
  }

  async endView(): Promise<void> {
    await this.call("DELETE", "/view");
  }
}

async function code(res: Response): Promise<string | undefined> {
  const body = (await res.clone().json().catch(() => null)) as { error?: unknown } | null;
  return typeof body?.error === "string" ? body.error : undefined;
}

async function answer<T>(res: Response): Promise<T> {
  if (!res.ok) throw await refusal(res);
  const text = await res.text();
  if (!text) return null as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new AuthError("malformed", res.status);
  }
}

/** A client with this configuration. */
export const createClient = (config?: ClientConfig): AuthClient => new AuthClient(config);
