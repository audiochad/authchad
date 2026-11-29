/**
 * End-to-end encryption (spec 12): the identity key that the server cannot read. The sealing runs in a WebAssembly
 * module compiled from the Rust crate `auth-chad-e2ee`; this module runs the flows and holds the identity secret,
 * encrypted with a non-extractable key, between calls. Import it only where an application uses end-to-end
 * encryption: the default entry point does not load the module.
 */
import init, * as wasm from "../../wasm/auth_chad_wasm.js";
import type { AuthClient, Json, Session, SessionBody, SignupAsk, WaitingDevice } from "../client.js";
import { b64, type Bytes, concat, unb64, utf8 } from "../encoding.js";
import { AuthError } from "../errors.js";
import type { CreationOptions, RequestOptions } from "../passkeys.js";
import { newRecoveryKeyBytes, parseRecoveryKey, recoveryKeyText, recoverySignature, recoveryVerifier } from "../recovery.js";
import type { KeyValueStore } from "../store.js";

/** Where the module's `.wasm` file comes from: a URL, a `Response`, its bytes, or a compiled module. */
export type WasmSource = Parameters<typeof init>[0];

let loaded: Promise<void> | undefined;

/** Loads the WebAssembly module once. The default URL is the `.wasm` file beside this package's JS module, which
 * bundlers that support `new URL(..., import.meta.url)` copy. The flows below call it themselves. */
export function loadE2ee(source?: WasmSource): Promise<void> {
  loaded ??= (async () => {
    try {
      await init(source === undefined ? undefined : { module_or_path: source as never });
    } catch {
      loaded = undefined;
      throw new AuthError("unsupported");
    }
  })();
  return loaded;
}

/** Loads the module from bytes that are at hand, for example in a test or a worker. */
export function loadE2eeSync(bytes: BufferSource | WebAssembly.Module): void {
  wasm.initSync({ module: bytes });
  loaded = Promise.resolve();
}

/** An envelope of the identity key, as the server sends it (base64url members). */
export type EnvelopeJson = { salt: string; nonce: string; ciphertext: string; tag: string };
export type DeviceEnvelopeJson = { enc: string; ciphertext: string; tag: string };

const SIZES = { salt: 32, nonce: 24, ciphertext: 64, tag: 16 } as const;
const DEVICE_SIZES = { enc: 32, ciphertext: 64, tag: 16 } as const;

function toBytes(json: Json | undefined, sizes: Record<string, number>): Bytes {
  if (!json) throw new AuthError("malformed");
  return concat(
    ...Object.entries(sizes).map(([k, n]) => {
      const v = json[k];
      const bytes = typeof v === "string" ? unb64(v) : undefined;
      if (bytes?.length !== n) throw new AuthError("malformed");
      return bytes;
    }),
  );
}

function toJson<T>(bytes: Uint8Array, sizes: Record<string, number>): T {
  const out: Record<string, string> = {};
  let at = 0;
  for (const [k, n] of Object.entries(sizes)) {
    out[k] = b64(bytes.subarray(at, (at += n)));
  }
  return out as T;
}

/** Runs a call of the module; its failures become {@link AuthError}s. */
function run<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    const text = e instanceof Error ? e.message : "";
    throw new AuthError(text === "malformed" ? "malformed" : "key");
  }
}

interface Wrapped {
  key: CryptoKey;
  iv: Bytes;
  data: ArrayBuffer;
}

const secrets = new WeakMap<Identity, Wrapped>();

async function wrap(secret: Uint8Array): Promise<Wrapped> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new Uint8Array(secret));
  secret.fill(0);
  return { key, iv, data };
}

/** Opens the secret for one call and clears it after. */
async function using<T>(identity: Identity, f: (secret: Bytes) => T): Promise<T> {
  const w = secrets.get(identity);
  if (!w) throw new AuthError("key");
  const secret = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: w.iv }, w.key, w.data));
  try {
    return f(secret);
  } finally {
    secret.fill(0);
  }
}

const bytesOf = (v: Uint8Array | string): Bytes => (typeof v === "string" ? utf8(v) : new Uint8Array(v));

/** Saved form of an identity in a {@link KeyValueStore}. */
interface SavedIdentity {
  user: string;
  namespace: string;
  label: string;
  key: CryptoKey;
  iv: Bytes;
  data: ArrayBuffer;
}

/** The identity secret of one user, unlocked. It stays encrypted with a non-extractable key and opens only for one
 * call. This protects a copy of the browser profile that lacks that key; it does not protect against a script on the
 * page's origin (spec 12, "In a browser"). */
export class Identity {
  readonly user: string;
  readonly namespace: string;
  /** The text of the user in envelopes. */
  readonly label: string;

  private constructor(user: string, namespace: string, label: string) {
    this.user = user;
    this.namespace = namespace;
    this.label = label;
  }

  /** @internal */
  static async from(secret: Uint8Array, user: string, namespace: string, label: string): Promise<Identity> {
    const identity = new Identity(user, namespace, label);
    secrets.set(identity, await wrap(secret));
    return identity;
  }

  /** Seals the application's data. `purpose` names the kind of data, for example `notes`. `aad` is what the data
   * belongs to, for example a record's ID, so that a sealed value cannot move to another record. The answer is
   * base64url text. */
  async seal(purpose: string, data: Uint8Array | string, aad: Uint8Array | string = ""): Promise<string> {
    await loadE2ee();
    const plain = bytesOf(data);
    try {
      return b64(await using(this, (s) => run(() => wasm.sealData(s, this.namespace, this.label, purpose, bytesOf(aad), plain))));
    } finally {
      if (typeof data === "string") plain.fill(0);
    }
  }

  /** Opens what {@link seal} sealed with the same purpose and `aad`. */
  async open(purpose: string, sealed: string, aad: Uint8Array | string = ""): Promise<Bytes> {
    await loadE2ee();
    const bytes = unb64(sealed);
    return using(this, (s) => run(() => wasm.openData(s, this.namespace, this.label, purpose, bytesOf(aad), bytes) as Bytes));
  }

  /** {@link open} for text. */
  async openText(purpose: string, sealed: string, aad: Uint8Array | string = ""): Promise<string> {
    const bytes = await this.open(purpose, sealed, aad);
    try {
      return new TextDecoder().decode(bytes);
    } finally {
      bytes.fill(0);
    }
  }

  /** Keeps the identity in a store, for example `indexedDbStore()`, for the life of the session. */
  async save(store: KeyValueStore, name = "auth-chad/identity"): Promise<void> {
    const w = secrets.get(this);
    if (!w) throw new AuthError("key");
    const saved: SavedIdentity = { user: this.user, namespace: this.namespace, label: this.label, ...w };
    await store.set(name, saved);
  }

  /** An identity that {@link save} kept, or `null`. */
  static async restore(store: KeyValueStore, name = "auth-chad/identity"): Promise<Identity | null> {
    const s = (await store.get(name)) as SavedIdentity | undefined;
    if (!s?.key || typeof s.user !== "string") return null;
    const identity = new Identity(s.user, s.namespace, s.label);
    secrets.set(identity, { key: s.key, iv: s.iv, data: s.data });
    return identity;
  }

  /** Forgets the secret here, and in `store` if one is given. Call it at logout. */
  async forget(store?: KeyValueStore, name = "auth-chad/identity"): Promise<void> {
    secrets.delete(this);
    await store?.delete(name);
  }
}

function namespaceOf(client: AuthClient): string {
  if (!client.namespace) throw new AuthError("unsupported");
  return client.namespace;
}

/** The input of the WebAuthn PRF extension: `<namespace>/passkey-prf`. */
export const prfInput = (namespace: string): Bytes => utf8(`${namespace}/passkey-prf`);

/** The PRF output of a passkey prompt, or a second prompt for an authenticator that gave none in the first. */
async function prfOf(client: AuthClient, credentialId: string, given: Uint8Array | undefined): Promise<Bytes> {
  if (given) return new Uint8Array(given);
  return client.passkeys.prf(unb64(credentialId), prfInput(namespaceOf(client)));
}

function sealPasskey(prf: Bytes, identity: Identity, credentialId: string, secret: Bytes): EnvelopeJson {
  const sealed = run(() => wasm.sealWithPasskey(prf, identity.namespace, identity.label, unb64(credentialId), secret));
  return toJson(sealed, SIZES);
}

export interface E2eeSignedUp {
  session: Session;
  identity: Identity;
  /** The recovery key's text. Show it once: with end-to-end encryption it is the only way back to the identity key
   * without a passkey or a device. */
  recoveryKey: string;
}

/** Creates an account with a new passkey, a new identity secret and a recovery key, and seals the secret for both.
 * Call it from a click. The server must run with `with_e2ee()`. `secret` is an identity secret that the application
 * made first, for example to put public keys from it into `app`. */
export async function signup(client: AuthClient, ask: SignupAsk & { secret?: Uint8Array }): Promise<E2eeSignedUp> {
  await loadE2ee();
  const namespace = namespaceOf(client);
  const start = { display_name: ask.displayName, identifier: ask.identifier, invite: ask.invite, external: ask.external, tenant: ask.tenant };
  const options = await client.publicCall<CreationOptions>("POST", "/signup/start", start);
  const made = await client.passkeys.create(options, prfInput(namespace));
  const prf = await prfOf(client, made.credential.id, made.prf);
  const label = client.label(options.user_id);
  const identity = await Identity.from(ask.secret ? new Uint8Array(ask.secret) : wasm.newSecret(), options.user_id, namespace, label);
  const recovery = newRecoveryKeyBytes();
  const e2ee = await using(identity, (secret) => ({
    envelope: sealPasskey(prf, identity, made.credential.id, secret),
    recovery_envelope: toJson(run(() => wasm.sealWithRecovery(recovery, namespace, label, secret)), SIZES),
  }));
  prf.fill(0);
  const body = {
    ceremony: options.ceremony,
    credential: made.credential,
    app: ask.app ?? null,
    tenant: ask.tenant,
    e2ee: { ...e2ee, recovery_verifier: await recoveryVerifier(namespace, recovery) },
  };
  const session = await client.adopt(await client.publicCall<SessionBody>("POST", "/signup/finish", body));
  const recoveryKey = await recoveryKeyText(recovery);
  recovery.fill(0);
  return { session, identity, recoveryKey };
}

/** Logs in with a passkey and unlocks the identity key with the same prompt. Call it from a click. `identity` is
 * `null` for a passkey from before end-to-end encryption: add a new passkey with the identity to give it one. */
export async function login(client: AuthClient): Promise<{ session: Session; identity: Identity | null }> {
  await loadE2ee();
  const namespace = namespaceOf(client);
  const options = await client.publicCall<RequestOptions>("POST", "/login/start", {});
  const used = await client.passkeys.get(options, prfInput(namespace));
  const body = await client.publicCall<SessionBody>("POST", "/login/finish", { ceremony: options.ceremony, credential: used.credential });
  const session = await client.adopt(body);
  if (!body.envelope) return { session, identity: null };
  const prf = await prfOf(client, used.credential.id, used.prf);
  const label = client.label(session.user);
  const sealed = toBytes(body.envelope, SIZES);
  const secret = run(() => wasm.openWithPasskey(prf, namespace, label, unb64(used.credential.id), sealed));
  prf.fill(0);
  return { session, identity: await Identity.from(secret, session.user, namespace, label) };
}

/** Adds a passkey and seals the identity key for it. Needs a fresh login from an earlier click. Call it from a click. */
export async function addPasskey(client: AuthClient, identity: Identity, names: { userName: string; displayName: string }): Promise<void> {
  await loadE2ee();
  const options = await client.call<CreationOptions>("POST", "/passkeys/start", { user_name: names.userName, display_name: names.displayName });
  const made = await client.passkeys.create(options, prfInput(identity.namespace));
  const prf = await prfOf(client, made.credential.id, made.prf);
  const envelope = await using(identity, (secret) => sealPasskey(prf, identity, made.credential.id, secret));
  prf.fill(0);
  await client.call("POST", "/passkeys", { ceremony: options.ceremony, credential: made.credential, envelope });
}

/** Replaces the recovery key and its envelope, and returns the new key's text: show it once. Needs a fresh login. */
export async function newRecoveryKey(client: AuthClient, identity: Identity): Promise<string> {
  await loadE2ee();
  const recovery = newRecoveryKeyBytes();
  const sealed = await using(identity, (secret) => run(() => wasm.sealWithRecovery(recovery, identity.namespace, identity.label, secret)));
  const verifier = await recoveryVerifier(identity.namespace, recovery);
  await client.call("PUT", "/recovery/key", { verifier, envelope: toJson(sealed, SIZES) });
  const text = await recoveryKeyText(recovery);
  recovery.fill(0);
  return text;
}

/** Recovers an account with its recovery key: opens the identity key, makes a new passkey with its envelope, and logs
 * in. All other sessions end. Call it from a click. */
export async function recoverWithKey(
  client: AuthClient,
  ask: { identifier: string; displayName: string; key: string },
): Promise<{ session: Session; identity: Identity }> {
  await loadE2ee();
  const key = await parseRecoveryKey(ask.key);
  const options = await client.publicCall<CreationOptions & { namespace: string; envelope?: Json }>("POST", "/recovery/key/start", {
    identifier: ask.identifier,
    display_name: ask.displayName,
  });
  const namespace = options.namespace;
  const label = client.label(options.user_id);
  const opened = run(() => wasm.openWithRecovery(key, namespace, label, toBytes(options.envelope, SIZES)));
  const identity = await Identity.from(opened, options.user_id, namespace, label);
  const made = await client.passkeys.create(options, prfInput(namespace));
  const signature = await recoverySignature(namespace, key, options.challenge, options.user_id);
  key.fill(0);
  const prf = await prfOf(client, made.credential.id, made.prf);
  const envelope = await using(identity, (secret) => sealPasskey(prf, identity, made.credential.id, secret));
  prf.fill(0);
  const body = { ceremony: options.ceremony, credential: made.credential, signature, envelope };
  const session = await client.adopt(await client.publicCall<SessionBody>("POST", "/recovery/key/finish", body));
  return { session, identity };
}

/** Approves a user device that sent an X25519 key, and seals the identity key to it. Call it after the person compared
 * `waiting.fingerprint` (from `client.waitingDevice`) with the one on the device. Needs a fresh login. */
export async function approveUserDevice(
  client: AuthClient,
  userCode: string,
  waiting: WaitingDevice,
  identity: Identity,
  app?: unknown,
): Promise<void> {
  await loadE2ee();
  if (!waiting.encKey) throw new AuthError("key");
  const recipient = unb64(waiting.encKey);
  const sealed = await using(identity, (secret) =>
    run(() => wasm.sealToDevice(recipient, identity.namespace, identity.label, waiting.device, secret)),
  );
  const body = { machine: false, app: app ?? null, envelope: toJson<DeviceEnvelopeJson>(sealed, DEVICE_SIZES) };
  await client.call("POST", `/device/${encodeURIComponent(userCode)}/approve`, body);
}

/** Opens a device envelope with the device's X25519 private key: what a user device does with its token answer. */
export async function openOnDevice(
  deviceKey: Uint8Array,
  envelope: DeviceEnvelopeJson,
  ask: { namespace: string; user: string; device: string },
): Promise<Bytes> {
  await loadE2ee();
  const sealed = toBytes(envelope, DEVICE_SIZES);
  return run(() => wasm.openOnDevice(deviceKey, ask.namespace, ask.user, ask.device, sealed) as Bytes);
}

/** The HPKE `info` of a device envelope, for tests against the vectors. */
export async function deviceInfo(namespace: string, user: string, device: string): Promise<Bytes> {
  await loadE2ee();
  return run(() => wasm.deviceInfo(namespace, user, device) as Bytes);
}

/** The X25519 public key of a device's private key. */
export async function devicePublicKey(deviceKey: Uint8Array): Promise<Bytes> {
  await loadE2ee();
  return run(() => wasm.devicePublicKey(deviceKey) as Bytes);
}
