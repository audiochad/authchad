/**
 * End-to-end encryption (spec 12): the identity key that the server cannot read. The sealing runs in a WebAssembly
 * module compiled from the Rust crate `auth-chad-e2ee`. While it is unlocked, the identity secret stays in that
 * module's memory, as a handle that is zeroed when it is freed; JavaScript never holds its bytes, except in
 * {@link Identity.save}. This module runs the flows. Import it only where an application uses end-to-end encryption:
 * the default entry point does not load the module.
 */
import init, * as wasm from "../../wasm/auth_chad_wasm.js";
import type { AuthClient, Json, Session, SessionBody, SignupAsk, WaitingDevice } from "../client.js";
import { b64, type Bytes, concat, random, unb64, utf8 } from "../encoding.js";
import { AuthError } from "../errors.js";
import type { DeviceSuite } from "../fingerprint.js";
import type { CreationOptions, RequestOptions } from "../passkeys.js";
import { compositeProof, newRecoveryKeyBytes, parseRecoveryKey, recoveryKeyText, recoveryMessage, recoveryVerifier, recoveryVerifierMldsa } from "../recovery.js";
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
/** A device envelope. `suite` is absent in one from a server before the suites: it is `x25519`. */
export type DeviceEnvelopeJson = { suite?: DeviceSuite; enc: string; ciphertext: string; tag: string };

const SIZES = { salt: 32, nonce: 24, ciphertext: 64, tag: 16 } as const;
const DEVICE_SIZES: Record<DeviceSuite, Record<string, number>> = {
  x25519: { enc: 32, ciphertext: 64, tag: 16 },
  xwing: { enc: 1120, ciphertext: 64, tag: 16 },
};

function suiteOf(text: unknown): DeviceSuite {
  if (text === undefined || text === null) return "x25519";
  if (text === "x25519" || text === "xwing") return text;
  throw new AuthError("malformed");
}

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

const handles = new WeakMap<Identity, wasm.Secret>();

function handle(identity: Identity): wasm.Secret {
  const h = handles.get(identity);
  if (!h) throw new AuthError("key");
  return h;
}

const bytesOf = (v: Uint8Array | string): Bytes => (typeof v === "string" ? utf8(v) : new Uint8Array(v));

/** Saved form of an identity in a {@link KeyValueStore}. */
interface SavedIdentity {
  user: string;
  session: string | null;
  namespace: string;
  label: string;
  key: CryptoKey;
  iv: Bytes;
  data: ArrayBuffer;
}

/** The identity secret of one user, unlocked. The secret stays in the WebAssembly module's memory and never comes to
 * JavaScript, except encrypted in {@link save}. {@link forget} zeroes it; so does the garbage collector, later. This
 * does not protect against a script on the page's origin, which can call the methods (spec 12, "In a browser"). */
export class Identity {
  readonly user: string;
  readonly namespace: string;
  /** The text of the user in envelopes. */
  readonly label: string;
  /** The session that unlocked it. A saved identity is valid only with this session. */
  readonly session: string | null;

  private constructor(user: string, namespace: string, label: string, session: string | null) {
    this.user = user;
    this.namespace = namespace;
    this.label = label;
    this.session = session;
  }

  /** @internal */
  static adopt(secret: wasm.Secret, user: string, namespace: string, label: string, session: string | null = null): Identity {
    const identity = new Identity(user, namespace, label, session);
    handles.set(identity, secret);
    return identity;
  }

  /** @internal An identity from the secret's bytes, which this call zeroes. For tests and vectors. */
  static async from(secret: Uint8Array, user: string, namespace: string, label: string, session: string | null = null): Promise<Identity> {
    await loadE2ee();
    try {
      return Identity.adopt(run(() => wasm.Secret.fromBytes(secret)), user, namespace, label, session);
    } finally {
      secret.fill(0);
    }
  }

  /** Seals the application's data. `purpose` names the kind of data, for example `notes`. `aad` is what the data
   * belongs to, for example a record's ID, so that a sealed value cannot move to another record. The answer is
   * base64url text. */
  async seal(purpose: string, data: Uint8Array | string, aad: Uint8Array | string = ""): Promise<string> {
    await loadE2ee();
    const plain = bytesOf(data);
    try {
      return b64(run(() => wasm.sealData(handle(this), this.namespace, this.label, purpose, bytesOf(aad), plain)));
    } finally {
      if (typeof data === "string") plain.fill(0);
    }
  }

  /** Opens what {@link seal} sealed with the same purpose and `aad`. */
  async open(purpose: string, sealed: string, aad: Uint8Array | string = ""): Promise<Bytes> {
    await loadE2ee();
    const bytes = unb64(sealed);
    return run(() => wasm.openData(handle(this), this.namespace, this.label, purpose, bytesOf(aad), bytes) as Bytes);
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

  /** Keeps the identity for the life of its session, by default in the client's store (`indexedDbStore()` keeps it
   * across page loads). The secret's bytes leave the module once here: they are encrypted with a new non-extractable
   * AES-GCM key, which is stored beside them, and then zeroed. This protects a copy of the stored data that lacks that
   * key, as spec 12 asks; the browser keeps the key itself. {@link AuthClient.logout} deletes it from the client's
   * store, and {@link restore} refuses it for another session. */
  async save(client: AuthClient, store: KeyValueStore = client.store): Promise<void> {
    const exported = handle(this).exportBytes() as Bytes;
    try {
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = random(12);
      const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, exported);
      const saved: SavedIdentity = { user: this.user, session: this.session, namespace: this.namespace, label: this.label, key, iv, data };
      await store.set(client.storageKey("identity"), saved);
    } finally {
      exported.fill(0);
    }
  }

  /** The identity that {@link save} kept for the client's current session, or `null`. One of another session or user
   * is deleted. It asks the server for the session. */
  static async restore(client: AuthClient, store: KeyValueStore = client.store): Promise<Identity | null> {
    const name = client.storageKey("identity");
    const s = (await store.get(name)) as SavedIdentity | undefined;
    if (!s?.key || typeof s.user !== "string") return null;
    const me = await client.session();
    if (!me || me.user !== s.user || (s.session !== null && me.session !== s.session)) {
      await store.delete(name);
      return null;
    }
    await loadE2ee();
    const bytes = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: s.iv }, s.key, s.data));
    try {
      return Identity.adopt(run(() => wasm.Secret.fromBytes(bytes)), s.user, s.namespace, s.label, s.session);
    } finally {
      bytes.fill(0);
    }
  }

  /** Zeroes the secret in the module, and deletes the saved copy if a client is given. Call it at logout. */
  async forget(client?: AuthClient, store: KeyValueStore | undefined = client?.store): Promise<void> {
    handles.get(this)?.free();
    handles.delete(this);
    if (client && store) await store.delete(client.storageKey("identity"));
  }
}

function namespaceOf(client: AuthClient): string {
  if (!client.namespace) throw new AuthError("unsupported");
  return client.namespace;
}

/** The input of the WebAuthn PRF extension: `<namespace>/passkey-prf`. */
export const prfInput = (namespace: string): Bytes => utf8(`${namespace}/passkey-prf`);

/** The PRF output of a passkey prompt, or a second prompt for an authenticator that gave none in the first. `rpId`
 * is the one of the first prompt, so that the browser finds the same passkey. */
async function prfOf(client: AuthClient, credentialId: string, given: Uint8Array | undefined, rpId: string): Promise<Bytes> {
  if (given) return new Uint8Array(given);
  return client.passkeys.prf(unb64(credentialId), prfInput(namespaceOf(client)), rpId);
}

/** Seals with a PRF output, which this call zeroes. */
function sealPasskey(prf: Bytes, identity: Identity, credentialId: string): EnvelopeJson {
  try {
    return toJson(run(() => wasm.sealWithPasskey(prf, identity.namespace, identity.label, unb64(credentialId), handle(identity))), SIZES);
  } finally {
    prf.fill(0);
  }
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
 * made first, for example to put public keys from it into `app`; this call zeroes it. */
export async function signup(client: AuthClient, ask: SignupAsk & { secret?: Uint8Array }): Promise<E2eeSignedUp> {
  await loadE2ee();
  const namespace = namespaceOf(client);
  const start = { display_name: ask.displayName, identifier: ask.identifier, invite: ask.invite, external: ask.external, tenant: ask.tenant, captcha: ask.captcha };
  const options = await client.publicCall<CreationOptions>("POST", "/signup/start", start);
  const made = await client.passkeys.create(options, prfInput(namespace));
  const prf = await prfOf(client, made.credential.id, made.prf, options.rp_id);
  const label = client.label(options.user_id);
  const secret = ask.secret ? run(() => wasm.Secret.fromBytes(ask.secret as Uint8Array)) : wasm.Secret.generate();
  ask.secret?.fill(0);
  const identity = Identity.adopt(secret, options.user_id, namespace, label);
  const recovery = newRecoveryKeyBytes();
  try {
    const envelope = sealPasskey(prf, identity, made.credential.id);
    const recoveryEnvelope = toJson(run(() => wasm.sealWithRecovery(recovery, namespace, label, secret)), SIZES);
    const body = {
      ceremony: options.ceremony,
      credential: made.credential,
      app: ask.app ?? null,
      tenant: ask.tenant,
      e2ee: {
        envelope,
        recovery_envelope: recoveryEnvelope,
        recovery_verifier: await recoveryVerifier(namespace, recovery),
        recovery_verifier_mldsa: await recoveryVerifierMldsa(namespace, recovery),
      },
    };
    const session = await client.adopt(await client.publicCall<SessionBody>("POST", "/signup/finish", body));
    const unlocked = Identity.adopt(secret, session.user, namespace, label, session.session);
    handles.delete(identity);
    return { session, identity: unlocked, recoveryKey: await recoveryKeyText(recovery) };
  } catch (e) {
    await identity.forget();
    throw e;
  } finally {
    recovery.fill(0);
  }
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
  if (!body.envelope) {
    used.prf?.fill(0);
    return { session, identity: null };
  }
  const prf = await prfOf(client, used.credential.id, used.prf, options.rp_id);
  used.prf?.fill(0);
  const label = client.label(session.user);
  const sealed = toBytes(body.envelope, SIZES);
  try {
    const secret = run(() => wasm.openWithPasskey(prf, namespace, label, unb64(used.credential.id), sealed));
    return { session, identity: Identity.adopt(secret, session.user, namespace, label, session.session) };
  } finally {
    prf.fill(0);
  }
}

/** Adds a passkey and seals the identity key for it. Needs a fresh login from an earlier click. Call it from a click. */
export async function addPasskey(client: AuthClient, identity: Identity, names: { userName: string; displayName: string }): Promise<void> {
  await loadE2ee();
  const options = await client.call<CreationOptions>("POST", "/passkeys/start", { user_name: names.userName, display_name: names.displayName });
  const made = await client.passkeys.create(options, prfInput(identity.namespace));
  const prf = await prfOf(client, made.credential.id, made.prf, options.rp_id);
  const envelope = sealPasskey(prf, identity, made.credential.id);
  await client.call("POST", "/passkeys", { ceremony: options.ceremony, credential: made.credential, envelope });
}

/** Replaces the recovery key and its envelope, and returns the new key's text: show it once. Needs a fresh login. */
export async function newRecoveryKey(client: AuthClient, identity: Identity): Promise<string> {
  await loadE2ee();
  const recovery = newRecoveryKeyBytes();
  try {
    const sealed = run(() => wasm.sealWithRecovery(recovery, identity.namespace, identity.label, handle(identity)));
    const verifier = await recoveryVerifier(identity.namespace, recovery);
    const verifier_mldsa = await recoveryVerifierMldsa(identity.namespace, recovery);
    await client.call("PUT", "/recovery/key", { verifier, verifier_mldsa, envelope: toJson(sealed, SIZES) });
    return await recoveryKeyText(recovery);
  } finally {
    recovery.fill(0);
  }
}

/** Recovers an account with its recovery key: opens the identity key, makes a new passkey with its envelope, and logs
 * in. All other sessions end. Call it from a click. */
export async function recoverWithKey(
  client: AuthClient,
  ask: { identifier: string; displayName: string; key: string },
): Promise<{ session: Session; identity: Identity }> {
  await loadE2ee();
  const key = await parseRecoveryKey(ask.key);
  let identity: Identity | undefined;
  try {
    const options = await client.publicCall<CreationOptions & { namespace: string; envelope?: Json }>("POST", "/recovery/key/start", {
      identifier: ask.identifier,
      display_name: ask.displayName,
    });
    const namespace = options.namespace;
    const label = client.label(options.user_id);
    const secret = run(() => wasm.openWithRecovery(key, namespace, label, toBytes(options.envelope, SIZES)));
    identity = Identity.adopt(secret, options.user_id, namespace, label);
    const made = await client.passkeys.create(options, prfInput(namespace));
    const proof = await compositeProof(namespace, key, recoveryMessage(namespace, options.challenge, options.user_id));
    const prf = await prfOf(client, made.credential.id, made.prf, options.rp_id);
    const envelope = sealPasskey(prf, identity, made.credential.id);
    const body = { ceremony: options.ceremony, credential: made.credential, ...proof, envelope };
    const session = await client.adopt(await client.publicCall<SessionBody>("POST", "/recovery/key/finish", body));
    handles.delete(identity);
    return { session, identity: Identity.adopt(secret, session.user, namespace, label, session.session) };
  } catch (e) {
    await identity?.forget();
    throw e;
  } finally {
    key.fill(0);
  }
}

/** Approves a user device that sent an encryption key, and seals the identity key to it with the key's suite (`xwing`
 * for new devices). Call it after the person compared `waiting.fingerprint` (from `client.waitingDevice`) with the one
 * on the device. For a request that approves a device again (`waiting.again`), the new envelope replaces the old one.
 * Needs a fresh login. */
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
  const suite = suiteOf(waiting.encSuite);
  const sealed = run(() => wasm.sealToDevice(suite, recipient, identity.namespace, identity.label, waiting.device, handle(identity)));
  const envelope: DeviceEnvelopeJson = { suite, ...toJson<DeviceEnvelopeJson>(sealed, DEVICE_SIZES[suite]) };
  const body = { machine: false, app: app ?? null, envelope };
  await client.call("POST", `/device/${encodeURIComponent(userCode)}/approve`, body);
}

/** Opens a device envelope with the device's private key (32 bytes: an X25519 key, or the seed of an X-Wing key):
 * what a user device does with its token answer. `ask.suite` is the suite that the key was made with, kept by the
 * device: the suite never comes from the server. An envelope of another suite (an envelope without one is `x25519`) is
 * refused. The answer is the secret's bytes, for a device that keeps it in its own way; the caller zeroes them. */
export async function openOnDevice(
  deviceKey: Uint8Array,
  envelope: DeviceEnvelopeJson,
  ask: { namespace: string; user: string; device: string; suite: DeviceSuite },
): Promise<Bytes> {
  await loadE2ee();
  const suite = suiteOf(ask.suite);
  if (ask.suite === undefined || suiteOf(envelope.suite) !== suite) throw new AuthError("key");
  const sealed = toBytes(envelope, DEVICE_SIZES[suite]);
  const secret = run(() => wasm.openOnDevice(suite, deviceKey, ask.namespace, ask.user, ask.device, sealed));
  try {
    return secret.exportBytes() as Bytes;
  } finally {
    secret.free();
  }
}

/** The HPKE `info` of a device envelope, for tests against the vectors. */
export async function deviceInfo(namespace: string, user: string, device: string): Promise<Bytes> {
  await loadE2ee();
  return run(() => wasm.deviceInfo(namespace, user, device) as Bytes);
}

/** The public key of a device's private key of `suite`: 1,216 bytes for `xwing` (the default for a new device), 32
 * for `x25519`. */
export async function devicePublicKey(deviceKey: Uint8Array, suite: DeviceSuite = "xwing"): Promise<Bytes> {
  await loadE2ee();
  return run(() => wasm.devicePublicKey(suite, deviceKey) as Bytes);
}
