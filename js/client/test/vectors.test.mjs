// The TypeScript client against the vectors that the Rust crates generate.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { apiKeyAction, b64, consentAction, deviceConsentAction, deviceFingerprint, machineAction, ownerKeyAction, parseRecoveryKey, recoveryKeyText, renewKeyAction, rotateKeyAction, tenantKeyAction, unb64 } from "../dist/index.js";
import { ed25519Signature, mldsaSignature, recoveryMessage, recoverySignature, recoveryVerifier, recoveryVerifierMldsa, upgradeMessage } from "../dist/recovery.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as e2ee from "../dist/e2ee/index.js";

const rust = new URL("../../../rust/", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, rust), "utf8"));
const unhex = (t) => Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16));
const hex = (b) => Buffer.from(b).toString("hex");

e2ee.loadE2eeSync(readFileSync(new URL("../wasm/auth_chad_wasm_bg.wasm", import.meta.url)));

test("the actions of keys and consents match the Rust side, in both clients", async () => {
  const v = read("client/tests/vectors/client.json").actions;
  const script = await import("../../../rust/adapters/axum/js/auth-chad.js");
  for (const c of [{ apiKeyAction, tenantKeyAction, ownerKeyAction, rotateKeyAction, renewKeyAction, consentAction, deviceConsentAction, machineAction }, script]) {
    for (const k of v.api_key) assert.equal(await c.apiKeyAction({ ...k, days: k.lifetime / 86400 }), k.action, JSON.stringify(k.name));
    for (const k of v.tenant_key) assert.equal(await c.tenantKeyAction(k.tenant, { ...k, days: k.lifetime / 86400 }), k.action, JSON.stringify(k.name));
    for (const k of v.owner_key) assert.equal(await c.ownerKeyAction(k.owner, { ...k, days: k.lifetime / 86400 }), k.action, JSON.stringify(k.name));
    for (const k of v.rotate_key) assert.equal(await c.rotateKeyAction(k.id, k.overlap), k.action);
    for (const k of v.renew_key) assert.equal(await c.renewKeyAction(k.id, k.lifetime / 86400), k.action);
    for (const k of v.consent) assert.equal(await c.consentAction(k.request, k.scopes), k.action);
    for (const k of v.device_consent) {
      const got = c.deviceConsentAction(k.user_code, k.scopes);
      if (k.action === null) await assert.rejects(got, { code: "malformed" }, JSON.stringify(k.user_code));
      else assert.equal(await got, k.action, JSON.stringify(k.user_code));
    }
    for (const k of v.machine) {
      const got = c.machineAction(k.user_code, k.fingerprint);
      if (k.action === null) await assert.rejects(got, { code: "malformed" }, JSON.stringify(k.user_code));
      else assert.equal(await got, k.action, JSON.stringify(k.user_code));
    }
  }
});

test("base64url is strict", () => {
  assert.equal(b64(Uint8Array.from([251, 255])), "-_8");
  assert.deepEqual(unb64("-_8"), Uint8Array.from([251, 255]));
  for (const bad of ["-_8=", "-_9", "a", "ab+c", "ab/c"]) assert.throws(() => unb64(bad), { code: "malformed" }, bad);
});

test("recovery key: text, verifier and signature", async () => {
  const v = read("client/tests/vectors/client.json").recovery_key;
  const key = unb64(v.key);
  assert.equal(await recoveryKeyText(key), v.text);
  assert.deepEqual(await parseRecoveryKey(v.text.toLowerCase().replaceAll("-", " ")), key);
  assert.deepEqual(await parseRecoveryKey(v.text.replaceAll("0", "O").replaceAll("1", "I")), key);
  await assert.rejects(parseRecoveryKey(v.text.slice(0, -1) + (v.text.endsWith("0") ? "1" : "0")), { code: "recovery_key_invalid" });
  assert.equal(await recoveryVerifier(v.namespace, key), v.verifier);
  assert.equal(await recoverySignature(v.namespace, key, v.challenge, v.user), v.signature);
});

test("recovery key: the composite verifier of ML-DSA-65 and Ed25519 matches the Rust side", async () => {
  const v = read("client/tests/vectors/client.json").recovery_key;
  const key = unb64(v.key);
  const message = recoveryMessage(v.namespace, v.challenge, v.user);
  assert.equal(await recoveryVerifierMldsa(v.namespace, key), v.verifier_mldsa);
  assert.equal(await mldsaSignature(v.namespace, key, message, true), v.signature_mldsa, "deterministic: the same bytes");
  assert.ok(ml_dsa65.verify(unb64(v.signature_mldsa), message, unb64(v.verifier_mldsa)), "noble verifies the Rust signature");
  const hedged = await mldsaSignature(v.namespace, key, message);
  assert.notEqual(hedged, v.signature_mldsa, "hedged by default");
  assert.ok(ml_dsa65.verify(unb64(hedged), message, unb64(v.verifier_mldsa)));
  assert.equal(await ed25519Signature(v.namespace, key, upgradeMessage(v.namespace, v.challenge, v.user)), v.upgrade_signature);
});

test("device fingerprints", async () => {
  for (const f of read("client/tests/vectors/client.json").fingerprints) {
    assert.equal(await deviceFingerprint(f.public_key, f.enc_key, f.enc_suite), f.fingerprint);
    if (f.enc_suite) {
      const other = f.enc_suite === "xwing" ? "x25519" : "xwing";
      await assert.rejects(deviceFingerprint(f.public_key, f.enc_key, other), { code: "malformed" }, "the length of the suite");
    }
  }
  const { public_key } = read("client/tests/vectors/client.json").fingerprints[0];
  const spaced = public_key.replace(",", ", ");
  await assert.rejects(deviceFingerprint(spaced), { code: "malformed" });
  const offCurve = public_key.replace(/"y":"[^"]+"/, `"y":"${b64(new Uint8Array(32))}"`);
  await assert.rejects(deviceFingerprint(offCurve), { code: "malformed" });
});

test("an ML-DSA-44 device key has the fingerprint of the Rust vector", async () => {
  const v = read("client/tests/vectors/client.json").device_key_mldsa44;
  assert.equal(await deviceFingerprint(v.public_key), v.fingerprint);
  const jwk = JSON.parse(v.public_key);
  const bad = [
    JSON.stringify({ kty: "AKP", alg: "ML-DSA-44", pub: jwk.pub }),
    JSON.stringify({ alg: "ML-DSA-65", kty: "AKP", pub: jwk.pub }),
    JSON.stringify({ kty: "AKP", pub: jwk.pub }),
    JSON.stringify({ alg: "ML-DSA-44", kty: "AKP", pub: jwk.pub, kid: "d" }),
    JSON.stringify({ alg: "ML-DSA-44", kty: "AKP", pub: b64(unb64(jwk.pub).slice(1)) }),
    JSON.stringify({ alg: "ML-DSA-44", kty: "AKP", pub: jwk.pub + "A" }),
    JSON.stringify({ alg: "ML-DSA-44", kty: "AKP", pub: jwk.pub, priv: "AA" }),
  ];
  for (const text of bad) await assert.rejects(deviceFingerprint(text), { code: "malformed" }, text.slice(0, 40));
});

for (const suite of ["x25519", "xwing"]) {
  test(`device envelope: ${suite}`, async () => {
    const file = read("flows/e2ee/tests/vectors/device-envelope.json");
    const v = file[suite].valid;
    const ask = { namespace: v.namespace, user: v.user, device: v.device_id, suite };
    assert.equal(v.envelope_json.suite, suite);
    assert.equal(hex(await e2ee.deviceInfo(v.namespace, v.user, v.device_id)), v.info_bytes);
    assert.equal(hex(await e2ee.devicePublicKey(unhex(v.skRm), suite)), v.pkRm);
    assert.equal(hex(await e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, ask)), v.secret);
    for (const c of file.do_not_open) {
      const other = { namespace: c.namespace, user: c.user, device: b64(unhex(c.device)) };
      await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, other), { code: "key" }, JSON.stringify(c));
    }
    await assert.rejects(e2ee.openOnDevice(unhex(file[suite].wrong_skRm), v.envelope_json, ask), { code: "key" });
    await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), { ...v.envelope_json, tag: "AA" }, ask), { code: "malformed" });
    const other = suite === "xwing" ? "x25519" : "xwing";
    await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, { ...ask, suite: other }), { code: "key" });
  });
}

test("device envelope: a server from before the suites sends none, and it is x25519", async () => {
  const v = read("flows/e2ee/tests/vectors/device-envelope.json").x25519.valid;
  const { suite, ...old } = v.envelope_json;
  assert.equal(suite, "x25519");
  const ask = { namespace: v.namespace, user: v.user, device: v.device_id, suite: "x25519" };
  assert.equal(hex(await e2ee.openOnDevice(unhex(v.skRm), old, ask)), v.secret);
  await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), { ...old, suite: "kyber" }, ask), { code: "malformed" });
});

test("device envelope: the suite comes from the device's key, never from the server", async () => {
  const file = read("flows/e2ee/tests/vectors/device-envelope.json");
  const v = file.xwing.valid;
  const ask = { namespace: v.namespace, user: v.user, device: v.device_id };
  await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, ask), { code: "key" }, "the caller names the suite");
  const { suite, ...unnamed } = v.envelope_json;
  assert.equal(suite, "xwing");
  await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), unnamed, { ...ask, suite: "xwing" }), { code: "key" }, "no suite is x25519");
  const x = file.x25519.valid;
  const relabelled = { ...x.envelope_json, suite: "xwing" };
  const xAsk = { namespace: x.namespace, user: x.user, device: x.device_id, suite: "x25519" };
  await assert.rejects(e2ee.openOnDevice(unhex(x.skRm), relabelled, xAsk), { code: "key" }, "a server cannot change the suite");
});

// An independent X-Wing HPKE implementation (@hpke/core with @hpke/hybridkem-x-wing, test only) opens the Rust vector,
// and the Rust code in the module opens what it seals: the two agree on the draft that both follow.
test("device envelope: xwing agrees with another implementation", async () => {
  const { CipherSuite, HkdfSha256 } = await import("@hpke/core");
  const { Chacha20Poly1305 } = await import("@hpke/chacha20poly1305");
  const { XWing } = await import("@hpke/hybridkem-x-wing");
  const v = read("flows/e2ee/tests/vectors/device-envelope.json").xwing.valid;
  const kem = new XWing();
  assert.equal(kem.id, 0x647a);
  const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Chacha20Poly1305() });
  const privateKey = await kem.importKey("raw", unhex(v.skRm), false);
  const publicKey = await kem.importKey("raw", unhex(v.pkRm), true);
  const info = unhex(v.info_bytes);
  const recipient = await suite.createRecipientContext({ recipientKey: { privateKey, publicKey }, enc: unhex(v.enc), info });
  assert.equal(hex(new Uint8Array(await recipient.open(unhex(v.ciphertext + v.tag), new Uint8Array()))), v.secret);
  const sender = await suite.createSenderContext({ recipientPublicKey: publicKey, info });
  const sealed = new Uint8Array(await sender.seal(unhex(v.secret), new Uint8Array()));
  const envelope = { suite: "xwing", enc: b64(new Uint8Array(sender.enc)), ciphertext: b64(sealed.subarray(0, 64)), tag: b64(sealed.subarray(64)) };
  const ask = { namespace: v.namespace, user: v.user, device: v.device_id, suite: "xwing" };
  assert.equal(hex(await e2ee.openOnDevice(unhex(v.skRm), envelope, ask)), v.secret);
});

test("application data", async () => {
  const file = read("flows/e2ee/tests/vectors/app-data.json");
  const v = file.valid;
  const c = v.context;
  const identity = await e2ee.Identity.from(unhex(v.secret), c.user, c.namespace, c.user);
  const sealed = b64(unhex(v.sealed));
  assert.equal(hex(await identity.open(c.purpose, sealed, c.aad)), v.plaintext);
  for (const o of file.do_not_open) {
    const other = await e2ee.Identity.from(unhex(v.secret), o.user, o.namespace, o.user);
    await assert.rejects(other.open(o.purpose, sealed, o.aad), { code: "key" }, JSON.stringify(o));
  }
  const wrong = await e2ee.Identity.from(unhex(file.wrong_secret), c.user, c.namespace, c.user);
  await assert.rejects(wrong.open(c.purpose, sealed, c.aad), { code: "key" });
  const again = await identity.seal("notes", "hello", "note-9");
  assert.notEqual(again, await identity.seal("notes", "hello", "note-9"));
  assert.equal(await identity.openText("notes", again, "note-9"), "hello");
  await assert.rejects(identity.open("notes", again, "note-8"), { code: "key" });
});

test("the secret stays in the module: from() zeroes its input, forget() frees it", async () => {
  const bytes = new Uint8Array(64).fill(5);
  const identity = await e2ee.Identity.from(bytes, "u", "t/v1", "u");
  assert.deepEqual(bytes, new Uint8Array(64), "the caller's copy is zeroed");
  assert.equal(Object.values(identity).some((v) => v instanceof Uint8Array), false, "no secret bytes on the object");
  const sealed = await identity.seal("p", "x");
  await identity.forget();
  await assert.rejects(identity.open("p", sealed), { code: "key" });
});
