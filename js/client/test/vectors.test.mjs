// The TypeScript client against the vectors that the Rust crates generate.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { b64, deviceFingerprint, parseRecoveryKey, recoveryKeyText, unb64 } from "../dist/index.js";
import { recoverySignature, recoveryVerifier } from "../dist/recovery.js";
import * as e2ee from "../dist/e2ee/index.js";

const rust = new URL("../../../rust/", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, rust), "utf8"));
const unhex = (t) => Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16));
const hex = (b) => Buffer.from(b).toString("hex");

e2ee.loadE2eeSync(readFileSync(new URL("../wasm/auth_chad_wasm_bg.wasm", import.meta.url)));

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

test("device fingerprints", async () => {
  for (const f of read("client/tests/vectors/client.json").fingerprints) {
    assert.equal(await deviceFingerprint(f.public_key, f.enc_key), f.fingerprint);
  }
  const { public_key } = read("client/tests/vectors/client.json").fingerprints[0];
  const spaced = public_key.replace(",", ", ");
  await assert.rejects(deviceFingerprint(spaced), { code: "malformed" });
  const offCurve = public_key.replace(/"y":"[^"]+"/, `"y":"${b64(new Uint8Array(32))}"`);
  await assert.rejects(deviceFingerprint(offCurve), { code: "malformed" });
});

test("device envelope", async () => {
  const file = read("flows/e2ee/tests/vectors/device-envelope.json");
  const v = file.valid;
  const ask = { namespace: v.namespace, user: v.user, device: v.device_id };
  assert.equal(hex(await e2ee.deviceInfo(v.namespace, v.user, v.device_id)), v.info_bytes);
  assert.equal(hex(await e2ee.devicePublicKey(unhex(v.skRm))), v.pkRm);
  assert.equal(hex(await e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, ask)), v.secret);
  for (const c of file.do_not_open) {
    const other = { namespace: c.namespace, user: c.user, device: b64(unhex(c.device)) };
    await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), v.envelope_json, other), { code: "key" }, JSON.stringify(c));
  }
  await assert.rejects(e2ee.openOnDevice(unhex(file.wrong_skRm), v.envelope_json, ask), { code: "key" });
  await assert.rejects(e2ee.openOnDevice(unhex(v.skRm), { ...v.envelope_json, tag: "AA" }, ask), { code: "malformed" });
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

test("an identity survives a store and forgets", async () => {
  const { memoryStore } = await import("../dist/index.js");
  const store = memoryStore();
  const identity = await e2ee.Identity.from(new Uint8Array(64).fill(5), "u", "t/v1", "u");
  const sealed = await identity.seal("p", "x");
  await identity.save(store);
  const back = await e2ee.Identity.restore(store);
  assert.equal(await back.openText("p", sealed), "x");
  await back.forget(store);
  assert.equal(await e2ee.Identity.restore(store), null);
  await assert.rejects(back.open("p", sealed), { code: "key" });
});
