// The browser script of the axum adapter (`rust/adapters/axum/js/auth-chad.js`) and its vendored ML-DSA-65: the same
// recovery key verifier and proofs as this client and the Rust vectors.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { b64, linkWarning, parseRecoveryKey, unb64 } from "../dist/index.js";
import { recoveryMessage, recoveryVerifier, recoveryVerifierMldsa, upgradeMessage } from "../dist/recovery.js";

const script = await import("../../../rust/adapters/axum/js/auth-chad.js");
const vendored = (await import("../../../rust/adapters/axum/js/mldsa65.js")).ml_dsa65;
const v = JSON.parse(readFileSync(new URL("../../../rust/client/tests/vectors/client.json", import.meta.url), "utf8")).recovery_key;

const BASE = new URL("../../../rust/adapters/axum/js/", import.meta.url).pathname;
const CREATION = { ceremony: "c", challenge: v.challenge, rp_id: "example.com", rp_name: "Example", user_id: v.user, user_name: "jane", display_name: "Jane Doe", algorithms: [-7], exclude: [] };

/** A fake server for the script: `routes` maps "METHOD path" to an answer. It returns the bodies it received. */
function serve(routes) {
  const seen = {};
  globalThis.fetch = async (url, init) => {
    const path = String(url).slice(BASE.length);
    const name = `${init.method} ${path}`;
    if (!(name in routes)) throw new Error(`unexpected ${name}`);
    seen[name] = init.body === undefined ? undefined : JSON.parse(init.body);
    const answer = routes[name];
    return answer === null ? new Response(null, { status: 204 }) : Response.json(answer);
  };
  return seen;
}

const bytes = (n) => new Uint8Array(n).fill(7).buffer;
Object.defineProperty(globalThis.navigator, "credentials", {
  value: { create: async () => ({ rawId: bytes(16), response: { clientDataJSON: bytes(8), attestationObject: bytes(8) } }) },
});

test("the vendored ML-DSA-65 is the npm package's", () => {
  const seed = new Uint8Array(32).fill(9);
  const ours = vendored.keygen(seed);
  const theirs = ml_dsa65.keygen(seed);
  assert.deepEqual(ours.publicKey, theirs.publicKey);
  const message = new Uint8Array([1, 2, 3]);
  const signature = vendored.sign(message, ours.secretKey, { extraEntropy: false });
  assert.deepEqual(signature, ml_dsa65.sign(message, theirs.secretKey, { extraEntropy: false }));
  assert.ok(ml_dsa65.verify(unb64(v.signature_mldsa), recoveryMessage(v.namespace, v.challenge, v.user), unb64(v.verifier_mldsa)));
  assert.ok(vendored.verify(unb64(v.signature_mldsa), recoveryMessage(v.namespace, v.challenge, v.user), unb64(v.verifier_mldsa)));
});

test("a recovery with the key sends the composite proof of the Rust vector", async () => {
  const seen = serve({ "POST recovery/key/start": { ...CREATION, namespace: v.namespace }, "POST recovery/key/finish": { user: "u" } });
  await script.recoverWithKey({ identifier: "jane", displayName: "Jane Doe", key: v.text.toLowerCase().replaceAll("-", " ") });
  const body = seen["POST recovery/key/finish"];
  assert.equal(body.signature, v.signature, "Ed25519: the same bytes");
  assert.equal(body.verifier_mldsa, v.verifier_mldsa);
  assert.ok(ml_dsa65.verify(unb64(body.signature_mldsa), recoveryMessage(v.namespace, v.challenge, v.user), unb64(v.verifier_mldsa)));
  assert.notEqual(body.signature_mldsa, v.signature_mldsa, "hedged");
  assert.equal(body.ceremony, "c");
});

test("the upgrade signs the upgrade message with both keys", async () => {
  const seen = serve({
    "GET recovery": { namespace: v.namespace, has_key: true, key_composite: false },
    "POST recovery/key/upgrade/start": { ceremony: "u", challenge: v.challenge, user: v.user },
    "POST recovery/key/upgrade/finish": null,
  });
  await script.upgradeRecoveryKey(v.text);
  const body = seen["POST recovery/key/upgrade/finish"];
  assert.equal(body.signature, v.upgrade_signature);
  assert.equal(body.verifier_mldsa, v.verifier_mldsa);
  assert.ok(ml_dsa65.verify(unb64(body.signature_mldsa), upgradeMessage(v.namespace, v.challenge, v.user), unb64(v.verifier_mldsa)));
});

test("a new recovery key and a signup send the composite verifier of the key text", async () => {
  let seen = serve({ "GET recovery": { namespace: v.namespace }, "PUT recovery/key": null });
  const text = await script.newRecoveryKey();
  const key = await parseRecoveryKey(text);
  assert.deepEqual(seen["PUT recovery/key"], { verifier: await recoveryVerifier(v.namespace, key), verifier_mldsa: await recoveryVerifierMldsa(v.namespace, key) });

  seen = serve({ "POST signup/start": { ...CREATION, recovery_key: true, namespace: v.namespace }, "POST signup/finish": { user: "u" } });
  const made = await script.signup({ displayName: "Jane Doe", identifier: "jane" });
  const signed = await parseRecoveryKey(made.recovery_key);
  const body = seen["POST signup/finish"];
  assert.equal(body.recovery_verifier, await recoveryVerifier(v.namespace, signed));
  assert.equal(body.recovery_verifier_mldsa, await recoveryVerifierMldsa(v.namespace, signed));
  assert.equal(unb64(body.recovery_verifier_mldsa).length, 1952);
  assert.equal(b64(unb64(body.recovery_verifier)).length, 43);
});

test("the proof and the verifier come before the passkey prompt", async () => {
  let prompts = 0;
  const create = navigator.credentials.create;
  navigator.credentials.create = async (...args) => (prompts++, create(...args));
  try {
    serve({ "POST recovery/key/start": { ...CREATION, challenge: "!!", namespace: v.namespace } });
    await assert.rejects(script.recoverWithKey({ identifier: "jane", displayName: "Jane Doe", key: v.text }));
    assert.equal(prompts, 0, "a failed proof makes no passkey");
    const seen = serve({ "POST signup/start": { ...CREATION, recovery_key: true, namespace: v.namespace }, "POST signup/finish": { user: "u" } });
    await script.signup({ displayName: "Jane Doe", identifier: "jane" });
    assert.equal(prompts, 1);
    assert.ok(seen["POST signup/finish"].recovery_verifier_mldsa);
  } finally {
    navigator.credentials.create = create;
  }
});

test("a proof goes in the header of its kind, and a login that proves nothing keeps the browser here", async () => {
  assert.deepEqual(script.proofHeaders(), {});
  assert.deepEqual(script.proofHeaders({ state: "s", code: "ab cd" }), { "email-proof": "s:abcd" });
  assert.deepEqual(script.proofHeaders({ external: true }), { "external-proof": "cookie" });
  assert.deepEqual(script.proofHeaders({ state: "s", code: "x", external: true }), { "email-proof": "s:x", "external-proof": "cookie" });
  const went = [];
  globalThis.location = { assign: (to) => went.push(to) };
  serve({ "POST external/apple/start": { redirect: "https://idp.example/go", proves: false } });
  assert.equal(await script.confirmWithProvider("apple", "delete_account"), false);
  assert.deepEqual(went, []);
  assert.equal(await script.confirmWithProvider("apple", "delete_account", { anyway: true }), true);
  assert.deepEqual(went, ["https://idp.example/go"]);
});

test("the script mails the details of a key or a consent", async () => {
  const seen = serve({ "POST confirm/email": { state: "a.b", minutes: 10 } });
  await script.confirmApiKey({ name: "deploy", scopes: ["write"], days: 1 });
  assert.deepEqual(seen["POST confirm/email"], { api_key: { name: "deploy", scopes: ["write"], lifetime: 86400 } });
  await script.confirmConsent({ request: "r1", scopes: ["write"] });
  assert.deepEqual(seen["POST confirm/email"], { connect_app: { request: "r1", scopes: ["write"] } });
  const machine = { userCode: "BCDF-GHJK", fingerprint: "0011-2233-4455-6677-8899" };
  await script.confirmMachine(machine);
  const action = await script.machineAction(machine.userCode, machine.fingerprint);
  assert.deepEqual(seen["POST confirm/email"], { action, approve_machine: { user_code: "BCDF-GHJK" } });
});

test("the script manages keys of a tenant and sends a CAPTCHA answer", async () => {
  const seen = serve({
    "POST confirm/email": { state: "a.b", minutes: 10 },
    "POST tenants/acme/keys": { id: "k", secret: "team_x" },
    "POST sign-in/email": { state: "a.b", minutes: 10 },
    "POST recovery/email": {},
  });
  const ask = { name: "sync", scopes: ["read"], days: 1 };
  await script.confirmTenantKey("acme", ask);
  assert.deepEqual(seen["POST confirm/email"], { tenant_key: { tenant: "acme", name: "sync", scopes: ["read"], lifetime: 86400 } });
  await script.newTenantKey("acme", ask);
  assert.deepEqual(seen["POST tenants/acme/keys"], { name: "sync", scopes: ["read"], lifetime: 86400 });
  await script.signInByEmail("jane@example.com", { captcha: "c" });
  assert.deepEqual(seen["POST sign-in/email"], { address: "jane@example.com", captcha: "c" });
  await script.recoverByEmail("jane@example.com", "c");
  assert.deepEqual(seen["POST recovery/email"], { address: "jane@example.com", captcha: "c" });
});

test("the script rotates and renews keys, and manages keys of an owner", async () => {
  const seen = serve({
    "POST confirm/email": { state: "a.b", minutes: 10 },
    "POST owners/acct%201/keys": { id: "k", secret: "shop_x" },
    "POST owners/acct%201/keys/k/rotate": { id: "k", secret: "shop_y" },
    "POST tenants/acme/keys/k/renew": { id: "k", expires: 1 },
    "POST keys/k/rotate": { id: "k", secret: "own_y" },
  });
  const ask = { label: "live", name: "sync", scopes: ["read"], days: 1 };
  const body = { label: "live", name: "sync", scopes: ["read"], lifetime: 86400 };
  await script.confirmOwnerKey("acct 1", ask);
  assert.deepEqual(seen["POST confirm/email"], { owner_key: { owner: "acct 1", ...body } });
  await script.newOwnerKey("acct 1", ask);
  assert.deepEqual(seen["POST owners/acct%201/keys"], body);
  await script.confirmKeyRotation({ id: "k", overlapDays: 1 / 24, owner: "acct 1" });
  assert.deepEqual(seen["POST confirm/email"], { rotate_key: { id: "k", overlap: 3600, owner: "acct 1" } });
  await script.rotateOwnerKey("acct 1", "k", { overlapDays: 1 / 24 });
  assert.deepEqual(seen["POST owners/acct%201/keys/k/rotate"], { overlap: 3600 });
  await script.confirmKeyRenewal({ id: "k", days: 2, tenant: "acme" });
  assert.deepEqual(seen["POST confirm/email"], { renew_key: { id: "k", lifetime: 172800, tenant: "acme" } });
  await script.renewTenantKey("acme", "k", { days: 2 });
  assert.deepEqual(seen["POST tenants/acme/keys/k/renew"], { lifetime: 172800 });
  await script.rotateApiKey("k", { overlapDays: 0 });
  assert.deepEqual(seen["POST keys/k/rotate"], { overlap: 0 });
});

test("the script warns before a link as the client does", () => {
  for (const [email, relay, address] of [["a@example.com", false, "A@example.com "], ["a@example.com", false, "b@example.com"], [null, false, "a@example.com"], ["x@privaterelay.appleid.com", true, "a@example.com"]]) {
    const ours = linkWarning({ provider: "apple", email, privateRelay: relay, link: "n" }, address);
    assert.equal(script.linkWarning({ provider: "apple", email, private_relay: relay, link: "n" }, address), ours);
  }
});
