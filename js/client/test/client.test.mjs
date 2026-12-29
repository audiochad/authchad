// The client's flows against a fake server and fake passkeys: request shapes, DPoP, renewal, refusals.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { AuthClient, AuthError, b64, browserPasskeys, linkWarning, machineAction, memoryStore, overlapSeconds, ownerKeyAction, parseRecoveryKey, proofHeaders, renewKeyAction, rotateKeyAction, unb64 } from "../dist/index.js";
import { recoveryMessage, recoveryVerifier, recoveryVerifierMldsa, upgradeMessage } from "../dist/recovery.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as e2ee from "../dist/e2ee/index.js";

e2ee.loadE2eeSync(readFileSync(new URL("../wasm/auth_chad_wasm_bg.wasm", import.meta.url)));

const ORIGIN = "https://api.example.com";
const NAMESPACE = "example/v1";
const USER = b64(new Uint8Array(16).fill(1));
const vectors = JSON.parse(readFileSync(new URL("../../../rust/client/tests/vectors/client.json", import.meta.url), "utf8"));

const json = (status, body, headers = {}) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

/** A fake server: `routes` maps "METHOD /path" to a handler of the parsed request. It records every request. */
function server(routes, { nonce } = {}) {
  const seen = [];
  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    const headers = new Headers(init.headers);
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    const req = { method: init.method ?? "GET", path: u.pathname + u.search, headers, body, init };
    seen.push(req);
    if (nonce && headers.has("dpop") && (await claims(headers.get("dpop"))).nonce !== nonce) {
      return json(401, { error: "use_dpop_nonce" }, { "dpop-nonce": nonce });
    }
    const handler = routes[`${req.method} ${u.pathname}`];
    if (!handler) return json(404, { error: "not_found" });
    const out = await handler(req);
    return out instanceof Response ? out : json(200, out);
  };
  return { fetch, seen };
}

async function claims(proof) {
  const [h, c, s] = proof.split(".");
  const header = JSON.parse(new TextDecoder().decode(unb64(h)));
  const key = await crypto.subtle.importKey("jwk", header.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64(s), new TextEncoder().encode(`${h}.${c}`));
  assert.ok(ok, "the proof's signature verifies");
  assert.equal(header.typ, "dpop+jwt");
  assert.equal(header.alg, "ES256");
  assert.deepEqual(Object.keys(header.jwk).sort(), ["crv", "kty", "x", "y"]);
  return { ...JSON.parse(new TextDecoder().decode(unb64(c))), jkt: header.jwk.x };
}

const creation = { ceremony: "c1", challenge: b64(new Uint8Array(32)), user_id: USER, user_name: "jane", display_name: "Jane Doe", rp_id: "example.com", rp_name: "Example", algorithms: [-7, -8], exclude: [] };
const request = { ceremony: "c2", challenge: b64(new Uint8Array(32).fill(2)), rp_id: "example.com" };

/** Fake passkeys with a fixed PRF output for each credential. */
function passkeys({ prfAtCreate = true } = {}) {
  const calls = [];
  const prf = (id) => new Uint8Array(32).fill(id.length);
  return {
    calls,
    async create(o, input) {
      calls.push(["create", o.ceremony, input && new TextDecoder().decode(input)]);
      const credential = { id: b64(new Uint8Array([7, 7, 7])), client_data_json: "e30", attestation_object: "oA" };
      return { credential, prf: input && prfAtCreate ? prf(credential.id) : undefined };
    },
    async get(o, input) {
      calls.push(["get", o.ceremony, input && new TextDecoder().decode(input)]);
      const credential = { id: b64(new Uint8Array([7, 7, 7])), user_handle: USER, client_data_json: "e30", authenticator_data: "AA", signature: "AA" };
      return { credential, prf: input ? prf(credential.id) : undefined };
    },
    async prf(credential, input, rpId) {
      calls.push(["prf", b64(credential), new TextDecoder().decode(input), rpId]);
      return prf(b64(credential));
    },
  };
}

const opened = (token) => ({ user: USER, session: "s1", expires_in: 900, ...(token ? { access_token: token } : {}) });

test("cookie signup sends a recovery verifier and returns the key once", async () => {
  let finish;
  const s = server({
    "POST /auth/signup/start": () => ({ ...creation, recovery_key: true, namespace: NAMESPACE }),
    "POST /auth/signup/finish": (r) => ((finish = r.body), opened()),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const { session, recoveryKey } = await client.signup({ displayName: "Jane Doe", identifier: "jane", invite: "inv", app: { plan: "free" } });
  assert.equal(session.user, USER);
  assert.deepEqual(s.seen[0].body, { display_name: "Jane Doe", identifier: "jane", invite: "inv" });
  assert.equal(finish.ceremony, "c1");
  assert.deepEqual(finish.app, { plan: "free" });
  assert.equal(finish.recovery_verifier, await recoveryVerifier(NAMESPACE, await parseRecoveryKey(recoveryKey)));
  assert.equal(finish.recovery_verifier_mldsa, await recoveryVerifierMldsa(NAMESPACE, await parseRecoveryKey(recoveryKey)));
  assert.equal(unb64(finish.recovery_verifier_mldsa).length, 1952);
  for (const r of s.seen) {
    assert.equal(r.init.credentials, "same-origin");
    assert.equal(r.headers.has("dpop"), false);
  }
});

test("dpop: the nonce, the proof, the token and its renewal", async () => {
  let tokens = 0;
  const s = server(
    {
      "POST /auth/login/start": () => request,
      "POST /auth/login/finish": () => ({ ...opened(`t${++tokens}`), expires_in: 20 }),
      "POST /auth/session": () => opened(`t${++tokens}`),
      "GET /auth/sessions": () => [{ id: "s1", tenant: "root", kind: "browser", created: 1, renewed: 2, current: true, view: false, passkey: "BwcH" }],
    },
    { nonce: "n1" },
  );
  const client = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys() });
  assert.equal(client.binding, "dpop");
  assert.equal(await client.session(), null, "no call without a session");
  assert.equal(s.seen.length, 0);
  await client.login();
  assert.deepEqual([s.seen[0].path, s.seen[1].path], ["/auth/login/start", "/auth/login/start"], "retried with the nonce");
  assert.equal((await claims(s.seen[0].headers.get("dpop"))).nonce, undefined);
  assert.equal((await claims(s.seen[1].headers.get("dpop"))).nonce, "n1");
  const rows = await client.sessions();
  assert.equal(rows[0].passkey, "BwcH");
  const paths = s.seen.map((r) => `${r.method} ${r.path}`);
  assert.deepEqual(paths.slice(-2), ["POST /auth/session", "GET /auth/sessions"], "a token that ends soon is renewed first");
  const last = s.seen.at(-1);
  const c = await claims(last.headers.get("dpop"));
  assert.equal(c.htm, "GET");
  assert.equal(c.htu, `${ORIGIN}/auth/sessions`);
  assert.equal(c.nonce, "n1");
  assert.equal(c.ath, b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("t2")))));
  assert.equal(last.headers.get("authorization"), "DPoP t2");
  assert.equal(last.init.credentials, "omit");
  const keys = new Set(await Promise.all(s.seen.map(async (r) => (await claims(r.headers.get("dpop"))).jkt)));
  assert.equal(keys.size, 1, "one session key");
});

test("dpop: a session in a store survives a new client", async () => {
  const store = memoryStore();
  const s = server({
    "POST /auth/login/start": () => request,
    "POST /auth/login/finish": () => opened("t1"),
    "GET /auth/session": () => ({ user: USER, tenant: "root", session: "s1", proved_at: 5 }),
    "DELETE /auth/session": () => new Response(null, { status: 204 }),
  });
  const first = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys(), store });
  await first.login();
  const second = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys(), store });
  assert.deepEqual(await second.session(), { user: USER, tenant: "root", session: "s1", provedAt: 5, method: null });
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t1");
  const proofs = await Promise.all(s.seen.slice(-2).map((r) => claims(r.headers.get("dpop"))));
  assert.equal(proofs[0].jkt, proofs[1].jkt, "the same key after a reload");
  await second.logout();
  assert.equal(await store.get(`auth-chad/session/${ORIGIN}/auth`), undefined);
  assert.equal(await second.session(), null);
});

test("a fresh login: step_up_required, then stepUp and again", async () => {
  let fresh = false;
  const s = server({
    "POST /auth/step-up/start": (r) => (assert.deepEqual(r.body, { action: "danger" }), request),
    "POST /auth/step-up/finish": (r) => ((fresh = r.body.action === "danger"), new Response(null, { status: 204 })),
    "POST /danger": () => (fresh ? { ok: true } : json(401, { error: "step_up_required" })),
  });
  const keys = passkeys();
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: keys });
  const danger = async () => {
    const res = await client.fetch("/danger", { method: "POST" });
    if (!res.ok) throw new AuthError((await res.json()).error, res.status);
    return res.json();
  };
  await assert.rejects(danger(), { code: "step_up_required", status: 401 });
  assert.deepEqual(await client.withStepUp("danger", danger), { ok: true });
  assert.deepEqual(keys.calls, [["get", "c2", undefined]]);
});

test("refusals keep their code and message", async () => {
  const s = server({
    "GET /auth/passkeys": () => json(403, { error: "frozen", message: "Changes resume at noon." }),
    "GET /auth/devices": () => new Response("<html>", { status: 502 }),
    "DELETE /auth/passkeys/AQI": () => json(409, { error: "last_passkey" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch });
  await assert.rejects(client.passkeyList(), (e) => e instanceof AuthError && e.code === "frozen" && e.serverMessage === "Changes resume at noon.");
  await assert.rejects(client.devices(), { code: "unavailable", status: 502 });
  await assert.rejects(client.removePasskey("AQI"), { code: "last_passkey", status: 409 });
  const down = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: async () => { throw new TypeError("offline"); } });
  await assert.rejects(down.passkeyList(), { code: "network" });
});

test("a device rename sends the name", async () => {
  let renamed;
  const s = server({
    "PATCH /auth/devices/AwMD": (r) => ((renamed = r.body), new Response(null, { status: 204 })),
    "PATCH /auth/devices/BAQE": () => json(400, { error: "invalid_request" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch });
  await client.renameDevice("AwMD", "work laptop");
  assert.deepEqual(renamed, { name: "work laptop" });
  assert.equal(s.seen.at(-1).method, "PATCH");
  await assert.rejects(client.renameDevice("BAQE", ""), { code: "invalid_request", status: 400 });
});

test("a device request: the fingerprint is computed here", async () => {
  const f = vectors.fingerprints[4];
  const waiting = { device: b64(new Uint8Array(16).fill(3)), name: "laptop", public_key: f.public_key, enc_key: f.enc_key, enc_suite: "xwing", again: false, scope: "user", data: "", ip: null, created: 1 };
  let approved;
  const s = server({
    "GET /auth/device/ABCD-EFGH": () => ({ ...waiting, fingerprint: f.fingerprint }),
    "GET /auth/device/LIAR-LIAR": () => ({ ...waiting, fingerprint: "0000-0000-0000-0000-0000" }),
    "POST /auth/device/ABCD-EFGH/approve": (r) => ((approved = r.body), new Response(null, { status: 204 })),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, namespace: NAMESPACE });
  const w = await client.waitingDevice("ABCD-EFGH");
  assert.equal(w.fingerprint, f.fingerprint);
  assert.equal(w.encKey, f.enc_key);
  assert.equal(w.encSuite, "xwing");
  assert.equal(w.again, false);
  await assert.rejects(client.waitingDevice("LIAR-LIAR"), { code: "fingerprint_mismatch" });

  const deviceKey = new Uint8Array(32).fill(9);
  const withKey = { ...w, encKey: b64(await e2ee.devicePublicKey(deviceKey, "xwing")) };
  const secret = new Uint8Array(64).fill(4);
  const identity = await e2ee.Identity.from(new Uint8Array(secret), USER, NAMESPACE, USER);
  await e2ee.approveUserDevice(client, "ABCD-EFGH", withKey, identity, { note: 1 });
  assert.equal(approved.machine, false);
  assert.deepEqual(approved.app, { note: 1 });
  assert.equal(approved.envelope.suite, "xwing");
  const opened = await e2ee.openOnDevice(deviceKey, approved.envelope, { namespace: NAMESPACE, user: USER, device: w.device, suite: "xwing" });
  assert.deepEqual(opened, secret);
});

test("e2ee: signup seals, login opens, recovery opens and seals again", async () => {
  const stored = {};
  const s = server({
    "POST /auth/signup/start": () => ({ ...creation, recovery_key: true, namespace: NAMESPACE }),
    "POST /auth/signup/finish": (r) => {
      Object.assign(stored, r.body.e2ee);
      return opened();
    },
    "POST /auth/login/start": () => request,
    "POST /auth/login/finish": () => ({ ...opened(), envelope: stored.envelope }),
    "POST /auth/recovery/key/start": () => ({ ...creation, namespace: NAMESPACE, envelope: stored.recovery_envelope }),
    "POST /auth/recovery/key/finish": (r) => {
      stored.after = r.body;
      return opened();
    },
  });
  const keys = passkeys({ prfAtCreate: false });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: keys, namespace: NAMESPACE });
  const up = await e2ee.signup(client, { displayName: "Jane Doe", identifier: "jane", captcha: "answer" });
  assert.equal(s.seen[0].body.captcha, "answer");
  assert.equal(stored.recovery_verifier, await recoveryVerifier(NAMESPACE, await parseRecoveryKey(up.recoveryKey)));
  assert.equal(stored.recovery_verifier_mldsa, await recoveryVerifierMldsa(NAMESPACE, await parseRecoveryKey(up.recoveryKey)));
  assert.deepEqual(keys.calls.map((c) => c[0]), ["create", "prf"], "a second prompt when creation gave no PRF output");
  assert.equal(keys.calls[1][3], creation.rp_id, "the second prompt has the ceremony's RP ID");
  assert.equal(keys.calls[0][2], `${NAMESPACE}/passkey-prf`);
  const note = await up.identity.seal("notes", "only mine", "n1");

  const { identity } = await e2ee.login(client);
  assert.equal(await identity.openText("notes", note, "n1"), "only mine");

  const back = await e2ee.recoverWithKey(client, { identifier: "jane", displayName: "Jane Doe", key: up.recoveryKey });
  assert.equal(await back.identity.openText("notes", note, "n1"), "only mine");
  assert.ok(stored.after.signature && stored.after.envelope.salt);
  const message = recoveryMessage(NAMESPACE, creation.challenge, USER);
  assert.equal(stored.after.verifier_mldsa, stored.recovery_verifier_mldsa, "the composite's key");
  assert.ok(ml_dsa65.verify(unb64(stored.after.signature_mldsa), message, unb64(stored.after.verifier_mldsa)));
  stored.envelope = stored.after.envelope;
  const again = await e2ee.login(client);
  assert.equal(await again.identity.openText("notes", note, "n1"), "only mine");

  await assert.rejects(client.recoverWithKey({ identifier: "jane", displayName: "Jane Doe", key: up.recoveryKey }), { code: "unsupported" });
  const plain = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: keys });
  await assert.rejects(e2ee.login(plain), { code: "unsupported" });
});

test("the browser's second PRF prompt names the RP ID", async () => {
  let asked;
  const credentials = {
    async get({ publicKey }) {
      asked = publicKey;
      return { getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(1).buffer } } }) };
    },
  };
  const before = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", { value: { credentials }, configurable: true });
  try {
    const out = await browserPasskeys.prf(Uint8Array.from([7, 7, 7]), new TextEncoder().encode("x"), "example.com");
    assert.equal(out.length, 32);
    assert.equal(asked.rpId, "example.com");
    assert.deepEqual(new Uint8Array(asked.allowCredentials[0].id), Uint8Array.from([7, 7, 7]));
  } finally {
    if (before) Object.defineProperty(globalThis, "navigator", before);
    else delete globalThis.navigator;
  }
});

test("fetch refuses another origin, with both bindings", async () => {
  const s = server({ "POST /auth/login/start": () => request, "POST /auth/login/finish": () => opened("t1") });
  const dpop = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys() });
  await dpop.login();
  const before = s.seen.length;
  for (const url of ["https://evil.example/steal", "//evil.example/x", "http://api.example.com/x"]) {
    await assert.rejects(dpop.fetch(url), { code: "other_origin" }, url);
  }
  const cookie = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch });
  await assert.rejects(cookie.fetch("https://evil.example/x"), { code: "other_origin" });
  assert.equal(s.seen.length, before, "nothing was sent");
  assert.equal((await dpop.fetch(`${ORIGIN}/auth/login/start`, { method: "POST" })).status, 200, "the server's own origin works");
});

test("htu is the URL as the server sees it: no query, encoded, without dot segments", async () => {
  const s = server({ "POST /auth/login/start": () => request, "POST /auth/login/finish": () => opened("t1"), "GET /a%20b/d": () => ({}) });
  const client = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys() });
  await client.login();
  await client.fetch("/a b/./c/../d?q=1#f");
  const last = s.seen.at(-1);
  assert.equal(last.path, "/a%20b/d?q=1");
  assert.equal((await claims(last.headers.get("dpop"))).htu, `${ORIGIN}/a%20b/d`);
});

test("two servers share a store without overwriting each other", async () => {
  const store = memoryStore();
  const make = (origin, token) => {
    const s = server({
      "POST /auth/login/start": () => request,
      "POST /auth/login/finish": () => opened(token),
      "GET /auth/session": () => ({ user: USER, tenant: "root", session: token, proved_at: 1 }),
    });
    return { s, client: () => new AuthClient({ baseUrl: origin, fetch: s.fetch, passkeys: passkeys(), store }) };
  };
  const a = make("https://a.example.com", "ta");
  const b = make("https://b.example.com", "tb");
  await a.client().login();
  await b.client().login();
  await a.client().session();
  await b.client().session();
  assert.equal(a.s.seen.at(-1).headers.get("authorization"), "DPoP ta");
  assert.equal(b.s.seen.at(-1).headers.get("authorization"), "DPoP tb");
});

test("a saved identity lives only as long as its session", async () => {
  let session = "s1";
  const s = server({
    "POST /auth/login/start": () => request,
    "POST /auth/login/finish": () => ({ ...opened("t1"), session }),
    "GET /auth/session": () => ({ user: USER, tenant: "root", session, proved_at: 1 }),
    "DELETE /auth/session": () => new Response(null, { status: 204 }),
  });
  const store = memoryStore();
  const client = new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys(), store, namespace: NAMESPACE });
  await client.login();
  const identity = await e2ee.Identity.from(new Uint8Array(64).fill(3), USER, NAMESPACE, USER, "s1");
  const sealed = await identity.seal("p", "kept");
  await identity.save(client);
  const key = client.storageKey("identity");
  assert.equal(key, `auth-chad/identity/${ORIGIN}/auth`);
  const back = await e2ee.Identity.restore(client);
  assert.equal(await back.openText("p", sealed), "kept");

  session = "s2";
  assert.equal(await e2ee.Identity.restore(client), null, "another session gets nothing");
  assert.equal(await store.get(key), undefined, "and the copy is deleted");

  session = "s1";
  await identity.save(client);
  await client.logout();
  assert.equal(await store.get(key), undefined, "logout deletes it");
});

test("a signed-in person makes the recovery key's verifier composite", async () => {
  const challenge = b64(new Uint8Array(32).fill(9));
  let finish;
  const s = server({
    "POST /auth/recovery/key/upgrade/start": () => ({ ceremony: "u1", challenge, user: USER }),
    "POST /auth/recovery/key/upgrade/finish": (r) => ((finish = r.body), new Response(null, { status: 204 })),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys(), namespace: NAMESPACE });
  const text = vectors.recovery_key.text;
  await client.upgradeRecoveryKey(text);
  const key = await parseRecoveryKey(text);
  assert.equal(finish.ceremony, "u1");
  assert.equal(finish.verifier_mldsa, vectors.recovery_key.verifier_mldsa);
  const message = upgradeMessage(NAMESPACE, challenge, USER);
  assert.ok(ml_dsa65.verify(unb64(finish.signature_mldsa), message, unb64(finish.verifier_mldsa)));
  const ed = await crypto.subtle.importKey("raw", unb64(await recoveryVerifier(NAMESPACE, key)), "Ed25519", false, ["verify"]);
  assert.ok(await crypto.subtle.verify("Ed25519", ed, unb64(finish.signature), message));
  await assert.rejects(client.upgradeRecoveryKey("nope"), { code: "recovery_key_invalid" });
});

test("email links: the token or the code opens a session bound to the client's key", async () => {
  const s = server({
    "POST /auth/sign-in/email": () => ({ state: "st", minutes: 10 }),
    "POST /auth/sign-in/email/finish": (r) => (r.body.address === "other@example.com" ? json(400, { error: "unconfirmed" }) : opened("t1")),
    "POST /auth/sign-in/email/peek": (r) => (r.body.token === "tok" ? { address: "j•••@example.com" } : json(400, { error: "ceremony_invalid" })),
    "GET /auth/session": () => ({ user: USER, tenant: "root", session: "s1", proved_at: null, method: "email_link" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, passkeys: passkeys() });
  const { state } = await client.signInByEmail("jane@example.com");
  assert.equal((await client.signInWithCode({ state, code: "ABCD-EFGH" })).user, USER);
  assert.deepEqual(s.seen.at(-1).body, { state: "st", code: "ABCD-EFGH", app: null });
  assert.ok(s.seen.at(-1).headers.has("dpop"));
  assert.equal((await client.session()).method, "email_link");
  await client.signInWithLink({ token: "tok", state, app: { invite: "i" } });
  assert.deepEqual(s.seen.at(-1).body, { token: "tok", state: "st", app: { invite: "i" } });
  await assert.rejects(client.signInWithLink({ token: "tok", address: "other@example.com" }), { code: "unconfirmed" });
  assert.equal(await client.peekLink("tok"), "j•••@example.com");
  assert.deepEqual(s.seen.at(-1).body, { token: "tok" });
  await assert.rejects(client.peekLink("used"), { code: "ceremony_invalid" });
  await client.signInWithLink({ token: "tok" });
  assert.deepEqual(s.seen.at(-1).body, { token: "tok", app: null });
});

test("a login at another provider waits for a mail, and the sign-in links it only with the person's word", async () => {
  const s = server({
    "GET /auth/external/waiting": () => ({ provider: "apple", email: "j@privaterelay.appleid.com", private_relay: true, link: "n1" }),
    "POST /auth/sign-in/email": () => ({ state: "st", minutes: 10 }),
    "POST /auth/sign-in/email/finish": (r) => ({ ...(r.body.link ? { link: "linked" } : {}), user: USER, session: "s1", expires_in: 60 }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const waiting = await client.waitingLogin();
  assert.deepEqual(waiting, { provider: "apple", email: "j@privaterelay.appleid.com", privateRelay: true, link: "n1" });
  const { state } = await client.signInByEmail("jane@example.com", { link: waiting.link });
  assert.deepEqual(s.seen.at(-1).body, { address: "jane@example.com", link: "n1" });
  assert.equal((await client.signInWithLink({ token: "tok", state, link: waiting.link })).link, "linked");
  assert.equal((await client.signInWithCode({ state, code: "ABCDEFGH" })).link, undefined, "the person said no");
  assert.equal(linkWarning(waiting, "jane@example.com"), "private_relay");
  const google = { provider: "google", email: "Jane@example.com", privateRelay: false, link: "n2" };
  assert.deepEqual([linkWarning(google, " jane@example.com"), linkWarning(google, "bob@example.com")], [null, "other_address"]);
  assert.equal(linkWarning({ ...google, email: null }, "jane@example.com"), "no_address");
});

test("an emailed proof goes in its header, for the first passkey and a deletion", async () => {
  let added;
  const s = server({
    "POST /auth/confirm/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/passkeys/start": () => ({ ...creation, recovery_key: true, namespace: NAMESPACE }),
    "POST /auth/passkeys": (r) => ((added = r.body), opened()),
    "POST /auth/me/delete": () => new Response(null, { status: 204 }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const { state } = await client.confirmByEmail("add_passkey");
  assert.deepEqual(s.seen.at(-1).body, { action: "add_passkey" });
  const proof = { state, code: " abcd-efgh " };
  const { recoveryKey } = await client.addPasskey({ userName: "jane", displayName: "Jane Doe", proof });
  assert.equal(s.seen[1].headers.get("email-proof"), "a.b:abcdefgh");
  assert.equal(s.seen[2].headers.has("email-proof"), false, "the ceremony carries the permission");
  assert.equal(added.recovery_verifier, await recoveryVerifier(NAMESPACE, await parseRecoveryKey(recoveryKey)));
  await client.deleteAccount("jane@example.com", undefined, proof);
  assert.equal(s.seen.at(-1).headers.get("email-proof"), "a.b:abcdefgh");
  assert.deepEqual(proofHeaders(), {});
});

test("passwords: sign-in, signup, a proof in its header, and the change", async () => {
  let ended = false;
  const s = server({
    "POST /auth/sign-in/password": (r) =>
      r.body.password === "correct horse battery staple" ? { ...opened("t1"), device_token: `device-${r.body.identifier}` } : json(400, { error: "wrong_credentials" }),
    "POST /auth/signup/password": (r) => (r.body.password.length < 15 ? json(400, { error: "weak_password" }) : opened("t2")),
    "POST /auth/confirm/password": (r) => ({ proof: `sealed-${r.body.action}` }),
    "GET /auth/me/password": () => ({ created: 1, changed: 2 }),
    "PUT /auth/me/password": () => new Response(null, { status: 204 }),
    "DELETE /auth/me/password": () => ({ session_ended: ended }),
    "GET /auth/session": () => ({ user: USER, tenant: "root", session: "s1", proved_at: null, method: "password" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, passkeys: passkeys() });
  await assert.rejects(client.signInWithPassword({ identifier: "jane", password: "wrong" }), { code: "wrong_credentials" });
  const session = await client.signInWithPassword({ identifier: "jane", password: "correct horse battery staple" });
  assert.equal(session.user, USER);
  assert.ok(s.seen.at(-1).headers.has("dpop"), "the session is bound to the client's key");
  assert.deepEqual(s.seen.at(-1).body, { identifier: "jane", password: "correct horse battery staple" });
  assert.equal((await client.session()).method, "password");
  await client.signInWithPassword({ identifier: "jane", password: "correct horse battery staple" });
  assert.equal(s.seen.at(-1).body.device_token, "device-jane", "the device token of the identifier goes back");
  await client.signInWithPassword({ identifier: "john", password: "correct horse battery staple" });
  assert.equal(s.seen.at(-1).body.device_token, undefined, "no token of another identifier");
  const stored = await client.store.get(client.storageKey("device"));
  assert.deepEqual(Object.values(stored), ["device-jane", "device-john"]);
  assert.ok(Object.keys(stored).every((k) => /^[A-Za-z0-9_-]{43}$/.test(k)), "the store keeps a hash, not the identifier");
  await client.signInWithPassword({ identifier: " Jane@Example.com", password: "correct horse battery staple" });
  await client.signInWithPassword({ identifier: "jane@example.com", password: "correct horse battery staple" });
  assert.equal(s.seen.at(-1).body.device_token, "device- Jane@Example.com", "an address as its lookup key");
  await client.forgetDevice("JANE@example.com");
  await client.signInWithPassword({ identifier: "jane@example.com", password: "correct horse battery staple" });
  assert.equal(s.seen.at(-1).body.device_token, undefined, "forgotten");
  await client.forgetDevice();
  assert.equal(await client.store.get(client.storageKey("device")), undefined);
  await assert.rejects(client.signUpWithPassword({ identifier: "jane", displayName: "Jane Doe", password: "short" }), { code: "weak_password" });
  await client.signUpWithPassword({ identifier: "jane", displayName: "Jane Doe", password: "a long enough passphrase", invite: "i" });
  assert.deepEqual(s.seen.at(-1).body, { identifier: "jane", display_name: "Jane Doe", password: "a long enough passphrase", invite: "i", app: null });
  const proof = await client.confirmWithPassword("set_password", "correct horse battery staple");
  assert.deepEqual(proof, { passwordProof: "sealed-set_password" });
  assert.deepEqual(proofHeaders(proof), { "password-proof": "sealed-set_password" });
  await client.setPassword("a new and longer passphrase", proof);
  assert.equal(s.seen.at(-1).headers.get("password-proof"), "sealed-set_password");
  assert.deepEqual(s.seen.at(-1).body, { password: "a new and longer passphrase" });
  assert.deepEqual(await client.passwordStatus(), { created: 1, changed: 2 });
  await client.removePassword(await client.confirmWithPassword("remove_password", "a new and longer passphrase"));
  assert.equal(s.seen.at(-1).method, "DELETE");
  assert.equal(s.seen.at(-1).headers.get("password-proof"), "sealed-remove_password");
  assert.equal(await client.hasSession(), true, "another session than one of the password stays");
  ended = true;
  await client.removePassword(await client.confirmWithPassword("remove_password", "a new and longer passphrase"));
  assert.equal(await client.hasSession(), false, "the server ended this session: the client forgets it");
  assert.equal(await client.store.get(client.storageKey("session")), undefined);
  const none = server({});
  const bare = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: none.fetch, passkeys: passkeys() });
  assert.equal(await bare.passwordStatus(), null, "no password, or passwords off");
  const off = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: async () => new Response(null, { status: 404 }), passkeys: passkeys() });
  assert.equal(await off.passwordStatus(), null, "an empty 404: the routes are not there");
  await assert.rejects(off.signInWithPassword({ identifier: "jane", password: "x" }), { code: "not_found" });
});

test("totp: a right password asks for a code, and the code opens the session", async () => {
  const s = server({
    "POST /auth/sign-in/password": () => ({ totp_required: true, state: "second", expires_in: 300, device_token: "device-jane" }),
    "POST /auth/sign-in/totp": (r) => (r.body.code === "123456" ? opened("t1") : json(400, { error: "wrong_totp" })),
    "GET /auth/me/totp": () => ({ created: 1, confirmed: null }),
    "POST /auth/me/totp": () => json(201, { uri: "otpauth://totp/Example:jane?secret=AAAA", secret: "AAAA" }),
    "PUT /auth/me/totp": (r) => (r.body.code === "123456" ? opened("t2") : json(400, { error: "wrong_totp" })),
    "DELETE /auth/me/totp": () => new Response(null, { status: 204 }),
    "GET /auth/session": () => ({ user: USER, tenant: "root", session: "s1", proved_at: null, method: "password_totp" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, passkeys: passkeys() });
  const first = await client.signInWithPassword({ identifier: "jane", password: "correct horse battery staple" });
  assert.deepEqual(first, { totpRequired: true, state: "second", expiresIn: 300 });
  assert.equal(await client.hasSession(), false, "no session after the password alone");
  assert.deepEqual(Object.values(await client.store.get(client.storageKey("device"))), ["device-jane"], "the device token stays");
  await assert.rejects(client.signInWithTotp("second", "000000"), { code: "wrong_totp" });
  const session = await client.signInWithTotp("second", "123456");
  assert.equal(session.user, USER);
  assert.ok(s.seen.at(-1).headers.has("dpop"), "the session is bound to the client's key");
  assert.deepEqual(s.seen.at(-1).body, { state: "second", code: "123456" });
  assert.equal((await client.session()).method, "password_totp");
  assert.deepEqual(await client.totpStatus(), { created: 1, confirmed: null });
  const enrolled = await client.startTotp({ passwordProof: "sealed-set_totp" });
  assert.deepEqual(enrolled, { uri: "otpauth://totp/Example:jane?secret=AAAA", secret: "AAAA" });
  assert.equal(s.seen.at(-1).headers.get("password-proof"), "sealed-set_totp");
  await assert.rejects(client.confirmTotp("000000"), { code: "wrong_totp" });
  await client.confirmTotp("123456");
  assert.deepEqual(s.seen.at(-1).body, { code: "123456" });
  await client.totpStatus();
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t2", "the new session replaced the password session");
  await client.removeTotp({ state: "a.b", code: "abcd-efgh" });
  assert.equal(s.seen.at(-1).method, "DELETE");
  assert.equal(s.seen.at(-1).headers.get("email-proof"), "a.b:abcdefgh");
  const off = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: async () => new Response(null, { status: 404 }), passkeys: passkeys() });
  assert.equal(await off.totpStatus(), null, "TOTP off: the routes are not there");
  const asked = server({ "GET /auth/session": () => ({ user: USER, tenant: "root", session: "s1", proved_at: null, method: "password", totp_missing: true }) });
  const marked = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: asked.fetch, passkeys: passkeys() });
  assert.equal((await marked.session()).totpMissing, true, "required, and the account has none");
  assert.equal("totpMissing" in (await client.session()), false, "absent otherwise");
});

test("a mail for a key or a consent sends its details, and the key its proof", async () => {
  const s = server({
    "POST /auth/confirm/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/keys": () => ({ id: "k", secret: "test_x" }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const ask = { name: "deploy", scopes: ["write"], days: 1 };
  const { state } = await client.confirmApiKey(ask);
  assert.deepEqual(s.seen.at(-1).body, { api_key: { name: "deploy", scopes: ["write"], lifetime: 86400 } });
  await client.newApiKey(ask, { state, code: "abcd-efgh" });
  assert.equal(s.seen.at(-1).headers.get("email-proof"), "a.b:abcdefgh");
  await client.confirmConsent({ userCode: "BCDF-GHJK", scopes: ["write"] });
  assert.deepEqual(s.seen.at(-1).body, { connect_app: { user_code: "BCDF-GHJK", scopes: ["write"] } });
});

test("a machine takes a proof of its code and its fingerprint", async () => {
  const f = vectors.fingerprints.find((v) => v.enc_key === null);
  const waiting = { device: "d", name: "cli", public_key: f.public_key, scope: "jobs", data: "", created: 1 };
  const s = server({
    "GET /auth/device/BCDF-GHJK": (r) => (r.path.endsWith("?machine=true") ? { ...waiting, kind: "machine", needs_fresh: true } : waiting),
    "POST /auth/confirm/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/device/BCDF-GHJK/approve": () => new Response(null, { status: 204 }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const old = await client.waitingDevice("BCDF-GHJK");
  assert.ok(!("kind" in old) && !("needsFresh" in old), "a server without the option");
  const w = await client.waitingDevice("BCDF-GHJK", { machine: true });
  assert.deepEqual([w.kind, w.needsFresh], ["machine", true]);
  const { state } = await client.confirmMachine({ userCode: "BCDF-GHJK", fingerprint: w.fingerprint });
  const action = await machineAction("bcdfghjk", w.fingerprint);
  assert.deepEqual(s.seen.at(-1).body, { action, approve_machine: { user_code: "BCDF-GHJK" } });
  await client.approveDevice("BCDF-GHJK", { machine: true, proof: { state, code: "abcd-efgh" } });
  assert.deepEqual(s.seen.at(-1).body, { machine: true, app: null });
  assert.equal(s.seen.at(-1).headers.get("email-proof"), "a.b:abcdefgh");
});

test("a key of a tenant names the tenant, and a CAPTCHA answer goes in the body", async () => {
  const s = server({
    "POST /auth/confirm/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/tenants/acme/keys": () => ({ id: "k", secret: "team_x" }),
    "GET /auth/tenants/acme/keys": () => [{ id: "k" }],
    "DELETE /auth/tenants/acme/keys/k": () => new Response(null, { status: 204 }),
    "POST /auth/sign-in/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/signup/code/start": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/recovery/email": () => new Response(null, { status: 202 }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const ask = { name: "sync", scopes: ["read"], days: 366 };
  const { state } = await client.confirmTenantKey("acme", ask);
  assert.deepEqual(s.seen.at(-1).body, { tenant_key: { tenant: "acme", name: "sync", scopes: ["read"], lifetime: 31622400 } });
  await client.newTenantKey("acme", ask, { state, code: "abcd-efgh" });
  assert.deepEqual(s.seen.at(-1).body, { name: "sync", scopes: ["read"], lifetime: 31622400 });
  assert.equal(s.seen.at(-1).headers.get("email-proof"), "a.b:abcdefgh");
  assert.deepEqual(await client.tenantKeys("acme"), [{ id: "k" }]);
  await client.endTenantKey("acme", "k");
  await client.signInByEmail("jane@example.com", { captcha: "c" });
  assert.deepEqual(s.seen.at(-1).body, { address: "jane@example.com", captcha: "c" });
  for (const send of [() => client.signupCodeStart("jane@example.com", "c"), () => client.recoverByEmail("jane@example.com", "c")]) {
    await send();
    assert.deepEqual(s.seen.at(-1).body, { address: "jane@example.com", captcha: "c" });
  }
});

test("a key of an owner has a label, and every kind of key rotates and renews on its own path", async () => {
  const rotated = { id: "k/1", secret: "shop_live_x", expires: 9, overlap_until: 5 };
  const routes = ["", "/tenants/acme", "/owners/acct%3A7"].flatMap((of) => [
    [`POST /auth${of}/keys/k%2F1/rotate`, () => rotated],
    [`POST /auth${of}/keys/k%2F1/renew`, () => ({ id: "k/1", expires: 9 })],
  ]);
  const s = server({
    ...Object.fromEntries(routes),
    "POST /auth/confirm/email": () => ({ state: "a.b", minutes: 10 }),
    "POST /auth/owners/acct%3A7/keys": () => ({ id: "k", secret: "shop_live_x" }),
    "GET /auth/owners/acct%3A7/keys": () => [{ id: "k", older: [] }],
    "DELETE /auth/owners/acct%3A7/keys/k": () => new Response(null, { status: 204 }),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  const last = () => s.seen.at(-1);
  const ask = { label: "live", name: "sync", scopes: ["read"], days: 366 };
  const { state } = await client.confirmOwnerKey("acct:7", ask);
  assert.deepEqual(last().body, { owner_key: { owner: "acct:7", label: "live", name: "sync", scopes: ["read"], lifetime: 31622400 } });
  const proof = { state, code: "abcd-efgh" };
  await client.newOwnerKey("acct:7", ask, proof);
  assert.deepEqual(last().body, { label: "live", name: "sync", scopes: ["read"], lifetime: 31622400 });
  assert.equal(last().headers.get("email-proof"), "a.b:abcdefgh");
  assert.deepEqual(await client.ownerKeys("acct:7"), [{ id: "k", older: [] }]);
  await client.endOwnerKey("acct:7", "k");

  await client.confirmKeyRotation({ id: "k/1", overlapDays: 1 / 24 });
  assert.deepEqual(last().body, { rotate_key: { id: "k/1", overlap: 3600 } });
  await client.confirmKeyRotation({ id: "k/1", overlapDays: 0, tenant: "acme" });
  assert.deepEqual(last().body, { rotate_key: { id: "k/1", overlap: 0, tenant: "acme" } });
  await client.confirmKeyRenewal({ id: "k/1", days: 90, owner: "acct:7" });
  assert.deepEqual(last().body, { renew_key: { id: "k/1", lifetime: 7776000, owner: "acct:7" } });
  const [week, quarter] = [{ overlapDays: 7 }, { days: 90 }];
  for (const [rotate, renew] of [
    [() => client.rotateApiKey("k/1", week, proof), () => client.renewApiKey("k/1", quarter, proof)],
    [() => client.rotateTenantKey("acme", "k/1", week, proof), () => client.renewTenantKey("acme", "k/1", quarter, proof)],
    [() => client.rotateOwnerKey("acct:7", "k/1", week, proof), () => client.renewOwnerKey("acct:7", "k/1", quarter, proof)],
  ]) {
    assert.deepEqual(await rotate(), rotated);
    assert.deepEqual([last().body, last().headers.get("email-proof")], [{ overlap: 604800 }, "a.b:abcdefgh"]);
    assert.deepEqual(await renew(), { id: "k/1", expires: 9 });
    assert.deepEqual([last().body, last().headers.get("email-proof")], [{ lifetime: 7776000 }, "a.b:abcdefgh"]);
  }
  assert.deepEqual(
    s.seen.slice(-6).map((r) => r.path.replace("/auth", "")),
    ["", "/tenants/acme", "/owners/acct%3A7"].flatMap((of) => [`${of}/keys/k%2F1/rotate`, `${of}/keys/k%2F1/renew`]),
  );
  await client.rotateApiKey("k/1", { overlapDays: 1 / 24 });
  assert.deepEqual(last().body, { overlap: 3600 });
});

test("the actions of owner keys, rotations and renewals are the digest of spec 04", async () => {
  const digest = (kind, ...parts) => `${kind}_${createHash("sha256").update([kind, ...parts].join("\n")).digest("hex").slice(0, 32)}`;
  const ask = { label: "live", name: " sync\t", scopes: ["write", "read", "write"], days: 366 };
  assert.equal(await ownerKeyAction("acct:7", ask), digest("owner_key", "acct:7", "live", "sync", "read write", "31622400"));
  assert.equal(await rotateKeyAction("k1", overlapSeconds(7)), digest("rotate_key", "k1", "604800"));
  assert.equal(await renewKeyAction("k1", 90), digest("renew_key", "k1", "7776000"));
});

test("the first passkey replaces the key-bound session, and another one does not", async () => {
  let first = true;
  const s = server({
    "POST /auth/sign-in/email/finish": () => opened("t1"),
    "POST /auth/passkeys/start": () => creation,
    "POST /auth/passkeys": () => (first ? ((first = false), opened("t2")) : new Response(null, { status: 201 })),
    "GET /auth/sessions": () => [{ id: "s1", tenant: "root", kind: "browser", created: 1, renewed: 2, current: true, view: false }],
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, passkeys: passkeys() });
  await client.signInWithCode({ state: "st", code: "ABCDEFGH" });
  const names = { userName: "jane", displayName: "Jane Doe" };
  for (let n = 0; n < 2; n++) {
    await client.addPasskey({ ...names, proof: { state: "a.b", code: "ABCDEFGH" } });
    assert.equal((await client.sessions())[0].method, null, "a server from before the field");
    assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t2");
  }
});

test("another provider signs in with the cookie, and its login is a proof of an action", async () => {
  const s = server({
    "POST /auth/external/apple/start": (r) => ({ redirect: "https://idp.example/go", ...(r.body.purpose === "confirm" ? { proves: true } : {}) }),
    "POST /auth/sign-in/external": () => opened(),
    "POST /auth/external/link": () => new Response(null, { status: 204 }),
    "POST /auth/external/unlink": () => json(409, { error: "last_sign_in" }),
    "GET /auth/external": () => [{ provider: "apple", issuer: "https://idp.example", subject: "a1", email: null, linked: 1 }],
    "GET /auth/sessions": () => [{ id: "s1", tenant: "root", kind: "browser", created: 1, renewed: 2, current: true, view: false, method: "external", provider: "apple" }],
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, passkeys: passkeys() });
  assert.equal((await client.externalStart("apple", "sign_in")).redirect, "https://idp.example/go");
  assert.equal((await client.signInWithProvider({ app: { invite: "i" } })).user, USER);
  assert.deepEqual(s.seen.at(-1).body, { app: { invite: "i" } });
  assert.equal((await client.confirmWithProvider("apple", "link_identity")).proves, true);
  assert.deepEqual(s.seen.at(-1).body, { purpose: "confirm", action: "link_identity" });
  await client.linkExternal({ proof: { external: true } });
  assert.equal(s.seen.at(-1).headers.get("external-proof"), "cookie");
  assert.equal(s.seen.at(-1).headers.has("email-proof"), false);
  await assert.rejects(client.unlinkExternal("https://idp.example", "a1", { external: true }), { code: "last_sign_in" });
  const [row] = await client.sessions();
  assert.deepEqual([row.method, row.provider, row.passkey], ["external", "apple", undefined]);
  assert.equal((await client.externals())[0].signsIn, false, "a missing value is no sign-in");
  assert.deepEqual(proofHeaders({ state: "a.b", code: "ab-cd", external: "i.d" }), { "email-proof": "a.b:abcd", "external-proof": "i.d" });
});

test("a native app signs in with an ID token and its key", async () => {
  const s = server({
    "POST /auth/external/apple/nonce": () => ({ state: "st", nonce: "n" }),
    "POST /auth/external/apple/token": () => ({ identity: "i.d" }),
    "POST /auth/sign-in/external": () => opened("t1"),
  });
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, passkeys: passkeys() });
  const { state } = await client.providerNonce("apple", "sign_in");
  const identity = await client.providerToken("apple", { state, idToken: "a.b.c", name: "Jane Doe" });
  assert.deepEqual(s.seen.at(-1).body, { state: "st", id_token: "a.b.c", name: "Jane Doe" });
  assert.equal((await client.signInWithProvider({ identity })).user, USER);
  assert.ok(s.seen.every((r) => r.headers.has("dpop")));
  await client.providerNonce("apple", "confirm", "delete_account");
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t1", "the session that confirms");
  await client.providerNonce("apple", "link");
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t1", "the session that links");
  await assert.rejects(client.externalStart("apple", "sign_in"), { code: "unsupported" });
});

/** A page at `href`, for the code that reads and cleans the address. */
function pageAt(href) {
  const url = new URL(href);
  const place = { origin: url.origin, pathname: url.pathname, search: url.search, hash: url.hash };
  const past = { state: { of: "the router" }, seen: [], replaceState(state, _, to) {
    this.seen.push([state, to]);
    place.hash = "";
  } };
  Object.assign(globalThis, { location: place, history: past });
  return { place, past };
}

const PAGE = { endpoint: "https://accounts.example/auth?hd=example.com", clientId: "web", redirectUri: "https://app.example.com/back?from=a" };

/** A server with a provider that binds each nonce and identity to the key of its request, as authchad does. */
function redirecting() {
  const [nonces, identities] = [new Map(), new Map()];
  let n = 0;
  const jkt = async (r) => (await claims(r.headers.get("dpop"))).jkt;
  const s = server({
    "POST /auth/external/google/nonce": async (r) => {
      nonces.set(`st${++n}`, await jkt(r));
      return { state: `st${n}`, nonce: `n${n}`, ...(r.body.purpose === "confirm" ? { proves: true } : {}) };
    },
    "POST /auth/external/google/token": async (r) => {
      const mine = nonces.get(r.body.state) === (await jkt(r)) && r.body.id_token === "a.b.c";
      if (!nonces.delete(r.body.state) || !mine) return json(400, { error: "ceremony_invalid" });
      identities.set(`i${n}`, await jkt(r));
      return { identity: `i${n}` };
    },
    "POST /auth/sign-in/external": async (r) => {
      if (identities.get(r.body.identity) !== (await jkt(r))) return json(400, { error: "ceremony_invalid" });
      return opened("t9");
    },
    "GET /auth/session": () => ({ user: USER, tenant: "t", session: "s1", proved_at: null }),
  });
  return s;
}

const afterRedirect = (t) => t.after(() => {
  delete globalThis.location;
  delete globalThis.history;
});

test("a provider sign-in goes through a redirect in the same tab", async (t) => {
  afterRedirect(t);
  const [s, store] = [redirecting(), memoryStore()];
  const open = () => new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, store });
  const params = { prompt: "select_account", scope: "openid email profile", nonce: "mine", state: "mine" };
  const { redirect, proves } = await open().providerRedirect("google", "sign_in", { ...PAGE, params });
  assert.equal(proves, undefined);
  assert.ok(redirect.includes("scope=openid%20email%20profile"), "no plus sign for a space");
  const sent = Object.fromEntries(new URL(redirect).searchParams);
  const { state } = sent;
  assert.ok(state.length >= 43 && state !== "st1", "a state of its own, not the server's");
  assert.deepEqual(sent, { hd: "example.com", response_type: "id_token", response_mode: "fragment", scope: "openid email profile", prompt: "select_account", client_id: "web", redirect_uri: PAGE.redirectUri, state, nonce: "n1" });
  const waits = await store.get(open().storageKey("redirect"));
  assert.equal(waits.keys.privateKey.extractable, false);

  const { past } = pageAt(`${PAGE.redirectUri}#state=${state}&id_token=a.b.c`);
  const back = open();
  assert.deepEqual(await back.providerReturn(), { provider: "google", purpose: "sign_in", identity: "i1" });
  assert.deepEqual(past.seen, [[{ of: "the router" }, "/back?from=a"]], "the token leaves the address");
  assert.equal(await store.get(back.storageKey("redirect")), undefined, "used once");
  assert.equal(await back.providerReturn(), null, "a second call");
  assert.equal((await back.signInWithProvider({ identity: "i1" })).user, USER);
  assert.ok(await open().hasSession(), "the session survives the next page");
});

test("an answer that this browser did not ask for is refused", async (t) => {
  afterRedirect(t);
  const [s, store] = [redirecting(), memoryStore()];
  const client = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, store });
  const start = async () => new URL((await client.providerRedirect("google", "sign_in", PAGE)).redirect).searchParams.get("state");
  const back = (hash) => {
    const { place } = pageAt(PAGE.redirectUri + hash);
    return client.providerReturn().finally(() => assert.equal(place.hash, ""));
  };
  const asked = () => s.seen.filter((r) => r.path.endsWith("/token")).length;

  await assert.rejects(back("#state=x&id_token=a.b.c"), { code: "ceremony_invalid" }, "nothing waits");
  const state = await start();
  await assert.rejects(back("#state=x&id_token=a.b.c"), { code: "ceremony_invalid" }, "login CSRF");
  assert.equal(asked(), 0, "the server is not asked");
  assert.equal((await back(`#state=${state}&id_token=a.b.c`)).purpose, "sign_in", "the right one still works");

  const cancelled = await start();
  await assert.rejects(back(`#state=${cancelled}&error=access_denied`), { code: "access_denied" });
  await assert.rejects(back(`#state=${cancelled}&id_token=a.b.c`), { code: "ceremony_invalid" }, "it ended");
  await assert.rejects(back(`#state=${await start()}&error=%3Cb%3E`), { code: "external_identity_refused" });

  const old = await start();
  const key = client.storageKey("redirect");
  await store.set(key, { ...(await store.get(key)), expires: 1 });
  await assert.rejects(back(`#state=${old}&id_token=a.b.c`), { code: "ceremony_invalid" }, "too old");

  await start();
  pageAt(PAGE.redirectUri);
  assert.equal(await client.providerReturn(), null);
  assert.ok(await store.get(key), "it waits");
  await store.set(key, { ...(await store.get(key)), expires: 1 });
  assert.equal(await client.providerReturn(), null);
  assert.equal(await store.get(key), undefined, "an old key goes");
  await start();
  await client.logout().catch(() => undefined);
  assert.equal(await store.get(key), undefined, "a logout ends it");

  for (const hash of ["", "#section", "#state=x", "#id_token=a.b.c"]) {
    const { past } = pageAt(PAGE.redirectUri + hash);
    assert.equal(await client.providerReturn(), null, hash);
    assert.deepEqual(past.seen, [], "an address of the application stays");
  }
});

test("a redirect that fails leaves the stored session, and one that links keeps it", async (t) => {
  afterRedirect(t);
  const [s, store] = [redirecting(), memoryStore()];
  const open = () => new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, store });
  const start = async (...ask) => new URL((await open().providerRedirect("google", ...ask)).redirect).searchParams.get("state");
  const first = await start("sign_in", PAGE);
  // Another tab signs in meanwhile, with a key of its own.
  const other = open();
  await other.providerNonce("google", "sign_in");
  await other.adopt(opened("t1"));

  pageAt(`${PAGE.redirectUri}#state=${first}&id_token=bad`);
  const back = open();
  await assert.rejects(back.providerReturn(), { code: "ceremony_invalid" });
  assert.ok(await back.hasSession(), "the session of the other tab");

  const late = await start("sign_in", PAGE);
  pageAt(`${PAGE.redirectUri}#state=${late}&id_token=a.b.c`);
  let refuse;
  const renewal = new Promise((r) => (refuse = () => r(json(401, { error: "unauthenticated" }))));
  const busy = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", store, fetch: (url, init) =>
    init.method === "POST" && url.endsWith("/auth/session") ? renewal : s.fetch(url, init) });
  await store.set("spare", await store.get(busy.storageKey("session")));
  await store.set(busy.storageKey("session"), { ...(await store.get("spare")), expires: 1 });
  const [me, came] = [busy.session(), busy.providerReturn()];
  setTimeout(refuse, 20);
  assert.equal(await me, null, "the old session ended");
  assert.equal((await busy.signInWithProvider({ identity: (await came).identity })).user, USER, "and the new one did not");
  assert.ok(await open().hasSession());
  await store.set(busy.storageKey("session"), await store.get("spare"));

  const link = await start("link", PAGE);
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t1", "in the session");
  assert.equal((await store.get(back.storageKey("redirect"))).keys, undefined, "the session has the key");
  pageAt(`${PAGE.redirectUri}#state=${link}&id_token=a.b.c`);
  const linked = open();
  assert.equal((await linked.providerReturn()).purpose, "link");
  assert.ok(await linked.hasSession());
  const { proves } = await linked.providerRedirect("google", "confirm", PAGE, "delete_account");
  assert.equal(proves, true);
});

test("a redirect needs a key and a store that the application chose", async () => {
  const s = redirecting();
  const none = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch });
  const cookie = new AuthClient({ baseUrl: ORIGIN, binding: "cookie", fetch: s.fetch, store: memoryStore() });
  for (const client of [none, cookie]) {
    await assert.rejects(client.providerRedirect("google", "sign_in", PAGE), { code: "unsupported" });
    await assert.rejects(client.providerReturn(), { code: "unsupported" });
  }
  const broken = new AuthClient({ baseUrl: ORIGIN, binding: "dpop", fetch: s.fetch, store: { ...memoryStore(), set: async () => Promise.reject(new Error("full")) } });
  await assert.rejects(broken.providerRedirect("google", "sign_in", PAGE), /full/, "no redirect that cannot come back");
});

/** A server that renews as spec 04 says, with its own clock in seconds (`advance`). A login opens a new session. A
 * renewal keeps the token that asked, deletes the other tokens of the session that expired or that are not among the
 * 50 that end last, and gives a token that lives `lifetime()` seconds. A login's token lives `login` seconds. Other
 * requests refuse an expired token. */
function renewing({ user = USER, login = 20, lifetime = () => 900, renewal } = {}) {
  let [n, sessions, clock] = [0, 0, 0];
  const tokens = new Map();
  const issue = (session, owner, life) => {
    const token = `t${++n}`;
    tokens.set(token, { session, user: owner, expires: clock + life });
    return token;
  };
  const opens = (session, owner, token, life) => ({ user: owner, session, access_token: token, expires_in: life });
  const bearer = (r) => r.headers.get("authorization")?.slice("DPoP ".length);
  const working = (r) => {
    const t = tokens.get(bearer(r));
    return t && t.expires > clock ? t : undefined;
  };
  const end = (keep) => {
    for (const [token, t] of tokens) if (!keep(t)) tokens.delete(token);
  };
  const s = server({
    "POST /auth/login/start": () => request,
    "POST /auth/login/finish": () => {
      const [session, owner] = [`s${++sessions}`, typeof user === "function" ? user() : user];
      return opens(session, owner, issue(session, owner, login), login);
    },
    "POST /auth/session": async (r) => {
      const asked = bearer(r);
      const early = renewal && (await renewal(asked));
      if (early) return early;
      const t = tokens.get(asked);
      if (!t) return json(401, { error: "unauthenticated" });
      const others = [...tokens].filter(([k, o]) => k !== asked && o.session === t.session).sort((a, b) => b[1].expires - a[1].expires);
      others.forEach(([k, o], i) => (i >= 50 || o.expires <= clock) && tokens.delete(k));
      const life = lifetime();
      return opens(t.session, t.user, issue(t.session, t.user, life), life);
    },
    "GET /app": (r) => (working(r) ? { ok: true } : json(401, { error: "unauthenticated" })),
    "DELETE /auth/session": (r) => {
      const t = working(r);
      if (!t) return json(401, { error: "unauthenticated" });
      end((o) => o.session !== t.session);
      return new Response(null, { status: 204 });
    },
    "DELETE /auth/sessions": (r) => {
      const t = working(r);
      if (!t) return json(401, { error: "unauthenticated" });
      end((o) => o.user !== t.user);
      return new Response(null, { status: 204 });
    },
    "POST /auth/me/delete": (r) => {
      const t = working(r);
      if (!t) return json(401, { error: "unauthenticated" });
      end((o) => o.user !== t.user);
      return new Response(null, { status: 204 });
    },
  });
  const renewals = () => s.seen.filter((r) => r.method === "POST" && r.path === "/auth/session");
  const advance = (seconds) => void (clock += seconds);
  return { ...s, renewals, advance, issue, bearer };
}

const OTHER = b64(new Uint8Array(16).fill(2));
const tab = (s, store) => new AuthClient({ baseUrl: ORIGIN, fetch: s.fetch, passkeys: passkeys(), store });
const storedUser = async (store) => (await store.get(`auth-chad/session/${ORIGIN}/auth`))?.user;

test("two requests at once renew once", async () => {
  const s = renewing();
  const client = tab(s);
  await client.login();
  const answers = await Promise.all([client.fetch("/app"), client.fetch("/app")]);
  assert.deepEqual(answers.map((r) => r.status), [200, 200]);
  assert.equal(s.renewals().length, 1, "the second request waits for the first renewal");
  assert.deepEqual(s.seen.filter((r) => r.path === "/app").map((r) => r.headers.get("authorization")), ["DPoP t2", "DPoP t2"]);
});

test("a 401 after a renewal that ended renews nothing more", async () => {
  const s = renewing({ login: 900, lifetime: () => 900 });
  let first;
  const gated = async (url, init) => {
    const res = await s.fetch(url, init);
    const headers = new Headers(init.headers);
    if (new URL(url).pathname !== "/app" || s.bearer({ headers }) !== "t1") return res;
    // Both requests with t1 are refused; the second answer comes after the first request renewed and ended.
    if (headers.get("x-request") === "second") await first;
    return json(401, { error: "unauthenticated" });
  };
  const client = new AuthClient({ baseUrl: ORIGIN, fetch: gated, passkeys: passkeys() });
  await client.login();
  first = client.fetch("/app", { headers: { "x-request": "first" } });
  const second = client.fetch("/app", { headers: { "x-request": "second" } });
  assert.deepEqual([(await first).status, (await second).status], [200, 200]);
  assert.equal(s.renewals().length, 1, "the second request uses the token of the first renewal");
});

test("a tab with an old token takes the newer session from the shared store, and keeps it", async () => {
  const lifetimes = [20, 900];
  const s = renewing({ lifetime: () => lifetimes.shift() ?? 900 });
  const store = memoryStore();
  const a = tab(s, store);
  await a.login();
  const b = tab(s, store);
  assert.equal(await b.hasSession(), true, "tab B holds t1");
  await a.fetch("/app");
  s.advance(21);
  await a.fetch("/app");
  assert.equal(s.renewals().length, 2, "tab A renewed twice: the expired t1 is gone");
  assert.equal((await b.fetch("/app")).status, 200);
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t3", "tab B uses the token of tab A");
  assert.equal(s.renewals().length, 2, "tab B did not renew");
  assert.equal((await tab(s, store).fetch("/app")).status, 200, "the stored session lives after a reload");
});

test("a refused renewal does not forget a newer session that another tab saved", async () => {
  const lifetimes = [20, 900];
  let racing = false;
  let a;
  const s = renewing({
    lifetime: () => lifetimes.shift() ?? 900,
    // While the renewal of tab B with t1 is on its way, tab A renews twice: t1 is gone, and tab B gets 401.
    renewal: async () => {
      if (racing) return undefined;
      racing = true;
      await a.fetch("/app");
      s.advance(21);
      await a.fetch("/app");
    },
  });
  const store = memoryStore();
  a = tab(s, store);
  await a.login();
  const b = tab(s, store);
  assert.equal((await b.fetch("/app")).status, 200);
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t3", "tab B took the token of tab A");
  assert.notEqual(await store.get(a.storageKey("session")), undefined, "the stored session stays");
  assert.equal((await a.fetch("/app")).status, 200, "tab A still has its session");
});

test("a renewal keeps its own newer token, before an older one of the same session in the store", async () => {
  const lifetimes = [10];
  const s = renewing({ lifetime: () => lifetimes.shift() ?? 900 });
  const store = memoryStore();
  const a = tab(s, store);
  await a.login();
  const b = tab(s, store);
  await b.fetch("/app");
  assert.equal(s.renewals().at(-1).headers.get("authorization"), "DPoP t1");
  // The store holds t2, which ends before t1 of tab A.
  await a.fetch("/app");
  assert.equal(s.renewals().at(-1).headers.get("authorization"), "DPoP t1", "tab A renews its own token");
});

test("a renewal that gives up after two switches is unauthenticated", async () => {
  let inner = false;
  let a;
  const s = renewing({
    lifetime: () => 20,
    // Each renewal of tab B meets two renewals of tab A, which delete the token of tab B.
    renewal: async () => {
      if (inner) return undefined;
      inner = true;
      await a.fetch("/app");
      s.advance(21);
      await a.fetch("/app");
      inner = false;
    },
  });
  const store = memoryStore();
  a = tab(s, store);
  await a.login();
  const b = tab(s, store);
  await assert.rejects(b.fetch("/app"), { code: "unauthenticated", status: 401 });
  assert.notEqual(await store.get(a.storageKey("session")), undefined, "the session of tab A stays");
});

test("a tab does not switch to a session of another account in the shared store", async () => {
  let user = USER;
  const s = renewing({ user: () => user });
  const store = memoryStore();
  const a = tab(s, store);
  await a.login();
  const b = tab(s, store);
  await b.hasSession();
  user = OTHER;
  await a.login();
  await assert.rejects(b.fetch("/app"), { code: "unauthenticated" });
  assert.equal(await b.hasSession(), false, "tab B has no session now");
  assert.equal(s.renewals().length, 0, "tab B sent nothing");
  const reloaded = tab(s, store);
  assert.equal((await reloaded.fetch("/app")).status, 200, "the other account's session stays in the store");
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t3");
});

test("a renewal on its way does not save over a login of another account", async () => {
  let user = USER;
  let b;
  const s = renewing({
    user: () => user,
    renewal: async () => {
      user = OTHER;
      await b.login();
    },
  });
  const store = memoryStore();
  const a = tab(s, store);
  await a.login();
  b = tab(s, store);
  await assert.rejects(a.fetch("/app"), { code: "unauthenticated" });
  assert.equal(await a.hasSession(), false, "tab A ends its session");
  assert.equal(await storedUser(store), OTHER, "the login of tab B stays");
});

test("a logout, a logout everywhere and a deletion keep another session in the store", async () => {
  for (const [end, other] of [["logout", USER], ["logoutEverywhere", USER], ["logout", OTHER], ["logoutEverywhere", OTHER], ["deleteAccount", OTHER]]) {
    let user = USER;
    const s = renewing({ user: () => user, login: 900 });
    const store = memoryStore();
    const a = tab(s, store);
    await a.login();
    const b = tab(s, store);
    await b.hasSession();
    user = other;
    await a.login();
    await (end === "deleteAccount" ? b.deleteAccount("delete") : b[end]());
    assert.ok(s.seen.some((r) => r.method !== "GET" && r.headers.get("authorization") === "DPoP t1"), `${end}: tab B ended its own session`);
    assert.equal(await storedUser(store), other, `${end}: the session of tab A stays`);
    assert.equal((await store.get(a.storageKey("session"))).session, "s2", end);
  }
});

test("a logout does not delete a login that another tab saves at the same moment", async () => {
  let user = USER;
  const s = renewing({ user: () => user, login: 900 });
  const base = memoryStore();
  let onGet;
  const store = { ...base, get: async (key) => {
    const value = await base.get(key);
    const run = onGet;
    onGet = undefined;
    await run?.();
    return value;
  } };
  const a = tab(s, store);
  await a.login();
  await a.hasSession();
  const b = tab(s, store);
  await b.hasSession();
  onGet = async () => {
    user = OTHER;
    await b.login();
  };
  await a.logout();
  assert.equal(await storedUser(store), OTHER, "the login of tab B stays");
});

test("a logout in a tab that loaded a value from before user and session ends its own session", async () => {
  const s = renewing();
  const store = memoryStore();
  const token = s.issue("s9", USER, 20);
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const wrap = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrap, new TextEncoder().encode(token));
  await store.set(`auth-chad/session/${ORIGIN}/auth`, { keys, wrap, iv, token: sealed, expires: Math.floor(Date.now() / 1000) + 20 });
  const a = tab(s, store);
  const b = tab(s, store);
  await b.hasSession();
  assert.equal((await a.fetch("/app")).status, 200);
  assert.equal(await storedUser(store), USER, "tab A saved the new value");
  await b.logout();
  assert.equal(s.seen.at(-1).method, "DELETE", "tab B ended the session at the server");
  await assert.rejects(a.fetch("/app"), { code: "unauthenticated" }, "the session ended");
});

test("conflict on a renewal: the client asks once more, and only once", async () => {
  let conflicts = 1;
  const s = renewing({ renewal: () => (conflicts-- > 0 ? json(409, { error: "conflict" }) : undefined) });
  const client = tab(s);
  await client.login();
  assert.equal((await client.fetch("/app")).status, 200);
  assert.equal(s.renewals().length, 2, "one more renewal after conflict");
  assert.deepEqual(s.renewals().map((r) => r.headers.get("authorization")), ["DPoP t1", "DPoP t1"], "with the same token");

  const again = renewing({ renewal: () => json(409, { error: "conflict" }) });
  const stuck = tab(again);
  await stuck.login();
  await assert.rejects(stuck.fetch("/app"), { code: "conflict", status: 409 });
  assert.equal(again.renewals().length, 2, "one retry, no more");
  assert.equal(await stuck.hasSession(), true, "conflict keeps the session");
});

test("conflict on a renewal: a token that another tab saved meanwhile ends the renewal", async () => {
  let b;
  let raced = false;
  const s = renewing({
    lifetime: () => 900,
    renewal: async () => {
      if (raced) return undefined;
      raced = true;
      await b.fetch("/app");
      return json(409, { error: "conflict" });
    },
  });
  const store = memoryStore();
  const a = tab(s, store);
  await a.login();
  b = tab(s, store);
  await b.hasSession();
  assert.equal((await a.fetch("/app")).status, 200);
  assert.equal(s.renewals().length, 2, "tab A asked once, and took the token of tab B");
  assert.equal(s.seen.at(-1).headers.get("authorization"), "DPoP t2");
});
