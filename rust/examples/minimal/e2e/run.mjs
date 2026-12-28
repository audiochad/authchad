// Drives an example in headless Chromium with a virtual passkey: `run.mjs`, `run.mjs loco`, or `run.mjs js` for the
// page of the TypeScript client (build `js/client` first) with cookies, DPoP and end-to-end encryption, or `run.mjs links`
// for sign-in by email link, or `run.mjs providers` for sign-in with other providers, which are fake (build `js/client`
// first). Needs no packages.
import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const loco = process.argv[2] === "loco";
const js = process.argv[2] === "js";
const links = process.argv[2] === "links";
const providers = process.argv[2] === "providers";
/** What the server printed: with email links, its mails. With providers, the revoked tokens. */
let printed = "";
const children = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// A server that stops when the run did not stop it ends the run: the page would talk to nothing, or to the server of
// another run on the same port.
let died = null;
async function until(what, f, seconds = 15) {
  let last;
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(50)) {
    if (died) throw died;
    try { const v = await f(); if (v) return v; last = v; } catch (e) { last = e; }
  }
  throw new Error(`timeout: ${what} (last: ${last})`);
}

/** Port 0 gives a free port; another port must be free. Two runs at the same time each get their own server. */
const free = (port) => new Promise((r, x) => {
  const s = createServer().once("error", (e) => x(new Error(`port ${port} is in use: ${e.code}`)));
  s.listen(port, "127.0.0.1", () => { const { port } = s.address(); s.close(() => r(port)); });
});
const port = await free(loco ? 5150 : 0);
const url = `http://localhost:${port}/`;
const dir = mkdtempSync(join(tmpdir(), "auth-chad-"));

function server(extra = {}) {
  const cwd = mkdtempSync(join(dir, "server-"));
  if (loco) cpSync(join(root, "loco/example/config"), join(cwd, "config"), { recursive: true });
  const env = { ...process.env, AUTH_CHAD_MASTER: Buffer.alloc(32, 1).toString("base64url"), MINIMAL_PORT: String(port), ...extra };
  const [bin, args] = loco ? ["loco/target/debug/example-loco", ["start"]] : [process.env.MINIMAL_BIN ?? "target/debug/example-minimal", []];
  const child = spawn(resolve(root, bin), args, { cwd, env, stdio: ["inherit", links || providers ? "pipe" : "inherit", "inherit"] });
  child.stdout?.on("data", (d) => (printed += d));
  child.once("exit", (code, signal) => { if (!child.stopping) died = new Error(`the server stopped: ${signal ?? code}`); });
  children.push(child);
  return child;
}

async function stop(child) {
  child.stopping = true;
  if (child.exitCode !== null || child.signalCode !== null) return;
  const stopped = new Promise((r) => child.once("exit", r));
  child.kill();
  await stopped;
}

try {
  const idp = providers ? await free(0) : 0;
  let running = server(links ? { MINIMAL_LINKS: "1" } : providers ? { MINIMAL_PROVIDERS: String(idp), MINIMAL_JS: join(root, "../js") } : {});
  await until("server", async () => (await fetch(url)).ok);
  const flags = ["--headless=new", "--remote-debugging-port=0", "--no-first-run", "--no-sandbox", `--user-data-dir=${join(dir, "chrome")}`, "about:blank"];
  children.push(spawn(process.env.CHROMIUM ?? "chromium", flags, { stdio: "ignore", env: { ...process.env, TMPDIR: dir } }));
  const port = await until("devtools", () => readFileSync(join(dir, "chrome/DevToolsActivePort"), "utf8").split("\n")[0], 90);
  const target = await until("page", async () => (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page"));
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let next = 0;
  const waiting = new Map();
  ws.onmessage = (m) => { const d = JSON.parse(m.data); waiting.get(d.id)?.(d); };
  const send = (method, params = {}) => new Promise((r, x) => {
    const id = ++next;
    waiting.set(id, (d) => (d.error ? x(new Error(d.error.message)) : r(d.result)));
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true })).result.value;
  await send("WebAuthn.enable");
  const options = { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true };
  let { authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", { options });
  const out = () => evaluate("document.querySelector('#out')?.textContent");
  const click = (id) => evaluate(`document.querySelector("${id}").click()`);
  const shows = (text) => until(text, async () => {
    const now = await out();
    if (now?.includes(text)) return true;
    throw new Error(`the page shows ${JSON.stringify(now)}`);
  });
  const cookies = async () => (await send("Network.getAllCookies")).cookies.length;
  if (js) {
    for (const [query, e2ee] of [["", false], ["binding=dpop", false], ["e2ee=1", true], ["binding=dpop&e2ee=1", true]]) {
      await stop(running);
      running = server({ MINIMAL_JS: join(root, "../js"), ...(e2ee ? { MINIMAL_E2EE: "1" } : {}) });
      await until("server", async () => (await fetch(url)).ok);
      await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
      ({ authenticatorId } = await send("WebAuthn.addVirtualAuthenticator", { options }));
      await send("Network.clearBrowserCookies");
      await send("Page.navigate", { url: `${url}js/examples/minimal/index.html?${query}` });
      await shows("logged out");
      await click("#signup");
      await shows("hello ");
      const hello = await out();
      assert.equal(await evaluate("document.cookie"), "", "scripts cannot read the cookie");
      assert.equal(await cookies(), query.includes("dpop") ? 0 : 1, `${query}: a cookie only for a cookie session`);
      await click("#danger");
      await shows("proved it a moment ago");
      await click("#logout");
      await shows("logged out");
      await click("#login");
      await shows("hello ");
      assert.equal(await out(), hello, `${query}: the same user`);
      if (e2ee) {
        await click("#note");
        await shows("opened: only Jane can read this");
      }
      await click("#key");
      await until("key", async () => /^([0-9A-Z]{4}-){13}[0-9A-Z]{4}$/.test(await evaluate("document.querySelector('#text').value")));
      await until("idle", async () => !(await evaluate("document.body.dataset.busy")));
      await click("#logout");
      await shows("logged out");
      await click("#recover");
      await shows("hello ");
      assert.equal(await out(), hello, `${query}: the same user after a recovery`);
      if (e2ee) {
        await click("#note");
        await shows("opened: only Jane can read this");
      }
      console.log(`js ${query || "cookie"}: ok`);
    }
    // The store's update reads and writes in one IndexedDB transaction: a change that throws writes nothing.
    const updates = await evaluate(`(async () => {
      const { indexedDbStore } = await import("/js/client/dist/index.js");
      const store = indexedDbStore("auth-chad-update-test");
      const seen = [];
      seen.push(await store.update("k", (v) => (seen.push(v ?? null), 1)));
      seen.push(await store.update("k", (v) => (seen.push(v), undefined)));
      seen.push(await store.update("k", () => { throw new Error("no"); }).catch((e) => e.message));
      seen.push(await store.get("k"));
      seen.push(await store.update("k", () => null), (await store.get("k")) ?? null);
      return seen;
    })()`);
    assert.deepEqual(updates, [null, true, 1, false, "no", 1, true, null], "indexedDbStore().update");
    console.log("js store update: ok");
    console.log("all ok");
    process.exitCode = 0;
  } else if (links) {
    const type = (id, text) => evaluate(`document.querySelector("${id}").value = ${JSON.stringify(text)}`);
    const submit = (id) => evaluate(`document.querySelector("${id}").requestSubmit()`);
    const mail = async (to, pattern) => {
      const found = await until(`a mail to ${to}`, () => printed.match(new RegExp(`mail to ${to}: ${pattern}`)));
      printed = "";
      return found;
    };
    const signIn = (to) => mail(to, "open (\\S+) or type (\\w{8})");
    const confirm = async (to) => {
      const [, code] = await mail(to, "type (\\w{8}) to confirm");
      await type("#typed", code);
      await submit("#code");
    };
    const open = async (to) => {
      await send("Page.navigate", { url: "about:blank" });
      await until("blank", async () => (await evaluate("location.href")) === "about:blank");
      await send("Page.navigate", { url: to });
    };
    const askFor = async (address) => {
      await type("#address", address);
      await submit("#ask");
      await shows("a mail is on its way");
    };
    // The link, in the browser that asked. Opening it does nothing.
    await open(`${url}sign-in`);
    await shows("logged out");
    await askFor("jane@example.com");
    const [, link] = await signIn("jane@example.com");
    await open(link);
    await shows("logged out");
    assert.equal(await evaluate("location.hash"), "", "the token left the address bar");
    await submit("#link");
    await shows("by email_link");
    const hello = (await out()).split(" by ")[0];
    await click("#logout");
    await shows("logged out");
    // The code, then the first passkey, which replaces the link.
    await askFor("jane@example.com");
    const [, , code] = await signIn("jane@example.com");
    await type("#typed", `${code.slice(0, 4)} ${code.slice(4).toLowerCase()}`);
    await submit("#code");
    await shows(`${hello} by email_link`);
    await click("#add");
    await shows("Type the code");
    await confirm("jane@example.com");
    await shows("your recovery key: ");
    await click("#logout");
    await shows("logged out");
    await click("#login");
    await shows(`${hello} by passkey`);
    await click("#logout");
    await shows("logged out");
    // A link that another browser asked for needs the typed address. Then the account goes, with a mail.
    const body = JSON.stringify({ address: "bob@example.com" });
    const elsewhere = { method: "POST", headers: { "content-type": "application/json", origin: url.slice(0, -1) }, body };
    assert.equal((await fetch(`${url}auth/sign-in/email`, elsewhere)).status, 200);
    const [, foreign] = await signIn("bob@example.com");
    await open(foreign);
    await shows("logged out");
    await submit("#link");
    await shows("Type your email address");
    await type("#address", "jane@example.com");
    await evaluate("document.querySelector('#out').textContent = ''");
    await submit("#link");
    await shows("Type your email address");
    assert.equal(await cookies(), 0, "another address does not open the link");
    await type("#address", "bob@example.com");
    await submit("#link");
    await shows("by email_link");
    assert.ok(!(await out()).startsWith(hello), "another account");
    await evaluate(`window.prompt = () => "bob@example.com"`);
    await click("#delete");
    await shows("Type the code");
    await confirm("bob@example.com");
    await shows("logged out");
    console.log("all ok");
  } else if (providers) {
    // The page of the provider is on 127.0.0.1, which is another site than localhost: cookies are tested as in real life.
    const at = (kind) => until(`the provider ${kind}`, async () => (await evaluate("location.origin")) === `http://127.0.0.1:${idp}`
      && (await evaluate("document.querySelector('#kind')?.textContent")) === `Fake provider ${kind}`);
    const logIn = async (kind, who) => {
      await at(kind);
      await evaluate(`document.querySelector("#who").value = ${JSON.stringify(who)}; document.querySelector("#login").requestSubmit()`);
    };
    await send("Page.navigate", { url: `${url}providers` });
    await shows("logged out");
    const people = {};
    for (const [kind, who] of [["form", "jane"], ["redirect", "bob"]]) {
      for (const time of ["first", "second"]) {
        await click(`#${kind}`);
        await logIn(kind, who);
        await shows(`by external, linked: ${kind}`);
        const hello = (await out()).split(" by ")[0];
        assert.equal(await evaluate("document.cookie"), "", "scripts cannot read the cookies");
        assert.equal(people[who] ?? hello, hello, `${time}: the same account`);
        people[who] = hello;
        await click("#logout");
        await shows("logged out");
      }
    }
    assert.notEqual(people.jane, people.bob);
    const names = (await send("Network.getAllCookies")).cookies.map((c) => c.name);
    assert.ok(!names.includes("external-post"), "the cookie for the form post is used up");

    // The only way in stays. Then the other provider is linked, with a proof and a second login, and the first one goes.
    await click("#form");
    await logIn("form", "jane");
    await shows("linked: form");
    await click("#unlink");
    await logIn("form", "jane");
    await shows("last_sign_in");
    await click("#link");
    await logIn("form", "jane");
    await logIn("redirect", "bob");
    await shows("taken");
    await click("#link");
    await logIn("form", "jane");
    await logIn("redirect", "jane");
    await shows(`${people.jane} by external, linked: form and redirect`);

    // The first passkey replaces the providers.
    await click("#add");
    await logIn("form", "jane");
    await shows("Click again to make the passkey. It unlinks redirect.");
    await click("#add");
    await shows("your recovery key: ");
    await click("#logout");
    await shows("logged out");
    await click("#form");
    await logIn("form", "jane");
    await shows("passkey_required");
    await click("#login");
    await shows(`${people.jane} by passkey, linked: form`);
    assert.ok(!(await out()).includes("redirect"), "the page said it");
    await click("#logout");
    await shows("logged out");

    // Another identity confirms nothing. The right one deletes the account and revokes the permission.
    await click("#redirect");
    await logIn("redirect", "bob");
    await shows(`${people.bob} by external`);
    await click("#delete");
    await logIn("redirect", "eve");
    await shows("external_identity_refused");
    assert.equal(printed.includes("revoked"), false);
    await click("#delete");
    await logIn("redirect", "bob");
    await shows("logged out");
    await until("the revocation", () => printed.includes("provider redirect: a token was revoked"));
    await click("#redirect");
    await logIn("redirect", "bob");
    await shows("by external");
    assert.notEqual((await out()).split(" by ")[0], people.bob, "a new account");
    await click("#logout");
    await shows("logged out");

    // The TypeScript client with a key: a redirect in the same tab, whose answer is in the address.
    const page = `${url}js/examples/minimal/redirect.html?at=http://127.0.0.1:${idp}`;
    const open = (hash = "") => send("Page.navigate", { url: page + hash });
    await open();
    await shows("logged out");
    await click("#sign-in");
    await logIn("redirect", "carol");
    await shows("by external, linked: 1");
    const carol = (await out()).split(" by ")[0];
    assert.equal(await evaluate("location.href"), page, "the ID token left the address bar");
    assert.equal(await cookies(), 0, "no cookie");
    await click("#logout");
    await shows("logged out");
    await click("#sign-in");
    await logIn("redirect", "carol");
    await shows(`${carol} by external`);
    await send("Page.navigate", { url: "about:blank" });
    await open("#state=x&id_token=a.b.c");
    await shows("ceremony_invalid");
    await send("Page.navigate", { url: "about:blank" });
    await open();
    await shows(`${carol} by external`);
    await click("#delete");
    await logIn("redirect", "dave");
    await shows("external_identity_refused");
    await send("Page.reload");
    await shows(`${carol} by external`);
    await click("#delete");
    await logIn("redirect", "carol");
    await shows("logged out");
    console.log("all ok");
  } else {
  await send("Page.navigate", { url });
  await shows("logged out");
  await click("#signup");
  await shows("hello ");
  const hello = await out();
  assert.equal(await evaluate("document.cookie"), "", "scripts cannot read the cookie");
  await click("#danger");
  await shows("proved it a moment ago");
  await click("#logout");
  await shows("logged out");
  await click("#login");
  await shows("hello ");
  assert.equal(await out(), hello, "the same user");
  if (!loco) {
    await click("#key");
    const key = await until("key", () => evaluate("document.querySelector('#text').value"));
    assert.match(key, /^([0-9A-Z]{4}-){13}[0-9A-Z]{4}$/);
    await click("#logout");
    await shows("logged out");
    await evaluate(`document.querySelector("#text").value = "${key.slice(0, -1) + (key.endsWith("0") ? "1" : "0")}"`);
    await click("#recover");
    await shows("recovery_key_invalid");
    await evaluate(`document.querySelector("#text").value = "${key.toLowerCase().replaceAll("-", " ")}"`);
    await click("#recover");
    await shows("hello ");
    assert.equal(await out(), hello, "the same user after a recovery");
    const status = await evaluate(`import("/auth/auth-chad.js").then((m) => m.recovery())`);
    assert.equal(status.key_composite, true, "the script sends the composite verifier");
  }
  console.log("all ok");
  }
} finally {
  for (const c of children) { c.stopping = true; c.kill(); }
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
}
process.exit(0);
