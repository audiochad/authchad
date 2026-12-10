// Drives an example in headless Chromium with a virtual passkey: `run.mjs`, `run.mjs loco`, or `run.mjs js` for the
// page of the TypeScript client (build `js/client` first) with cookies, DPoP and end-to-end encryption. Needs no packages.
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
  const child = spawn(resolve(root, bin), args, { cwd, env, stdio: "inherit" });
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
  let running = server();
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
    console.log("all ok");
    process.exitCode = 0;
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
