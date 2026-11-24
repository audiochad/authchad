// Drives an example in headless Chromium with a virtual passkey: `run.mjs` or `run.mjs loco`. Needs no packages.
import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const dir = mkdtempSync(join(tmpdir(), "auth-chad-"));
const loco = process.argv[2] === "loco";
const url = loco ? "http://localhost:5150/" : "http://localhost:3000/";
const children = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, f, seconds = 15) {
  for (let i = 0; i < seconds * 20; i++) {
    try { const v = await f(); if (v) return v; } catch {}
    await sleep(50);
  }
  throw new Error("timeout: " + what);
}

try {
  if (loco) cpSync(join(root, "loco/example/config"), join(dir, "config"), { recursive: true });
  const env = { ...process.env, AUTH_CHAD_MASTER: Buffer.alloc(32, 1).toString("base64url") };
  const [bin, args] = loco ? ["loco/target/debug/example-loco", ["start"]] : ["target/debug/example-minimal", []];
  children.push(spawn(join(root, bin), args, { cwd: dir, env, stdio: "inherit" }));
  await until("server", async () => (await fetch(url)).ok);
  const flags = ["--headless=new", "--remote-debugging-port=0", "--no-first-run", "--no-sandbox", `--user-data-dir=${join(dir, "chrome")}`, "about:blank"];
  children.push(spawn(process.env.CHROMIUM ?? "chromium", flags, { stdio: "ignore" }));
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
  const js = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true })).result.value;
  await send("WebAuthn.enable");
  const options = { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };
  await send("WebAuthn.addVirtualAuthenticator", { options });
  await send("Page.navigate", { url });
  const out = () => js("document.querySelector('#out')?.textContent");
  const click = (id) => js(`document.querySelector("${id}").click()`);
  const shows = (text) => until(text, async () => (await out())?.includes(text));
  await shows("logged out");
  await click("#signup");
  await shows("hello ");
  const hello = await out();
  assert.equal(await js("document.cookie"), "", "scripts cannot read the cookie");
  await click("#danger");
  await shows("proved it a moment ago");
  await click("#logout");
  await shows("logged out");
  await click("#login");
  await shows("hello ");
  assert.equal(await out(), hello, "the same user");
  if (!loco) {
    await click("#key");
    const key = await until("key", () => js("document.querySelector('#text').value"));
    assert.match(key, /^([0-9A-Z]{4}-){13}[0-9A-Z]{4}$/);
    await click("#logout");
    await shows("logged out");
    await js(`document.querySelector("#text").value = "${key.slice(0, -1) + (key.endsWith("0") ? "1" : "0")}"`);
    await click("#recover");
    await shows("recovery_key_invalid");
    await js(`document.querySelector("#text").value = "${key.toLowerCase().replaceAll("-", " ")}"`);
    await click("#recover");
    await shows("hello ");
    assert.equal(await out(), hello, "the same user after a recovery");
  }
  console.log("all ok");
} finally {
  for (const c of children) c.kill();
  await sleep(300);
  rmSync(dir, { recursive: true, force: true });
}
process.exit(0);
