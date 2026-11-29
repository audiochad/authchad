// Builds the e2ee module: `auth-chad-wasm` for wasm32, then `wasm-bindgen --target web` into `wasm/`.
// Needs the Rust toolchain of `rust/rust-toolchain.toml` and the `wasm-bindgen` command of the crate's version
// (`cargo install wasm-bindgen-cli --version <version>`). `WASM_BINDGEN` names another path to it.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rust = resolve(here, "../../rust");
const manifest = readFileSync(join(rust, "wasm/Cargo.toml"), "utf8");
const want = manifest.match(/wasm-bindgen = "=([0-9.]+)"/)?.[1];
const bindgen = process.env.WASM_BINDGEN ?? "wasm-bindgen";
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" });

let have;
try {
  have = run(bindgen, ["--version"], here).trim().split(" ").pop();
} catch {
  console.error(`wasm-bindgen ${want} is missing: cargo install wasm-bindgen-cli --version ${want}, or set WASM_BINDGEN`);
  process.exit(1);
}
if (have !== want) {
  console.error(`wasm-bindgen ${have} found, the crate needs ${want}: cargo install wasm-bindgen-cli --version ${want}`);
  process.exit(1);
}
run("cargo", ["build", "--quiet", "-p", "auth-chad-wasm", "--target", "wasm32-unknown-unknown", "--profile", "wasm"], rust);
const built = join(rust, "target/wasm32-unknown-unknown/wasm/auth_chad_wasm.wasm");
run(bindgen, ["--target", "web", "--remove-name-section", "--remove-producers-section", "--out-dir", join(here, "wasm"), "--out-name", "auth_chad_wasm", built], here);
