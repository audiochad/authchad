#!/usr/bin/env bash
# Runs every test: Rust, doctests, stores on SQLite and PostgreSQL, Loco, the TypeScript client, the Python client,
# the browser flows, clippy for the feature sets of applications, and the docs gate. Needs cargo-nextest, node,
# wasm-bindgen, uv, chromium, and docker for a throwaway PostgreSQL.
# AUTH_CHAD_TEST_PG=<url> uses another disposable server, whose user may create databases. The logs are in
# rust/target/test-logs.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
logs=$root/rust/target/test-logs
e2e=$root/rust/examples/minimal/e2e/run.mjs
rm -rf "$logs" && mkdir -p "$logs"

pids=() names=() failed=0
start() {
  local name=$1 dir=$2
  shift 2
  (
    cd "$root/$dir"
    TIMEFORMAT="$name %Rs"
    time "$@" >"$logs/$name.log" 2>&1
  ) &
  pids+=($!) names+=("$name")
}
finish() {
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || { failed=1 && echo "FAILED ${names[$i]}" && cat "$logs/${names[$i]}.log"; }
  done
  pids=() names=()
  [ "$failed" = 0 ] || exit 1
}

if [ -z "${AUTH_CHAD_TEST_PG:-}" ]; then
  pg=$(docker run -d --rm --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 \
    postgres:17-alpine -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300)
  trap 'docker rm -f "$pg" >/dev/null' EXIT
  AUTH_CHAD_TEST_PG=postgres://postgres:test@$(docker port "$pg" 5432/tcp)/postgres
  start postgres . timeout 60 sh -c "until docker exec $pg pg_isready -q -h 127.0.0.1; do sleep 0.1; done"
fi
export AUTH_CHAD_TEST_PG

js_build() { [ -d node_modules ] || bun install --frozen-lockfile && bun run build; }
start build-rust rust cargo nextest run --no-run --workspace --all-features
start build-loco rust/loco cargo nextest run --no-run --workspace
start build-js js/client js_build
start build-python python/client uv sync --locked
start build-example rust cargo build -p example-minimal --target-dir target/example
start docs-gate . python3 -m unittest discover -s scripts -p '*_test.py'
start clippy-features . scripts/clippy-features.sh
finish
export MINIMAL_BIN=$root/rust/target/example/debug/example-minimal

start rust rust cargo nextest run --workspace --all-features
start axum-without-totp rust cargo nextest run -p auth-chad-axum --features password --test password
start doctests rust cargo test --doc --workspace --all-features
start loco-sqlite rust/loco env -u DATABASE_URL cargo nextest run --workspace
start loco-postgres rust/loco env DATABASE_URL="$AUTH_CHAD_TEST_PG" DB_IDLE_MS=500 cargo nextest run --workspace
start js js/client bun run test
start python python/client uv run --no-sync pytest
start python-types python/client uv run --no-sync mypy
start browser-axum rust node "$e2e"
start browser-js rust node "$e2e" js
start browser-links rust node "$e2e" links
start browser-providers rust node "$e2e" providers
start browser-loco rust node "$e2e" loco
finish
echo "all ok"
