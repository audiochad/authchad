#!/usr/bin/env bash
# Clippy for the feature sets that applications build, beside `--all-features`: a lint can fire only without a feature,
# for example in a stub that stands in for it. Runs in rust/; scripts/test.sh and the workflow `ci` call it.
set -euo pipefail
cd "$(dirname "$0")/../rust"

for features in "--no-default-features" "--features axum" "--features axum,password" "--features axum,password,totp"; do
  cargo clippy --quiet -p auth-chad --all-targets $features -- -D warnings
done
for features in "" "--features password" "--features totp" "--features e2ee"; do
  cargo clippy --quiet -p auth-chad-axum --all-targets $features -- -D warnings
done
