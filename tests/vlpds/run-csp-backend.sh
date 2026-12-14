#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
vlpds="${1:-$root/target/vlpds}"
if [[ $# -gt 0 ]]; then
    shift
fi
revision=ae0b5f8eb736527e7628c91aafc42fb75e7d7549

# 1. Build the local `crate-projects` CLI binary and prepare official `csp-conformance`.
cargo build --manifest-path "$root/Cargo.toml" --bin crate-projects
"$root/scripts/run-csp-conformance.sh" --prepare-only

# 2. Assemble the pinned vlpds test harness in scratch space without mutating the checkout.
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
git -C "$vlpds" archive "$revision" | tar -x -C "$scratch"

suite="$scratch/tests/all"
cp "$root/tests/vlpds/csp_backend.rs" "$suite/csp_backend.rs"
cat > "$suite/csp_backend_acceptance.rs" <<'MODULES'
#![allow(dead_code)]
macro_rules! suite_only {
    ($($item:item)*) => { $($item)* };
}
mod common;
mod oauth;
mod csp_backend;
MODULES

cat >> "$scratch/Cargo.toml" <<'DEPS'

[[test]]
name = "csp_backend_acceptance"
path = "tests/all/csp_backend_acceptance.rs"
DEPS

cd "$scratch"
export CSP_BACKEND_BIN="$root/target/debug/crate-projects"
export CSP_CONFORMANCE_SH="$root/scripts/run-csp-conformance.sh"
if [[ -x "$root/target/csp-cli-venv/bin/csp" ]]; then
    export CSP_CLI_BIN="$root/target/csp-cli-venv/bin/csp"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target/vlpds-fixture}"
cargo test --no-default-features --test csp_backend_acceptance csp_real_vlpds_end_to_end "$@" -- --nocapture
