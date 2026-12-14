#!/usr/bin/env bash
set -euo pipefail

# Run the official CSP conformance suite (`csp-conformance --suite craft-writes`)
# against a stdio backend registration JSON and disposable store URI.

CSP_COMMIT="${CSP_COMMIT:-0cb462b6f75c41730cd59761b63bc3252d003657}"
root="$(cd "$(dirname "$0")/.." && pwd)"
repo_dir="${CSP_SPEC_REPO:-$root/target/csp-spec-repo}"
venv_dir="${CSP_CONFORMANCE_VENV:-$root/target/csp-conformance-venv}"

ensure_repo() {
    if [[ ! -d "$repo_dir/.git" ]]; then
        mkdir -p "$(dirname "$repo_dir")"
        git clone --filter=blob:none https://github.com/craftsharingprotocol/craftsharingprotocol.git "$repo_dir"
    fi
    if [[ "$(git -C "$repo_dir" rev-parse HEAD)" != "$CSP_COMMIT" ]]; then
        git -C "$repo_dir" fetch --depth=1 origin "$CSP_COMMIT" || git -C "$repo_dir" fetch origin
        git -C "$repo_dir" checkout --detach "$CSP_COMMIT"
    fi
}

ensure_venv() {
    if [[ -x "$venv_dir/bin/csp-conformance" ]]; then
        return 0
    fi
    ensure_repo
    rm -rf "$venv_dir"
    python3 -m venv "$venv_dir"
    PIP_CONFIG_FILE=/dev/null \
    PIP_INDEX_URL="${CSP_PIP_INDEX_URL:-https://pypi.org/simple}" \
    PIP_EXTRA_INDEX_URL="" \
        "$venv_dir/bin/python" -m pip install --upgrade pip >/dev/null
    PIP_CONFIG_FILE=/dev/null \
    PIP_INDEX_URL="${CSP_PIP_INDEX_URL:-https://pypi.org/simple}" \
    PIP_EXTRA_INDEX_URL="" \
        "$venv_dir/bin/python" -m pip install \
        "$repo_dir/sdk" \
        "$repo_dir/tools/conformance"
}

if [[ "${1:-}" == "--prepare-only" ]]; then
    ensure_venv
    echo "csp-conformance ready at $venv_dir/bin/csp-conformance"
    exit 0
fi

registration=""
store=""
suite="craft-writes"
extra_args=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --registration)
            registration="$2"
            shift 2
            ;;
        --store)
            store="$2"
            shift 2
            ;;
        --suite)
            suite="$2"
            shift 2
            ;;
        *)
            extra_args+=("$1")
            shift
            ;;
    esac
done

if [[ -z "$registration" || -z "$store" ]]; then
    echo "usage: run-csp-conformance.sh [--prepare-only] --registration <reg.json> --store <store_uri> [--suite craft-writes] [--case <id>]" >&2
    exit 2
fi

ensure_venv
exec "$venv_dir/bin/csp-conformance" \
    --spec "$repo_dir/specification" \
    --registration "$registration" \
    --store "$store" \
    --suite "$suite" \
    "${extra_args[@]}"
