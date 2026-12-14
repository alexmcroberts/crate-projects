#!/usr/bin/env bash
set -euo pipefail

# Pinned craftsharingprotocol/craftsharingprotocol commit (CSP 0.19.0)
CSP_COMMIT="${CSP_COMMIT:-0cb462b6f75c41730cd59761b63bc3252d003657}"
REPO_URL="https://github.com/craftsharingprotocol/craftsharingprotocol/archive/${CSP_COMMIT}.tar.gz"

root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/tests/fixtures/csp"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

echo "Downloading craftsharingprotocol @ ${CSP_COMMIT}..."
curl -fsSL "$REPO_URL" -o "$tmp/csp.tar.gz"
tar -xzf "$tmp/csp.tar.gz" -C "$tmp"

extracted="$tmp/craftsharingprotocol-${CSP_COMMIT}/specification"
if [[ ! -d "$extracted/conformance" || ! -d "$extracted/spec/schemas" ]]; then
    echo "Unexpected archive layout in $extracted" >&2
    exit 1
fi

rm -rf "$dest"
mkdir -p "$dest/spec" "$dest/conformance"

cp "$extracted/VERSION" "$dest/VERSION"
cp "$extracted/spec/openrpc.json" "$dest/spec/openrpc.json"
cp -R "$extracted/spec/schemas" "$dest/spec/schemas"
cp "$extracted/conformance/suite.schema.json" "$dest/conformance/suite.schema.json"
cp -R "$extracted/conformance/cases" "$dest/conformance/cases"
cp -R "$extracted/conformance/fixtures" "$dest/conformance/fixtures"
printf '%s\n' "$CSP_COMMIT" > "$dest/COMMIT"

# Ensure git preserves exact fixture bytes (LF/CRLF/trailing lines) across checkouts.
cat > "$dest/.gitattributes" <<'ATTRS'
* -text
**/* -text
ATTRS

echo "Synced CSP $(cat "$dest/VERSION") fixtures to $dest"
