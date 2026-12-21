#!/usr/bin/env bash
# The landing gate of cotj: everything a commit must pass, in one place, run by the forge
# (`.ci/ccid.toml`, check `gate`) and by hand (`bash .ci/verify.sh`). No oracle is skipped: the
# MinIO cases and the tlog-tiles reader run here, from nix at pinned revisions, on localhost only.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# A short temporary directory: a Unix socket path must fit `sun_path` (107 bytes on Linux), and the
# tests put sockets under it with names shorter than 40 bytes.
tmp=$(mktemp -d /tmp/c.XXXX)
# a Go module cache can hold read-only trees: open it before removing.
# Best-effort only: a file recreated in $tmp while rm runs (harness activity around the
# gate) makes rm report "Directory not empty"; cleanup must not flip a passing gate to 1.
trap 'chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp" 2>/dev/null || true' EXIT
if [ $((${#tmp} + 40)) -gt 107 ]; then
  echo "verify: $tmp is too long for a Unix socket path (107 bytes with a 40 byte name)" >&2
  exit 1
fi
export TMPDIR=$tmp

cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings

COT_MINIO_BIN=$(tools/oracle/minio.sh)
export COT_MINIO_BIN
cargo test --locked --no-fail-fast

# transparency-dev's tlog-tiles reader over the golden log and over damaged copies it must refuse
# (Go is the pinned one from nix and no toolchain is downloaded; the module cache lives under $tmp)
go_rev=f13cc2263db2091fb4650f8029eb334455cbde33
export COTJ_GOMODCACHE="$tmp/gomod"
nix shell "github:NixOS/nixpkgs/$go_rev#go" --command tools/oracle/check.sh
