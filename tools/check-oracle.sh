#!/usr/bin/env bash
# Run transparency-dev's tlog-tiles reader (tools/oracle, a separate Go module, never linked into the crates)
# over the golden log, and over damaged copies that it must refuse. Needs Go and network access to the Go
# module proxy for the first run. Usage: tools/check-oracle.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
golden=$root/crates/journal-store/tests/golden-log
vkey=$root/crates/journal-store/tests/golden.vkey
work=${TMPDIR:-/tmp}/oracle-check.$$
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"
# A module cache of our own: the shared one is read-only. Set COTJ_GOMODCACHE to keep it between runs.
export GOMODCACHE=${COTJ_GOMODCACHE:-$work/gomod} GOFLAGS=-modcacherw
cd "$here/oracle"
go build -o "$work/oracle" .

"$work/oracle" "$golden" "$vkey"

refuse() { # name, mutation command run in a copy of the golden log
  local name=$1; shift
  cp -r "$golden" "$work/$name"
  (cd "$work/$name" && "$@")
  if "$work/oracle" "$work/$name" "$vkey" >/dev/null 2>&1; then echo "oracle accepted: $name" >&2; exit 1; fi
  echo "refused as expected: $name"
}
refuse flipped-tile-byte  bash -c 'printf "\x00" | dd of=tile/0/000 bs=1 seek=40 conv=notrunc 2>/dev/null'
refuse missing-tile       rm tile/0/001
refuse missing-partial    rm tile/1/000.p/2
refuse altered-entry      bash -c 'printf "Z" | dd of=tile/entries/001 bs=1 seek=20 conv=notrunc 2>/dev/null'
refuse altered-checkpoint bash -c 'sed -i "s/^600$/601/" checkpoint'
refuse wrong-signature    bash -c 'sed -i "s/^— \(.*\) \(.\)/— \1 A/" checkpoints/100'
