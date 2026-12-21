#!/usr/bin/env bash
# Run transparency-dev's tlog-tiles reader (tools/oracle, a separate Go module, never linked into the crates)
# over the golden log, and over damaged copies that it must refuse. Needs Go and network access to the Go
# module proxy for the first run. Usage: tools/oracle/check.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$(dirname "$here")")
golden=$root/crates/store/tests/golden_log
vkey=$root/crates/store/tests/golden.vkey
work=${TMPDIR:-/tmp}/oracle-check.$$
trap 'rm -rf "$work" 2>/dev/null || true' EXIT
mkdir -p "$work"
# A module cache of our own: the shared one is read-only. Set COTJ_GOMODCACHE to keep it between runs.
# Bound the build's parallelism: a cold-cache `go build` compiles every dependency at once
# (`-p` defaults to the core count, 32 on the runner), and that peak was SIGKILLed (137) on a
# loaded runner while every Rust test had passed. The oracle is small; serial-ish is fast enough.
export GOMODCACHE=${COTJ_GOMODCACHE:-$work/gomod} GOFLAGS="-modcacherw -p=2"
# The Go in use is the one on PATH (nix pins it); never download a toolchain at run time.
export GOTOOLCHAIN=local
cd "$here"
go build -o "$work/oracle" .

"$work/oracle" "$golden" "$vkey"

refuse() { # name, mutation command run in a copy of the golden log
  local name=$1; shift
  cp -r "$golden" "$work/$name"
  (cd "$work/$name" && "$@")
  if diff -rq "$work/$name" "$golden" >/dev/null; then echo "damage left $name unchanged" >&2; exit 1; fi
  if "$work/oracle" "$work/$name" "$vkey" >/dev/null 2>&1; then echo "oracle accepted: $name" >&2; exit 1; fi
  echo "refused as expected: $name"
}
# Every damage is an XOR or a cyclic character shift, so none can leave the file unchanged.
xor_byte() { python3 -I -c 'import sys; p, o = sys.argv[1], int(sys.argv[2]); b = bytearray(open(p, "rb").read()); b[o] ^= 1; open(p, "wb").write(b)' "$@"; }
shift_sig_char() { # the 40th base64 character of the (last) signature line moves to the next one of the alphabet
  python3 -I -c '
import sys
p = sys.argv[1]
a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
lines = open(p, encoding="utf-8").read().split("\n")
i = max(k for k, l in enumerate(lines) if l.startswith("\u2014 "))
head, sig = lines[i].rsplit(" ", 1)
sig = sig[:40] + a[(a.index(sig[40]) + 1) % 64] + sig[41:]
lines[i] = head + " " + sig
open(p, "w", encoding="utf-8").write("\n".join(lines))' "$@"
}
bump_size() { # the size line of a checkpoint note: its first digit XOR 1 (still a digit)
  xor_byte "$1" "$(head -1 "$1" | wc -c)"
}

refuse flipped-tile-byte  xor_byte tile/0/000 40
refuse missing-tile       rm tile/0/001
refuse missing-partial    rm tile/1/000.p/2
refuse altered-entry      xor_byte tile/entries/001 20
refuse altered-checkpoint bump_size checkpoint
refuse wrong-signature    shift_sig_char checkpoints/100
