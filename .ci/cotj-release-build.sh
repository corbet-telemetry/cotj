#!/usr/bin/env bash
# The file of a cotj release, made by the release run (`cidr release build`; the tests ran on the commit): cotj as one
# static x86_64 Linux executable (musl, linked by the toolchain's own rust-lld), named
# cotj-v<version>-x86_64-unknown-linux-musl. The workspace's TLS library (aws-lc / ring, via ureq) compiles C, which
# needs a C compiler for the musl target: this script obtains it, pinned (below; the same pin as the release scripts of
# cotv and cotm); the host's glibc compiler cannot do it (its headers redirect strtol to a glibc-only symbol). The
# version and the output directory come from the release run; promotion adds SHA256SUMS.
set -euo pipefail
: "${CIDR_RELEASE_DIR:?run by cidr release build}"
: "${CIDR_RELEASE_VERSION:?run by cidr release build}"
: "${CIDR_RELEASE_PROGRAM:?run by cidr release build}"
target=x86_64-unknown-linux-musl
# cidr hands one program per build (`CIDR_RELEASE_PROGRAM` is that program's name in .ci/release.toml); only it is built.
[ "$CIDR_RELEASE_PROGRAM" = "cotj" ] || { echo "CIDR_RELEASE_PROGRAM=$CIDR_RELEASE_PROGRAM names no released program" >&2; exit 1; }
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
cd "$work"
export CARGO_TARGET_DIR="$work/target"
# No compiler cache or wrapper of the job's environment may touch the release's bytes: the same commit must give the same file on any
# machine (a rebuild by a reviewer compares the checksum).
export RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_BUILD_RUSTC_WRAPPER='' CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=''
# The runner slot's cache profile sets CARGO_INCREMENTAL=1, which lays the code out differently: the release is never incremental.
export CARGO_INCREMENTAL=0

# The locked sources are fetched first, so that every directory the build reads from exists when the path prefixes are listed below
# (a cargo home that has never built this tree holds none of them yet, and its paths would stay in the binary).
cargo fetch --locked --target "$target"

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one, so the binary names no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
# The musl C compiler is obtained here, pinned, instead of from the release run's [runtime] wrap: cidr builds bare
# (no runtime-run), so a compiler named only in [runtime] is missing there. Nix checks the source against the NAR hash
# before it builds or substitutes anything.
musl_nixpkgs="github:NixOS/nixpkgs/b7c2ada94fe99c15b0dbcf4d11fd7850b957a436?narHash=sha256-IItrdb7Puk05RqOBWZYFC5X6Wl1sJmCfh5MWVHw5iMM="
musl_cc=$(nix --extra-experimental-features 'nix-command flakes' build --no-link --print-out-paths "$musl_nixpkgs#pkgsCross.musl64.stdenv.cc^out") \
  || { echo "the pinned musl C compiler could not be obtained" >&2; exit 1; }
[ -x "$musl_cc/bin/x86_64-unknown-linux-musl-gcc" ] || { echo "no x86_64-unknown-linux-musl-gcc in $musl_cc" >&2; exit 1; }
export CC_x86_64_unknown_linux_musl="$musl_cc/bin/x86_64-unknown-linux-musl-gcc"
export AR_x86_64_unknown_linux_musl="$musl_cc/bin/x86_64-unknown-linux-musl-ar"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"
grep -q "^version = \"$CIDR_RELEASE_VERSION\"$" "$work/Cargo.toml" || { echo "Cargo.toml does not say version $CIDR_RELEASE_VERSION" >&2; exit 1; }
rustc -vV >&2
cargo build --locked --release --target "$target" -p cotj --bin cotj

out="$CIDR_RELEASE_DIR/cotj-v${CIDR_RELEASE_VERSION}-$target"
install -m 0755 "$CARGO_TARGET_DIR/$target/release/cotj" "$out"
# The release file must be a static binary that runs anywhere, and it must answer with the released version.
file -b "$out" | grep -q 'static' || { echo "cotj is not statically linked: $(file -b "$out")" >&2; exit 1; }
[ "$(env -i "$out" --version)" = "cotj $CIDR_RELEASE_VERSION" ] || { echo "cotj --version does not name $CIDR_RELEASE_VERSION" >&2; exit 1; }
if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in cotj" >&2; exit 1; fi
