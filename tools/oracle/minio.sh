#!/bin/sh
# Prints the path of the MinIO binary the object-store tests use as a LOCAL S3 server with
# versioning and a compliance-mode object lock (cut 3, J4; root cut 3.7 CI-a). MinIO is gone from
# current nixpkgs, so it is built by nix from a pinned older nixpkgs (nixos-25.05, below). The
# tests start it on localhost only, with made-up credentials and a data directory inside the
# build's temporary directory; nothing links to it and nothing vendors it.
#
#   COT_MINIO_BIN=$(tools/oracle/minio.sh) cargo test --locked --workspace
#
# CI must run this and set COT_MINIO_BIN: the MinIO cases are never skipped there.
set -eu
rev=ac62194c3917d5f474c1a844b6fd6da2db95077d
want=2025-10-15T17-29-55Z
out=$(nix build "github:NixOS/nixpkgs/$rev#minio" --no-link --print-out-paths)
bin=$out/bin/minio
have=$("$bin" --version 2>&1 | head -n 3)
case "$have" in
  *"$want"*) ;;
  *) echo "oracle/minio.sh: expected MinIO $want, got: $have" >&2; exit 1 ;;
esac
echo "$bin"
