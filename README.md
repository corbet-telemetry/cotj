# cotj: Journal

Journal: the evidence, append-only and provable (nothing altered, nothing missing), kept where the audited machines cannot change it; sealed episodes

## Input

verdicts, decisions, actors, rule versions

## Output

a hash-chained log with signed checkpoints

## Where it runs

srv writes, a copy off the machine


## What it adopts

our own small writer on the public tile-log format

## Fixtures

Not stated in the letter table. A fixture is recorded input with the expected output, kept in this repository.

## State

| Slice | State |
|---|---|
| J1 | `journal`: the records (cut 1.1 and 1.2) in RFC 8785 canonical JSON, the RFC 6962 Merkle tree, inclusion and consistency proofs. |
| J2 | `journal::tile` (C2SP tlog-tiles names, tile and entry-bundle contents, which tiles a growing tree needs), `journal::note` (C2SP checkpoint text, signed notes with Ed25519), and `journal-store` (the log on a filesystem: entry bundles, then tiles, then the unsigned durable head, then signed checkpoints from that head). |

Notes:

- Nanosecond timestamps are decimal strings and every other integer is at most 2^53 - 1, because JCS numbers are doubles.
- The origin name (`journal::note::ORIGIN_NAME`) is a placeholder until the owner chooses it; it is the only place it is written.
- Tests use a fixture Ed25519 key derived from a fixed phrase; it signs nothing real. The production signer will sit behind `journal::note::NoteSigner` and call OpenBao.
- The golden log (`crates/journal-store/tests/golden-log`) is made by `tools/gen_golden_log.py`, which shares no code with the Rust crates; a test requires the crate's output to be byte-identical. `tools/check-oracle.sh` runs transparency-dev's tlog-tiles reader (a separate Go module under `tools/oracle`, not linked into the crates) over it and over damaged copies it must refuse.
