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

Slice J1 (cut `COT-J-CUT.md` v2.1, section 6): the `journal` crate holds the record types of cut 1.1 and 1.2 in RFC 8785 canonical JSON (refusing records over 65535 bytes with `E-JOURNAL-SIZE`), the RFC 6962 / C2SP tlog-tiles Merkle tree, and inclusion and consistency proofs with their verifiers. No tiles, files or network yet (J2 and later).

Notes:

- Nanosecond timestamps are decimal strings and every other integer is at most 2^53 - 1, because JCS numbers are doubles.
- Hashing is implemented here (about 100 lines, over stored subtree hashes, so tiles can be cut from it later). The `ct-merkle` crate is a dev-dependency only: an independent oracle and the source of the transparency-dev known-answer vectors.
- Golden records are generated independently by `crates/journal/tests/goldens/gen.py`.
