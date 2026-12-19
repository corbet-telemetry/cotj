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

| J3 | `journal-verify` (library `verify` and a thin binary): takes the size and root from the newest signed checkpoint or the durable head, rebuilds the tree from the level 0 tiles, checks every entry bundle, every other tile and every older checkpoint against it, and checks producer sequences. Tiles or bundles beyond what any checkpoint or the head covers are refused too. Sequence numbers start at 1 per (producer, service); gaps declared by `evidence_lost` records are listed and keep the log consistent, and `conflict` records are listed. Reasons are stable strings (`journal_verify::Reason::as_str`); exit 0 consistent, 1 inconsistent, 2 unreadable. |
| J5 | `journal-intake`: the writer's state machine (`Intake`) and the Unix socket around it (`server`). One JSON line per request and per response (`corbet.cot.journal.append/1.0`, `journal_intake::wire`). A batch is acknowledged per record (`appended` or `duplicate`, with the leaf index; `tree_size` of the durable head that covers it) only after `FsLog::append` returned. The same bytes again: acknowledged with the existing index. Different bytes for a (producer, service, sequence) in the log: one `conflict` record, the arrival refused (the same refused bytes again point at that conflict). A number beyond the next expected one is appended and the missing range gets a deadline (the retry window, a parameter; time is passed in, never read); what is still missing then is recorded as `evidence_lost` with a `gap`. After a restart the writer reads the log to rebuild all of this, and open gaps get a fresh window. Producer `writer` is refused from the socket. |
| J6 | Crash and power loss. `FsLog::open` is the restart: it takes the writer lock, DELETES every temporary file and every tile or bundle that reaches beyond the durable head (a stale partial of another width included; older partial widths still within the head stay, signed checkpoints of those sizes need them), rebuilds the tree, and checks every tile and bundle the head covers at every level against it (a missing or changed one refuses to open). `FsLog::inject_fault` stops the writer at a named step (`Fault { Target, Point }`: any file of an append, the head, the per-size or current checkpoint; with the temporary file half written, complete, or renamed) and leaves the disk as a crash would; `journal-intake/tests/crash.rs` crashes at every step and after every restart requires `journal-verify` consistent, no acknowledged record lost, and, once the work is finished, exactly the files of a log that never crashed. Acknowledgements given while the key is sealed survive, and `sign_head` resumes from the durable head. |

Notes:

- Nanosecond timestamps are decimal strings and every other integer is at most 2^53 - 1, because JCS numbers are doubles.
- The origin name (`journal::note::ORIGIN_NAME`) is a placeholder until the owner chooses it; it is the only place it is written.
- Tests use a fixture Ed25519 key derived from a fixed phrase; it signs nothing real. The production signer will sit behind `journal::note::NoteSigner` and call OpenBao.
- The golden log (`crates/journal-store/tests/golden-log`) is made by `tools/gen_golden_log.py`, which shares no code with the Rust crates; a test requires the crate's output to be byte-identical. `tools/check-oracle.sh` runs transparency-dev's tlog-tiles reader (a separate Go module under `tools/oracle`, not linked into the crates) over it and over damaged copies it must refuse.
- The `lost` reference of a gap's `evidence_lost` record has store `producer-sequence` and, as hash, the SHA-256 of the gap's canonical JSON, since there is no stored evidence to hash.
- The intake sets no limit on a request line and none on connections; the sizes and rates of production are the owner's to set.
- The intake keeps one 32-byte hash per record in memory (and rescans the whole log at start and after a failed write), which is fine for a one-year period of a modest log; a log of hundreds of millions of records would need an on-disk index.
- Only the writer may carry a `gap` in an `evidence_lost` record (`Record::validate`): a gap silences a range of another producer's sequence, so no other sender may declare one. `r` may still record `evidence_lost` without a gap.
- Who may speak for which producer is not checked yet: any process that can open the socket can send as any producer but `writer`. Peer authentication (the socket's peer credentials mapped to the producers a group may speak for) comes later, with the deployment; until then the socket's file mode and the producers' groups are the only gate.
- `journal-verify` must run on a quiescent log on srv (under the writer's lock or on a snapshot): a writer between its tile writes and its head leaves what `tile_beyond_coverage` reports.
- A crash between the per-size checkpoint and `checkpoint` of one `sign_head` leaves exactly one per-size checkpoint ahead of `checkpoint`. `journal-verify` reports that as the note `signing_incomplete` (`Report::notes`, printed as `signing_incomplete<TAB>detail`) and stays consistent; the next `sign_head` writes the same bytes and completes the pair. Two or more per-size checkpoints ahead is `rolled_back`. The same holds when `checkpoint` does not exist yet and exactly one per-size checkpoint does (the very first signing).
- Rollback on a plain filesystem: `FsLog::open` refuses a head that is missing or smaller than a signed per-size checkpoint, and deletes nothing then. A head replaced by an older one with no signed checkpoint beyond it cannot be told from a crash; only the object store's version history (J4) makes that visible.
