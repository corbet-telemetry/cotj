# cotj: Journal

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

Journal: the evidence, append-only and provable (nothing altered, nothing missing), kept where the audited machines cannot change it; sealed episodes

## Input

verdicts, decisions, actors, rule versions

## Output

a hash-chained log with signed checkpoints

## Where it runs

hostone writes, a copy off the machine


## What it adopts

our own small writer on the public tile-log format

## Fixtures

Not stated in the letter table. A fixture is recorded input with the expected output, kept in this repository.

## Schemas

The shapes another program reads or writes, as JSON Schema (draft 2020-12). The tests hold each one to the code that writes or reads it.

| File | Shape | Held to the code by |
|---|---|---|
| `schemas/corbet.cot.journal.record_1.0.json` | one journal record | `journal/tests/schema.rs`: every golden fits, every kind has one, and on changed goldens schema and parser agree |
| `schemas/corbet.cot.journal.append-request_1.0.json` | one request line on the socket | `intake/tests/schema.rs` |
| `schemas/corbet.cot.journal.append-response_1.0.json` | one answer line | `intake/tests/schema.rs`: every status the writer answers with |
| `schemas/corbet.cot.journal.verify-wake_1.0.json` | the line a verify wake program reads | `cotj/src/wake.rs` |
| `schemas/journal-verify-result.json` | `verify/<size>.json` | `verify/tests/schema.rs` |

A record that fits is not yet a record the writer takes: canonical form, the 65535 byte limit, gapless sequence numbers, non-empty one-line texts and the rules across two fields (who may declare a gap, the incident of a decision, the order of a range) are checked by the program only.

## State

| Slice | State |
|---|---|
| J1 | `journal`: the records (cut 1.1 and 1.2) in RFC 8785 canonical JSON, the RFC 6962 Merkle tree, inclusion and consistency proofs. `episode_sealed` may come from `r` or `v`. |
| J2 | `journal::tile` (C2SP tlog-tiles names, tile and entry-bundle contents, which tiles a growing tree needs), `journal::note` (C2SP checkpoint text, signed notes with Ed25519), and `store` (the log on a filesystem: entry bundles, then tiles, then the unsigned durable head, then signed checkpoints from that head). |

| J3 | `verify` (a library, and the command `cotj verify` of the crate `cotj`): takes the size and root from the newest signed checkpoint or the durable head, rebuilds the tree from the level 0 tiles, checks every entry bundle, every other tile and every older checkpoint against it, and checks producer sequences. Tiles or bundles beyond what any checkpoint or the head covers are refused too. Sequence numbers start at 1 per (producer, service); gaps declared by `evidence_lost` records are listed and keep the log consistent, and `conflict` records are listed. Reasons are stable strings (`verify::Reason::as_str`); exit 0 consistent, 1 inconsistent, 2 unreadable. |
| J4 | `upload` (library): `Uploader` sends growth(old, new) between SIGNED sizes (tiles and bundles, partial ones under their own keys), then `checkpoints/<new>`, then `checkpoint`; the store is behind the `ObjectStore` trait (`S3Store`: S3 Signature V4 over `ureq`, no delete operation; `MemStore` and `FailAfter` for tests). `cotj verify` reads it through `ObjectSource` (library) or `--s3 <endpoint> --bucket <b> [--prefix <p>]` with the credentials in `COT_S3_ACCESS_KEY` and `COT_S3_SECRET_KEY`; it checks EVERY `checkpoint` version (a per-size file each, a prefix of the tree each, their order for rollback). Each store call is retried in `Uploader` (bounded attempts with backoff; see Limits below). In a staged source (an object store) tiles beyond the highest signed size are listed as `pending_tile`, and every per-size checkpoint above `checkpoint` (or present while `checkpoint` is missing) as a `signing_incomplete` note (the same note J6 uses for one per-size checkpoint ahead; a filesystem log with two or more ahead is `rolled_back`, an object store can legitimately have several after repeated cut-short uploads), not as findings: a kill between the uploads leaves exactly that. Each such size is verified as a consistent extension like every signed size, and a rollback is judged only from the version history of `checkpoint`. Before writing, the uploader computes the local tree's root at the remote's signed size from the stored subtree hashes (one tile per set bit of the size, so O(log N) reads) and refuses a mismatch with the remote root as `Fork`, writing nothing. The stray-tile scan of a staged source lists by path depth (`start-after` the full tile one index before the last covered one within that depth, the next first-component directory, and one listing per deeper depth, empty unless something lies beyond), because the depths interleave in key order (`x001/x000/000` sorts before `x999/999`); a stray more than one first-component directory beyond is not looked for, since an upload writes in order. A filesystem log is listed whole. |
| J5 | `intake`: the writer's state machine (`Intake`) and the Unix socket around it (`server`). One JSON line per request and per response (`corbet.cot.journal.append/1.0`, `intake::wire`). A batch is acknowledged per record (`appended` or `duplicate`, with the leaf index; `tree_size` of the durable head that covers it) only after `FsLog::append` returned. The same bytes again: acknowledged with the existing index. Different bytes for a (producer, service, sequence) in the log: one `conflict` record, the arrival refused (the same refused bytes again point at that conflict). A number beyond the next expected one is appended and the missing range gets a deadline (the retry window, a parameter; time is passed in, never read); what is still missing then is recorded as `evidence_lost` with a `gap`. After a restart the writer reads the log to rebuild all of this, and open gaps get a fresh window. Producer `writer` is refused from the socket. With `--peer-group` on `cotj serve` the socket also authenticates its peer (`SO_PEERCRED`, `intake::peer`): a peer may send only as the producers its group is configured for, anything else is refused with `unauthorized_producer` and stages nothing, and an unconfigured group is closed before a worker starts. A batch over the batch bound is refused with `E-JOURNAL-BATCH` (nothing appended, connection stays open); see Limits below. |
| J6 | Crash and power loss. `FsLog::open` is the restart: it takes the writer lock, DELETES every temporary file and every tile or bundle that reaches beyond the durable head (a stale partial of another width included; older partial widths still within the head stay, signed checkpoints of those sizes need them), rebuilds the tree, and checks every tile and bundle the head covers at every level against it (a missing or changed one refuses to open). `FsLog::inject_fault` stops the writer at a named step (`Fault { Target, Point }`: any file of an append, the head, the per-size or current checkpoint; with the temporary file half written, complete, or renamed) and leaves the disk as a crash would; `intake/tests/crash.rs` crashes at every step and after every restart requires `cotj verify` consistent, no acknowledged record lost, and, once the work is finished, exactly the files of a log that never crashed. Acknowledgements given while the key is sealed survive, and `sign_head` resumes from the durable head. |

Notes:

- Nanosecond timestamps are decimal strings and every other integer is at most 2^53 - 1, because JCS numbers are doubles.
- The origin name (`journal::note::ORIGIN_NAME`) is a placeholder until the owner chooses it; it is the only place it is written.
- Tests use a fixture Ed25519 key derived from a fixed phrase; it signs nothing real. The production signer will sit behind `journal::note::NoteSigner` and call OpenBao.
- The golden log (`crates/store/tests/golden_log`) is made by `tools/gen_golden_log.py`, which shares no code with the Rust crates; a test requires the crate's output to be byte-identical. `tools/oracle/check.sh` runs transparency-dev's tlog-tiles reader (a separate Go module under `tools/oracle`, not linked into the crates) over it and over damaged copies it must refuse.
- The `lost` reference of a gap's `evidence_lost` record has store `producer_sequence` and, as hash, the SHA-256 of the gap's canonical JSON, since there is no stored evidence to hash.
- The intake keeps one 32-byte hash per record in memory (and rescans the whole log at start and after a failed write), which is fine for a one-year period of a modest log; a log of hundreds of millions of records would need an on-disk index.
- Only the writer may carry a `gap` in an `evidence_lost` record (`Record::validate`): a gap silences a range of another producer's sequence, so no other sender may declare one. `r` may still record `evidence_lost` without a gap.
- When newly appended records stay unsigned past `--signing-gap-bound <seconds>` on `cotj serve` (default 3600 s; `0` disables recording), the writer appends exactly one `evidence_lost` record per signing outage and prints `signing_gap_recorded	index <n> head_size <m>` once (a failed append prints `signing_gap_error` and is retried on the next cycle). The record has `gap: None`, a `lost` reference with store `checkpoint_signing`, the outage's wall-clock span, and the unsigned head's root as its hash; `cotj verify` accepts it with no recorded producer gap and no findings. The remote copy therefore lags the local durable head by the sealed period, and once the signer recovers the next signed checkpoint covers both the records appended during the outage and this record itself. A serve with no signer counts as a signing outage too.
- With `--verify-wake command:<program>` on `cotj serve`, after each upload pass that advances the remote signed size the writer runs the program once (no arguments, bounded by the `VERIFY_WAKE_TIMEOUT`/`VERIFY_WAKE_MAX_ANSWER_BYTES` limits in `crates/cotj/src/limits.rs`), writing exactly one line `{"wake":"corbet.cot.journal.verify/1.0","size":<n>,"root":"<64 lowercase hex>"}` for the just-uploaded signed checkpoint and printing `verify_wake_sent	size <n>`; the program's job (creating the verifier Job through whatever API the deployment uses) is outside this repository, and a failed, timed-out, over-long or absent wake only prints `verify_wake_failed	<reason>` once and never stops recording — the next advancing upload sends a newer wake, which covers a lost one. Without the flag the serve loop behaves exactly as before. `command:` with an empty program, or any other spec shape, exits 2 at startup.
- Who may speak for which producer is enforced when `cotj serve` is given `--peer-group <gid>=<producer[,producer...]>` (repeatable; repeating a gid unions its producers; `writer`, empty lists, unknown producers and malformed gids exit 2 at startup): the peer's group id from `SO_PEERCRED` (`intake::peer`) must be configured, and the peer may then send only as its configured producers — anything else is refused with `unauthorized_producer` and stages nothing, and an unconfigured group (or unreadable credentials) is closed before a worker starts, counted in `Server::unauthorized_peers`. Without any `--peer-group` (`peer_auth disabled (socket mode only)` at startup) any process that can open the socket can send as any producer but `writer`, and the socket's file mode and the producers' groups are the only gate; the real group IDs on the production host are the deployer's to pass.
- `cotj verify` must run on a quiescent log on hostone (under the writer's lock or on a snapshot): a writer between its tile writes and its head leaves what `tile_beyond_coverage` reports.
- `cotj verify` can also read a directory-backed object store (`--store dir:<directory> --allow-dir-store`, mutually exclusive with `<log dir>` and `--s3`) and record the JCS-serialised verify result object (`verify/<size>.json`) for the highest verified signed checkpoint (never an unsigned `head`): pass `--write-result` to write `verify/<size>.json` into the `--s3` or `--store dir:` object store (rejected for a plain `<log dir>`), or `--result-dir <dir>` to write `<dir>/verify/<size>.json` atomically beside any source. When written, stdout appends `result_written<TAB>verify/<size>.json` while preserving exit 0 (consistent) or exit 1 (inconsistent); if no verified signed checkpoint exists, nothing is written. Its `verified_at_ns` is a decimal string, like every other time here; `VerifyResult` still reads the number written before, until the release after the first one that writes the string. A reader of its own that takes only a number refuses the new form, so it has to read both before this writer runs beside it. `cotj --version` / `-V` prints `cotj <version>` and exits 0.
- A process that only reads the log opens it with `FsLog::open_read_only`, never `FsLog::open`: it takes no lock (a live `cotj serve` keeps working), creates nothing, deletes nothing (stale `.tmp` files and tiles beyond the head stay for the writer's restart) and refuses every write with `StoreError::ReadOnly`. It lists the signed checkpoints first and reads the head second, so a writer that appends and signs in between cannot make the head look older than a signed checkpoint; every file the head it read covers exists and never changes while the writer appends beyond it. The reader keeps the snapshot of the head it read; open again to see more.
- A journal may hold records of a kind the reading program does not know: a newer writer's, or a retired one. "Unknown" is an unknown word in `kind`, or an unknown word in `event.type` of an alert (a word is 1 to 64 of `a-z`, `0-9`, `_`). Such an entry is held to the tree and its sequence like every other, its common fields and canonical form are checked, and its content is not read (`Stored::parse`). `cotj verify` stays consistent and prints the note `unknown_kind` with the count per name; the writer opens the journal and appends. A new record of an unknown kind is refused, and every other fault in a record stays `record_invalid`.
- A crash between the per-size checkpoint and `checkpoint` of one `sign_head` leaves exactly one per-size checkpoint ahead of `checkpoint`. `cotj verify` reports that as the note `signing_incomplete` (`Report::notes`, printed as `signing_incomplete<TAB>detail`) and stays consistent; the next `sign_head` writes the same bytes and completes the pair. Two or more per-size checkpoints ahead is `rolled_back`. The same holds when `checkpoint` does not exist yet and exactly one per-size checkpoint does (the very first signing).
- Rollback on a plain filesystem: `FsLog::open` refuses a head that is missing or smaller than a signed per-size checkpoint, and deletes nothing then. A head replaced by an older one with no signed checkpoint beyond it cannot be told from a crash; only the object store's version history (J4) makes that visible.
- The J4 tests run over an in-memory fake always, and over a local MinIO (versioning, compliance-mode object lock, localhost only, made-up credentials, data under `target/tmp`) when `COT_MINIO_BIN` names its binary; without it they skip. MinIO is no longer in current nixpkgs: `COT_MINIO_BIN=$(tools/oracle/minio.sh)` builds the pinned one (nixos-25.05 at a fixed revision, version 2025-10-15T17-29-55Z) and checks its version. CI must run it and set `COT_MINIO_BIN`; the MinIO cases are never skipped there.
- Only an object-store source may return `Source::staged() == true`: it loosens three findings that a filesystem log must keep (tiles beyond coverage, `checkpoint` behind a per-size file, `checkpoint` missing). The uploader should run only on a log that `FsLog::open` has verified (it checks the signed checkpoint and the growth, not the tiles). 
- Releases are declared in `.ci/release.toml` and built by `.ci/cotj-release-build.sh` as one static `x86_64-unknown-linux-musl` binary (`cotj-v<version>-x86_64-unknown-linux-musl`, tag `cotj-v<version>`, forge release only).

Limits (J8; the constants are in `crates/intake/src/limits.rs` and `crates/upload/src/limits.rs`, each stating its need and where it was read; there is no rate limit anywhere — a slow producer waits on the intake lock, and every refusal below is counted on the `Server` (`overlong_lines`, `stalled_lines`, `refused_connections`, beside `tick_failures`)):

| Limit | Value | Need | Source |
|---|---|---|---|
| `intake::limits::MAX_BATCH_RECORDS` | 256 records/request | one batch fills at most one full level-0 tile; no journal-append sender exists in `cot` today, so this is derived from the store, not a producer | `journal::tile::TILE_WIDTH` (`crates/journal/src/tile.rs`) |
| `intake::limits::REQUEST_FRAMING_MAX_BYTES` | 311 bytes | the largest framing of a valid compact request (54-byte prefix + 255 commas + `]}`) | `intake::wire` |
| `intake::limits::MAX_REQUEST_LINE_BYTES` | 16,777,271 bytes | 65535 x 256 + 311: the largest record the writer accepts times the largest batch plus the framing; a longer line is refused *while being read* and its connection closed | `MAX_RECORD_BYTES` (cut 1.1), `TILE_WIDTH`, `intake::wire` |
| `intake::limits::MAX_CONNECTIONS` | 14 | 7 connecting producers (the `Producer` enum minus the writer's own) x 2 (one stale connection each while a producer reconnects); over the bound the connection is accepted and closed at once, no thread spawned | `journal::record::Producer` (`crates/journal/src/record.rs`) |
| `intake::limits::STALL_TIMEOUT` | 3 s, started lines only | a producer on a local socket writes its line in one go; no byte for 3 s on a started line means wedged. Between requests there is **no idle timer** (no keep-alive period exists on this socket to take a multiple of) | cut 2.1, `intake::wire` |
| `upload::limits::CONNECT_TIMEOUT` | 5 s | a route either exists promptly or not at all; well inside the cut's 60 s batch cadence | cut 3, "Request volume [J-13]" |
| `upload::limits::STALL_TIMEOUT` | 30 s, resets per byte | no total timeout (that would cap a large object's size); bytes move continuously on a healthy store, so 30 s of silence is wedged — half the 60 s cadence | cut 3, "Request volume [J-13]" |
| `upload::limits::MAX_ATTEMPTS` | 4 attempts/call | rides out one restart/blip; after the last attempt the error goes to the caller and the next cycle retries from the remote checkpoint (a repeated PUT of the same bytes is a new version holding the same bytes) | cut 3 layout/order |
| `upload::limits::BACKOFF_FIRST` / `BACKOFF_MAX` | 1 s, doubling, cap 8 s (1 s, 2 s, 4 s) | prompt first retry, capped so a wedged store is not hammered; deterministic, no random | cut 3, "Request volume [J-13]" |

The writer's memory is bounded by (connections x (line bound + one 8 KiB read chunk)) + the hash index: 14 x (16,777,271 + 8,192) bytes ≈ 224 MiB of line buffers at the extremes, plus one 32-byte hash per record already in the log (see the note above). An accepted batch's records are borrowed from the line buffer (no second copy), the batch bound is enforced *while parsing* (an over-long batch materialises at most `MAX_BATCH_RECORDS` elements: measured VmHWM growth for an 8.4-million-entry line was 16,456 KiB in the test process, dominated by the test's own copy of the line, against ~165 MiB for materialising every element), and the intake lock is taken only to append an accepted batch. A hung upload call blocks growth upload for at most `MAX_ATTEMPTS` x (`CONNECT_TIMEOUT` + `STALL_TIMEOUT`) + backoffs = 4 x 35 s + 7 s ≈ 147 s (each attempt alone: connect and resolve bounds plus a stall that resets with every byte; no total timeout). `S3Store` carries the connect and stall bounds as ureq's `timeout_resolve` (local target-hostname resolution, a separate phase from `timeout_connect`) and `timeout_connect`, both at `CONNECT_TIMEOUT`, and `timeout_per_read`/`timeout_per_write` (SO_RCVTIMEO/SO_SNDTIMEO on the TCP stream underneath); the retry lives in `Uploader`, not the store, and only `Transport` errors and HTTP 5xx/408/429 are retried (other statuses go to the caller at once).


## Verify in constant memory

`cotj verify` streams the log in one pass in tile order and keeps O(log n) tree state.
Measured peak RSS (debug build, records checked, locally generated logs of real records,
`/usr/bin/time`-equivalent child peak via `getrusage`): the collecting pass took 90 MiB at
200k records and 442 MiB at 1M records; the streamed pass takes 11 MiB at both sizes
(1M with `--skip-records`: 11 MiB). Output is byte-identical to the collecting pass on the
same logs, good and damaged alike.

How it streams (`crates/verify/src/lib.rs`, one pass, findings bucketed per check and
emitted in the old check order so the report is unchanged):

- Level 0 tiles and entry bundles are read window by window — one tile (≤256 hashes) and
  one bundle at a time, never the whole log (`Source::read` per file, as before). Each entry
  is hashed and compared with its leaf hash as its window streams by, and each leaf hash is
  folded into a `journal::Frontier` (`crates/journal/src/merkle.rs`): one complete-subtree
  hash per set bit of the current size, the fold `Tree::append_leaf_hash` performs restricted
  to the frontier. `Tree` itself is unchanged for its other callers. The root at each signed
  size is captured when the stream's count reaches it (the signed sizes are known up front),
  which answers both the target `root_mismatch` and every older checkpoint's prefix (`fork`)
  check; the root is recombined from the frontier parts by the same split recursion as
  `Tree::mth` (a plain left fold of the parts is not the RFC 6962 root at non-power-of-two
  sizes).
- Every other tile and bundle a checkpoint needs is judged at the moment its last hash or
  entry has streamed by: a needed hash tile is compared against its own buffered hashes
  (≤256), an older-width entry bundle is re-encoded from the current window's slice only.
  Stray tiles are judged the same way, in path order, with the staged-source loosening
  unchanged (beyond-coverage tiles of a staged source are `pending_tile` lines, per-size
  checkpoints above `checkpoint` are `signing_incomplete` notes, rollback from version
  history only).

Sequence checks stay exact, at the cost of one extra streamed read only when a repeat must
be resolved (option (a) of the slice, two passes):

- Pass 1 (the streamed pass above) keeps, per (producer, service) space, only the present
  numbers as merged ranges, the declared `evidence_lost` gap ranges, and the
  `recorded_gaps`/`conflicts` lines. A repeat is a number already inside a range; a gap is
  what the ranges plus the declared gaps leave uncovered below the per-space maximum —
  range arithmetic, never one entry per number. Memory is O(spaces + present-ranges +
  problems): one range per space when a producer's numbers arrive in order.
- Only if a repeat was found, pass 2 re-streams the bundles once to resolve the first leaf
  index each repeat names (a needed repeat has its first copy somewhere earlier in the log).
  For a directory source that is plain file re-reads; for an object-store source it is a
  second set of GETs over the covered bundles — one extra streaming read of the covered
  bundles per verify run that finds a repeat, no writes, and no second read at all on a
  repeat-free log.
- With `--skip-records` no record pass runs, exactly as before, and the streamed tree pass
  above still works over opaque entries.

What is still O(problems): the `Report` itself (findings, recorded gaps, conflicts, pending
tiles) grows with the number of distinct problems found — streaming the checks does not
bound the report, and the CLI prints it line by line as before. On a consistent log the
report is empty and verify's memory does not grow with the log.
