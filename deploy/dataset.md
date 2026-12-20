# PROPOSAL ONLY — not created anywhere. One small table: the ZFS dataset the log
# needs on srv. Placement is the infrastructure thread's decision; every value
# carries the need it follows from. Nothing here is applied by slice D1.

| Property | Proposed value | Need (where it was read) |
|---|---|---|
| Dataset kind | a ZFS dataset on srv, **not a backup target** | CUT §2 "Storage on srv: files on a ZFS dataset of srv (placed with the zfs skill; not a backup target)" — the off-machine copy is the upload, not a filesystem backup |
| `compression` | `on` | Journal records are canonical JSON text (README J1); tiles/bundles store them verbatim. Compression is the dataset's stated saving on repeated keys/reasons; the exact factor is not derived here (see RESULT.md "could not derive") |
| `sync` | `standard` | CUT §2.2 durability order (bundle → tiles → head, each fsynced then renamed, directory fsynced) is written for a dataset whose writes are durable in that order; `sync=disabled`/`always` would respectively break or re-price that contract. `standard` is the only value consistent with the store's fsync discipline |
| `recordsize` | `8K` (proposal) | Tiles are 256 hashes × 32 B = 8 KiB at level 0 (`journal::tile::TILE_WIDTH`); entry bundles are ≤256 records. An 8K recordsize matches one full level-0 tile per record without read-modify-write amplification. *Not derived from a stated need in the README — flagged in RESULT.md* |
| `quota` | see calculation below | Growth = brief's stated 428 B/record × a stated record rate × the period length. The record rate is **not** in the README (no producer rate exists yet — see `intake::limits::MAX_BATCH_RECORDS` source note), so the quota is given as a formula + one worked example, not a fixed number |

## Quota calculation (formula, with one stated example)

- Bytes per record on disk: **428 B/record** (brief D1 §4, "the growth read from
  README's 428 B per record" — the number as stated there; it is not re-derived
  in this slice).
- Plus tiles: level-0 hashes add 32 B/record, higher levels ≈ 32 B/record ×
  (1/256 + 1/256² + …) ≈ 0.13 B/record — negligible next to 428 B. Checkpoints are
  one small file per signed size (negligible).
- Sustained rate (stated example, **not** a README number): 1 record/s averaged
  over a 1-year log period = 31,536,000 records ≈ **13.5 GB** at 428 B/record
  (31,536,000 × 428 ≈ 1.35×10¹⁰ B), before compression.
- At 10 records/s averaged: ≈ 135 GB before compression.

Quota proposal: size the dataset quota from
`428 B × (stated sustained records/s) × (period seconds)`, rounded up to the next
whole GiB, and revisit when a real producer rate exists. **Could not derive:** the
sustained record rate, the compression factor, and therefore a single fixed quota
number — all three need a producer that does not exist yet (see RESULT.md).
