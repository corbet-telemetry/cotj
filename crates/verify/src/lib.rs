//! `verify`: is this log consistent? (The command is `cotj verify`; see [`cli`].)
//!
//! The tree size and root always come from a signed checkpoint (or, on hostone, the durable head),
//! never from a proof: an RFC 6962 proof cannot bind the size by itself. From that claim the
//! verifier rebuilds the tree from the level 0 tiles, checks every entry bundle against it, every
//! other tile and every older checkpoint against it, and checks the producers' sequences.
//!
//! Every finding carries a [`Reason`] whose [`Reason::as_str`] spelling is stable: other programs
//! match on it. Exit codes of the command: 0 consistent, 1 inconsistent, 2 unreadable (an I/O error
//! other than a missing file; a missing file the log needs is a finding, not an I/O error).

pub mod cli;

use journal::note::{Checkpoint, NoteError, Verifier};
use journal::record::{Body, Nanos, Producer};
use journal::tile::{self, Kind, TILE_WIDTH, TileId};
use journal::{Frontier, Hash, Stored, leaf_hash};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::PathBuf;
use upload::ObjectStore;

/// How many path components (groups of three digits) the name of tile index `i` has.
fn depth(mut i: u64) -> usize {
    let mut d = 1;
    while i >= 1000 {
        i /= 1000;
        d += 1;
    }
    d
}

/// The deepest tile path a `u64` index can have.
const MAX_DEPTH: usize = 7;

/// The listings that find every key beyond the tile with index `last` in directory `dir`
/// (`tile/<level>` or `tile/entries`), as `(prefix, start_after)` pairs; with no `last` there is
/// nothing to skip. The names of one path depth sort as the indexes do (three digit components,
/// every one but the last prefixed `x`), but the depths interleave: `x001/x000/000` (index
/// 10^6) sorts before `x999/999`. So the scan goes by depth `d` of the last covered index:
///
/// - `d <= 2`: one listing of `dir`, started after the full tile one index before `last` (all
///   deeper names sort after the digits of depth 1; at depth 2 the deeper ones that sort before
///   are met by the next listings);
/// - `d >= 3`: the directory of the first component of `last`, started after it when that
///   index has the same depth, and the next first-component directory (a growth that crossed
///   it); shallower names never enter the lists;
/// - for every deeper depth, the directory that its smallest index (a run of `x000`
///   components after `x001`) lives in: empty unless something lies beyond.
///
/// A stray further than one first component beyond is not looked for; the upload writes the
/// growth in order, so a killed one leaves its strays right after the covered size.
fn stray_plan(dir: &str, last: Option<u64>) -> Vec<(String, Option<String>)> {
    let Some(last) = last else {
        return vec![(format!("{dir}/"), None)];
    };
    let d = depth(last);
    let kind = if dir == "tile/entries" {
        Kind::Entries
    } else {
        Kind::Hashes(
            dir.rsplit('/')
                .next()
                .and_then(|l| l.parse().ok())
                .unwrap_or(0),
        )
    };
    let before = |index: u64| {
        TileId {
            kind,
            index,
            width: tile::TILE_WIDTH as u16,
        }
        .path()
    };
    let mut plan = Vec::new();
    if d <= 2 {
        plan.push((format!("{dir}/"), (last > 0).then(|| before(last - 1))));
    } else {
        let first = last / 1000u64.pow(d as u32 - 1);
        let start = (last > 0 && depth(last - 1) == d).then(|| before(last - 1));
        plan.push((format!("{dir}/x{first:03}/"), start));
        if first < 999 {
            plan.push((format!("{dir}/x{:03}/", first + 1), None));
        }
    }
    if d >= 2 {
        for deeper in d + 1..=MAX_DEPTH {
            plan.push((format!("{dir}/x001/{}", "x000/".repeat(deeper - 3)), None));
        }
    }
    plan
}

/// Where a log is read from. The filesystem is [`DirSource`]; the object store of slice J4 will
/// be another implementation. Paths are relative to the log prefix, as in tlog-tiles.
pub trait Source {
    /// The bytes at `path`, or `None` if there is no such file.
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>>;
    /// Every file below `prefix`, as a path relative to the log root, sorted (empty if there is
    /// nothing there).
    fn list(&self, prefix: &str) -> io::Result<Vec<String>>;
    /// The keys of `list(prefix)` that sort after `start_after`. The default lists everything
    /// and filters; an object store skips them (S3 `start-after`), so a scan for what lies
    /// beyond a known point does not grow with the log.
    fn list_after(&self, prefix: &str, start_after: &str) -> io::Result<Vec<String>> {
        Ok(self
            .list(prefix)?
            .into_iter()
            .filter(|k| k.as_str() > start_after)
            .collect())
    }
    /// Every version of `checkpoint`, oldest first. A filesystem has only the current one; a
    /// versioned object store has them all, and a rollback shows in their order.
    fn checkpoint_versions(&self) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.read("checkpoint")?.into_iter().collect())
    }
    /// Whether this is an object store written by J4's upload: every key a new version, and
    /// each upload writing tiles, then `checkpoints/<size>`, then `checkpoint`. A kill between
    /// those writes leaves what no filesystem log has, and the verifier then accepts three
    /// things that are findings on a filesystem, all of them states the upload passes through:
    /// tiles beyond the highest signed size (`pending_tile`, listed, not findings); per-size
    /// checkpoints above `checkpoint`, or present while `checkpoint` is missing
    /// (`signing_incomplete` notes, any number, each verified as a consistent extension like any signed
    /// size). A rollback is judged only from the version history of `checkpoint`. Default: false.
    fn staged(&self) -> bool {
        false
    }
}

/// A log in an object store (J4): the store's keys are the paths of the layout, and every version
/// of `checkpoint` is read. It is a [staged](Source::staged) source.
pub struct ObjectSource<'a, S: ObjectStore>(pub &'a S);

impl<S: ObjectStore> Source for ObjectSource<'_, S> {
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.get(path)?)
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        Ok(self.0.list(&format!("{}/", prefix.trim_end_matches('/')))?)
    }

    fn list_after(&self, prefix: &str, start_after: &str) -> io::Result<Vec<String>> {
        Ok(self
            .0
            .list_after(&format!("{}/", prefix.trim_end_matches('/')), start_after)?)
    }

    fn checkpoint_versions(&self) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.0.versions("checkpoint")?)
    }

    fn staged(&self) -> bool {
        true
    }
}

/// A log in a directory.
pub struct DirSource(pub PathBuf);

impl Source for DirSource {
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(self.0.join(path)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        fn walk(root: &std::path::Path, rel: &str, out: &mut Vec<String>) -> io::Result<()> {
            match std::fs::read_dir(root.join(rel)) {
                Ok(rd) => {
                    for e in rd {
                        let e = e?;
                        let child = format!("{rel}/{}", e.file_name().to_string_lossy());
                        if e.file_type()?.is_dir() {
                            walk(root, &child, out)?;
                        } else {
                            out.push(child);
                        }
                    }
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
        let mut out = Vec::new();
        walk(&self.0, prefix.trim_end_matches('/'), &mut out)?;
        out.sort();
        Ok(out)
    }
}

/// Why a log was found inconsistent. The spellings of [`Reason::as_str`] are a stable interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// There is no signed checkpoint to verify against.
    CheckpointMissing,
    /// A checkpoint note is not a well-formed signed note or checkpoint.
    CheckpointMalformed,
    /// No signature of the log's key verifies, or one fails.
    CheckpointSignature,
    /// The checkpoint is for another log.
    CheckpointOrigin,
    /// `checkpoints/<n>` does not say size `n`.
    CheckpointSizeMismatch,
    /// `checkpoint` is a size with no `checkpoints/<size>` file.
    CheckpointUnlisted,
    /// A checkpoint of an older size came after a newer one (or `checkpoint` is older than a
    /// per-size checkpoint that exists).
    RolledBack,
    /// Two checkpoints disagree: one is not a prefix of the other (same size with different
    /// roots counts).
    Fork,
    /// The local head file is not a checkpoint text of this log.
    HeadMalformed,
    /// The head is older than a signed checkpoint.
    HeadBehindCheckpoint,
    /// The head and a signed checkpoint of the same size have different roots.
    HeadMismatch,
    /// A tile a checkpoint needs does not exist.
    TileMissing,
    /// A tile is not a whole number of hashes of its width.
    TileMalformed,
    /// A tile differs from what the tree built from the level 0 tiles requires.
    TileMismatch,
    /// A tile or bundle lies beyond what any checkpoint or the head covers (a crashed write that
    /// restart has not removed, or an upload past the signed size).
    TileBeyondCoverage,
    /// An entry bundle a checkpoint needs does not exist.
    BundleMissing,
    /// An entry bundle is cut off, or holds the wrong number of entries.
    BundleMalformed,
    /// A partial entry bundle is not a prefix of the entries.
    BundleMismatch,
    /// An entry does not hash to the leaf hash in the level 0 tile.
    EntryHashMismatch,
    /// The root of the tiles is not the root of the checkpoint (or head).
    RootMismatch,
    /// An entry is not a journal record.
    RecordInvalid,
    /// A producer's sequence skips a number.
    ProducerSeqGap,
    /// A producer's sequence number appears more than once.
    ProducerSeqRepeat,
    /// A crash inside one signing left exactly one per-size checkpoint ahead of `checkpoint`
    /// (the newest, a valid extension of everything before it). A note
    /// ([`Report::notes`]) and not an inconsistency: the log is consistent and the next signing
    /// completes the pair.
    SigningIncomplete,
    /// Entries of a kind this program does not know. A note: they are held to the tree and to
    /// their sequence like every other, and what they say is not read.
    UnknownKind,
}

impl Reason {
    /// Every reason, in the order of the enum.
    pub const ALL: [Reason; 25] = [
        Reason::CheckpointMissing,
        Reason::CheckpointMalformed,
        Reason::CheckpointSignature,
        Reason::CheckpointOrigin,
        Reason::CheckpointSizeMismatch,
        Reason::CheckpointUnlisted,
        Reason::RolledBack,
        Reason::Fork,
        Reason::HeadMalformed,
        Reason::HeadBehindCheckpoint,
        Reason::HeadMismatch,
        Reason::TileMissing,
        Reason::TileMalformed,
        Reason::TileMismatch,
        Reason::TileBeyondCoverage,
        Reason::BundleMissing,
        Reason::BundleMalformed,
        Reason::BundleMismatch,
        Reason::EntryHashMismatch,
        Reason::RootMismatch,
        Reason::RecordInvalid,
        Reason::ProducerSeqGap,
        Reason::ProducerSeqRepeat,
        Reason::SigningIncomplete,
        Reason::UnknownKind,
    ];

    /// The stable spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::CheckpointMissing => "checkpoint_missing",
            Reason::CheckpointMalformed => "checkpoint_malformed",
            Reason::CheckpointSignature => "checkpoint_signature",
            Reason::CheckpointOrigin => "checkpoint_origin",
            Reason::CheckpointSizeMismatch => "checkpoint_size_mismatch",
            Reason::CheckpointUnlisted => "checkpoint_unlisted",
            Reason::RolledBack => "rolled_back",
            Reason::Fork => "fork",
            Reason::HeadMalformed => "head_malformed",
            Reason::HeadBehindCheckpoint => "head_behind_checkpoint",
            Reason::HeadMismatch => "head_mismatch",
            Reason::TileMissing => "tile_missing",
            Reason::TileMalformed => "tile_malformed",
            Reason::TileMismatch => "tile_mismatch",
            Reason::TileBeyondCoverage => "tile_beyond_coverage",
            Reason::BundleMissing => "bundle_missing",
            Reason::BundleMalformed => "bundle_malformed",
            Reason::BundleMismatch => "bundle_mismatch",
            Reason::EntryHashMismatch => "entry_hash_mismatch",
            Reason::RootMismatch => "root_mismatch",
            Reason::RecordInvalid => "record_invalid",
            Reason::ProducerSeqGap => "producer_seq_gap",
            Reason::ProducerSeqRepeat => "producer_seq_repeat",
            Reason::SigningIncomplete => "signing_incomplete",
            Reason::UnknownKind => "unknown_kind",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One thing found wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The stable reason.
    pub reason: Reason,
    /// Where and what, for a person.
    pub detail: String,
}

/// What to check against.
pub struct Config {
    /// The log's origin line (`<name>/<period>`).
    pub origin: String,
    /// The log's public key.
    pub verifier: Verifier,
    /// Check that every entry is a journal record and that producer sequences have no gaps or
    /// repeats. Always on in production; off only for logs of opaque entries (tile fixtures).
    pub check_records: bool,
}

/// Default verifier identifier recorded in [`VerifyResult::verifier`].
pub const VERIFIER_VERSION: &str = concat!("cotj/", env!("CARGO_PKG_VERSION"));

/// The highest verified signed checkpoint seen during verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    /// The number of leaves covered by the signed checkpoint.
    pub size: u64,
    /// The RFC 6962 root hash at that size.
    pub root: Hash,
    /// The exact verified signed-note signature line (`"— <name> <base64>"`).
    pub signature: String,
}

/// The verified signed checkpoint carried inside a [`VerifyResult`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifyResultCheckpoint {
    /// The RFC 6962 root hash as 64 lowercase hexadecimal characters.
    pub root: String,
    /// The exact verified signed-note signature line (`"— <name> <base64>"`).
    pub signature: String,
    /// The number of leaves covered by the checkpoint.
    pub size: u64,
}

/// The JCS-serialised verification result object written to `verify/<size>.json`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifyResult {
    /// The highest verified signed checkpoint.
    pub checkpoint: VerifyResultCheckpoint,
    /// `true` if and only if verification produced no findings.
    pub consistent: bool,
    /// Findings formatted as `"<reason>\t<detail>"`; empty when consistent.
    pub findings: Vec<String>,
    /// Verification timestamp in nanoseconds since the Unix epoch, written as a decimal string
    /// (RFC 8785 would round a number above 2^53). The number written before is still read, until
    /// the release after the first one that writes the string.
    #[serde(deserialize_with = "nanos_or_number")]
    pub verified_at_ns: Nanos,
    /// Non-empty identifier of the verifier that produced this result.
    pub verifier: String,
}

/// Reads a time written as a decimal string, or as the number the result held before.
fn nanos_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Nanos, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Written {
        Number(u64),
        Text(Nanos),
    }
    Ok(match serde::Deserialize::deserialize(d)? {
        Written::Number(n) => Nanos(n),
        Written::Text(t) => t,
    })
}

impl VerifyResult {
    /// Fail-closed usability check: true only when `consistent` is true and `findings` is empty.
    pub fn is_usable(&self) -> bool {
        self.consistent && self.findings.is_empty()
    }

    /// Serialise this result object as RFC 8785 canonical JSON (JCS).
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json_canonicalizer::to_vec(self)
    }
}

/// Write a [`VerifyResult`] as RFC 8785 canonical JSON to `verify/<size>.json` in `store`,
/// returning the key written.
pub fn write_result<S: ObjectStore>(
    store: &S,
    result: &VerifyResult,
) -> Result<String, upload::StoreError> {
    let bytes = result
        .to_canonical_json()
        .map_err(|e| upload::StoreError::Transport(format!("encode verify result: {e}")))?;
    let key = format!("verify/{}.json", result.checkpoint.size);
    store.put(&key, &bytes)?;
    Ok(key)
}

/// The result of a verification.
#[derive(Debug, Default)]
pub struct Report {
    /// Everything found wrong, in the order the checks run.
    pub findings: Vec<Finding>,
    /// The size the tiles were verified up to (the highest signed checkpoint or the head).
    pub size: Option<u64>,
    /// The root at that size, if the tiles gave one.
    pub root: Option<Hash>,
    /// The highest verified signed checkpoint, if any (never populated from an unsigned `head`).
    pub signed_checkpoint: Option<SignedCheckpoint>,
    /// Gaps in producer sequences that the log itself records (`evidence_lost` with a `gap`).
    /// Listed, not findings: a recorded gap is evidence, and the log stays consistent.
    pub recorded_gaps: Vec<String>,
    /// Conflicts the writer recorded (a second record for one sequence number).
    pub conflicts: Vec<String>,
    /// Things worth saying that leave the log consistent: [`Reason::SigningIncomplete`] and
    /// [`Reason::UnknownKind`].
    pub notes: Vec<Finding>,
    /// Tiles and bundles beyond the highest signed size in a staged source (an upload cut short
    /// before its checkpoint). Listed, not findings; the next upload writes them again.
    pub pending_tiles: Vec<String>,
}

impl Report {
    /// 0 consistent, 1 inconsistent. (2, unreadable, is an `Err` from [`verify`].)
    pub fn exit_code(&self) -> i32 {
        i32::from(!self.findings.is_empty())
    }

    /// The reasons found, in order.
    pub fn reasons(&self) -> Vec<Reason> {
        self.findings.iter().map(|f| f.reason).collect()
    }

    /// Build the [`VerifyResult`] for the highest verified signed checkpoint.
    ///
    /// Returns `None` if no verified signed checkpoint exists or if `verifier` is empty.
    pub fn result_object(
        &self,
        verifier: impl Into<String>,
        verified_at_ns: Nanos,
    ) -> Option<VerifyResult> {
        let verifier = verifier.into();
        if verifier.is_empty() {
            return None;
        }
        let cp = self.signed_checkpoint.as_ref()?;
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| format!("{}\t{}", f.reason, f.detail))
            .collect();
        Some(VerifyResult {
            checkpoint: VerifyResultCheckpoint {
                root: cp.root.to_hex(),
                signature: cp.signature.clone(),
                size: cp.size,
            },
            consistent: findings.is_empty(),
            findings,
            verified_at_ns,
            verifier,
        })
    }
}

struct Run<'a> {
    src: &'a dyn Source,
    cfg: &'a Config,
    report: Report,
}

impl Run<'_> {
    fn find(&mut self, reason: Reason, detail: impl Into<String>) {
        self.report.findings.push(Finding {
            reason,
            detail: detail.into(),
        });
    }

    /// Open a signed checkpoint note; a refusal becomes a finding and `None`.
    fn open(&mut self, what: &str, bytes: &[u8]) -> Option<(Checkpoint, String)> {
        match self.cfg.verifier.open_with_signature(bytes) {
            Ok((cp, sig)) if cp.origin == self.cfg.origin => Some((cp, sig)),
            Ok((cp, _)) => {
                self.find(
                    Reason::CheckpointOrigin,
                    format!("{what}: origin is {:?}", cp.origin),
                );
                None
            }
            Err(e @ (NoteError::BadSignature | NoteError::NoValidSignature)) => {
                self.find(Reason::CheckpointSignature, format!("{what}: {e}"));
                None
            }
            Err(e) => {
                self.find(Reason::CheckpointMalformed, format!("{what}: {e}"));
                None
            }
        }
    }
}

/// Verify the log behind `src`. `Err` means the log could not be read (exit 2); a log that was
/// read and is wrong gives `Ok` with findings (exit 1).
pub fn verify(src: &dyn Source, cfg: &Config) -> io::Result<Report> {
    let mut run = Run {
        src,
        cfg,
        report: Report::default(),
    };

    // 1. The signed checkpoints: per size, and the latest (and its versions, where kept).
    let mut signed: BTreeMap<u64, (Checkpoint, String)> = BTreeMap::new();
    for path in src.list("checkpoints")? {
        let name = path
            .strip_prefix("checkpoints/")
            .unwrap_or(&path)
            .to_string();
        let Some(bytes) = src.read(&path)? else {
            continue;
        };
        let Some((cp, sig)) = run.open(&path, &bytes) else {
            continue;
        };
        if name != cp.size.to_string() {
            run.find(
                Reason::CheckpointSizeMismatch,
                format!("{path} says size {}", cp.size),
            );
            continue;
        }
        signed.insert(cp.size, (cp, sig));
    }
    let staged = src.staged();
    let mut latest: Option<Checkpoint> = None;
    for (i, bytes) in src.checkpoint_versions()?.iter().enumerate() {
        let Some((cp, sig)) = run.open(&format!("checkpoint version {i}"), bytes) else {
            continue;
        };
        if let Some(prev) = &latest {
            if cp.size < prev.size {
                run.find(
                    Reason::RolledBack,
                    format!(
                        "checkpoint version {i} has size {} after size {}",
                        cp.size, prev.size
                    ),
                );
            } else if cp.size == prev.size && cp.root != prev.root {
                run.find(
                    Reason::Fork,
                    format!("two checkpoints of size {} with different roots", cp.size),
                );
            }
        }
        // EVERY version counts (the passive witness, cut 3): it must agree with its per-size
        // file and have one. Each is then checked against the tree as a prefix below.
        match signed.get(&cp.size) {
            Some((s, _)) if s.root != cp.root => run.find(
                Reason::Fork,
                format!(
                    "checkpoint version {i} and checkpoints/{} have different roots",
                    cp.size
                ),
            ),
            Some(_) => {}
            None => {
                run.find(
                    Reason::CheckpointUnlisted,
                    format!(
                        "checkpoint version {i} has size {} but checkpoints/{} is missing",
                        cp.size, cp.size
                    ),
                );
                signed.insert(cp.size, (cp.clone(), sig));
            }
        }
        latest = Some(cp);
    }
    // A crash inside one signing: the per-size checkpoint is written, `checkpoint` is not yet
    // replaced. Exactly one per-size checkpoint ahead is that; two or more is a rollback.
    let latest_size = latest.as_ref().map_or(0, |l| l.size);
    let ahead: Vec<u64> = signed
        .keys()
        .copied()
        .filter(|&n| n > latest_size)
        .collect();
    match (&latest, ahead.as_slice()) {
        (_, []) => {
            if latest.is_none() {
                run.find(
                    Reason::CheckpointMissing,
                    "there is no readable checkpoint file",
                );
            }
        }
        // A staged source (an upload cut short, possibly more than once before it finished):
        // every per-size checkpoint above `checkpoint` is signing not finished. Rollback is
        // judged from the version history of `checkpoint` above.
        (_, many) if staged => {
            for n in many {
                run.report.notes.push(Finding {
                    reason: Reason::SigningIncomplete,
                    detail: format!(
                        "checkpoints/{n} is written and checkpoint {}; the next upload completes it",
                        match &latest {
                            Some(l) => format!("still has size {}", l.size),
                            None => "does not exist yet".to_string(),
                        }
                    ),
                });
            }
        }
        (_, &[only]) => run.report.notes.push(Finding {
            reason: Reason::SigningIncomplete,
            detail: format!(
                "checkpoints/{only} is written and checkpoint {}; the next signing completes it",
                match &latest {
                    Some(l) => format!("still has size {}", l.size),
                    None => "does not exist yet".to_string(),
                }
            ),
        }),
        (Some(l), many) => run.find(
            Reason::RolledBack,
            format!(
                "checkpoint has size {} but checkpoints/{} exists",
                l.size,
                many[many.len() - 1]
            ),
        ),
        (None, _) => run.find(
            Reason::CheckpointMissing,
            "there is no readable checkpoint file",
        ),
    }

    // 2. The durable head, where there is one (on hostone): it may be ahead of the signed checkpoints.
    let mut head: Option<Checkpoint> = None;
    if let Some(bytes) = src.read("head")? {
        match std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| Checkpoint::parse(t).ok())
        {
            Some(h) if h.origin == cfg.origin => head = Some(h),
            Some(h) => run.find(
                Reason::HeadMalformed,
                format!("head origin is {:?}", h.origin),
            ),
            None => run.find(Reason::HeadMalformed, "head is not a checkpoint text"),
        }
    }
    let top_signed = signed
        .last_key_value()
        .map(|(_, (c, sig))| (c.clone(), sig.clone()));
    run.report.signed_checkpoint = top_signed.as_ref().map(|(c, sig)| SignedCheckpoint {
        size: c.size,
        root: c.root,
        signature: sig.clone(),
    });
    let target: Checkpoint = match (&top_signed, &head) {
        (Some((s, _)), Some(h)) if h.size > s.size => h.clone(),
        (Some((s, _)), Some(h)) => {
            if h.size < s.size {
                run.find(
                    Reason::HeadBehindCheckpoint,
                    format!("head has size {}, checkpoint {}", h.size, s.size),
                );
            } else if h.root != s.root {
                run.find(
                    Reason::HeadMismatch,
                    format!("head and checkpoint of size {} differ", s.size),
                );
            }
            s.clone()
        }
        (Some((s, _)), None) => s.clone(),
        (None, Some(h)) => h.clone(),
        (None, None) => return Ok(run.report),
    };
    run.report.size = Some(target.size);

    // 3+4+5. One streamed pass in tile order (constant tree memory): level 0 tiles and entry
    // bundles window by window, frontier fold, per-window tile/bundle/stray checks, roots at the
    // signed sizes captured as the stream reaches them, and the producer-sequence bookkeeping.
    // Findings are bucketed per check and emitted in the order the checks used to run, so the
    // report is byte-identical to the collecting pass this replaced.
    run.streamed_pass(&target, &signed)?;
    Ok(run.report)
}

impl Run<'_> {
    /// The one streamed pass over the tree of `target.size` leaves: level 0 tiles and entry
    /// bundles window by window (one tile of each at a time, never the whole log), every leaf
    /// folded into a [`Frontier`] as it streams by, roots at the signed sizes captured as the
    /// stream's count reaches them, and every other tile, older bundle and stray judged at the
    /// moment its last hash or entry has streamed by — judged from that tile's own buffered
    /// hashes (at most 256) or the current window's entry slice. Findings are bucketed per check
    /// and appended in the order the checks used to run (level 0 tiles, bundles, root, entry
    /// hashes, other tiles in tile-id order, strays in path order, older-checkpoint prefixes,
    /// then producer sequences), so the report is byte-identical to the collecting pass.
    #[allow(clippy::too_many_lines)]
    fn streamed_pass(
        &mut self,
        target: &Checkpoint,
        signed: &BTreeMap<u64, (Checkpoint, String)>,
    ) -> io::Result<()> {
        let size = target.size;
        let top: Vec<TileId> = tile::all_for_size(size);
        let top_set: BTreeSet<TileId> = top.iter().copied().collect();
        let mut sizes: BTreeSet<u64> = signed.keys().copied().collect();
        sizes.insert(size);
        let needed: BTreeSet<TileId> = sizes.iter().flat_map(|s| tile::all_for_size(*s)).collect();

        let mut b_tiles: Vec<Finding> = Vec::new();
        let mut b_bundles: Vec<Finding> = Vec::new();
        let mut b_entry_hash: Vec<Finding> = Vec::new();
        let mut other: BTreeMap<TileId, OtherOutcome> = BTreeMap::new();
        let mut stray_out: BTreeMap<String, StrayOutcome> = BTreeMap::new();
        let mut seq = SeqPass::default();

        // Needed tiles the top size's own level 0 tiles and bundles do not already cover, and
        // stray tiles within coverage: watched as their hashes stream by. Older entry bundles
        // are judged by range from the window that ends them.
        let mut needed_watches: Vec<Watch> = Vec::new();
        let mut stray_watches: Vec<Watch> = Vec::new();
        let mut need_entry: Vec<TileId> = Vec::new();
        let mut stray_entry: Vec<(String, TileId)> = Vec::new();
        for id in &needed {
            if top_set.contains(id) && matches!(id.kind, Kind::Entries | Kind::Hashes(0)) {
                continue;
            }
            match id.kind {
                Kind::Entries => need_entry.push(*id),
                _ => needed_watches.push(Watch {
                    id: *id,
                    path: id.path(),
                    buf: Vec::new(),
                }),
            }
        }
        let stray_paths = self.stray_candidates(size)?;
        for path in &stray_paths {
            let Some(id) = TileId::parse(path) else {
                continue;
            };
            if needed.contains(&id) {
                continue;
            }
            match id.kind {
                Kind::Hashes(_) => {
                    // Checked, not plain: a full level-7 tile spans 2^64 leaves and a huge
                    // index wraps onto leaf 0; both are beyond coverage (the baseline found
                    // no such node), never a panic or an alias of an in-coverage tile.
                    if matches!(tile_end_leaves(&id), Some(end) if end <= size) {
                        stray_watches.push(Watch {
                            id,
                            path: path.clone(),
                            buf: Vec::new(),
                        });
                    } else {
                        stray_out.insert(path.clone(), StrayOutcome::Beyond);
                    }
                }
                Kind::Entries => {
                    if matches!(tile_end_leaves(&id), Some(end) if end <= size) {
                        stray_entry.push((path.clone(), id));
                    } else {
                        stray_out.insert(path.clone(), StrayOutcome::Beyond);
                    }
                }
            }
        }

        let mut frontier = Frontier::new();
        let mut captured: BTreeMap<u64, Hash> = BTreeMap::new();
        captured.insert(0, frontier.root());
        let mut tree_ok = true;
        let mut entries_ok = true;
        let mut level_done = [0u64; 8];

        let windows: Vec<(u64, u16)> = top
            .iter()
            .filter(|t| t.kind == Kind::Entries)
            .map(|t| (t.index, t.width))
            .collect();
        for &(index, width) in &windows {
            let tile_id = TileId {
                kind: Kind::Hashes(0),
                index,
                width,
            };
            let bundle_id = TileId {
                kind: Kind::Entries,
                index,
                width,
            };
            let tile_hashes: Option<Vec<Hash>> = match self.src.read(&tile_id.path())? {
                None => {
                    tree_ok = false;
                    b_tiles.push(Finding {
                        reason: Reason::TileMissing,
                        detail: format!("{} does not exist", tile_id.path()),
                    });
                    None
                }
                Some(bytes) if bytes.len() != usize::from(width) * 32 => {
                    tree_ok = false;
                    b_tiles.push(Finding {
                        reason: Reason::TileMalformed,
                        detail: format!(
                            "{} has {} bytes, expected {}",
                            tile_id.path(),
                            bytes.len(),
                            usize::from(width) * 32
                        ),
                    });
                    None
                }
                Some(bytes) => Some(bytes.as_chunks::<32>().0.iter().map(|h| Hash(*h)).collect()),
            };
            let list: Option<Vec<Vec<u8>>> = match self.src.read(&bundle_id.path())? {
                None => {
                    entries_ok = false;
                    b_bundles.push(Finding {
                        reason: Reason::BundleMissing,
                        detail: format!("{} does not exist", bundle_id.path()),
                    });
                    None
                }
                Some(bytes) => match tile::decode_bundle(&bytes) {
                    Ok(list) if list.len() == usize::from(width) => {
                        Some(list.into_iter().map(<[u8]>::to_vec).collect())
                    }
                    Ok(list) => {
                        entries_ok = false;
                        b_bundles.push(Finding {
                            reason: Reason::BundleMalformed,
                            detail: format!(
                                "{} holds {} entries, expected {}",
                                bundle_id.path(),
                                list.len(),
                                width
                            ),
                        });
                        None
                    }
                    Err(e) => {
                        entries_ok = false;
                        b_bundles.push(Finding {
                            reason: Reason::BundleMalformed,
                            detail: format!("{}: {e}", bundle_id.path()),
                        });
                        None
                    }
                },
            };
            if !tree_ok {
                continue;
            }
            // Older entry bundles and stray bundles ending in this window, judged from this
            // window's slice (each is a prefix of it).
            if tile_hashes.is_some() && list.is_some() {
                let entries = list.as_deref().expect("checked above");
                let need_now: Vec<TileId> = need_entry
                    .iter()
                    .copied()
                    .filter(|id| id.index == index && !other.contains_key(id))
                    .collect();
                for id in need_now {
                    let outcome = match self.src.read(&id.path())? {
                        None => OtherOutcome::Missing,
                        Some(bytes) => {
                            let take = usize::from(id.width).min(entries.len());
                            let want =
                                tile::encode_bundle(entries[..take].iter().map(Vec::as_slice)).ok();
                            if take == usize::from(id.width)
                                && want.as_deref() == Some(bytes.as_slice())
                            {
                                OtherOutcome::Ok
                            } else {
                                OtherOutcome::Mismatch
                            }
                        }
                    };
                    other.insert(id, outcome);
                }
                let stray_now: Vec<(String, TileId)> = stray_entry
                    .iter()
                    .filter(|(path, id)| id.index == index && !stray_out.contains_key(path))
                    .cloned()
                    .collect();
                for (path, id) in stray_now {
                    if let Some(bytes) = self.src.read(&path)? {
                        let take = usize::from(id.width).min(entries.len());
                        let want =
                            tile::encode_bundle(entries[..take].iter().map(Vec::as_slice)).ok();
                        let outcome = if take == usize::from(id.width)
                            && want.as_deref() == Some(bytes.as_slice())
                        {
                            StrayOutcome::Agree
                        } else {
                            StrayOutcome::Disagree
                        };
                        stray_out.insert(path, outcome);
                    } else {
                        stray_out.insert(path, StrayOutcome::Silent);
                    }
                }
            }
            let Some(hashes) = &tile_hashes else {
                continue;
            };
            for (j, h) in hashes.iter().enumerate() {
                let i = index * TILE_WIDTH + j as u64;
                if let Some(entries) = &list {
                    let entry = &entries[j];
                    if leaf_hash(entry) != *h {
                        b_entry_hash.push(Finding {
                            reason: Reason::EntryHashMismatch,
                            detail: format!("entry {i} does not hash to its leaf hash"),
                        });
                    }
                    if self.cfg.check_records {
                        seq.observe(i, entry);
                    }
                }
                // `i` is a leaf index and `at` a node index at the completed node's level,
                // so each watch is matched in its own domain: the node range (span 1 at the
                // tile's level — multiplying by the span here left every level > 0 needed
                // tile unfilled). A range that does not fit in a `u64` matches nothing.
                for watches in [&mut needed_watches, &mut stray_watches] {
                    for watch in watches.iter_mut() {
                        if watch.id.kind == Kind::Hashes(0)
                            && tile_node_range(&watch.id)
                                .is_some_and(|(start, end)| start <= i && i < end)
                        {
                            watch.buf.push(*h);
                        }
                    }
                }
                for (height, node) in frontier.append_leaf_hash(*h) {
                    let level = (height / 8) as usize;
                    let at = level_done[level];
                    level_done[level] += 1;
                    for watches in [&mut needed_watches, &mut stray_watches] {
                        for watch in watches.iter_mut() {
                            if watch.id.kind == Kind::Hashes(level as u8)
                                && tile_node_range(&watch.id)
                                    .is_some_and(|(start, end)| start <= at && at < end)
                            {
                                watch.buf.push(node);
                            }
                        }
                    }
                }
                self.drain_watches(
                    &mut needed_watches,
                    &mut stray_watches,
                    &mut other,
                    &mut stray_out,
                )?;
                if signed.contains_key(&frontier.size()) {
                    captured.insert(frontier.size(), frontier.root());
                }
            }
        }

        let have_tree = tree_ok;
        let have_entries = entries_ok;
        self.report.findings.extend(b_tiles);
        self.report.findings.extend(b_bundles);
        if have_tree {
            let root = frontier.root();
            self.report.root = Some(root);
            if root != target.root {
                self.find(
                    Reason::RootMismatch,
                    format!(
                        "tiles give a root other than the {} of size {}",
                        if signed.contains_key(&target.size) {
                            "checkpoint"
                        } else {
                            "head"
                        },
                        target.size
                    ),
                );
            }
            if have_entries {
                self.report.findings.extend(b_entry_hash);
            }
            // Older entry bundles in windows whose bundle was bad were never judged: a missing
            // one is still a finding; a present one cannot be compared without the entries.
            for id in &need_entry {
                if !other.contains_key(id) {
                    let path = id.path();
                    let outcome = if self.src.read(&path)?.is_none() {
                        OtherOutcome::Missing
                    } else {
                        OtherOutcome::Mismatch
                    };
                    other.insert(*id, outcome);
                }
            }
            for id in &needed {
                if top_set.contains(id) && matches!(id.kind, Kind::Entries | Kind::Hashes(0)) {
                    continue;
                }
                match other.remove(id).unwrap_or(match id.kind {
                    Kind::Hashes(level) => OtherOutcome::Malformed(level),
                    Kind::Entries => OtherOutcome::Mismatch,
                }) {
                    OtherOutcome::Ok => {}
                    OtherOutcome::Missing => {
                        let reason = if matches!(id.kind, Kind::Entries) {
                            Reason::BundleMissing
                        } else {
                            Reason::TileMissing
                        };
                        self.find(reason, format!("{} does not exist", id.path()));
                    }
                    OtherOutcome::Mismatch => match id.kind {
                        Kind::Hashes(_) => self.find(
                            Reason::TileMismatch,
                            format!("{} differs from the tree", id.path()),
                        ),
                        Kind::Entries => {
                            if have_entries {
                                self.find(
                                    Reason::BundleMismatch,
                                    format!("{} is not a prefix of the entries", id.path()),
                                );
                            }
                        }
                    },
                    OtherOutcome::Malformed(level) => self.find(
                        Reason::TileMalformed,
                        format!(
                            "{}: the tree does not hold the {} hashes of tile {} at level {}",
                            id.path(),
                            id.width,
                            id.index,
                            level
                        ),
                    ),
                }
            }
            for path in &stray_paths {
                let Some(id) = TileId::parse(path) else {
                    continue;
                };
                if needed.contains(&id) {
                    continue;
                }
                match stray_out.get(path).copied().unwrap_or(StrayOutcome::Beyond) {
                    StrayOutcome::Agree | StrayOutcome::Silent => {}
                    StrayOutcome::Disagree => {
                        if !(matches!(id.kind, Kind::Entries) && !have_entries) {
                            let reason = if matches!(id.kind, Kind::Entries) {
                                Reason::BundleMismatch
                            } else {
                                Reason::TileMismatch
                            };
                            self.find(reason, format!("{path} differs from the log"));
                        }
                    }
                    StrayOutcome::Beyond => {
                        if matches!(id.kind, Kind::Entries) && !have_entries {
                            // With the entries unknown a bundle cannot be judged.
                        } else if self.src.staged() {
                            self.report.pending_tiles.push(path.clone());
                        } else {
                            self.find(
                                Reason::TileBeyondCoverage,
                                format!("{path} is beyond what the checkpoints and head cover"),
                            );
                        }
                    }
                }
            }
            for (sz, (cp, _)) in signed {
                if *sz < size && captured.get(sz) != Some(&cp.root) {
                    self.find(
                        Reason::Fork,
                        format!(
                            "checkpoint of size {sz} is not a prefix of the tree of size {size}"
                        ),
                    );
                }
            }
        }

        // 5. Producer sequences.
        if self.cfg.check_records && have_tree && have_entries {
            self.finish_sequences(&mut seq, size)?;
        }
        Ok(())
    }

    /// Judge every watch whose tile is now complete (its buffered hashes reached its width):
    /// read its file and compare, recording the outcome for emission in check order.
    fn drain_watches(
        &mut self,
        needed_watches: &mut Vec<Watch>,
        stray_watches: &mut Vec<Watch>,
        other: &mut BTreeMap<TileId, OtherOutcome>,
        stray_out: &mut BTreeMap<String, StrayOutcome>,
    ) -> io::Result<()> {
        let mut i = 0;
        while i < needed_watches.len() {
            if needed_watches[i].buf.len() == usize::from(needed_watches[i].id.width) {
                let watch = needed_watches.remove(i);
                let outcome = match self.src.read(&watch.id.path())? {
                    None => OtherOutcome::Missing,
                    Some(bytes) => {
                        let mut want = Vec::with_capacity(watch.buf.len() * 32);
                        for h in &watch.buf {
                            want.extend_from_slice(&h.0);
                        }
                        if want == bytes {
                            OtherOutcome::Ok
                        } else {
                            OtherOutcome::Mismatch
                        }
                    }
                };
                other.insert(watch.id, outcome);
            } else {
                i += 1;
            }
        }
        let mut i = 0;
        while i < stray_watches.len() {
            if stray_watches[i].buf.len() == usize::from(stray_watches[i].id.width) {
                let watch = stray_watches.remove(i);
                let outcome = match self.src.read(&watch.path)? {
                    None => StrayOutcome::Silent,
                    Some(bytes) => {
                        let mut want = Vec::with_capacity(watch.buf.len() * 32);
                        for h in &watch.buf {
                            want.extend_from_slice(&h.0);
                        }
                        if want == bytes {
                            StrayOutcome::Agree
                        } else {
                            StrayOutcome::Disagree
                        }
                    }
                };
                stray_out.insert(watch.path.clone(), outcome);
            } else {
                i += 1;
            }
        }
        Ok(())
    }

    /// Finish the producer-sequence checks from the streamed bookkeeping: resolve the first
    /// index of every repeated sequence (one extra streamed read of the bundles, only when a
    /// repeat exists), emit the record findings in entry order, then one gap finding per space.
    fn finish_sequences(&mut self, seq: &mut SeqPass, size: u64) -> io::Result<()> {
        let mut wanted: BTreeMap<Space, BTreeSet<u64>> = BTreeMap::new();
        for event in &seq.events {
            if let SeqEvent::Repeat {
                first: None,
                space,
                seq: n,
                ..
            } = event
            {
                wanted.entry(space.clone()).or_default().insert(*n);
            }
        }
        if !wanted.is_empty() {
            // Each repeat names the previous occurrence (the baseline kept the last seen index
            // in its slot, updating it on every hit), so the event whose `second` is this
            // occurrence is the one to resolve, and the sighting before it becomes the
            // `first` for the next repeat of the same number.
            let mut last_seen: BTreeMap<(Space, u64), usize> = BTreeMap::new();
            for id in tile::all_for_size(size)
                .into_iter()
                .filter(|t| t.kind == Kind::Entries)
            {
                let Some(bytes) = self.src.read(&id.path())? else {
                    continue;
                };
                let Ok(list) = tile::decode_bundle(&bytes) else {
                    continue;
                };
                for (j, entry) in list.iter().enumerate() {
                    let Ok(rec) = Stored::parse(entry) else {
                        continue;
                    };
                    let (producer, service, number) = rec.number();
                    let space = (producer_name(producer), service.to_string());
                    if wanted.get(&space).is_some_and(|ns| ns.contains(&number)) {
                        let at = (id.index * TILE_WIDTH) as usize + j;
                        let key = (space.clone(), number);
                        let previous = last_seen.insert(key.clone(), at);
                        for event in &mut seq.events {
                            if let SeqEvent::Repeat {
                                first,
                                space: s2,
                                seq: n2,
                                second,
                            } = event
                                && first.is_none()
                                && *second == at
                                && s2 == &space
                                && *n2 == number
                            {
                                *first = previous;
                            }
                        }
                    }
                }
            }
        }
        if !seq.unknown.is_empty() {
            let total: u64 = seq.unknown.values().sum();
            let names: Vec<String> = seq
                .unknown
                .iter()
                .map(|(n, c)| format!("{n} {c}"))
                .collect();
            self.report.notes.push(Finding {
                reason: Reason::UnknownKind,
                detail: format!("{total} entries of unknown kind: {}", names.join(", ")),
            });
        }
        for event in &seq.events {
            match event {
                SeqEvent::Invalid(finding) => self.report.findings.push(finding.clone()),
                SeqEvent::Repeat {
                    space,
                    seq: n,
                    first,
                    second,
                } => self.find(
                    Reason::ProducerSeqRepeat,
                    format!(
                        "producer {} service {:?}: sequence {n} at entries {} and {second}",
                        space.0,
                        space.1,
                        first.unwrap_or(*second)
                    ),
                ),
            }
        }
        self.report.recorded_gaps.append(&mut seq.recorded_gaps);
        self.report.conflicts.append(&mut seq.conflicts);
        let declared_all = std::mem::take(&mut seq.declared);
        for (space, present) in &seq.present {
            let Some((_, hi)) = present.last_key_value() else {
                continue;
            };
            let hi = *hi;
            let declared = declared_all
                .get(space)
                .map(Vec::as_slice)
                .unwrap_or_default();
            // Ranges between neighbouring present ranges, never one entry per number: a
            // producer_seq may be as large as 2^53 - 1.
            let mut missing: Vec<(u64, u64)> = Vec::new();
            let mut prev = 0u64;
            for (&a, &b) in present {
                if a > prev + 1 {
                    missing.extend(subtract((prev + 1, a - 1), declared));
                }
                prev = b;
            }
            if let Some(&(first, _)) = missing.first() {
                let count: u64 = missing.iter().map(|&(x, y)| y - x + 1).sum();
                self.find(
                    Reason::ProducerSeqGap,
                    format!(
                        "producer {} service {:?}: {count} missing below {hi}, first {first}",
                        space.0, space.1
                    ),
                );
            }
        }
        Ok(())
    }

    /// The keys a stray-tile scan has to look at, kind by kind (the entry bundles and each hash
    /// level have a directory of their own). A filesystem log is listed whole. In a staged
    /// source the listings of [`stray_plan`] skip everything before the last covered tile:
    /// the upload writes only the tiles a signed size needs, so every older key is in some signed
    /// size's needed set and was read and compared above; only a kill leaves a stray, and it
    /// leaves it right after the covered size. (A partial `<N>.p/<W>` sorts after its full
    /// `<N>`, so no tile at or beyond the last index is skipped; the partials of the index before
    /// it, and of the last, are listed and judged against the tree.)
    fn stray_candidates(&self, covered: u64) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        let mut kinds = vec![Kind::Entries];
        kinds.extend((0..8).map(Kind::Hashes));
        for kind in kinds {
            let dir = match kind {
                Kind::Entries => "tile/entries".to_string(),
                Kind::Hashes(l) => format!("tile/{l}"),
            };
            if !self.src.staged() {
                out.extend(self.src.list(&dir)?);
                continue;
            }
            let last = tile::all_for_size(covered)
                .into_iter()
                .filter(|t| t.kind == kind)
                .map(|t| t.index)
                .max();
            for (prefix, start) in stray_plan(&dir, last) {
                out.extend(match start {
                    Some(after) => self.src.list_after(&prefix, &after)?,
                    None => self.src.list(&prefix)?,
                });
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

/// The `[start, end)` node range a tile covers at its own level: `index * TILE_WIDTH` ..
/// `+ width`. `None` when it does not fit in a `u64` — a huge index must never wrap onto node
/// 0 (or leaf 0 at level 0) and alias an in-coverage tile.
fn tile_node_range(id: &TileId) -> Option<(u64, u64)> {
    let start = id.index.checked_mul(TILE_WIDTH)?;
    Some((start, start.checked_add(u64::from(id.width))?))
}

/// The `[start, end)` leaf range a tile covers: its node range, each node spanning
/// `2^(8 * level)` leaves (level-0 nodes and entry bundles span one leaf). `None` when either
/// bound does not fit in a `u64` — a full level-7 tile at index 0 spans exactly 2^64 leaves,
/// beyond any `size` a checkpoint can name.
fn tile_leaf_range(id: &TileId) -> Option<(u64, u64)> {
    let span = 1u64.checked_shl(
        8 * u32::from(match id.kind {
            Kind::Hashes(level) => level,
            Kind::Entries => 0,
        }),
    )?;
    let (start, end) = tile_node_range(id)?;
    Some((start.checked_mul(span)?, end.checked_mul(span)?))
}

/// The leaf just past a tile's last leaf, or `None` when it does not fit in a `u64`.
fn tile_end_leaves(id: &TileId) -> Option<u64> {
    tile_leaf_range(id).map(|(_, end)| end)
}

/// One (producer, service) sequence space: producer name, service.
type Space = (String, String);

/// The spelled producer name a space is keyed and reported by: its JSON form without quotes.
fn producer_name(p: Producer) -> String {
    serde_json::to_string(&p)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string()
}

/// The verdict for one needed tile or bundle, recorded when its last hash or entry streamed
/// by and emitted in tile-id order afterwards.
#[derive(Clone, Copy)]
enum OtherOutcome {
    /// Present and byte-identical.
    Ok,
    /// The file does not exist.
    Missing,
    /// Present but differs.
    Mismatch,
    /// The tree does not hold a hash this tile needs (the level).
    Malformed(u8),
}

/// The verdict for one stray tile or bundle, recorded when it could be judged.
#[derive(Clone, Copy)]
enum StrayOutcome {
    /// Within coverage and byte-identical.
    Agree,
    /// Within coverage but differs.
    Disagree,
    /// Beyond what any checkpoint or the head covers.
    Beyond,
    /// Cannot be judged (vanished, or no entries to compare a bundle against).
    Silent,
}

/// A hash tile being filled as its hashes stream by: at most 256 hashes.
struct Watch {
    /// The tile.
    id: TileId,
    /// Its path (for a stray, the listed path, which parses to `id`).
    path: String,
    /// Hashes seen so far, in tile order.
    buf: Vec<Hash>,
}

/// One record-level finding of the sequence pass, in entry order.
#[derive(Clone)]
enum SeqEvent {
    /// An entry that is not a journal record.
    Invalid(Finding),
    /// A repeated sequence number; `first` is resolved by a second streamed read when a
    /// repeat exists (see `Run::finish_sequences`).
    Repeat {
        /// The space.
        space: Space,
        /// The repeated number.
        seq: u64,
        /// Leaf index of the first occurrence, once resolved.
        first: Option<usize>,
        /// Leaf index of this repeat.
        second: usize,
    },
}

/// The producer-sequence bookkeeping of the streamed pass. Exactness is kept without a
/// per-record set: present numbers are kept as merged ranges per space (one range per space
/// for a producer whose numbers arrive in order), so a repeat is a number already inside a
/// range and a gap is what the ranges and the declared gap ranges leave uncovered below the
/// per-space maximum — range arithmetic, never one entry per number.
#[derive(Default)]
struct SeqPass {
    /// Present numbers per space, as merged disjoint ranges (start -> end inclusive).
    present: BTreeMap<Space, BTreeMap<u64, u64>>,
    /// Declared gap ranges per space, from `evidence_lost` records.
    declared: BTreeMap<Space, Vec<(u64, u64)>>,
    /// Record findings in entry order.
    events: Vec<SeqEvent>,
    /// `evidence_lost` gap lines, in entry order.
    recorded_gaps: Vec<String>,
    /// `conflict` lines, in entry order.
    conflicts: Vec<String>,
    /// Entries of an unknown kind, counted by name: at most [`MAX_UNKNOWN_NAMES`] of them, and
    /// under "other names" whatever has none of those.
    unknown: BTreeMap<String, u64>,
}

/// How many names of unknown kinds a report spells out.
const MAX_UNKNOWN_NAMES: usize = 16;

impl SeqPass {
    /// Observe one entry (leaf index `i`) for the sequence checks.
    fn observe(&mut self, i: u64, entry: &[u8]) {
        let rec = match Stored::parse(entry) {
            Ok(r) => r,
            Err(err) => {
                self.events.push(SeqEvent::Invalid(Finding {
                    reason: Reason::RecordInvalid,
                    detail: format!("entry {i}: {err}"),
                }));
                return;
            }
        };
        let body = match &rec {
            Stored::Record(r) => Some(&r.body),
            Stored::Unknown { name, .. } => {
                let spelled =
                    self.unknown.len() < MAX_UNKNOWN_NAMES || self.unknown.contains_key(name);
                let name = if spelled { name } else { "other names" };
                *self.unknown.entry(name.to_owned()).or_default() += 1;
                None
            }
        };
        match body {
            Some(Body::EvidenceLost(l)) => {
                if let Some(g) = &l.gap {
                    let space = (producer_name(g.producer), g.service.as_str().to_string());
                    let (from, to) = (g.from_seq.get(), g.to_seq.get());
                    self.recorded_gaps.push(format!(
                        "entry {i}: producer {} service {:?}: {from} to {to}",
                        space.0, space.1
                    ));
                    self.declared.entry(space).or_default().push((from, to));
                }
            }
            Some(Body::Conflict(c)) => {
                self.conflicts.push(format!(
                    "entry {i}: producer {} service {:?} sequence {}: original {} conflicting {}",
                    producer_name(c.subject.producer),
                    c.subject.service.as_str(),
                    c.subject.producer_seq.get(),
                    c.original_hash.0,
                    c.conflicting_hash.0
                ));
            }
            _ => {}
        }
        let (producer, service, seq) = rec.number();
        let space = (producer_name(producer), service.to_string());
        let ranges = self.present.entry(space.clone()).or_default();
        // Locate the range that could contain or neighbour `seq`.
        let neighbour = ranges.range(..=seq).next_back().map(|(&a, &b)| (a, b));
        match neighbour {
            Some((_, b)) if seq <= b => {
                self.events.push(SeqEvent::Repeat {
                    space,
                    seq,
                    first: None,
                    second: i as usize,
                });
            }
            Some((a, b)) if seq == b + 1 => {
                ranges.remove(&a);
                // Coalesce with a following range too: bridging (1, 3, 2) must leave one
                // range (1..=3), not two, or the map grows one range per record.
                if let Some(c) = ranges.remove(&(seq + 1)) {
                    ranges.insert(a, c);
                } else {
                    ranges.insert(a, seq);
                }
            }
            _ => {
                // Merge with a following range starting at seq + 1, if any.
                if let Some(&b) = ranges.get(&(seq + 1)) {
                    ranges.remove(&(seq + 1));
                    ranges.insert(seq, b);
                } else {
                    ranges.insert(seq, seq);
                }
            }
        }
    }
}

/// `range` (inclusive) minus the declared `holes`, as sorted ranges.
fn subtract(range: (u64, u64), holes: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut holes = holes.to_vec();
    holes.sort_unstable();
    let mut out = Vec::new();
    let mut at = range.0;
    for (from, to) in holes {
        if to < at || from > range.1 {
            continue;
        }
        if from > at {
            out.push((at, from - 1));
        }
        at = at.max(to.saturating_add(1));
        if at > range.1 {
            return out;
        }
    }
    if at <= range.1 {
        out.push((at, range.1));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// A listing of bare key names, as an object store would answer.
    struct Names(BTreeSet<String>);

    impl Names {
        /// Runs the plan for `last` and returns the keys it read, and how many it read.
        fn scan(&self, dir: &str, last: Option<u64>) -> (BTreeSet<String>, usize) {
            let mut out = BTreeSet::new();
            let mut read = 0;
            for (prefix, start) in stray_plan(dir, last) {
                let got: Vec<&String> = self
                    .0
                    .iter()
                    .filter(|k| k.starts_with(&prefix))
                    .filter(|k| start.as_ref().is_none_or(|s| k.as_str() > s.as_str()))
                    .collect();
                read += got.len();
                out.extend(got.into_iter().cloned());
            }
            (out, read)
        }
    }

    fn key(index: u64) -> String {
        TileId {
            kind: Kind::Hashes(0),
            index,
            width: 256,
        }
        .path()
    }

    /// Every depth: with covered tiles at the indexes up to `last` (sampled) and strays after,
    /// the scan finds every stray, reads none of the old tiles, and stays small.
    #[test]
    fn the_scan_finds_what_lies_beyond_at_every_depth() {
        let mut cases: Vec<(u64, Vec<u64>)> = vec![
            (0, vec![1, 2]),
            (5, vec![6, 7, 300]),
            (999, vec![1000, 1001, 5000]),
            (1000, vec![1001]),
            (1234, vec![1235, 1999, 2000]),
            (999_999, vec![1_000_000, 1_000_001, 1_999_999]),
            (1_000_000, vec![1_000_001]),
            (1_000_500, vec![1_000_501, 1_999_999, 2_000_000]),
            (999_999_999, vec![1_000_000_000, 1_000_000_001]),
        ];
        cases.push((u64::MAX / 256 / 2, vec![u64::MAX / 256 / 2 + 1]));
        for (last, strays) in cases {
            // old tiles: a sparse sample of the indexes up to `last`, across every depth
            let mut names: BTreeSet<String> = BTreeSet::new();
            let mut old = 0u64;
            while old <= last {
                names.insert(key(old));
                old = old * 7 + 1;
            }
            names.insert(key(last));
            for i in (0..=last.min(2500)).step_by(97) {
                names.insert(key(i));
            }
            let old_count = names.len();
            for s in &strays {
                names.insert(key(*s));
            }
            let (found, read) = Names(names).scan("tile/0", Some(last));
            for s in &strays {
                assert!(found.contains(&key(*s)), "last {last}: missed stray {s}");
            }
            // only the last tile and what lies beyond it, plus (at most) one directory's worth
            // of the covered tiles around it; never the history
            assert!(
                read <= strays.len() + 1 + 30,
                "last {last}: read {read} of {old_count} old keys"
            );
        }
    }

    /// The leaf range of a tile: ordinary ids convert plainly, and the ones whose range does
    /// not fit in a `u64` (a full level-7 tile at index 0 spans 2^64 leaves; a huge index
    /// wraps) come back as `None` instead of wrapping onto leaf 0.
    #[test]
    fn a_tile_range_that_overflows_u64_is_none_not_a_wrap() {
        let cases: Vec<(TileId, Option<(u64, u64)>)> = vec![
            (
                TileId {
                    kind: Kind::Hashes(0),
                    index: 2,
                    width: 88,
                },
                Some((2 * 256, 2 * 256 + 88)),
            ),
            (
                TileId {
                    kind: Kind::Hashes(1),
                    index: 1,
                    width: 2,
                },
                Some((65_536, 66_048)), // one level-1 node spans 256 leaves; widths 2
            ),
            (
                TileId {
                    kind: Kind::Hashes(7),
                    index: 0,
                    width: 256,
                },
                None,
            ),
            (
                TileId {
                    kind: Kind::Hashes(0),
                    index: 1 << 56,
                    width: 256,
                },
                None,
            ),
            (
                TileId {
                    kind: Kind::Entries,
                    index: 1 << 62,
                    width: 256,
                },
                None,
            ),
            (
                TileId {
                    kind: Kind::Entries,
                    index: u64::MAX / 256,
                    width: 256,
                },
                None,
            ),
        ];
        for (id, want) in &cases {
            assert_eq!(tile_leaf_range(id), *want, "{id:?}");
            assert_eq!(tile_end_leaves(id), want.map(|(_, end)| end), "{id:?}");
        }
    }

    /// Bridging out-of-order numbers coalesce into one present-range (1, 3, 2 leaves 1..=3,
    /// then 5, 4 grows it to 1..=5), so the streamed sequence bookkeeping stays one range
    /// per space for an in-order producer rather than one range per record; a repeat inside
    /// the bridged range is still a repeat.
    #[test]
    fn bridging_observations_coalesce_into_one_range() {
        use journal::record::{Body, Hex32, Producer, Record, Schema, Text, Verdict, VerdictWord};
        use journal::record::{Ident, JsInt, Nanos};
        fn verdict_bytes(seq: u64) -> Vec<u8> {
            Record {
                schema: Schema,
                producer: Producer::R,
                producer_seq: JsInt::new(seq).expect("a small sequence number"),
                service: Ident::new("svc.a").expect("a valid ident"),
                at_ns: Nanos(1_766_102_400_000_000_000 + seq),
                recorded_at_ns: Nanos(1_766_102_400_500_000_000 + seq),
                refs: vec![],
                body: Body::Verdict(Verdict {
                    from: None,
                    to: VerdictWord::Healthy,
                    reason: Text::new("first").expect("a valid text"),
                    generation: Hex32(Hash([1; 32])),
                }),
            }
            .canonical_bytes()
            .expect("a verdict record serialises")
        }
        let mut pass = SeqPass::default();
        for (i, seq) in [1u64, 3, 2, 5, 4].iter().enumerate() {
            pass.observe(i as u64, &verdict_bytes(*seq));
        }
        assert_eq!(pass.events.len(), 0, "{:?}", pass.events.len());
        let ranges: Vec<(u64, u64)> = pass
            .present
            .values()
            .next()
            .expect("one space was observed")
            .iter()
            .map(|(&a, &b)| (a, b))
            .collect();
        assert_eq!(ranges, [(1, 5)]);
        // a number inside the bridged range is a repeat naming the previous sighting
        pass.observe(5, &verdict_bytes(3));
        assert_eq!(pass.events.len(), 1);
        assert!(matches!(
            &pass.events[0],
            SeqEvent::Repeat {
                seq: 3,
                second: 5,
                ..
            }
        ));
    }

    /// Across the depth boundary the plain `start-after` is wrong (`x001/x000/000` sorts before
    /// `x999/999`); the plan still finds the stray.
    #[test]
    fn a_stray_across_the_depth_boundary_is_found() {
        assert!(key(1_000_000) < key(999_999));
        let mut names = BTreeSet::new();
        names.insert(key(999_998));
        names.insert(key(999_999));
        names.insert(key(1_000_000));
        let (found, _) = Names(names).scan("tile/0", Some(999_999));
        assert!(found.contains(&key(1_000_000)));
        // and a log with nothing covered at this level lists the whole directory
        let (found, _) = Names(BTreeSet::from([key(3)])).scan("tile/0", None);
        assert!(found.contains(&key(3)));
    }
}
