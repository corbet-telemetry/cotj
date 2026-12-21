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
use journal::record::{Body, Producer};
use journal::tile::{self, Kind, TILE_WIDTH, TileId};
use journal::{Hash, Record, Tree, leaf_hash};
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
    /// (the newest, a valid extension of everything before it). The one reason that is a note
    /// ([`Report::notes`]) and not an inconsistency: the log is consistent and the next signing
    /// completes the pair.
    SigningIncomplete,
}

impl Reason {
    /// Every reason, in the order of the enum.
    pub const ALL: [Reason; 24] = [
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
    /// Verification timestamp in nanoseconds since the Unix epoch.
    pub verified_at_ns: u64,
    /// Non-empty identifier of the verifier that produced this result.
    pub verifier: String,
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
    /// Things worth saying that leave the log consistent (only
    /// [`Reason::SigningIncomplete`] today).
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
        verified_at_ns: u64,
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

    // 3. The tiles: rebuild the tree from level 0 at the target size.
    let tree = run.rebuild(target.size)?;
    let entries = run.bundles(target.size)?;
    if let Some(tree) = &tree {
        run.report.root = Some(tree.root());
        if tree.root() != target.root {
            run.find(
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
        if let Some(entries) = &entries {
            run.entry_hashes(tree, entries);
        }
        // 4. Every tile and bundle any checkpoint (or the head) needs, and every older checkpoint.
        let mut sizes: BTreeSet<u64> = signed.keys().copied().collect();
        sizes.insert(target.size);
        run.other_tiles(tree, entries.as_deref(), &sizes)?;
        for (size, (cp, _)) in &signed {
            if *size < target.size && tree.root_at(*size).ok() != Some(cp.root) {
                run.find(
                    Reason::Fork,
                    format!(
                        "checkpoint of size {size} is not a prefix of the tree of size {}",
                        target.size
                    ),
                );
            }
        }
    }

    // 5. Producer sequences.
    if cfg.check_records
        && tree.is_some()
        && let Some(entries) = &entries
    {
        run.sequences(entries);
    }
    Ok(run.report)
}

impl Run<'_> {
    fn read_tile(&mut self, id: &TileId, missing: Reason) -> io::Result<Option<Vec<u8>>> {
        let path = id.path();
        let got = self.src.read(&path)?;
        if got.is_none() {
            self.find(missing, format!("{path} does not exist"));
        }
        Ok(got)
    }

    /// The tree of `size` leaves from its level 0 tiles, or `None` (with findings) if a tile is
    /// missing or malformed.
    fn rebuild(&mut self, size: u64) -> io::Result<Option<Tree>> {
        let mut tree = Tree::new();
        let mut ok = true;
        for id in tile::all_for_size(size)
            .into_iter()
            .filter(|t| t.kind == Kind::Hashes(0))
        {
            let Some(bytes) = self.read_tile(&id, Reason::TileMissing)? else {
                ok = false;
                continue;
            };
            if bytes.len() != usize::from(id.width) * 32 {
                self.find(
                    Reason::TileMalformed,
                    format!(
                        "{} has {} bytes, expected {}",
                        id.path(),
                        bytes.len(),
                        usize::from(id.width) * 32
                    ),
                );
                ok = false;
                continue;
            }
            for h in bytes.as_chunks::<32>().0 {
                tree.append_leaf_hash(Hash(*h));
            }
        }
        Ok(ok.then_some(tree))
    }

    /// The entries of `size` leaves from their bundles, or `None` (with findings).
    fn bundles(&mut self, size: u64) -> io::Result<Option<Vec<Vec<u8>>>> {
        let mut entries = Vec::new();
        let mut ok = true;
        for id in tile::all_for_size(size)
            .into_iter()
            .filter(|t| t.kind == Kind::Entries)
        {
            let Some(bytes) = self.read_tile(&id, Reason::BundleMissing)? else {
                ok = false;
                continue;
            };
            match tile::decode_bundle(&bytes) {
                Ok(list) if list.len() == usize::from(id.width) => {
                    entries.extend(list.into_iter().map(<[u8]>::to_vec))
                }
                Ok(list) => {
                    self.find(
                        Reason::BundleMalformed,
                        format!(
                            "{} holds {} entries, expected {}",
                            id.path(),
                            list.len(),
                            id.width
                        ),
                    );
                    ok = false;
                }
                Err(e) => {
                    self.find(Reason::BundleMalformed, format!("{}: {e}", id.path()));
                    ok = false;
                }
            }
        }
        Ok(ok.then_some(entries))
    }

    fn entry_hashes(&mut self, tree: &Tree, entries: &[Vec<u8>]) {
        for (i, e) in entries.iter().enumerate() {
            if tree.leaf_hash_at(i as u64).ok() != Some(leaf_hash(e)) {
                self.find(
                    Reason::EntryHashMismatch,
                    format!("entry {i} does not hash to its leaf hash"),
                );
            }
        }
    }

    /// Every other tile and bundle that a checkpoint of one of `sizes` needs must exist and equal
    /// what the tree (and the entries) give for it.
    fn other_tiles(
        &mut self,
        tree: &Tree,
        entries: Option<&[Vec<u8>]>,
        sizes: &BTreeSet<u64>,
    ) -> io::Result<()> {
        let ids_needed: BTreeSet<TileId> =
            sizes.iter().flat_map(|s| tile::all_for_size(*s)).collect();
        let ids = ids_needed.clone();
        let top_set = tile::all_for_size(sizes.last().copied().unwrap_or(0));
        for id in ids {
            // The level 0 tiles and bundles of the top size were read and checked above.
            let already =
                top_set.contains(&id) && matches!(id.kind, Kind::Entries | Kind::Hashes(0));
            if already {
                continue;
            }
            match id.kind {
                Kind::Hashes(_) => {
                    let Some(bytes) = self.read_tile(&id, Reason::TileMissing)? else {
                        continue;
                    };
                    match tile::hash_tile(tree, &id) {
                        Ok(want) if want == bytes => {}
                        Ok(_) => self.find(
                            Reason::TileMismatch,
                            format!("{} differs from the tree", id.path()),
                        ),
                        Err(e) => self.find(Reason::TileMalformed, format!("{}: {e}", id.path())),
                    }
                }
                Kind::Entries => {
                    let Some(bytes) = self.read_tile(&id, Reason::BundleMissing)? else {
                        continue;
                    };
                    let Some(entries) = entries else { continue };
                    let from = (id.index * TILE_WIDTH) as usize;
                    let want = entries
                        .get(from..from + usize::from(id.width))
                        .and_then(|s| tile::encode_bundle(s.iter().map(Vec::as_slice)).ok());
                    if want.as_deref() != Some(bytes.as_slice()) {
                        self.find(
                            Reason::BundleMismatch,
                            format!("{} is not a prefix of the entries", id.path()),
                        );
                    }
                }
            }
        }
        self.stray_tiles(
            tree,
            entries,
            &ids_needed,
            sizes.last().copied().unwrap_or(0),
        )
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

    /// A tile or bundle that no checkpoint or head needs (a superseded partial, or a crashed
    /// write): where the tree and entries cover it, it must agree; beyond them it must not exist.
    fn stray_tiles(
        &mut self,
        tree: &Tree,
        entries: Option<&[Vec<u8>]>,
        needed: &BTreeSet<TileId>,
        covered: u64,
    ) -> io::Result<()> {
        for path in self.stray_candidates(covered)? {
            let Some(id) = TileId::parse(&path) else {
                continue;
            };
            if needed.contains(&id) {
                continue;
            }
            let Some(bytes) = self.src.read(&path)? else {
                continue;
            };
            let want = match id.kind {
                Kind::Hashes(_) => tile::hash_tile(tree, &id).ok(),
                Kind::Entries => entries.and_then(|all| {
                    let from = (id.index * TILE_WIDTH) as usize;
                    all.get(from..from + usize::from(id.width))
                        .and_then(|s| tile::encode_bundle(s.iter().map(Vec::as_slice)).ok())
                }),
            };
            match want {
                Some(w) if w == bytes => {}
                Some(_) => {
                    let reason = if matches!(id.kind, Kind::Entries) {
                        Reason::BundleMismatch
                    } else {
                        Reason::TileMismatch
                    };
                    self.find(reason, format!("{path} differs from the log"));
                }
                // Not covered. With the entries unknown (their own findings are already made)
                // a bundle cannot be judged.
                None if matches!(id.kind, Kind::Entries) && entries.is_none() => {}
                None if self.src.staged() => self.report.pending_tiles.push(path),
                None => self.find(
                    Reason::TileBeyondCoverage,
                    format!("{path} is beyond what the checkpoints and head cover"),
                ),
            }
        }
        Ok(())
    }

    /// Producer sequences: per (producer, service) space, the numbers in the log must be unique and
    /// every number from 1 up to the largest seen must be present or inside a gap that an
    /// `evidence_lost` record declares. Order of arrival does not matter: a late record may fill a
    /// gap. A `conflict` record is the writer's own record about a refused duplicate: it is listed
    /// and is not a repeat.
    fn sequences(&mut self, entries: &[Vec<u8>]) {
        type Space = (String, String);
        fn producer_name(p: Producer) -> String {
            serde_json::to_string(&p)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string()
        }
        let mut seen: BTreeMap<Space, BTreeMap<u64, usize>> = BTreeMap::new();
        let mut gaps: BTreeMap<Space, Vec<(u64, u64)>> = BTreeMap::new();
        for (i, e) in entries.iter().enumerate() {
            let rec = match Record::parse(e) {
                Ok(r) => r,
                Err(err) => {
                    self.find(Reason::RecordInvalid, format!("entry {i}: {err}"));
                    continue;
                }
            };
            match &rec.body {
                Body::EvidenceLost(l) => {
                    if let Some(g) = &l.gap {
                        let space = (producer_name(g.producer), g.service.as_str().to_string());
                        let (from, to) = (g.from_seq.get(), g.to_seq.get());
                        self.report.recorded_gaps.push(format!(
                            "entry {i}: producer {} service {:?}: {from} to {to}",
                            space.0, space.1
                        ));
                        gaps.entry(space).or_default().push((from, to));
                    }
                }
                Body::Conflict(c) => {
                    self.report.conflicts.push(format!(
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
            let producer = producer_name(rec.producer);
            let service = rec.service.as_str().to_string();
            let seq = rec.producer_seq.get();
            let slot = seen.entry((producer.clone(), service.clone())).or_default();
            if let Some(first) = slot.insert(seq, i) {
                self.find(Reason::ProducerSeqRepeat, format!("producer {producer} service {service:?}: sequence {seq} at entries {first} and {i}"));
            }
        }
        for (space, seqs) in seen {
            let Some((&hi, _)) = seqs.last_key_value() else {
                continue;
            };
            let declared = gaps.get(&space).map(Vec::as_slice).unwrap_or_default();
            // Ranges between neighbouring numbers, never one entry per number: a producer_seq may
            // be as large as 2^53 - 1.
            let mut missing: Vec<(u64, u64)> = Vec::new();
            let mut prev = 0;
            for &n in seqs.keys() {
                if n > prev + 1 {
                    missing.extend(subtract((prev + 1, n - 1), declared));
                }
                prev = n;
            }
            if let Some(&(first, _)) = missing.first() {
                let count: u64 = missing.iter().map(|&(a, b)| b - a + 1).sum();
                let (producer, service) = space;
                self.find(Reason::ProducerSeqGap, format!("producer {producer} service {service:?}: {count} missing below {hi}, first {first}"));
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
