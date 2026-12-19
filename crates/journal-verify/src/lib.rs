//! `journal-verify`: is this log consistent?
//!
//! The tree size and root always come from a signed checkpoint (or, on srv, the durable head),
//! never from a proof: an RFC 6962 proof cannot bind the size by itself. From that claim the
//! verifier rebuilds the tree from the level 0 tiles, checks every entry bundle against it, every
//! other tile and every older checkpoint against it, and checks the producers' sequences.
//!
//! Every finding carries a [`Reason`] whose [`Reason::as_str`] spelling is stable: other programs
//! match on it. Exit codes of the binary: 0 consistent, 1 inconsistent, 2 unreadable (an I/O error
//! other than a missing file; a missing file the log needs is a finding, not an I/O error).

use journal::note::{Checkpoint, NoteError, Verifier};
use journal::tile::{self, Kind, TILE_WIDTH, TileId};
use journal::{Hash, Record, Tree, leaf_hash};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::PathBuf;

/// Where a log is read from. The filesystem is [`DirSource`]; the object store of slice J4 will
/// be another implementation. Paths are relative to the log prefix, as in tlog-tiles.
pub trait Source {
    /// The bytes at `path`, or `None` if there is no such file.
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>>;
    /// The names directly inside `dir` (empty if there is no such directory).
    fn list(&self, dir: &str) -> io::Result<Vec<String>>;
    /// Every version of `checkpoint`, oldest first. A filesystem has only the current one; a
    /// versioned object store has them all, and a rollback shows in their order.
    fn checkpoint_versions(&self) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.read("checkpoint")?.into_iter().collect())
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

    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        match std::fs::read_dir(self.0.join(dir)) {
            Ok(rd) => {
                for e in rd {
                    out.push(e?.file_name().to_string_lossy().into_owned());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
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
}

impl Reason {
    /// Every reason, in the order of the enum.
    pub const ALL: [Reason; 22] = [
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
        Reason::BundleMissing,
        Reason::BundleMalformed,
        Reason::BundleMismatch,
        Reason::EntryHashMismatch,
        Reason::RootMismatch,
        Reason::RecordInvalid,
        Reason::ProducerSeqGap,
        Reason::ProducerSeqRepeat,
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
            Reason::BundleMissing => "bundle_missing",
            Reason::BundleMalformed => "bundle_malformed",
            Reason::BundleMismatch => "bundle_mismatch",
            Reason::EntryHashMismatch => "entry_hash_mismatch",
            Reason::RootMismatch => "root_mismatch",
            Reason::RecordInvalid => "record_invalid",
            Reason::ProducerSeqGap => "producer_seq_gap",
            Reason::ProducerSeqRepeat => "producer_seq_repeat",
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

/// The result of a verification.
#[derive(Debug, Default)]
pub struct Report {
    /// Everything found wrong, in the order the checks run.
    pub findings: Vec<Finding>,
    /// The size the tiles were verified up to (the highest signed checkpoint or the head).
    pub size: Option<u64>,
    /// The root at that size, if the tiles gave one.
    pub root: Option<Hash>,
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
    fn open(&mut self, what: &str, bytes: &[u8]) -> Option<Checkpoint> {
        match self.cfg.verifier.open(bytes) {
            Ok(cp) if cp.origin == self.cfg.origin => Some(cp),
            Ok(cp) => {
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
    let mut signed: BTreeMap<u64, Checkpoint> = BTreeMap::new();
    for name in src.list("checkpoints")? {
        let path = format!("checkpoints/{name}");
        let Some(bytes) = src.read(&path)? else {
            continue;
        };
        let Some(cp) = run.open(&path, &bytes) else {
            continue;
        };
        if name != cp.size.to_string() {
            run.find(
                Reason::CheckpointSizeMismatch,
                format!("{path} says size {}", cp.size),
            );
            continue;
        }
        signed.insert(cp.size, cp);
    }
    let mut latest: Option<Checkpoint> = None;
    for (i, bytes) in src.checkpoint_versions()?.iter().enumerate() {
        let Some(cp) = run.open(&format!("checkpoint version {i}"), bytes) else {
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
        latest = Some(cp);
    }
    if let Some(l) = &latest {
        match signed.get(&l.size) {
            Some(s) if s.root != l.root => {
                run.find(
                    Reason::Fork,
                    format!("checkpoint and checkpoints/{} have different roots", l.size),
                );
            }
            Some(_) => {}
            None => {
                run.find(
                    Reason::CheckpointUnlisted,
                    format!(
                        "checkpoint has size {} but checkpoints/{} is missing",
                        l.size, l.size
                    ),
                );
                signed.insert(l.size, l.clone());
            }
        }
        if let Some((&top, _)) = signed.last_key_value()
            && l.size < top
        {
            run.find(
                Reason::RolledBack,
                format!(
                    "checkpoint has size {} but checkpoints/{top} exists",
                    l.size
                ),
            );
        }
    }
    if latest.is_none() {
        run.find(
            Reason::CheckpointMissing,
            "there is no readable checkpoint file",
        );
    }

    // 2. The durable head, where there is one (on srv): it may be ahead of the signed checkpoints.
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
    let top_signed = signed.last_key_value().map(|(_, c)| c.clone());
    let target: Checkpoint = match (&top_signed, &head) {
        (Some(s), Some(h)) if h.size > s.size => h.clone(),
        (Some(s), Some(h)) => {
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
        (Some(s), None) => s.clone(),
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
        for (size, cp) in &signed {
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
        let ids: BTreeSet<TileId> = sizes.iter().flat_map(|s| tile::all_for_size(*s)).collect();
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
        Ok(())
    }

    /// Producer sequences: per (producer, service), the numbers in the log must be unique and
    /// consecutive from the smallest to the largest. Order of arrival does not matter: a late
    /// record may fill a gap.
    fn sequences(&mut self, entries: &[Vec<u8>]) {
        let mut seen: BTreeMap<(String, String), BTreeMap<u64, usize>> = BTreeMap::new();
        for (i, e) in entries.iter().enumerate() {
            let rec = match Record::parse(e) {
                Ok(r) => r,
                Err(err) => {
                    self.find(Reason::RecordInvalid, format!("entry {i}: {err}"));
                    continue;
                }
            };
            let producer = serde_json::to_string(&rec.producer)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            let service = rec
                .service
                .map(|s| s.as_str().to_string())
                .unwrap_or_default();
            let seq = rec.producer_seq.get();
            let slot = seen.entry((producer.clone(), service.clone())).or_default();
            if let Some(first) = slot.insert(seq, i) {
                self.find(Reason::ProducerSeqRepeat, format!("producer {producer} service {service:?}: sequence {seq} at entries {first} and {i}"));
            }
        }
        for ((producer, service), seqs) in seen {
            let (Some((&lo, _)), Some((&hi, _))) = (seqs.first_key_value(), seqs.last_key_value())
            else {
                continue;
            };
            let missing: Vec<u64> = (lo..=hi).filter(|n| !seqs.contains_key(n)).collect();
            if let Some(first) = missing.first() {
                self.find(Reason::ProducerSeqGap, format!("producer {producer} service {service:?}: {} missing between {lo} and {hi}, first {first}", missing.len()));
            }
        }
    }
}
