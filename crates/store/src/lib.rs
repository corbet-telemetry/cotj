//! The journal's log on a filesystem, in the C2SP tlog-tiles layout.
//!
//! ```text
//! <dir>/lock                    held for as long as the log is open (one writer)
//! <dir>/head                    the durable local head: checkpoint text, UNSIGNED
//! <dir>/checkpoint              the latest signed checkpoint (replaced each time)
//! <dir>/checkpoints/<size>      the signed checkpoint of one size (written once)
//! <dir>/tile/<L>/<N>[.p/<W>]    hash tiles
//! <dir>/tile/entries/<N>[.p/<W>] entry bundles
//! ```
//!
//! Order on disk for one batch (cut 2.2): entry bundles, then hash tiles, then the head. Every
//! file is written to a temporary name, fsynced, renamed, and its directory fsynced. A batch is
//! acknowledged only when `append` returns, that is after the head is durable. Signing is separate
//! ([`FsLog::sign_head`]) and works from the durable head.

use journal::note::{Checkpoint, NoteError, NoteSigner, SignRefused, sign_checkpoint};
use journal::tile::{self, BundleError, Kind, TILE_WIDTH, TileId};
use journal::{Hash, ProofError, Tree, leaf_hash};
use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Why a log operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A filesystem error, with the path it happened at.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// Another process (or this one) holds the log open.
    #[error("the log at {0} is already open for writing")]
    Locked(PathBuf),
    /// The head file is not a checkpoint of this log.
    #[error("the head file is not valid: {0}")]
    BadHead(String),
    /// The head file changed on disk since this log read it.
    #[error("the head on disk is not the head this writer last wrote")]
    HeadChanged,
    /// The tiles on disk do not rebuild to the head's root.
    #[error("the tiles do not rebuild to the head: {0}")]
    Inconsistent(String),
    /// A tile or bundle file the head needs is missing or unreadable.
    #[error("{0}")]
    Tile(#[from] tile::TileError),
    /// An entry cannot go into a bundle.
    #[error("{0}")]
    Bundle(#[from] BundleError),
    /// The tree rejected a request.
    #[error("{0}")]
    Proof(#[from] ProofError),
    /// A signed checkpoint of this size exists with different content.
    #[error("a different checkpoint of size {0} already exists")]
    CheckpointExists(u64),
    /// The note layer refused something.
    #[error("{0}")]
    Note(#[from] NoteError),
    /// There is no head yet, so there is nothing to sign.
    #[error("the log is empty: there is no head to sign")]
    NoHead,
    /// The signer refused (a sealed vault, a failing or hung signer program): no checkpoint
    /// was published. The intake is unaffected; the next signing cycle retries.
    #[error("signer refused: {0}")]
    SignRefused(#[from] SignRefused),
    /// A write was asked of a log opened with [`FsLog::open_read_only`].
    #[error("log opened read-only")]
    ReadOnly,
    /// A fault armed with [`FsLog::inject_fault`] stopped the writer here (tests only).
    #[error("injected fault: {0:?}")]
    Injected(Fault),
}

/// Which write of an operation a [`Fault`] stops at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The n-th file of the next `append` (0-based), in the order of cut 2.2: entry bundles
    /// first, then hash tiles from level 0 up. Not the head.
    File(usize),
    /// The head file of the next `append`.
    Head,
    /// `checkpoints/<size>` of the next `sign_head`.
    PerSizeCheckpoint,
    /// `checkpoint` of the next `sign_head`.
    CurrentCheckpoint,
}

/// How far a write got when the writer stopped, which is what a crash or power loss leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// The temporary file holds half the bytes and was not synced; nothing else happened.
    MidTmp,
    /// The temporary file is complete and synced; it was not renamed.
    TmpSynced,
    /// The file was renamed into place; its directory was not synced.
    Renamed,
}

/// A stop of the writer at a named step. A test seam for the crash tests: the operation returns
/// [`StoreError::Injected`] and leaves the disk exactly as a crash at that step would; the test
/// then drops the log (the crash) and opens it again (the restart).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Which write.
    pub target: Target,
    /// How far it got.
    pub point: Point,
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The log's durable head: size and root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// Number of leaves.
    pub size: u64,
    /// RFC 6962 root.
    pub root: Hash,
}

/// A log open for writing ([`FsLog::open`]) or for reading only ([`FsLog::open_read_only`]).
pub struct FsLog {
    dir: PathBuf,
    origin: String,
    tree: Tree,
    /// The entries of the last, possibly partial, bundle (from index `size - size % 256`).
    tail: Vec<Vec<u8>>,
    head: Option<Head>,
    fault: Cell<Option<Fault>>,
    /// The writer lock; `None` for a reader, which takes none.
    _lock: Option<File>,
}

fn fsync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// Create `dir` and every missing parent, fsyncing the parent of each directory made.
fn create_dirs(dir: &Path) -> Result<(), StoreError> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_dirs(parent)?;
    }
    fs::create_dir(dir).map_err(io_err(dir))?;
    if let Some(parent) = dir.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

/// Write `bytes` to `path` through a temporary name: fsync, rename, fsync the directory. With
/// `stop`, do only the steps up to that point and fail with [`StoreError::Injected`].
fn write_durable(path: &Path, bytes: &[u8], stop: Option<Fault>) -> Result<(), StoreError> {
    let at = |p: Point| stop.filter(|f| f.point == p);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    create_dirs(dir)?;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    let mut f = File::create(&tmp).map_err(io_err(&tmp))?;
    if let Some(fault) = at(Point::MidTmp) {
        f.write_all(&bytes[..bytes.len() / 2])
            .map_err(io_err(&tmp))?;
        return Err(StoreError::Injected(fault));
    }
    f.write_all(bytes).map_err(io_err(&tmp))?;
    f.sync_all().map_err(io_err(&tmp))?;
    if let Some(fault) = at(Point::TmpSynced) {
        return Err(StoreError::Injected(fault));
    }
    fs::rename(&tmp, path).map_err(io_err(path))?;
    if let Some(fault) = at(Point::Renamed) {
        return Err(StoreError::Injected(fault));
    }
    fsync_dir(dir)
}

/// Whether a log of `size` entries holds all the hashes (or entries) of this tile or bundle.
fn covered(id: &TileId, size: u64) -> bool {
    let level = match id.kind {
        Kind::Entries => 0,
        Kind::Hashes(l) => u32::from(l),
    };
    let count = size.checked_shr(8 * level).unwrap_or(0);
    id.width >= 1 && id.index.saturating_mul(TILE_WIDTH) + u64::from(id.width) <= count
}

impl FsLog {
    /// Open (or start) the log in `dir` under `origin`, taking the writer lock and rebuilding the
    /// tree from the level 0 tiles the head covers. Fails if the tiles do not rebuild to the
    /// head's root.
    ///
    /// A process that only reads the log (and may run while a writer is alive) must use
    /// [`FsLog::open_read_only`]: this call takes the writer lock and repairs the directory.
    pub fn open(dir: impl Into<PathBuf>, origin: &str) -> Result<FsLog, StoreError> {
        let dir = dir.into();
        create_dirs(&dir)?;
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(io_err(&lock_path))?;
        lock.try_lock()
            .map_err(|_| StoreError::Locked(dir.clone()))?;

        let mut log = FsLog {
            dir,
            origin: origin.to_string(),
            tree: Tree::new(),
            tail: Vec::new(),
            head: None,
            fault: Cell::new(None),
            _lock: Some(lock),
        };
        let head = log.read_head()?;
        log.check_head_against_signed(head.as_ref())?;
        log.discard_beyond(head.as_ref().map_or(0, |h| h.size))?;
        if let Some(head) = head {
            log.rebuild(&head)?;
            log.verify_tiles(&head)?;
            log.head = Some(head);
        }
        Ok(log)
    }

    /// Open the log in `dir` for reading only, while a writer may be alive. It takes no lock,
    /// creates nothing (a missing directory is an error that names it) and deletes nothing:
    /// temporary files and tiles beyond the head are left as found, they belong to the writer's
    /// recovery. It reads the head, checks it against the signed checkpoints, rebuilds the tree
    /// and verifies every tile the head covers, as [`FsLog::open`] does, and keeps that snapshot:
    /// the log it returns does not move when the writer appends later. Every write method of
    /// the returned log fails with [`StoreError::ReadOnly`].
    ///
    /// Why a reader that reads the head first and the tiles after sees a consistent log:
    /// `append` writes every entry bundle and hash tile of a batch (each through a temporary
    /// name, fsynced, renamed, its directory fsynced) and only then renames the new head into
    /// place, atomically, so a reader sees the old head or the new one whole, and the head it
    /// reads is never ahead of the files it names. No writer step touches a file the durable head
    /// covers: a batch writes only files that reach beyond the old head (a new partial width or a
    /// new tile), the older partial widths stay on disk, and the writer's restart rule
    /// (`discard_beyond`) runs only under the lock and deletes only what the head does
    /// not cover (the durable head never goes backwards, so a file covered by the head a reader
    /// read is covered by every later head). A reader therefore finds every file its head covers,
    /// unchanged, however far the writer has appended since. Two things are not covered by that
    /// argument and are handled here: (1) the signed checkpoints. A checkpoint of size S is
    /// signed from a durable head of at least S, so the reader lists the checkpoints BEFORE it
    /// reads the head: the head it then reads is at least the newest signed size it saw. In the
    /// other order a writer that appends and signs between the two reads makes a head look
    /// smaller than a signed checkpoint, a false rollback. (2) a directory listing while the
    /// writer renames files in it: a file that is gone by the time it is looked at is a
    /// temporary name (never a covered file) and is skipped.
    pub fn open_read_only(dir: impl Into<PathBuf>, origin: &str) -> Result<FsLog, StoreError> {
        let dir = dir.into();
        match fs::metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(io_err(&dir)(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "not a directory",
                )));
            }
            Err(e) => return Err(io_err(&dir)(e)),
        }
        let mut log = FsLog {
            dir,
            origin: origin.to_string(),
            tree: Tree::new(),
            tail: Vec::new(),
            head: None,
            fault: Cell::new(None),
            _lock: None,
        };
        let newest_signed = log.newest_signed_size()?;
        let head = log.read_head()?;
        Self::check_head_against_size(head.as_ref(), newest_signed)?;
        if let Some(head) = head {
            log.rebuild(&head)?;
            log.verify_tiles(&head)?;
            log.head = Some(head);
        }
        Ok(log)
    }

    /// Whether this log was opened with [`FsLog::open_read_only`].
    fn read_only(&self) -> bool {
        self._lock.is_none()
    }

    /// Arm a fault for the next operation it names (a test seam, see [`Fault`]). It stays armed
    /// until it fires.
    pub fn inject_fault(&self, fault: Fault) {
        self.fault.set(Some(fault));
    }

    /// The armed fault if it names `target`; it is then disarmed.
    fn armed(&self, target: Target) -> Option<Fault> {
        let fault = self.fault.get().filter(|f| f.target == target)?;
        self.fault.set(None);
        Some(fault)
    }

    /// The durable head this writer last read or wrote.
    pub fn head(&self) -> Option<&Head> {
        self.head.as_ref()
    }

    /// The path of the log directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The origin this log was opened under.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The size of the newest signed checkpoint on disk (0 if there is none), read from
    /// `checkpoints/`. The serve loop compares it with the durable head to know whether a
    /// new checkpoint is due; it never trusts memory for this.
    pub fn signed_size(&self) -> u64 {
        let dir = self.dir.join("checkpoints");
        let Ok(rd) = fs::read_dir(&dir) else {
            return 0;
        };
        let mut newest = 0;
        for entry in rd.flatten() {
            if let Some(size) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u64>().ok())
            {
                newest = newest.max(size);
            }
        }
        newest
    }

    /// The in-memory tree (for proofs).
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// The size of the newest signed checkpoint in `checkpoints/` (0 if there is none).
    fn newest_signed_size(&self) -> Result<u64, StoreError> {
        let dir = self.dir.join("checkpoints");
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(io_err(&dir)(e)),
        };
        let mut newest_signed = 0;
        for entry in rd {
            let entry = entry.map_err(io_err(&dir))?;
            if let Some(size) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u64>().ok())
            {
                newest_signed = newest_signed.max(size);
            }
        }
        Ok(newest_signed)
    }

    /// A signed checkpoint says how much the log held when it was signed. A head that is missing
    /// or smaller than that is not a crash (a crash never loses a durable head, and signing is
    /// from the durable head): the head file was lost or replaced. Refuse to open, and above all
    /// delete nothing: the tiles are the evidence.
    fn check_head_against_signed(&self, head: Option<&Head>) -> Result<(), StoreError> {
        Self::check_head_against_size(head, self.newest_signed_size()?)
    }

    fn check_head_against_size(head: Option<&Head>, newest_signed: u64) -> Result<(), StoreError> {
        let size = head.map_or(0, |h| h.size);
        if size < newest_signed {
            let have = match head {
                Some(h) => format!("the head has size {}", h.size),
                None => "there is no head file".to_string(),
            };
            return Err(StoreError::Inconsistent(format!(
                "{have}, but a checkpoint of size {newest_signed} was signed; nothing was deleted"
            )));
        }
        Ok(())
    }

    /// Restart rule (cut 2.2, J6-b): delete every temporary file and every tile or bundle that
    /// reaches beyond a log of `size` entries. A crash leaves such files (a batch written up to
    /// the tiles but not to the head); a later append of another width would not overwrite them,
    /// and they hold hashes of entries nobody was told were stored. Tiles and bundles of older,
    /// smaller heads (`.p/<w>` with `w` still within the head) are kept: signed checkpoints of
    /// those sizes need them.
    fn discard_beyond(&self, size: u64) -> Result<(), StoreError> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), StoreError> {
            let rd = match fs::read_dir(dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(io_err(dir)(e)),
            };
            for entry in rd {
                let entry = entry.map_err(io_err(dir))?;
                let path = entry.path();
                // never follow or delete through a symbolic link
                match entry.file_type().map_err(io_err(&path))? {
                    t if t.is_symlink() => {}
                    t if t.is_dir() => walk(&path, out)?,
                    _ => out.push(path),
                }
            }
            Ok(())
        }
        let mut files = Vec::new();
        walk(&self.dir, &mut files)?;
        for path in files {
            let Ok(rel) = path.strip_prefix(&self.dir) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            let stale =
                rel.ends_with(".tmp") || TileId::parse(&rel).is_some_and(|id| !covered(&id, size));
            if !stale {
                continue;
            }
            fs::remove_file(&path).map_err(io_err(&path))?;
            if let Some(dir) = path.parent() {
                // A partial tile's directory (`<n>.p`) is left empty by its last file.
                if dir.extension().is_some_and(|e| e == "p") && fs::remove_dir(dir).is_ok() {
                    if let Some(parent) = dir.parent() {
                        fsync_dir(parent)?;
                    }
                } else {
                    fsync_dir(dir)?;
                }
            }
        }
        Ok(())
    }

    /// Restart rule (cut 2.2, J6-a): every tile and bundle the head covers must exist and be what
    /// the tree built from the level 0 tiles says it is, at every level, including the older
    /// partial tiles that are still on disk.
    fn verify_tiles(&self, head: &Head) -> Result<(), StoreError> {
        for id in tile::all_for_size(head.size) {
            let path = self.dir.join(id.path());
            if !path.is_file() {
                return Err(StoreError::Inconsistent(format!(
                    "{} is missing",
                    path.display()
                )));
            }
        }
        for id in self.covered_files(head.size)? {
            let bytes = self.read(&id)?;
            let path = self.dir.join(id.path());
            let bad = |what: &str| StoreError::Inconsistent(format!("{}: {what}", path.display()));
            match id.kind {
                Kind::Hashes(_) => {
                    if tile::hash_tile(&self.tree, &id)? != bytes {
                        return Err(bad("is not what the tree says"));
                    }
                }
                Kind::Entries => {
                    let entries = tile::decode_bundle(&bytes)?;
                    if entries.len() != usize::from(id.width) {
                        return Err(bad("has the wrong number of entries"));
                    }
                    for (i, e) in entries.into_iter().enumerate() {
                        let at = id.index * TILE_WIDTH + i as u64;
                        if leaf_hash(e) != self.tree.leaf_hash_at(at)? {
                            return Err(bad(&format!("entry {at} does not match its leaf hash")));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Every tile or bundle file on disk that a log of `size` entries covers (the current ones and
    /// the older partial widths).
    fn covered_files(&self, size: u64) -> Result<Vec<TileId>, StoreError> {
        let mut ids = Vec::new();
        let tile_dir = self.dir.join("tile");
        let mut stack = vec![tile_dir];
        while let Some(dir) = stack.pop() {
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err(&dir)(e)),
            };
            for entry in rd {
                let entry = entry.map_err(io_err(&dir))?;
                let path = entry.path();
                let kind = match entry.file_type() {
                    Ok(k) => k,
                    // renamed away by a writer since the listing: a temporary name
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(io_err(&path)(e)),
                };
                if kind.is_symlink() {
                    continue;
                }
                if kind.is_dir() {
                    stack.push(path);
                } else if let Ok(rel) = path.strip_prefix(&self.dir)
                    && let Some(id) = TileId::parse(&rel.to_string_lossy())
                    && covered(&id, size)
                {
                    ids.push(id);
                }
            }
        }
        ids.sort_by_key(|id| id.path());
        Ok(ids)
    }

    /// Call `f(index, entry)` for every entry of the log, in order, reading the entry bundles from
    /// disk and checking each entry against its leaf hash in the tree. Used to rebuild what a
    /// writer needs to know about the log after a restart.
    pub fn for_each_entry(&self, mut f: impl FnMut(u64, &[u8])) -> Result<(), StoreError> {
        let size = self.tree.size();
        let full = size / TILE_WIDTH;
        let rest = (size % TILE_WIDTH) as u16;
        let mut bundles: Vec<(u64, u16)> = (0..full).map(|i| (i, TILE_WIDTH as u16)).collect();
        if rest > 0 {
            bundles.push((full, rest));
        }
        for (index, width) in bundles {
            let bytes = self.read(&TileId {
                kind: Kind::Entries,
                index,
                width,
            })?;
            let entries = tile::decode_bundle(&bytes)?;
            if entries.len() != usize::from(width) {
                return Err(StoreError::Inconsistent(format!(
                    "bundle {index} has {} entries, expected {width}",
                    entries.len()
                )));
            }
            for (i, e) in entries.into_iter().enumerate() {
                let at = index * TILE_WIDTH + i as u64;
                if leaf_hash(e) != self.tree.leaf_hash_at(at)? {
                    return Err(StoreError::Inconsistent(format!(
                        "entry {at} does not match its leaf hash"
                    )));
                }
                f(at, e);
            }
        }
        Ok(())
    }

    fn read_head(&self) -> Result<Option<Head>, StoreError> {
        let path = self.dir.join("head");
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        let cp = Checkpoint::parse(&text).map_err(|e| StoreError::BadHead(e.to_string()))?;
        if cp.origin != self.origin {
            return Err(StoreError::BadHead(format!(
                "origin is {:?}, expected {:?}",
                cp.origin, self.origin
            )));
        }
        Ok(Some(Head {
            size: cp.size,
            root: cp.root,
        }))
    }

    fn read(&self, id: &TileId) -> Result<Vec<u8>, StoreError> {
        let path = self.dir.join(id.path());
        fs::read(&path).map_err(io_err(&path))
    }

    fn rebuild(&mut self, head: &Head) -> Result<(), StoreError> {
        let mut tree = Tree::new();
        let full = head.size / TILE_WIDTH;
        let rest = (head.size % TILE_WIDTH) as u16;
        let mut tiles: Vec<(u64, u16)> = (0..full).map(|i| (i, TILE_WIDTH as u16)).collect();
        if rest > 0 {
            tiles.push((full, rest));
        }
        for (index, width) in tiles {
            let bytes = self.read(&TileId {
                kind: Kind::Hashes(0),
                index,
                width,
            })?;
            if bytes.len() != usize::from(width) * 32 {
                return Err(StoreError::Inconsistent(format!(
                    "level 0 tile {index} has {} bytes",
                    bytes.len()
                )));
            }
            for chunk in bytes.as_chunks::<32>().0 {
                tree.append_leaf_hash(Hash(*chunk));
            }
        }
        if tree.root() != head.root {
            return Err(StoreError::Inconsistent(
                "level 0 tiles do not give the head's root".into(),
            ));
        }
        let mut tail = Vec::new();
        if rest > 0 {
            let bytes = self.read(&TileId {
                kind: Kind::Entries,
                index: full,
                width: rest,
            })?;
            for (i, e) in tile::decode_bundle(&bytes)?.into_iter().enumerate() {
                let leaf = tree.leaf_hash_at(full * TILE_WIDTH + i as u64)?;
                if leaf_hash(e) != leaf {
                    return Err(StoreError::Inconsistent(format!(
                        "bundle entry {i} does not match its leaf hash"
                    )));
                }
                tail.push(e.to_vec());
            }
            if tail.len() != usize::from(rest) {
                return Err(StoreError::Inconsistent(
                    "tail bundle has the wrong number of entries".into(),
                ));
            }
        }
        self.tree = tree;
        self.tail = tail;
        Ok(())
    }

    /// Append a batch of entries and make it durable. Returns the new head; only then may the
    /// entries be acknowledged. On failure the in-memory tree is rolled back; files already
    /// written lie beyond the durable head and are overwritten by the next attempt.
    pub fn append(&mut self, entries: &[Vec<u8>]) -> Result<Head, StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        let old = self.tree.size();
        if entries.is_empty() {
            return self.head.clone().ok_or(StoreError::NoHead);
        }
        let result = self.append_inner(old, entries);
        if result.is_err() {
            self.tree.truncate(old);
        }
        result
    }

    fn append_inner(&mut self, old: u64, entries: &[Vec<u8>]) -> Result<Head, StoreError> {
        // Encode bundles first so a too-long entry fails before anything is written.
        let window_start = old - old % TILE_WIDTH;
        let window: Vec<&[u8]> = self
            .tail
            .iter()
            .map(Vec::as_slice)
            .chain(entries.iter().map(Vec::as_slice))
            .collect();
        for e in entries {
            self.tree.append(e);
        }
        let new = self.tree.size();
        let plan = tile::growth(old, new);
        let mut files = Vec::new();
        for id in &plan {
            let bytes = match id.kind {
                Kind::Entries => {
                    let from = (id.index * TILE_WIDTH - window_start) as usize;
                    tile::encode_bundle(window[from..from + usize::from(id.width)].iter().copied())?
                }
                Kind::Hashes(_) => tile::hash_tile(&self.tree, id)?,
            };
            files.push((self.dir.join(id.path()), bytes));
        }
        for (n, (path, bytes)) in files.iter().enumerate() {
            write_durable(path, bytes, self.armed(Target::File(n)))?;
        }
        let head = Head {
            size: new,
            root: self.tree.root(),
        };
        self.write_head(&head)?;
        let tail_from = (new - new % TILE_WIDTH - window_start) as usize;
        self.tail = window[tail_from..].iter().map(|e| e.to_vec()).collect();
        self.head = Some(head.clone());
        Ok(head)
    }

    /// Replace the head file, but only if it still is what this writer last saw.
    fn write_head(&self, new: &Head) -> Result<(), StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        if self.read_head()? != self.head {
            return Err(StoreError::HeadChanged);
        }
        let text = Checkpoint {
            origin: self.origin.clone(),
            size: new.size,
            root: new.root,
        }
        .text();
        write_durable(
            &self.dir.join("head"),
            text.as_bytes(),
            self.armed(Target::Head),
        )
    }

    /// Sign the durable head and publish it: `checkpoints/<size>` (written once) and then
    /// `checkpoint` (replaced). The head is read from disk, not from memory. Returns the note.
    pub fn sign_head(&self, signer: &dyn NoteSigner) -> Result<String, StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        let head = self.read_head()?.ok_or(StoreError::NoHead)?;
        let note = sign_checkpoint(
            &Checkpoint {
                origin: self.origin.clone(),
                size: head.size,
                root: head.root,
            },
            signer,
        )?;
        self.publish_note(&note, head.size)?;
        Ok(note)
    }

    /// Publish an already-signed checkpoint `note` for the durable head of `size`:
    /// `checkpoints/<size>` (written once) and then `checkpoint` (replaced). Shared by
    /// [`FsLog::sign_head`] and [`FsLog::publish_signed`].
    fn publish_note(&self, note: &str, size: u64) -> Result<(), StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        let per_size = self.dir.join("checkpoints").join(size.to_string());
        match fs::read(&per_size) {
            Ok(existing) if existing == note.as_bytes() => {}
            Ok(_) => return Err(StoreError::CheckpointExists(size)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => write_durable(
                &per_size,
                note.as_bytes(),
                self.armed(Target::PerSizeCheckpoint),
            )?,
            Err(e) => return Err(io_err(&per_size)(e)),
        }
        write_durable(
            &self.dir.join("checkpoint"),
            note.as_bytes(),
            self.armed(Target::CurrentCheckpoint),
        )?;
        Ok(())
    }

    /// Finish a publish that stopped between its two files: `checkpoints/<size>` is written
    /// first, so a crash or a failed write there leaves `checkpoint` missing or one publish
    /// behind, and nothing would write it again (the size counts as signed). `checkpoint` is
    /// then copied from the newest `checkpoints/<size>`; `true` if it was.
    ///
    /// Only a `checkpoint` that is missing, or is exactly an older signed one, is replaced. Any
    /// other content stays: the upload and the verifier report it.
    pub fn restore_current_checkpoint(&self) -> Result<bool, StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        let newest = self.newest_signed_size()?;
        if newest == 0 {
            return Ok(false);
        }
        let per_size = |size: u64| self.dir.join("checkpoints").join(size.to_string());
        let current = self.dir.join("checkpoint");
        match fs::read(&current) {
            Ok(bytes) => {
                let older = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|t| t.lines().nth(1))
                    .and_then(|l| l.parse::<u64>().ok())
                    .filter(|size| *size < newest);
                let Some(older) = older else { return Ok(false) };
                match fs::read(per_size(older)) {
                    Ok(signed) if signed == bytes => {}
                    Ok(_) => return Ok(false),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(io_err(&per_size(older))(e)),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&current)(e)),
        }
        let note = fs::read(per_size(newest)).map_err(io_err(&per_size(newest)))?;
        write_durable(&current, &note, self.armed(Target::CurrentCheckpoint))?;
        Ok(true)
    }

    /// Publish a checkpoint note signed elsewhere (the `command:` signer seam of
    /// `cotj serve`): the note's size and root must be a prefix of the durable head's
    /// tree, checked here from the stored tiles' tree, and its origin must be this log's.
    /// The caller has already verified the signature; a note that does not describe this
    /// log writes nothing.
    pub fn publish_signed(&self, note: &str) -> Result<(), StoreError> {
        if self.read_only() {
            return Err(StoreError::ReadOnly);
        }
        let head = self.read_head()?.ok_or(StoreError::NoHead)?;
        let text = note.split_once("\n\n").map_or(note, |(body, _)| body);
        let body = if text.ends_with('\n') {
            text.to_string()
        } else {
            format!("{text}\n")
        };
        let cp = Checkpoint::parse(&body).map_err(|e| {
            StoreError::Inconsistent(format!("signed note is not a checkpoint of this log: {e}"))
        })?;
        if cp.origin != self.origin || cp.size > head.size {
            return Err(StoreError::Inconsistent(format!(
                "signed note of size {} is not for this log at size {}",
                cp.size, head.size
            )));
        }
        if self.tree.root_at(cp.size).ok() != Some(cp.root) {
            return Err(StoreError::Inconsistent(format!(
                "signed note of size {} does not match the log at that size",
                cp.size
            )));
        }
        self.publish_note(note, cp.size)
    }
}
