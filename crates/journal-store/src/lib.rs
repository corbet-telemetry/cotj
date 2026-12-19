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

use journal::note::{Checkpoint, NoteError, NoteSigner, sign_checkpoint};
use journal::tile::{self, BundleError, Kind, TILE_WIDTH, TileId};
use journal::{Hash, ProofError, Tree, leaf_hash};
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

/// A log open for writing.
pub struct FsLog {
    dir: PathBuf,
    origin: String,
    tree: Tree,
    /// The entries of the last, possibly partial, bundle (from index `size - size % 256`).
    tail: Vec<Vec<u8>>,
    head: Option<Head>,
    _lock: File,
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

/// Write `bytes` to `path` through a temporary name: fsync, rename, fsync the directory.
fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    create_dirs(dir)?;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    let mut f = File::create(&tmp).map_err(io_err(&tmp))?;
    f.write_all(bytes).map_err(io_err(&tmp))?;
    f.sync_all().map_err(io_err(&tmp))?;
    fs::rename(&tmp, path).map_err(io_err(path))?;
    fsync_dir(dir)
}

impl FsLog {
    /// Open (or start) the log in `dir` under `origin`, taking the writer lock and rebuilding the
    /// tree from the level 0 tiles the head covers. Fails if the tiles do not rebuild to the
    /// head's root.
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
            _lock: lock,
        };
        if let Some(head) = log.read_head()? {
            log.rebuild(&head)?;
            log.head = Some(head);
        }
        Ok(log)
    }

    /// The durable head this writer last read or wrote.
    pub fn head(&self) -> Option<&Head> {
        self.head.as_ref()
    }

    /// The in-memory tree (for proofs).
    pub fn tree(&self) -> &Tree {
        &self.tree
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
        for (path, bytes) in &files {
            write_durable(path, bytes)?;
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
        if self.read_head()? != self.head {
            return Err(StoreError::HeadChanged);
        }
        let text = Checkpoint {
            origin: self.origin.clone(),
            size: new.size,
            root: new.root,
        }
        .text();
        write_durable(&self.dir.join("head"), text.as_bytes())
    }

    /// Sign the durable head and publish it: `checkpoints/<size>` (written once) and then
    /// `checkpoint` (replaced). The head is read from disk, not from memory. Returns the note.
    pub fn sign_head(&self, signer: &dyn NoteSigner) -> Result<String, StoreError> {
        let head = self.read_head()?.ok_or(StoreError::NoHead)?;
        let note = sign_checkpoint(
            &Checkpoint {
                origin: self.origin.clone(),
                size: head.size,
                root: head.root,
            },
            signer,
        );
        let per_size = self.dir.join("checkpoints").join(head.size.to_string());
        match fs::read(&per_size) {
            Ok(existing) if existing == note.as_bytes() => {}
            Ok(_) => return Err(StoreError::CheckpointExists(head.size)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                write_durable(&per_size, note.as_bytes())?
            }
            Err(e) => return Err(io_err(&per_size)(e)),
        }
        write_durable(&self.dir.join("checkpoint"), note.as_bytes())?;
        Ok(note)
    }
}
