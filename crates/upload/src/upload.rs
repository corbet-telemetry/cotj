//! The upload (cut 3, slice J4): the log on hostone's disk goes to the object store.
//!
//! One call uploads the GROWTH between two SIGNED sizes and nothing else:
//!
//! 1. `old` is the size of the remote's latest `checkpoint` (0 if it has none), `new` the size of
//!    the local signed `checkpoint`. Files beyond `new` (a durable head ahead of its signature,
//!    or the debris of a crashed write) are never read.
//!    Before anything is written the local tree's root at `old`, from the local tiles, must be the remote's root; otherwise the call returns [`UploadError::Fork`] and the
//!    store is untouched (a fork would otherwise overwrite the boundary tile). The root comes
//!    from the stored subtree hashes (one tile per set bit of `old`), so the check does not grow
//!    with the log.
//! 2. Every tile and entry bundle of `journal::tile::growth(old, new)`, partial ones included,
//!    each under its own key.
//! 3. Then `checkpoints/<new>`, and only then `checkpoint`.
//!
//! So a remote `checkpoint` never points at missing tiles, and a per-size checkpoint covers only
//! tiles already there. A kill at any point leaves a remote a reader can still use: before step 3
//! the tiles are extra objects no checkpoint mentions yet; between the two checkpoint writes the
//! per-size file is ahead of `checkpoint`. The next call starts from the remote's `checkpoint`
//! again and writes the same keys once more; a second write of a key is a new version holding the
//! same bytes, never a lost one.
//!
//! Every store call is retried here, in the caller and not in the store: up to
//! [`crate::limits::MAX_ATTEMPTS`] attempts with deterministic exponential backoff (1 s, 2 s,
//! 4 s; see [`crate::limits`]). Retrying is safe because every key is written once and a repeated
//! PUT of the same bytes is idempotent (a new version holding the same bytes). A hung call can
//! therefore block an upload for at most `MAX_ATTEMPTS` x (connect + stall) + the backoffs;
//! after the last attempt the error goes to the caller and the NEXT upload cycle retries from
//! the remote's checkpoint.

use crate::store::{ObjectStore, StoreError};
use journal::merkle::{Hash, node_hash};
use journal::note::{Checkpoint, Verifier};
use journal::tile;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// Why an upload stopped.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    /// A local file could not be read.
    #[error("{path}: {source}")]
    Local {
        /// The path.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// The local `checkpoint` is missing, unsigned, or disagrees with its per-size file.
    #[error("local checkpoint: {0}")]
    LocalCheckpoint(String),
    /// The remote `checkpoint` is not a signed checkpoint of this log.
    #[error("remote checkpoint: {0}")]
    RemoteCheckpoint(String),
    /// The remote is ahead of the local log.
    #[error("the remote checkpoint has size {remote}, the local one only {local}")]
    RemoteAhead {
        /// The local signed size.
        local: u64,
        /// The remote signed size.
        remote: u64,
    },
    /// The local log at the remote's signed size does not have the remote's root: uploading
    /// would write over the tile the remote's last checkpoint stands on. Nothing was written.
    #[error("the local log at size {0} does not have the remote checkpoint's root")]
    Fork(u64),
    /// A local level 0 tile is not the size its name says.
    #[error("{0}")]
    LocalTile(String),
    /// The store failed.
    #[error("{0}")]
    Store(#[from] StoreError),
}

/// What one upload did.
#[derive(Debug, PartialEq, Eq)]
pub struct Uploaded {
    /// The remote's signed size before.
    pub old: u64,
    /// The remote's signed size after.
    pub new: u64,
    /// Objects written (tiles, bundles and the two checkpoint keys).
    pub puts: usize,
}

/// Uploads the signed log in `dir` to `store`. Every store call goes through
/// [`Uploader::call`] (bounded retry with backoff; see the module doc).
pub struct Uploader<'a, S: ObjectStore> {
    /// The store.
    pub store: &'a S,
    /// The log directory on hostone (`store`'s layout).
    pub dir: PathBuf,
    /// The log's key: both checkpoints are read through it.
    pub verifier: Verifier,
    /// The log's origin line.
    pub origin: String,
    /// How attempts are counted and waited between: production uses the defaults
    /// ([`crate::limits::MAX_ATTEMPTS`] attempts, 1 s doubling to an 8 s cap); tests inject a
    /// fast policy. Existing constructions that do not name it get the defaults.
    pub retry: RetryPolicy,
}

/// How [`Uploader`] retries a failed store call: at most `max_attempts` attempts, waiting
/// `backoff_after(attempt)` after each failure but the last. The [`Default`] is
/// [`crate::limits::MAX_ATTEMPTS`] attempts with the [`crate::limits`] backoff (1 s, 2 s,
/// 4 s — deterministic, no random).
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    /// The most attempts of one store call.
    pub max_attempts: u32,
    /// `(failed_attempt, next_delay) -> delay`, applied after attempt `failed_attempt`
    /// (1-based) failed and another attempt follows.
    pub backoff: fn(u32) -> Duration,
    /// How to wait: production sleeps; tests record the delays instead of sleeping.
    pub sleep: fn(Duration),
}

impl Default for RetryPolicy {
    fn default() -> RetryPolicy {
        RetryPolicy {
            max_attempts: crate::limits::MAX_ATTEMPTS,
            backoff: crate::limits::backoff_after,
            sleep: std::thread::sleep,
        }
    }
}

/// Whether a failed store call is worth retrying (see [`Uploader::call`]): a transport failure,
/// or a status a retry can change (5xx, 408, 429). Everything else — other statuses, an
/// unreadable answer, an injected kill — goes to the caller at once.
fn is_retryable(e: &StoreError) -> bool {
    match e {
        StoreError::Transport(_) => true,
        StoreError::Status { status, .. } => *status == 408 || *status == 429 || *status >= 500,
        StoreError::Answer(_) | StoreError::Killed(_) => false,
    }
}

impl<S: ObjectStore> Uploader<'_, S> {
    /// Run one store call under the retry policy: up to `retry.max_attempts` attempts,
    /// waiting `retry.backoff(attempt)` between them (never after the last). The last error
    /// is returned to the caller; the next upload cycle retries again.
    ///
    /// Only retryable failures are retried: a `Transport` error (the request did not complete:
    /// connection, TLS, timeout) and an error status that a retry can change — HTTP 5xx, 408
    /// and 429. Every other status (400, 403, …) goes to the caller at once: retrying a wrong
    /// credential or a malformed request only costs the backoff sleeps, and the next upload
    /// cycle would repeat them. A `Killed` fault injected by a test double is not retried
    /// either: it stands for a process going away, and the next upload cycle is the retry.
    fn call<T>(&self, f: impl Fn() -> Result<T, StoreError>) -> Result<T, StoreError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match f() {
                Ok(v) => return Ok(v),
                Err(e) if !is_retryable(&e) || attempt >= self.retry.max_attempts.max(1) => {
                    return Err(e);
                }
                Err(_) => (self.retry.sleep)((self.retry.backoff)(attempt)),
            }
        }
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let store = self.store;
        self.call(|| store.get(key))
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let store = self.store;
        self.call(|| store.put(key, bytes))
    }

    fn local(&self, rel: &str) -> Result<Vec<u8>, UploadError> {
        let path = self.dir.join(rel);
        fs::read(&path).map_err(|source| UploadError::Local { path, source })
    }

    fn open(&self, bytes: &[u8]) -> Result<Checkpoint, String> {
        let cp = self.verifier.open(bytes).map_err(|e| e.to_string())?;
        if cp.origin == self.origin {
            Ok(cp)
        } else {
            Err(format!("origin is {:?}", cp.origin))
        }
    }

    /// The root of the local tree at `at` leaves, from the stored subtree hashes: the root is
    /// made of the complete subtrees that the bits of `at` name, left to right, and the hash of
    /// a subtree of height `8 * level + r` is that of `2^r` neighbouring nodes of a level
    /// `level` tile. So only one tile per set bit of `at` is read (at most `log2(at)` tiles, each
    /// at most 8 KB), never the level 0 tiles up to `at`. `size` is the local signed size: the
    /// local tiles of that size hold every node that is complete at `at`.
    fn local_root(&self, at: u64, size: u64) -> Result<Hash, UploadError> {
        let bad = |what: String| UploadError::LocalTile(what);
        let mut acc: Option<Hash> = None;
        // from the smallest subtree (the lowest bit) to the largest: the root folds from the right
        let mut start = at;
        for height in 0..64u32 {
            if at >> height & 1 == 0 {
                continue;
            }
            // this subtree ends at `start` and begins at `start - 2^height`
            start -= 1u64 << height;
            let (level, rise) = (height / 8, height % 8);
            let first = (start >> height) << rise; // its first node at height 8 * level
            let tile_index = first / tile::TILE_WIDTH;
            // the tile as the local log of `size` leaves holds it (a partial one at the end)
            let nodes_at_level = size >> (8 * level);
            let held = nodes_at_level.saturating_sub(tile_index * tile::TILE_WIDTH);
            if held == 0 {
                return Err(bad(format!(
                    "no tile {tile_index} at level {level} in size {size}"
                )));
            }
            let id = tile::TileId {
                kind: tile::Kind::Hashes(level as u8),
                index: tile_index,
                width: held.min(tile::TILE_WIDTH) as u16,
            };
            let bytes = self.local(&id.path())?;
            if bytes.len() != usize::from(id.width) * 32 {
                return Err(bad(format!(
                    "{} has {} bytes, expected {}",
                    id.path(),
                    bytes.len(),
                    usize::from(id.width) * 32
                )));
            }
            let from = (first - tile_index * tile::TILE_WIDTH) as usize;
            let mut nodes: Vec<Hash> = bytes
                .as_chunks::<32>()
                .0
                .iter()
                .skip(from)
                .take(1usize << rise)
                .map(|h| Hash(*h))
                .collect();
            if nodes.len() != 1usize << rise {
                return Err(bad(format!(
                    "{} does not hold the nodes of a subtree of height {height}",
                    id.path()
                )));
            }
            while nodes.len() > 1 {
                nodes = nodes.chunks(2).map(|p| node_hash(&p[0], &p[1])).collect();
            }
            acc = Some(match acc {
                None => nodes[0],
                Some(right) => node_hash(&nodes[0], &right),
            });
        }
        acc.ok_or_else(|| bad("the tree at size 0 has no root here".into()))
    }

    /// Uploads what the remote lacks up to the local signed checkpoint.
    pub fn upload(&self) -> Result<Uploaded, UploadError> {
        let note = match self.local("checkpoint") {
            Ok(n) => n,
            Err(UploadError::Local { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Err(UploadError::LocalCheckpoint(
                    "there is no signed checkpoint".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let local = self.open(&note).map_err(UploadError::LocalCheckpoint)?;
        let per_size = format!("checkpoints/{}", local.size);
        if self.local(&per_size)? != note {
            return Err(UploadError::LocalCheckpoint(format!(
                "checkpoint and {per_size} differ"
            )));
        }
        let (old, remote_root) = match self.get("checkpoint")? {
            Some(bytes) => {
                let cp = self.open(&bytes).map_err(UploadError::RemoteCheckpoint)?;
                (cp.size, Some(cp.root))
            }
            None => (0, None),
        };
        if old > local.size {
            return Err(UploadError::RemoteAhead {
                local: local.size,
                remote: old,
            });
        }
        if old == local.size {
            if remote_root.is_some_and(|r| r != local.root) {
                return Err(UploadError::Fork(old));
            }
            return Ok(Uploaded {
                old,
                new: old,
                puts: 0,
            });
        }
        if let Some(root) = remote_root
            && old > 0
        {
            // Before anything is written: the local tree at the remote's size must be the one
            // the remote signed. Otherwise the growth below would start from a different tree
            // and overwrite the boundary tile (the partial one `old` ends in).
            if self.local_root(old, local.size)? != root {
                return Err(UploadError::Fork(old));
            }
        }
        let mut puts = 0;
        for id in tile::growth(old, local.size) {
            let path = id.path();
            self.put(&path, &self.local(&path)?)?;
            puts += 1;
        }
        self.put(&per_size, &note)?;
        self.put("checkpoint", &note)?;
        Ok(Uploaded {
            old,
            new: local.size,
            puts: puts + 2,
        })
    }
}
