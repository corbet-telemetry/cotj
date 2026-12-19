//! The upload (cut 3, slice J4): the log on srv's disk goes to the object store.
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

use crate::store::{ObjectStore, StoreError};
use journal::merkle::{Hash, node_hash};
use journal::note::{Checkpoint, Verifier};
use journal::tile;
use std::fs;
use std::io;
use std::path::PathBuf;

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

/// Uploads the signed log in `dir` to `store`.
pub struct Uploader<'a, S: ObjectStore> {
    /// The store.
    pub store: &'a S,
    /// The log directory on srv (`journal-store`'s layout).
    pub dir: PathBuf,
    /// The log's key: both checkpoints are read through it.
    pub verifier: Verifier,
    /// The log's origin line.
    pub origin: String,
}

impl<S: ObjectStore> Uploader<'_, S> {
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
        let (old, remote_root) = match self.store.get("checkpoint")? {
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
            self.store.put(&path, &self.local(&path)?)?;
            puts += 1;
        }
        self.store.put(&per_size, &note)?;
        self.store.put("checkpoint", &note)?;
        Ok(Uploaded {
            old,
            new: local.size,
            puts: puts + 2,
        })
    }
}
