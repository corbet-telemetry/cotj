//! A versioned object store as a directory of files: the stand-in for the production
//! (S3) store, used by the tests and the rig. Every `put` is a NEW numbered version file;
//! nothing is ever overwritten or deleted, which is exactly the property the upload and
//! the verifier rely on (a reused key gets the same bytes as a new version).
//!
//! Layout under the store directory, for key `tile/0/000` and version `n` (counting from
//! 1, in the order the versions were written):
//!
//! ```text
//! <dir>/tile/0/000/00000001   the bytes of version 1
//! <dir>/tile/0/000/00000002   the bytes of version 2
//! ```
//!
//! The latest version is the highest number. `list` names every key below a prefix that
//! holds at least one version. A key whose component is `..`, empty or absolute is refused
//! (a key must stay inside the store directory).

use crate::store::{ObjectStore, StoreError};
use std::cell::Cell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Transport(format!("{}: {source}", path.display()))
}

/// A versioned store kept in a directory. See the module doc.
pub struct DirStore {
    dir: PathBuf,
    /// Files written by this instance, so the second pass of an upload can be counted in
    /// tests (zero PUTs when the store already holds what the log holds).
    puts: Cell<usize>,
}

impl DirStore {
    /// Open (creating if needed) the store directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<DirStore, StoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        Ok(DirStore {
            dir,
            puts: Cell::new(0),
        })
    }

    /// How many `put`s this instance has done.
    pub fn puts(&self) -> usize {
        self.puts.get()
    }

    fn key_dir(&self, key: &str) -> Result<PathBuf, StoreError> {
        bad_key(key)?;
        Ok(self.dir.join(key))
    }

    fn versions_on_disk(&self, key: &str) -> Result<Vec<PathBuf>, StoreError> {
        let dir = self.key_dir(key)?;
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_err(&dir)(e)),
        };
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(io_err(&dir))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.len() == 8 && name.bytes().all(|b| b.is_ascii_digit()) {
                out.push(entry.path());
            }
        }
        out.sort();
        Ok(out)
    }
}

fn bad_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty()
        || key.starts_with('/')
        || key
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(StoreError::Transport(format!("bad store key {key:?}")));
    }
    Ok(())
}

impl ObjectStore for DirStore {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let dir = self.key_dir(key)?;
        let existing = self.versions_on_disk(key)?;
        let next = existing.len() + 1;
        fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        let tmp = dir.join(format!("{next:08}.tmp"));
        let path = dir.join(format!("{next:08}"));
        fs::write(&tmp, bytes).map_err(io_err(&tmp))?;
        // Publish by rename: a reader never sees half a version.
        fs::rename(&tmp, &path).map_err(io_err(&path))?;
        if let Ok(f) = fs::File::open(&dir) {
            let _ = f.sync_all();
        }
        self.puts.set(self.puts.get() + 1);
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self.versions_on_disk(key)?.last() {
            Some(path) => Ok(Some(fs::read(path).map_err(io_err(path))?)),
            None => Ok(None),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        fn walk(root: &Path, rel: &str, out: &mut Vec<String>) -> Result<(), StoreError> {
            let here = root.join(rel);
            let rd = match fs::read_dir(&here) {
                Ok(rd) => rd,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(io_err(&here)(e)),
            };
            for entry in rd {
                let entry = entry.map_err(io_err(&here))?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path();
                let kind = entry.file_type().map_err(io_err(&path))?;
                if kind.is_dir() {
                    // A version file is 8 digits; a directory by that name is a key.
                    let child = if rel.is_empty() {
                        name
                    } else {
                        format!("{rel}/{name}")
                    };
                    walk(root, &child, out)?;
                } else if name.len() == 8 && name.bytes().all(|b| b.is_ascii_digit()) {
                    out.push(rel.to_string());
                }
            }
            Ok(())
        }
        let mut out = Vec::new();
        walk(&self.dir, prefix.trim_end_matches('/'), &mut out)?;
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut out = Vec::new();
        for path in self.versions_on_disk(key)? {
            out.push(fs::read(&path).map_err(io_err(&path))?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testsupport/folders.rs"
    ));

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cotdir-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        gone_with_the_test(&dir);
        dir
    }

    #[test]
    fn every_put_is_a_new_version() {
        let dir = scratch("versions");
        let store = DirStore::open(&dir).unwrap();
        store.put("checkpoint", b"one").unwrap();
        store.put("checkpoint", b"two").unwrap();
        store.put("tile/0/000", b"hashes").unwrap();
        assert_eq!(store.get("checkpoint").unwrap(), Some(b"two".to_vec()));
        assert_eq!(
            store.versions("checkpoint").unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        assert_eq!(store.list("").unwrap(), vec!["checkpoint", "tile/0/000"]);
        assert_eq!(store.list("tile").unwrap(), vec!["tile/0/000"]);
        assert_eq!(store.get("missing").unwrap(), None);
        // A reopened store sees the same versions.
        let again = DirStore::open(&dir).unwrap();
        assert_eq!(again.versions("checkpoint").unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_cannot_escape_the_directory() {
        let store = DirStore::open(scratch("escape")).unwrap();
        assert!(store.put("../outside", b"x").is_err());
        assert!(store.put("/absolute", b"x").is_err());
        assert!(store.put("a//b", b"x").is_err());
    }
}
