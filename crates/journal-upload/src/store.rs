//! The object store behind a small trait, so the upload and the verifier's source can run over a
//! real S3-compatible store (`S3Store`) or over a fake (`MemStore`).
//!
//! Keys are relative to the log root (`tile/0/000`, `checkpoint`, `checkpoints/17`); the store
//! adds its own prefix. The store is VERSIONED: a `put` of a key that exists makes a new version,
//! and no operation here removes or replaces one.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io;

/// Why a store operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The request did not complete (connection, TLS, timeout).
    #[error("transport: {0}")]
    Transport(String),
    /// The store answered with an error status.
    #[error("{op}: status {status}: {body}")]
    Status {
        /// What was asked.
        op: String,
        /// The HTTP status.
        status: u16,
        /// The start of the answer body.
        body: String,
    },
    /// The store's answer could not be read.
    #[error("unreadable answer: {0}")]
    Answer(String),
    /// A fault injected by [`FailAfter`]: the process was "killed" before this write.
    #[error("killed before write {0}")]
    Killed(usize),
}

impl From<StoreError> for io::Error {
    fn from(e: StoreError) -> io::Error {
        io::Error::other(e)
    }
}

/// A versioned object store, keyed relative to the log root.
pub trait ObjectStore {
    /// Writes `bytes` under `key` as a new version.
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError>;
    /// The latest version of `key`, or `None` if there is none.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// Every key that starts with `prefix`, sorted.
    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError>;
    /// Every key that starts with `prefix` and sorts after `start_after`, sorted (S3
    /// `start-after`: the store skips the keys before it, so the answer does not grow with them).
    /// The default lists all and filters; a store that can skip should.
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        Ok(self
            .list(prefix)?
            .into_iter()
            .filter(|k| k.as_str() > start_after)
            .collect())
    }
    /// Every version of `key`, oldest first (empty if there is none).
    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError>;
}

impl<S: ObjectStore + ?Sized> ObjectStore for &S {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        (**self).put(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        (**self).get(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        (**self).list(prefix)
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        (**self).list_after(prefix, start_after)
    }
    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        (**self).versions(key)
    }
}

impl<S: ObjectStore + ?Sized> ObjectStore for Box<S> {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        (**self).put(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        (**self).get(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        (**self).list(prefix)
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        (**self).list_after(prefix, start_after)
    }
    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        (**self).versions(key)
    }
}

/// An in-memory versioned store (the fake of the tests).
#[derive(Default)]
pub struct MemStore {
    objects: RefCell<BTreeMap<String, Vec<Vec<u8>>>>,
    order: RefCell<Vec<String>>,
}

impl MemStore {
    /// An empty store.
    pub fn new() -> MemStore {
        MemStore::default()
    }

    /// The keys of every `put` so far, in the order they were written.
    pub fn order(&self) -> Vec<String> {
        self.order.borrow().clone()
    }

    /// The number of versions of `key`.
    pub fn version_count(&self, key: &str) -> usize {
        self.objects.borrow().get(key).map_or(0, Vec::len)
    }
}

impl ObjectStore for MemStore {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.order.borrow_mut().push(key.to_string());
        self.objects
            .borrow_mut()
            .entry(key.to_string())
            .or_default()
            .push(bytes.to_vec());
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .objects
            .borrow()
            .get(key)
            .and_then(|v| v.last().cloned()))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        Ok(self
            .objects
            .borrow()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        Ok(self.objects.borrow().get(key).cloned().unwrap_or_default())
    }
}

/// Fault injection: lets `n` writes through to `inner`, then fails every later write, as if the
/// process had been killed. Reads always pass. Support for tests, over any store.
pub struct FailAfter<S> {
    inner: S,
    allowed: Cell<usize>,
    done: Cell<usize>,
}

impl<S: ObjectStore> FailAfter<S> {
    /// Passes `allowed` writes, then fails.
    pub fn new(inner: S, allowed: usize) -> FailAfter<S> {
        FailAfter {
            inner,
            allowed: Cell::new(allowed),
            done: Cell::new(0),
        }
    }

    /// The store underneath.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Writes that went through so far.
    pub fn written(&self) -> usize {
        self.done.get()
    }
}

impl<S: ObjectStore> ObjectStore for FailAfter<S> {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        if self.done.get() >= self.allowed.get() {
            return Err(StoreError::Killed(self.done.get()));
        }
        self.inner.put(key, bytes)?;
        self.done.set(self.done.get() + 1);
        Ok(())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.inner.list(prefix)
    }

    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        self.inner.list_after(prefix, start_after)
    }

    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        self.inner.versions(key)
    }
}
