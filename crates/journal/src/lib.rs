//! The cotj journal core: records in RFC 8785 canonical JSON, the RFC 6962 Merkle tree with
//! inclusion and consistency proofs, C2SP tlog-tiles names and contents, and C2SP checkpoints as
//! signed notes.
//!
//! No files or network here: this crate is pure data, hashing and signing.

pub mod merkle;
pub mod note;
pub mod record;
pub mod tile;

pub use merkle::{
    Frontier, Hash, ProofError, Tree, empty_root, leaf_hash, node_hash, verify_consistency,
    verify_inclusion,
};
pub use record::{MAX_RECORD_BYTES, Record, RecordError, Stored};
