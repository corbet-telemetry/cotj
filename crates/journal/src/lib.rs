//! The cotj journal core: records in RFC 8785 canonical JSON and the RFC 6962 Merkle tree with
//! inclusion and consistency proofs.
//!
//! No tiles, files or network here (those are later slices): this crate is pure data and hashing.

pub mod merkle;
pub mod record;

pub use merkle::{
    Hash, ProofError, Tree, empty_root, leaf_hash, node_hash, verify_consistency, verify_inclusion,
};
pub use record::{MAX_RECORD_BYTES, Record, RecordError};
