//! `upload`: the journal's copy off the machine (cut 3, slice J4).
//!
//! | Module | Content |
//! |---|---|
//! | `store` | [`ObjectStore`], the small trait for a versioned store; [`MemStore`] (a fake) and [`FailAfter`] (a kill injected at the n-th write) |
//! | `s3` | [`S3Store`]: an S3-compatible store with Signature V4 (no delete operation) |
//! | `sigv4` | the signature, tested against the AWS documentation's vector |
//! | `limits` | the upload bounds: connect and stall (never a total), attempts and backoff |
//! | `upload` | [`Uploader`]: growth between signed sizes, tiles before checkpoints |
//!
//! `verify` reads the uploaded store through `ObjectSource`, which wraps any
//! [`ObjectStore`].

pub mod dir;
pub mod limits;
pub mod s3;
pub mod sigv4;
pub mod store;
pub mod upload;

pub use dir::DirStore;
pub use s3::{Response, S3Config, S3Store};
pub use store::{FailAfter, MemStore, ObjectStore, StoreError};
pub use upload::{RetryPolicy, UploadError, Uploaded, Uploader};
