//! The uploader's bounds: the numbers that stop one hung call from blocking growth upload
//! forever. Each constant states the need it is sized from and where that need was read.
//!
//! There is deliberately **no total timeout** on a call: a total cap is a size cap on a large
//! object, and one object here may be a whole entry bundle (cut 3: every tile and entry bundle
//! is uploaded under its own key; the largest bundle is 256 records of 65535 bytes — see
//! `MAX_BODY` in [`crate::s3`]). What is bounded instead is *progress*: connecting, and the
//! stall between bytes in either direction. A slow-but-moving transfer of any size therefore
//! succeeds; only a peer that stops answering is cut off. The per-call worst case is
//! `MAX_ATTEMPTS` x (`CONNECT_TIMEOUT` + `STALL_TIMEOUT`) + the backoffs between attempts
//! (1 s + 2 s + 4 s), after which the error goes to the caller and the next upload cycle
//! retries from the remote's checkpoint (see [`crate::upload`]).

use std::time::Duration;

/// How long establishing one connection may take.
///
/// Need: the store is reached over a network where a route either exists promptly or not at
/// all; a few seconds is far beyond a healthy connect (including a TLS handshake) and far
/// below the minute-between-batches cadence the cut budgets uploads at. Source: cut 3,
/// "Request volume [J-13]" (one batch per 60 s at most when there are records).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long no byte may move, in either direction, before the call is aborted. The deadline
/// resets with every byte (it is a stall bound, not a total).
///
/// Need: a peer that has accepted the connection and then sends nothing — or stops consuming
/// a request — is wedged, not slow: on a healthy store bytes move continuously while a body
/// flows, however large the body. 30 s is half the cut's per-batch cadence, so a wedged call
/// is retried well within one batch cycle. Source: cut 3, "Request volume [J-13]".
pub const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The most attempts of one store operation in [`crate::upload::Uploader`] before the error
/// goes to the caller.
///
/// Need: one transient stall must not fail a whole growth upload, and a persistently wedged
/// store must not be hammered: a handful of attempts with backoff rides out a restart or a
/// blip, after which the next upload cycle (the caller above `Uploader`) tries again from
/// the remote checkpoint. Source: the retry rule — every key is written once and a repeated
/// PUT of the same bytes is idempotent, so retrying a failed attempt is safe (cut 3, layout
/// and order).
pub const MAX_ATTEMPTS: u32 = 4;

/// The wait after the first failed attempt; it doubles after each further failure up to
/// [`BACKOFF_MAX`]. Deterministic: no random jitter.
///
/// Need: the first retry should be prompt (a stall that has already waited out
/// [`STALL_TIMEOUT`] needs no second long wait), and doubling keeps a wedged store from
/// being hammered. Source: `BACKOFF_MAX` below and the worst-case bound in the module doc.
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);

/// The longest wait between attempts of one store operation.
///
/// Need: the cap keeps the worst case of one call (module doc) within a few minutes — a few
/// batch cadences of cut 3's "Request volume [J-13]" — while the doubling reaches it only
/// after repeated failures. Source: cut 3, "Request volume [J-13]".
pub const BACKOFF_MAX: Duration = Duration::from_secs(8);

/// The wait after attempt `failed_attempt` (1-based) failed, before the next attempt:
/// [`BACKOFF_FIRST`] doubled per failure, capped at [`BACKOFF_MAX`]. With the defaults the
/// sequence between the [`MAX_ATTEMPTS`] attempts is 1 s, 2 s, 4 s.
pub fn backoff_after(failed_attempt: u32) -> Duration {
    let shift = failed_attempt.saturating_sub(1).min(16);
    BACKOFF_FIRST
        .checked_mul(1u32 << shift)
        .map_or(BACKOFF_MAX, |d| d.min(BACKOFF_MAX))
}

/// The connection and stall bounds an [`S3Store`](crate::s3::S3Store) agent runs with: the
/// constants above, or a value for tests (short bounds so a stall is fast to observe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// [`CONNECT_TIMEOUT`].
    pub connect_timeout: Duration,
    /// [`STALL_TIMEOUT`]: no byte moved for this long in either direction aborts the call.
    pub stall_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            connect_timeout: CONNECT_TIMEOUT,
            stall_timeout: STALL_TIMEOUT,
        }
    }
}
