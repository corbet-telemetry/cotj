//! The intake's bounds: every number that stops a peer (or a mistake) from growing the writer's
//! memory, its threads or its work without limit. Each constant states the need it is sized from
//! and where that need was read; none is a number the owner is asked to bless.
//!
//! Conventions of these bounds:
//!
//! * There is **no rate limit** anywhere here. A producer that arrives faster than the writer
//!   appends waits on the intake lock (back-pressure); nothing is dropped silently. Every refusal
//!   is counted on the [`Server`](crate::server::Server) and, where the connection stays open,
//!   answered with an error line the producer can see (`canon` refusals are in [`crate::wire`]).
//! * The stall bound applies only to a **started** line (some bytes read, no newline yet): a line
//!   that stops making progress is a wedged peer. Between requests there is **no idle timer**:
//!   producers hold their connection and send a batch when they have records, which may be hours
//!   apart. No journal-append sender exists in the root repo today (checked `cot`'s
//!   `crates/emit/src` and `crates/events/src` at the time of writing: `emit` transports OTLP
//!   telemetry with byte-budgeted queues, `events` reads the journal), so there is no keep-alive
//!   period on this socket to take a multiple of. Idle connections are bounded only by
//!   [`MAX_CONNECTIONS`].

use journal::MAX_RECORD_BYTES;
use std::time::Duration;

/// The most records in one append request.
///
/// Need: a batch the writer makes durable in one append must stay within what one durable
/// step of the log routinely holds. No producer bound could be derived (no journal-append
/// sender exists in `cot`'s `crates/emit/src` or `crates/events/src` — see the module doc), so
/// this is derived from the store, not from a producer: the tlog-tiles width
/// `journal::tile::TILE_WIDTH` is 256 (`crates/journal/src/tile.rs`), so one batch fills at
/// most one full level-0 tile. Source: `crates/journal/src/tile.rs` (`TILE_WIDTH`).
pub const MAX_BATCH_RECORDS: usize = 256;

/// The most framing bytes around the records of the largest valid request, in the compact
/// form producers send: the request prefix
/// `{"request":"corbet.cot.journal.append/1.0","records":[` (54 bytes), one comma between
/// neighbouring records (at most [`MAX_BATCH_RECORDS`] - 1 = 255), and the suffix `]}`
/// (2 bytes): 54 + 255 + 2 = 311.
///
/// Need: the request line bound below must admit every valid request, so its framing allowance
/// is the largest framing a valid compact request can have. Source: the wire format in
/// [`crate::wire`] (`REQUEST` and the `records` array).
pub const REQUEST_FRAMING_MAX_BYTES: usize = 311;

/// The longest request line, in bytes (not counting the terminating newline), that is served.
///
/// Need: the largest record the writer accepts ([`MAX_RECORD_BYTES`] = 65535, the uint16
/// length prefix of a tlog-tiles entry bundle; cut 1.1) times the largest batch
/// ([`MAX_BATCH_RECORDS`]) plus the framing of the request object
/// ([`REQUEST_FRAMING_MAX_BYTES`]). A longer line can never be a valid request, so it is
/// refused while being read (the connection is closed and the refusal counted) instead of
/// being buffered whole. Source: `journal::record::MAX_RECORD_BYTES`,
/// `journal::tile::TILE_WIDTH`, and [`crate::wire`].
pub const MAX_REQUEST_LINE_BYTES: usize =
    MAX_BATCH_RECORDS * MAX_RECORD_BYTES + REQUEST_FRAMING_MAX_BYTES;

/// The most connections served at once; a connection over this is accepted and closed
/// immediately (no thread is spawned) and counted.
///
/// Need: the declared producers plus a margin. `journal::record::Producer` has 8 variants
/// (R, Q, L, N, P, Decide, Writer, V); `Writer` is the intake's own and never connects,
/// leaving 7 producers that may connect. Every producer may reconnect before the writer
/// notices the old connection is dead, so the margin is one stale connection per producer:
/// 7 x 2 = 14. Source: `crates/journal/src/record.rs` (the `Producer` enum).
pub const MAX_CONNECTIONS: usize = 14;

/// How long a **started** line may stop making progress before the connection is closed and
/// the stall counted. Applies only while a partial line is buffered; no byte for this long
/// means the peer is wedged, not slow.
///
/// Need: a producer on a local Unix socket writes its line in one go (cut 2.1: a local socket;
/// [`crate::wire`]: one line per request), so a started line that makes no progress for a few
/// seconds will never finish; 3 s is far beyond any local scheduling pause. Source: cut 2.1
/// (transport) and [`crate::wire`].
pub const STALL_TIMEOUT: Duration = Duration::from_secs(3);

/// The bounds a [`Server`](crate::server::Server) runs with: the constants above, or a value
/// for tests (a short stall, a small line) so a test is fast without changing behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// [`MAX_BATCH_RECORDS`].
    pub max_batch_records: usize,
    /// [`MAX_REQUEST_LINE_BYTES`].
    pub max_request_line_bytes: usize,
    /// [`STALL_TIMEOUT`]: no progress on a started line for this long closes the connection.
    pub stall_timeout: Duration,
    /// [`MAX_CONNECTIONS`].
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_batch_records: MAX_BATCH_RECORDS,
            max_request_line_bytes: MAX_REQUEST_LINE_BYTES,
            stall_timeout: STALL_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
        }
    }
}
