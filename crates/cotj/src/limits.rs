//! The bounds of the two programs this crate adds (`serve` and `upload`): every number
//! states the need it is sized from and where that need was read.

use std::time::Duration;

/// How often `serve`'s loop signs a new checkpoint and uploads the growth.
///
/// Need: the cut's upload cadence — one batch per 60 s at most when there are records,
/// none when there are none (cut 3, "Request volume [J-13]"). A signer that refuses is
/// retried on the next interval, never sooner, so a sealed vault is asked at most once a
/// minute. This is a parameter with the cut's need beside it, not a rate limit: producers
/// are acknowledged against the local durable head whether or not this loop runs.
/// Source: `COT-J-CUT.md` section 3.
pub const INTERVAL_DEFAULT: Duration = Duration::from_secs(60);

/// How long the gap-tick of the intake server runs in `serve`.
///
/// Need: a pending producer gap is recorded as `evidence_lost` within about a tick of its
/// retry-window deadline; the window itself is the producers' (`intake::Config`), and a
/// 1 s tick is far below any window. Source: `intake::server` (the ticker thread) and
/// `intake::Config::retry_window`.
pub const GAP_TICK: Duration = Duration::from_secs(1);

/// How long one `command:` signer invocation may run.
///
/// Need: well inside the 60 s interval, so a hung signer cannot hold the loop (and with
/// it the next checkpoint) for a whole cycle, let alone the intake, which it never holds.
/// The signer answers a signing request to a vault; seconds are generous for that and
/// still leave the rest of the interval for the upload. Source: the interval above
/// (cut 3, [J-13]) and the upload bounds in `upload::limits` (a wedged store call is cut
/// off in well under a minute).
pub const SIGNER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default signing-gap bound when `--signing-gap-bound` is not given.
///
/// Need: when the vault/signer stays unavailable while unsigned records accumulate
/// beyond this duration, the writer appends one `evidence_lost` record documenting
/// the signing outage (review K2). A stated parameter the operator can override via
/// `--signing-gap-bound <seconds>` (0 disables recording).
pub const SIGNING_GAP_BOUND_DEFAULT: Duration = Duration::from_secs(3600);

/// The longest answer a `command:` signer may write to stdout, in bytes.
///
/// Need: an Ed25519 signature is 64 bytes; anything longer is not a signature the signer
/// was asked for, and buffering an unbounded answer would let a misbehaving program grow
/// the writer's memory without limit. 64 bytes exactly is the whole need; a larger answer
/// is refused as a bad answer, never truncated into a signature. Source:
/// `journal::note::NoteSigner::sign` returns `[u8; 64]`.
pub const SIGNER_MAX_ANSWER_BYTES: usize = 64;

/// The longest seed file a `fixture:` signer reads, in bytes.
///
/// Need: an Ed25519 seed is 32 bytes. A file that is not exactly one seed is a mistake to
/// refuse while reading, not to buffer whole. Source: `journal::note::Ed25519Signer`.
pub const FIXTURE_SEED_BYTES: usize = 32;

/// The longest vkey file `upload`/`serve` read for the verifier, in bytes.
///
/// Need: a verifier key string is a name, an 8-hex-digit id and 33 bytes of key material
/// in base64 — well under a kilobyte for any name the origin rule allows (256 bytes).
/// Refusing a longer file while reading keeps a mistyped path from buffering a whole
/// other file into memory. Source: `journal::note::Verifier::from_vkey`.
pub const VKEY_MAX_BYTES: usize = 4096;

/// How long one `command:` verify-wake invocation may run.
///
/// Need: well inside the 60 s interval, so a hung wake program cannot hold the loop for a
/// whole cycle, let alone the intake, which it never holds. The wake program only reports
/// one signed size/root (in the deployment it creates the verifier Job); seconds are
/// generous for that and still leave the rest of the interval for the next upload —
/// mirroring [`SIGNER_TIMEOUT`]. Source: the interval above (cut 3, [J-13]).
pub const VERIFY_WAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest answer a `command:` verify-wake program may write to stdout, in bytes.
///
/// Need: a wake program answers nothing of substance — at most a short status line — and
/// buffering an unbounded answer would let a misbehaving program grow the writer's memory
/// without limit. 4096 bytes is far above any status answer a wake needs and still a hard
/// bound while reading. Source: the wake request is one line carrying a `u64` size and a
/// 64-hex-digit root (see `wake`); no answer content is consumed, only its length bound.
pub const VERIFY_WAKE_MAX_ANSWER_BYTES: usize = 4096;
