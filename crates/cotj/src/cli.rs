//! `cotj serve` and `cotj upload`: the writer and the one-pass uploader, as functions of
//! their arguments and environment (the style of `verify::cli`).
//!
//! * `serve` is ONE process: the bounded intake socket, and a loop every `--interval`
//!   (default 60 s, the cut's cadence). Each cycle (a) signs the newest durable head when it
//!   is newer than the last signed one, and (b) runs one upload pass whenever the store may
//!   be behind: at start (a restart finishes what a stopped process left), after every
//!   published checkpoint, and again every interval until a pass succeeds. Records are
//!   acknowledged against the LOCAL durable UNSIGNED head and never wait for the signer or
//!   the store; a signer that refuses (exit non-zero, timeout, bad answer, wrong key)
//!   publishes nothing, a store that is down leaves the upload pending, the intake goes on,
//!   and the next interval retries. The process prints ONE line per change of signer state
//!   (carrying the reason; a different reason is a new line) and ONE per change of upload
//!   state (`upload_error` with the reason, `upload_recovered`), never one per attempt.
//!   Restart reads the last durable head, signed or not. SIGTERM stops accepting, finishes
//!   the batch in hand and exits 0.
//! * `upload` is one pass and exit: 0 when the store holds what the log holds, 1 on an
//!   error a retry would not cure, 3 on an error the next pass should retry.
//!
//! Secrets only from the environment (`COT_S3_ACCESS_KEY` / `COT_S3_SECRET_KEY`, the same
//! variables `cotj verify --s3` reads) or a 0600 file path given as an argument (see
//! [`crate::secret`]); never from the command line, never printed.

use crate::limits::{GAP_TICK, INTERVAL_DEFAULT, SIGNING_GAP_BOUND_DEFAULT, VKEY_MAX_BYTES};
use crate::signer::SignerSpec;
use intake::peer::PeerPolicy;
use intake::server::Server;
use intake::{Config as IntakeConfig, Intake, Moment};
use journal::note::{Checkpoint, Verifier};
use journal::record::Ident;
use journal::record::Producer;
use signal_hook::consts::{SIGINT, SIGTERM};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::FsLog;
use upload::{DirStore, ObjectStore, S3Config, S3Store, UploadError, Uploaded, Uploader};

pub const SERVE_USAGE: &str = "usage: cotj serve --dir <log dir> --socket <path> --origin <origin> --env <environment> [--signer <spec>] [--vkey <vkey|@file>] [--interval <seconds>] [--retry-window <seconds>] [--signing-gap-bound <seconds>] [--verify-wake <spec>] [--peer-group <gid>=<producer[,producer...]> ...] [--allow-fixture-signer] [--s3 <endpoint> --bucket <bucket> [--prefix <p>] [--region <r>] | --store dir:<directory> --allow-dir-store]";
pub const UPLOAD_USAGE: &str = "usage: cotj upload --dir <log dir> --origin <origin> --vkey <vkey|@file> (--s3 <endpoint> --bucket <bucket> [--prefix <p>] [--region <r>] | --store dir:<directory> --allow-dir-store)";

/// Default producer retry window when `--retry-window` is not given, in seconds.
///
/// Need: the gap deadline is the producers' retry window (cut 2.1); no producer sender
/// exists yet to read it from, so the value is a stated parameter beside its need, in the
/// same place as the interval. It is NOT derived here — see RESULT.md "could not derive".
pub const RETRY_WINDOW_DEFAULT_SECS: u64 = 3600;

/// The writer's own service key for an environment: `corbet.cot.writer@<env>` (cut 2.2).
pub fn writer_service(env_name: &str) -> Result<Ident, String> {
    Ident::new(format!("corbet.cot.writer@{env_name}"))
        .map_err(|e| format!("writer service for env {env_name:?}: {e}"))
}

fn now_moment(start: Instant) -> Moment {
    Moment {
        mono: start.elapsed(),
        wall_ns: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Read a vkey: a literal `name+id+key` string, or `@file` under the secret-file rule.
/// The file form is read once; nothing of it is printed.
pub fn read_vkey(spec: &str) -> Result<String, String> {
    match spec.strip_prefix('@') {
        Some(path) => {
            let bytes = crate::secret::read_secret_file(Path::new(path), VKEY_MAX_BYTES)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path}: vkey file is not UTF-8"))?;
            Ok(text.trim().to_string())
        }
        None => Ok(spec.trim().to_string()),
    }
}

fn parse_u64_flag(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<Option<u64>, String> {
    let Some(v) = args.next() else {
        return Err(format!("{flag} needs a value"));
    };
    v.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("{flag} {v:?} is not a non-negative integer"))
}

/// The `--signer` value, built. `origin` is the log's origin line.
pub fn build_signer(
    spec: &str,
    origin: &str,
    allow_fixture: bool,
    vkey: Option<&Verifier>,
) -> Result<SignerSpec, String> {
    if let Some(path) = spec.strip_prefix("fixture:") {
        if !allow_fixture {
            return Err(
                "--signer fixture: needs --allow-fixture-signer (a fixture key signs nothing real)"
                    .into(),
            );
        }
        return crate::signer::fixture_from_seed_file(Path::new(path), origin)
            .map(SignerSpec::Fixture);
    }
    if let Some(program) = spec.strip_prefix("command:") {
        if program.is_empty() {
            return Err("--signer command: needs a program path".into());
        }
        // The verifier is how the operator names the key the program signs for; without a
        // vkey the name/public key come from the origin default below in `run_serve`.
        // Here a vkey is required so a wrong-key answer is refused by `Verifier::open`.
        let Some(verifier) = vkey else {
            return Err(
                "--signer command: needs --vkey <vkey|@file> naming the key the program signs for"
                    .into(),
            );
        };
        return Ok(SignerSpec::Command {
            program: program.to_string(),
            name: verifier.name().to_string(),
            public_key: verifier.public_key(),
        });
    }
    Err(format!(
        "--signer {spec:?}: expected fixture:<seed file> or command:<program>"
    ))
}

/// One signer-health line, printed only on a change of state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignerState {
    /// No `--signer`: signs nothing, like a sealed vault.
    None,
    /// The signer answered and the checkpoint verified.
    Healthy,
    /// The signer refused (or its answer did not verify) on the last attempt.
    Refused,
}

/// Tracks one continuous signing outage: newly appended records staying unsigned.
///
/// Pure state machine over injected monotonic and wall readings (no clock reads, no
/// sleeps), so the bound logic is unit-testable without timing. One outage records
/// at most one `evidence_lost` record: once [`SigningGapTracker::mark_recorded`]
/// has been called, further observations in the same outage return `None` until
/// [`SigningGapTracker::observe_caught_up`] resets the tracker.
#[derive(Default)]
struct SigningGapTracker {
    /// (monotonic reading, wall `wall_ns` at first observation) when the unsigned
    /// head was first seen unsigned in this outage.
    since: Option<(Duration, u64)>,
    /// Whether this outage has already had its `evidence_lost` record appended.
    recorded: bool,
    /// The head size of the latest observation in this outage, for the
    /// `signing_gap_recorded` line. Meaningless while there is no outage.
    last_head_size: Option<u64>,
}

impl SigningGapTracker {
    /// Observe an unsigned head at monotonic `mono` / wall `wall_ns`. Returns
    /// `Some(since_wall_ns)` exactly when the outage has lasted at least `bound`
    /// and has not been recorded yet; the caller then appends the record and calls
    /// [`SigningGapTracker::mark_recorded`] on success. A zero `bound` disables
    /// recording and always returns `None`.
    fn observe_unsigned(&mut self, mono: Duration, wall_ns: u64, bound: Duration) -> Option<u64> {
        let since = *self.since.get_or_insert((mono, wall_ns));
        // `Duration::saturating_sub` is the saturating elapsed time (in this
        // toolchain `Duration` has no `saturating_duration_since`, which is an
        // `Instant` method); a backwards reading counts as zero elapsed.
        if !bound.is_zero() && !self.recorded && mono.saturating_sub(since.0) >= bound {
            Some(since.1)
        } else {
            None
        }
    }

    /// Mark this outage's `evidence_lost` record as appended, so later cycles in
    /// the same outage do not append another.
    fn mark_recorded(&mut self) {
        self.recorded = true;
    }

    /// The head is caught up (nothing unsigned, or a signed checkpoint just
    /// covered it): forget this outage so the next one starts a fresh timer.
    fn observe_caught_up(&mut self) {
        self.since = None;
        self.recorded = false;
    }

    /// Record this outage's `evidence_lost` record if the bound has been reached:
    /// observe the unsigned head at (`mono`, `wall_ns`); when the tracker says the
    /// bound is met, `record` appends the record (under the caller's lock discipline)
    /// and `out` gets the one `signing_gap_recorded`/`signing_gap_error` line. On
    /// success the outage is marked recorded so later cycles in the same outage do
    /// not append another. Shared by the signer-refused and no-signer branches of
    /// the serve cycle, which record the same outage the same way.
    fn maybe_record(
        &mut self,
        mono: Duration,
        wall_ns: u64,
        bound: Duration,
        out: &mut dyn Write,
        mut record: impl FnMut(u64) -> Result<u64, String>,
    ) {
        let Some(from_ns) = self.observe_unsigned(mono, wall_ns, bound) else {
            return;
        };
        match record(from_ns) {
            Ok(index) => {
                self.mark_recorded();
                if let Some(head_size) = self.last_head_size {
                    let _ = writeln!(
                        out,
                        "signing_gap_recorded\tindex {index} head_size {head_size}"
                    );
                }
            }
            Err(e) => {
                let _ = writeln!(out, "signing_gap_error\t{e}");
            }
        }
        let _ = out.flush();
    }
}

fn state_word(s: SignerState) -> &'static str {
    match s {
        SignerState::None => "none",
        SignerState::Healthy => "healthy",
        SignerState::Refused => "refused",
    }
}

/// Sign a snapshot of the durable head: build the note through the fallible signer,
/// check it with the verifier, all WITHOUT holding the intake lock (a hung signer must
/// never hold the intake). Publishing (under the lock) is the caller's next step.
fn sign_snapshot(
    cp: &Checkpoint,
    signer: &SignerSpec,
    verifier: Option<&Verifier>,
) -> Result<String, String> {
    let note = journal::note::sign_checkpoint(cp, signer).map_err(|e| e.to_string())?;
    if let Some(v) = verifier {
        v.open(note.as_bytes())
            .map_err(|e| format!("checkpoint does not verify: {e}"))?;
    }
    Ok(note)
}

/// The flag SIGTERM and SIGINT set; the serve loop ends when it is true.
fn terminate_flag() -> std::io::Result<Arc<AtomicBool>> {
    let flag = Arc::new(AtomicBool::new(false));
    for signal in [SIGTERM, SIGINT] {
        signal_hook::flag::register(signal, flag.clone())?;
    }
    Ok(flag)
}

/// Parsed `serve` arguments.
pub struct ServeArgs {
    /// Log directory.
    pub dir: PathBuf,
    /// Socket path.
    pub socket: PathBuf,
    /// Origin line.
    pub origin: String,
    /// Environment name (for the writer service key).
    pub env_name: String,
    /// `--signer` spec, if any.
    pub signer_spec: Option<String>,
    /// `--verify-wake` program, if any (the `command:<program>` remainder).
    pub verify_wake: Option<String>,
    /// `--vkey` spec, if any.
    pub vkey_spec: Option<String>,
    /// Sign/upload interval.
    pub interval: Duration,
    /// Producer retry window.
    pub retry_window: Duration,
    /// Signing-gap bound: how long newly appended records may stay unsigned before
    /// the writer appends one `evidence_lost` record about the signing outage
    /// (`Duration::ZERO` disables recording).
    pub signing_gap_bound: Duration,
    /// `--allow-fixture-signer`.
    pub allow_fixture: bool,
    /// `--s3` endpoint.
    pub s3_endpoint: Option<String>,
    /// `--bucket`.
    pub bucket: Option<String>,
    /// `--prefix`.
    pub prefix: String,
    /// `--region`.
    pub region: Option<String>,
    /// `--store dir:<directory>` directory.
    pub dir_store: Option<PathBuf>,
    /// Peer authentication policy from the `--peer-group` flags (empty map in
    /// `AllowAll` form when none were given: socket file mode is then the
    /// only gate).
    pub peer_policy: PeerPolicy,
}

/// One `--peer-group <gid>=<producer[,producer...]>` value, parsed.
///
/// The group id is a base-10 `u32`; producers are the lowercase names of
/// [`Producer`] (`r`, `q`, `l`, `n`, `p`, `decide`, `v`). `writer`, an empty
/// list, an unknown name, a malformed gid or a missing `=` are all errors:
/// a peer policy that cannot be read exactly must never silently weaken
/// enforcement.
fn parse_peer_group(spec: &str) -> Result<(u32, BTreeSet<Producer>), String> {
    let (gid_text, producers_text) = spec
        .split_once('=')
        .ok_or_else(|| format!("--peer-group {spec:?}: expected <gid>=<producer[,producer...]>"))?;
    let gid: u32 = gid_text
        .parse()
        .map_err(|_| format!("--peer-group {spec:?}: {gid_text:?} is not a group id"))?;
    if producers_text.is_empty() {
        return Err(format!("--peer-group {spec:?}: no producers named"));
    }
    let mut producers = BTreeSet::new();
    for name in producers_text.split(',') {
        let producer = match name {
            "r" => Producer::R,
            "q" => Producer::Q,
            "l" => Producer::L,
            "n" => Producer::N,
            "p" => Producer::P,
            "decide" => Producer::Decide,
            "v" => Producer::V,
            "writer" => Producer::Writer,
            other => {
                return Err(format!(
                    "--peer-group {spec:?}: unknown producer {other:?} (expected r, q, l, n, p, decide or v)"
                ));
            }
        };
        producers.insert(producer);
    }
    Ok((gid, producers))
}

/// Build the [`PeerPolicy`] from the parsed `--peer-group` flags: `AllowAll`
/// when there are none, else `ByGid` (refusing `writer` and empty sets, via
/// [`PeerPolicy::from_gid_map`]). Repeating a gid unions its producers.
fn peer_policy(groups: &[(u32, BTreeSet<Producer>)]) -> Result<PeerPolicy, String> {
    if groups.is_empty() {
        return Ok(PeerPolicy::AllowAll);
    }
    let mut map: BTreeMap<u32, BTreeSet<Producer>> = BTreeMap::new();
    for (gid, producers) in groups {
        map.entry(*gid)
            .or_default()
            .extend(producers.iter().copied());
    }
    PeerPolicy::from_gid_map(map)
}

/// The `--verify-wake` value: `command:<program>` — the same shape as
/// `--signer command:`. An empty program or any other shape refuses at startup.
fn parse_verify_wake(spec: &str) -> Result<String, String> {
    match spec.strip_prefix("command:") {
        Some(program) if !program.is_empty() => Ok(program.to_string()),
        Some(_) => Err("--verify-wake command: needs a program path".into()),
        None => Err(format!(
            "--verify-wake {spec:?}: expected command:<program>"
        )),
    }
}

fn parse_serve(args: &[String]) -> Result<ServeArgs, String> {
    let mut dir = None;
    let mut socket = None;
    let mut origin = None;
    let mut env_name = None;
    let mut signer_spec = None;
    let mut verify_wake = None;
    let mut vkey_spec = None;
    let mut interval_secs: Option<u64> = None;
    let mut retry_secs: Option<u64> = None;
    let mut signing_gap_secs: Option<u64> = None;
    let mut allow_fixture = false;
    let mut s3_endpoint = None;
    let mut bucket = None;
    let mut prefix = String::new();
    let mut region = None;
    let mut dir_store = None;
    let mut allow_dir_store = false;
    let mut peer_groups: Vec<(u32, BTreeSet<Producer>)> = Vec::new();
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => dir = it.next(),
            "--socket" => socket = it.next(),
            "--origin" => origin = it.next(),
            "--env" => env_name = it.next(),
            "--signer" => signer_spec = it.next(),
            "--verify-wake" => {
                let v = it.next().ok_or("--verify-wake needs a value")?;
                verify_wake = Some(parse_verify_wake(&v)?);
            }
            "--vkey" => vkey_spec = it.next(),
            "--interval" => interval_secs = parse_u64_flag(&mut it, "--interval")?,
            "--retry-window" => retry_secs = parse_u64_flag(&mut it, "--retry-window")?,
            "--signing-gap-bound" => {
                signing_gap_secs = parse_u64_flag(&mut it, "--signing-gap-bound")?
            }
            "--allow-fixture-signer" => allow_fixture = true,
            "--s3" => s3_endpoint = it.next(),
            "--bucket" => bucket = it.next(),
            "--prefix" => prefix = it.next().unwrap_or_default(),
            "--region" => region = it.next(),
            "--store" => {
                let v = it.next().ok_or("--store needs a value")?;
                dir_store = Some(strip_dir_store(&v)?);
            }
            "--allow-dir-store" => allow_dir_store = true,
            "--peer-group" => {
                let v = it.next().ok_or("--peer-group needs a value")?;
                peer_groups.push(parse_peer_group(&v)?);
            }
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    let peer_policy = peer_policy(&peer_groups)?;
    let dir = dir.ok_or("--dir is required")?;
    let socket = socket.ok_or("--socket is required")?;
    let origin = origin.ok_or("--origin is required")?;
    let env_name = env_name.ok_or("--env is required")?;
    if s3_endpoint.is_some() != bucket.is_some() && (s3_endpoint.is_some() || bucket.is_some()) {
        return Err("--s3 and --bucket go together".into());
    }
    if s3_endpoint.is_some() && dir_store.is_some() {
        return Err("--s3 and --store are alternatives, not both".into());
    }
    if dir_store.is_some() && !allow_dir_store {
        return Err("--store dir: needs --allow-dir-store".into());
    }
    Ok(ServeArgs {
        dir: PathBuf::from(dir),
        socket: PathBuf::from(socket),
        origin,
        env_name,
        signer_spec,
        verify_wake,
        vkey_spec,
        interval: Duration::from_secs(interval_secs.unwrap_or(INTERVAL_DEFAULT.as_secs())),
        retry_window: Duration::from_secs(retry_secs.unwrap_or(RETRY_WINDOW_DEFAULT_SECS)),
        signing_gap_bound: Duration::from_secs(
            signing_gap_secs.unwrap_or(SIGNING_GAP_BOUND_DEFAULT.as_secs()),
        ),
        allow_fixture,
        s3_endpoint,
        bucket,
        prefix,
        region,
        dir_store,
        peer_policy,
    })
}

fn strip_dir_store(v: &str) -> Result<PathBuf, String> {
    v.strip_prefix("dir:")
        .map(PathBuf::from)
        .ok_or_else(|| format!("--store {v:?}: expected dir:<directory>"))
}

/// The off-machine store a serve process uploads to.
enum Store {
    S3(S3Store),
    Dir(DirStore),
}

impl Store {
    /// One upload pass of the log in `cfg.dir` to this store.
    fn upload_pass(&self, cfg: &ServeArgs, verifier: &Verifier) -> Result<Uploaded, UploadError> {
        match self {
            Store::S3(st) => upload_pass(st, &cfg.dir, &cfg.origin, verifier),
            Store::Dir(st) => upload_pass(st, &cfg.dir, &cfg.origin, verifier),
        }
    }
}

/// One upload pass over any store: the growth between the store's signed size and the log's,
/// tiles before checkpoints. A store that already holds the log does zero PUTs.
fn upload_pass<S: ObjectStore>(
    store: &S,
    dir: &Path,
    origin: &str,
    verifier: &Verifier,
) -> Result<Uploaded, UploadError> {
    Uploader {
        store,
        dir: dir.to_path_buf(),
        verifier: verifier.clone(),
        origin: origin.to_string(),
        retry: Default::default(),
    }
    .upload()
}

/// The signed root at `size`, read from the just-published signed checkpoint
/// `checkpoints/<size>` in `dir` through the verifier (never recomputed, never the
/// unsigned head). With a verifier the note must open and carry that size; without one
/// the checkpoint body is parsed plainly.
fn signed_root_at(
    dir: &Path,
    size: u64,
    verifier: Option<&Verifier>,
) -> Result<journal::Hash, String> {
    let path = dir.join("checkpoints").join(size.to_string());
    let note = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8(note)
        .map_err(|_| format!("{}: checkpoint is not UTF-8", path.display()))?;
    let cp = match verifier {
        Some(v) => v
            .open(text.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?,
        None => {
            let body = text
                .split_once("\n\n")
                .map_or(text.as_str(), |(body, _)| body);
            let body = if body.ends_with('\n') {
                body.to_string()
            } else {
                format!("{body}\n")
            };
            Checkpoint::parse(&body).map_err(|e| format!("{}: {e}", path.display()))?
        }
    };
    if cp.size != size {
        return Err(format!(
            "{}: checkpoint has size {}",
            path.display(),
            cp.size
        ));
    }
    Ok(cp.root)
}

/// `cotj serve ...`: runs until SIGTERM/SIGINT (exit 0). Usage/startup errors exit 2.
pub fn run_serve(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let cfg = match parse_serve(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "cotj serve: {e}");
            let _ = writeln!(err, "{SERVE_USAGE}");
            return 2;
        }
    };
    run_serve_inner(&cfg, env, out, err)
}

fn run_serve_inner(
    cfg: &ServeArgs,
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let writer_service = match writer_service(&cfg.env_name) {
        Ok(w) => w,
        Err(e) => {
            let _ = writeln!(err, "cotj serve: {e}");
            return 2;
        }
    };
    let verifier: Option<Verifier> = match &cfg.vkey_spec {
        Some(spec) => match read_vkey(spec)
            .and_then(|v| Verifier::from_vkey(&v).map_err(|e| format!("vkey: {e}")))
        {
            Ok(v) => Some(v),
            Err(e) => {
                let _ = writeln!(err, "cotj serve: {e}");
                return 2;
            }
        },
        None => None,
    };
    // A fixture signer needs no vkey (we have its public key); a command signer needs one
    // to name the key and to check the answer.
    let signer: Option<SignerSpec> = match &cfg.signer_spec {
        None => None,
        Some(spec) => match build_signer(spec, &cfg.origin, cfg.allow_fixture, verifier.as_ref()) {
            Ok(s) => Some(s),
            Err(e) => {
                let _ = writeln!(err, "cotj serve: {e}");
                return 2;
            }
        },
    };
    // The verifier used for upload checks (and for a command signer: its key).
    let upload_verifier: Option<Verifier> = match (&signer, &verifier) {
        (_, Some(v)) => Some(v.clone()),
        (Some(SignerSpec::Fixture(s)), None) => Verifier::from_vkey(&s.vkey()).ok(),
        _ => None,
    };

    let log = match FsLog::open(&cfg.dir, &cfg.origin) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(
                err,
                "cotj serve: cannot open log {}: {e}",
                cfg.dir.display()
            );
            return 2;
        }
    };
    let started = Instant::now();
    let intake_cfg = IntakeConfig {
        writer_service,
        retry_window: cfg.retry_window,
    };
    let intake = match Intake::open(log, intake_cfg, now_moment(started)) {
        Ok(i) => i,
        Err(e) => {
            let _ = writeln!(err, "cotj serve: cannot open intake: {e}");
            return 2;
        }
    };
    let shared = Arc::new(Mutex::new(intake));
    let server = match Server::start_shared_with_policy(
        &cfg.socket,
        shared.clone(),
        GAP_TICK,
        intake::limits::Limits::default(),
        cfg.peer_policy.clone(),
    ) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "cotj serve: cannot bind {}: {e}", cfg.socket.display());
            return 2;
        }
    };

    let _ = writeln!(
        out,
        "serving\torigin {} dir {}",
        cfg.origin,
        cfg.dir.display()
    );
    match &cfg.peer_policy {
        PeerPolicy::ByGid(_) => {
            let _ = writeln!(
                out,
                "peer_auth\tenforced groups {}",
                cfg.peer_policy.groups()
            );
        }
        PeerPolicy::AllowAll => {
            let _ = writeln!(out, "peer_auth\tdisabled (socket mode only)");
        }
    }
    if cfg.allow_fixture || matches!(signer, Some(SignerSpec::Fixture(_))) {
        let _ = writeln!(
            out,
            "NOT PRODUCTION\tfixture signer: this run signs nothing real"
        );
    }
    match &signer {
        None => {
            let _ = writeln!(out, "signer_state\tnone (serving intake, signing nothing)");
        }
        Some(_) => {
            let _ = writeln!(out, "signer_state\thealthy");
        }
    }
    let _ = out.flush();

    // Off-machine store, if asked for.
    let store: Option<Store> = if let Some(dir) = &cfg.dir_store {
        match DirStore::open(dir) {
            Ok(s) => Some(Store::Dir(s)),
            Err(e) => {
                let _ = writeln!(err, "cotj serve: cannot open store {}: {e}", dir.display());
                return fail_after_start(server, shared, 2);
            }
        }
    } else if let Some(endpoint) = &cfg.s3_endpoint {
        match (env("COT_S3_ACCESS_KEY"), env("COT_S3_SECRET_KEY")) {
            (Some(access_key), Some(secret_key)) => Some(Store::S3(S3Store::new(S3Config {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket: cfg.bucket.clone().unwrap_or_default(),
                prefix: cfg.prefix.trim_matches('/').to_string(),
                region: cfg.region.clone().unwrap_or_else(|| "us-east-1".into()),
                access_key,
                secret_key,
            }))),
            _ => {
                let _ = writeln!(
                    err,
                    "cotj serve: COT_S3_ACCESS_KEY and COT_S3_SECRET_KEY are not set"
                );
                return fail_after_start(server, shared, 2);
            }
        }
    } else {
        None
    };
    // An upload pass needs the log's key to read both checkpoints; a store with no signer
    // gets it from `--vkey` only. Without either there is nothing it can check, so say so
    // once instead of staying silent.
    if store.is_some() && signer.is_none() {
        if upload_verifier.is_some() {
            let _ = writeln!(
                out,
                "store_without_signer\tno checkpoint will be signed; uploading what the log already holds"
            );
        } else {
            let _ = writeln!(
                out,
                "store_without_signer\tno checkpoint will be signed and there is no --vkey: nothing can be uploaded"
            );
        }
        let _ = out.flush();
    }

    let terminate = match terminate_flag() {
        Ok(flag) => flag,
        Err(e) => {
            let _ = writeln!(err, "cotj serve: cannot take the signals: {e}");
            return fail_after_start(server, shared, 2);
        }
    };

    // Sign/upload loop state.
    let mut state = if signer.is_none() {
        SignerState::None
    } else {
        SignerState::Healthy
    };
    let mut attempts: u64 = 0;
    // The reason of the refusal last reported, so a line is printed when the state changes
    // and again only when the reason does (a different refusal is worth seeing).
    let mut refusal_reported: Option<String> = None;
    // Whether the store may be behind the log's newest signed checkpoint. True at start
    // (a restart finishes what a stopped process left), true after every publish, false
    // only after an upload pass returned Ok. A failed pass leaves it set, so the next
    // interval retries; no other bound or sleep.
    let mut upload_pending = store.is_some();
    // The reason of the upload failure last reported (None = the last pass was fine).
    let mut upload_failure: Option<String> = None;
    let mut restore_failure: Option<String> = None;
    // One continuous signing outage at most, so `serve` records one
    // `evidence_lost` record per outage (see `SigningGapTracker`).
    let mut signing_gap = SigningGapTracker::default();

    // One cycle: snapshot (head, signed) under the lock; sign+verify outside it;
    // publish under the lock; then, whenever the store may be behind, one upload pass
    // outside it. The intake is never held across the signer or the store, so a sealed or
    // hung signer, or a store that is down, cannot stop acknowledgements.
    macro_rules! cycle {
        () => {{
            // A publish that a crash or a full disk cut in two is finished first: the upload
            // and `verify` read `checkpoint`.
            let restored = lock(&shared).log().restore_current_checkpoint();
            match restored {
                Ok(restored) => {
                    restore_failure = None;
                    if restored {
                        upload_pending = store.is_some();
                        let _ = writeln!(out, "checkpoint_restored");
                        let _ = out.flush();
                    }
                }
                Err(e) => {
                    let e = e.to_string();
                    if restore_failure.as_ref() != Some(&e) {
                        let _ = writeln!(out, "checkpoint_restore_error\t{e}");
                        let _ = out.flush();
                        restore_failure = Some(e);
                    }
                }
            }
            let snapshot = {
                let g = lock(&shared);
                (
                    g.log().head().map(|h| (h.size, h.root)),
                    g.log().signed_size(),
                )
            };
            if let (Some((head_size, head_root)), signed) = (snapshot.0, snapshot.1) {
                if head_size > signed {
                    if let Some(s) = &signer {
                        attempts += 1;
                        let cp = Checkpoint {
                            origin: cfg.origin.clone(),
                            size: head_size,
                            root: head_root,
                        };
                        let outcome = match sign_snapshot(&cp, s, upload_verifier.as_ref()) {
                            Ok(note) => {
                                let published = {
                                    let g = lock(&shared);
                                    g.log().publish_signed(&note)
                                };
                                match published {
                                    Ok(()) => {
                                        upload_pending = true;
                                        Ok(())
                                    }
                                    Err(e) => Err(format!("publish: {e}")),
                                }
                            }
                            Err(e) => Err(e),
                        };
                        let (now, reason, signing_ok) = match outcome {
                            Ok(()) => (SignerState::Healthy, None, true),
                            Err(e) => (SignerState::Refused, Some(e), false),
                        };
                        if now != state || reason != refusal_reported {
                            state = now;
                            refusal_reported = reason.clone();
                            let _ = write!(
                                out,
                                "signer_state_change\t{} attempts {}",
                                state_word(state),
                                attempts
                            );
                            if let Some(r) = &reason {
                                let _ = write!(out, "\tsigner_refused: {r}");
                            }
                            let _ = writeln!(out);
                            let _ = writeln!(
                                out,
                                "signer_attempts\t{attempts} state {}",
                                state_word(state)
                            );
                            let _ = out.flush();
                        }
                        if signing_ok {
                            signing_gap.observe_caught_up();
                        } else {
                            let now = now_moment(started);
                            signing_gap.last_head_size = Some(head_size);
                            signing_gap.maybe_record(
                                now.mono,
                                now.wall_ns,
                                cfg.signing_gap_bound,
                                out,
                                |from_ns| {
                                    let mut g = lock(&shared);
                                    g.record_signing_gap(
                                        from_ns,
                                        head_root,
                                        "checkpoint signing gap exceeded bound",
                                        now,
                                    )
                                    .map_err(|e| e.to_string())
                                },
                            );
                        }
                    } else {
                        // No signer at all (`signer_state none`): records stay unsigned
                        // just the same, so the same bound and one record apply.
                        let now = now_moment(started);
                        signing_gap.last_head_size = Some(head_size);
                        signing_gap.maybe_record(
                            now.mono,
                            now.wall_ns,
                            cfg.signing_gap_bound,
                            out,
                            |from_ns| {
                                let mut g = lock(&shared);
                                g.record_signing_gap(
                                    from_ns,
                                    head_root,
                                    "checkpoint signing gap exceeded bound",
                                    now,
                                )
                                .map_err(|e| e.to_string())
                            },
                        );
                    }
                } else {
                    signing_gap.observe_caught_up();
                }
            } else {
                signing_gap.observe_caught_up();
            }
            // The upload pass needs a signed checkpoint on disk (the one the signer, or an
            // earlier run, published) and the log's key to read it back.
            if upload_pending && lock(&shared).log().signed_size() > 0 {
                if let (Some(st), Some(v)) = (&store, &upload_verifier) {
                    match st.upload_pass(cfg, v) {
                        Ok(u) => {
                            upload_pending = false;
                            let _ = writeln!(
                                out,
                                "uploaded\told {} new {} puts {}",
                                u.old, u.new, u.puts
                            );
                            // One wake per pass that advanced the remote signed size,
                            // carrying the just-uploaded signed size and that size's
                            // root (read from the published checkpoint, never the
                            // unsigned head). Outside the intake lock, after the pass,
                            // like the signer/store calls; a failed wake is reported
                            // and never fatal — the next advancing pass covers it.
                            if cfg.verify_wake.is_some() && u.new > u.old {
                                match signed_root_at(&cfg.dir, u.new, Some(v)) {
                                    Ok(root) => {
                                        match crate::wake::send_wake(
                                            cfg.verify_wake.as_deref(),
                                            u.new,
                                            &root,
                                        ) {
                                            crate::wake::WakeOutcome::Sent => {
                                                let _ = writeln!(
                                                    out,
                                                    "verify_wake_sent\tsize {}",
                                                    u.new
                                                );
                                            }
                                            crate::wake::WakeOutcome::Failed(r) => {
                                                let _ = writeln!(out, "verify_wake_failed\t{r}");
                                            }
                                            crate::wake::WakeOutcome::Skipped => {}
                                        }
                                    }
                                    Err(e) => {
                                        let _ = writeln!(out, "verify_wake_failed\t{e}");
                                    }
                                }
                            }
                            if upload_failure.take().is_some() {
                                let _ = writeln!(
                                    out,
                                    "upload_recovered\tthe store holds what the log holds"
                                );
                            }
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            if upload_failure.as_deref() != Some(reason.as_str()) {
                                let _ = writeln!(out, "upload_error\t{reason}");
                                upload_failure = Some(reason);
                            }
                        }
                    }
                    let _ = out.flush();
                }
            }
        }};
    }

    cycle!();
    loop {
        // Wait one interval, waking early on SIGTERM. Sleep in short steps so an
        // injected small interval is honoured promptly.
        let deadline = Instant::now() + cfg.interval;
        while Instant::now() < deadline {
            if terminate.load(Ordering::SeqCst) {
                break;
            }
            let step = Duration::from_millis(20).min(deadline - Instant::now());
            std::thread::sleep(step.max(Duration::from_millis(1)));
        }
        if terminate.load(Ordering::SeqCst) {
            break;
        }
        cycle!();
    }

    // SIGTERM: stop accepting, finish the batch in hand (Server::stop joins every worker;
    // a worker blocked on the intake lock completes its batch first), exit 0.
    let _ = writeln!(
        out,
        "stopping\tsigner_attempts {attempts} state {}",
        state_word(state)
    );
    drop(store);
    drop(shared);
    let _intake = server.stop();
    0
}

fn fail_after_start(server: Server, shared: Arc<Mutex<Intake>>, code: u8) -> u8 {
    drop(shared);
    let _ = server.stop();
    code
}

/// Parsed `upload` arguments.
pub struct UploadArgs {
    /// Log directory.
    pub dir: PathBuf,
    /// Origin line.
    pub origin: String,
    /// `--vkey` spec.
    pub vkey_spec: String,
    /// `--s3` endpoint.
    pub s3_endpoint: Option<String>,
    /// `--bucket`.
    pub bucket: Option<String>,
    /// `--prefix`.
    pub prefix: String,
    /// `--region`.
    pub region: Option<String>,
    /// `--store dir:<directory>`.
    pub dir_store: Option<PathBuf>,
}

fn parse_upload(args: &[String]) -> Result<UploadArgs, String> {
    let mut dir = None;
    let mut origin = None;
    let mut vkey_spec = None;
    let mut s3_endpoint = None;
    let mut bucket = None;
    let mut prefix = String::new();
    let mut region = None;
    let mut dir_store = None;
    let mut allow_dir_store = false;
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dir" => dir = it.next(),
            "--origin" => origin = it.next(),
            "--vkey" => vkey_spec = it.next(),
            "--s3" => s3_endpoint = it.next(),
            "--bucket" => bucket = it.next(),
            "--prefix" => prefix = it.next().unwrap_or_default(),
            "--region" => region = it.next(),
            "--store" => {
                let v = it.next().ok_or("--store needs a value")?;
                dir_store = Some(strip_dir_store(&v)?);
            }
            "--allow-dir-store" => allow_dir_store = true,
            // Secret-bearing spellings do not exist; say so rather than accepting silently.
            _ if a.starts_with("--s3-secret")
                || a.starts_with("--secret")
                || a.starts_with("--access") =>
            {
                return Err(format!(
                    "{a:?} does not exist: keys come from COT_S3_ACCESS_KEY / COT_S3_SECRET_KEY"
                ));
            }
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    let dir = dir.ok_or("--dir is required")?;
    let origin = origin.ok_or("--origin is required")?;
    let vkey_spec = vkey_spec.ok_or("--vkey is required")?;
    match (&s3_endpoint, &dir_store) {
        (Some(_), Some(_)) => return Err("--s3 and --store are alternatives, not both".into()),
        (None, None) => {
            return Err(
                "one of --s3 <endpoint> --bucket <bucket> or --store dir:<directory> is required"
                    .into(),
            );
        }
        (Some(_), None) => {
            if bucket.is_none() {
                return Err("--bucket is required with --s3".into());
            }
        }
        (None, Some(_)) => {
            if !allow_dir_store {
                return Err("--store dir: needs --allow-dir-store".into());
            }
        }
    }
    Ok(UploadArgs {
        dir: PathBuf::from(dir),
        origin,
        vkey_spec,
        s3_endpoint,
        bucket,
        prefix,
        region,
        dir_store,
    })
}

/// Exit code for an upload pass: 0 done, 1 a retry would not cure, 3 retry next pass.
pub fn upload_exit_code(e: &UploadError) -> u8 {
    match e {
        UploadError::Fork(_) | UploadError::RemoteAhead { .. } => 1,
        UploadError::LocalCheckpoint(_) | UploadError::RemoteCheckpoint(_) => 1,
        UploadError::Local { .. } | UploadError::LocalTile(_) => 1,
        UploadError::Store(_) => 3,
    }
}

/// `cotj upload ...`: one pass. Exit 0 store holds what the log holds; 1 permanent; 3 retry.
pub fn run_upload<S: ObjectStore>(
    cfg: &UploadArgs,
    store: &S,
    verifier: Verifier,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match upload_pass(store, &cfg.dir, &cfg.origin, &verifier) {
        Ok(u) => {
            let _ = writeln!(out, "uploaded\told {} new {} puts {}", u.old, u.new, u.puts);
            0
        }
        Err(e) => {
            let code = upload_exit_code(&e);
            let _ = writeln!(err, "cotj upload: {e}");
            code
        }
    }
}

/// `cotj upload` with arguments and environment (S3 credentials from the environment).
pub fn run_upload_cli(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let cfg = match parse_upload(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "cotj upload: {e}");
            let _ = writeln!(err, "{UPLOAD_USAGE}");
            return 2;
        }
    };
    let vkey = match read_vkey(&cfg.vkey_spec)
        .and_then(|v| Verifier::from_vkey(&v).map_err(|e| format!("vkey: {e}")))
    {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(err, "cotj upload: {e}");
            return 2;
        }
    };
    if let Some(dir) = &cfg.dir_store {
        match DirStore::open(dir) {
            Ok(store) => run_upload(&cfg, &store, vkey, out, err),
            Err(e) => {
                let _ = writeln!(err, "cotj upload: cannot open store {}: {e}", dir.display());
                3
            }
        }
    } else {
        let endpoint = cfg.s3_endpoint.clone().unwrap_or_default();
        let (Some(access_key), Some(secret_key)) =
            (env("COT_S3_ACCESS_KEY"), env("COT_S3_SECRET_KEY"))
        else {
            let _ = writeln!(
                err,
                "cotj upload: COT_S3_ACCESS_KEY and COT_S3_SECRET_KEY are not set"
            );
            return 2;
        };
        let store = S3Store::new(S3Config {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket: cfg.bucket.clone().unwrap_or_default(),
            prefix: cfg.prefix.trim_matches('/').to_string(),
            region: cfg.region.clone().unwrap_or_else(|| "us-east-1".into()),
            access_key,
            secret_key,
        });
        run_upload(&cfg, &store, vkey, out, err)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn below_the_bound_nothing_is_recorded() {
        let mut t = SigningGapTracker::default();
        assert_eq!(t.observe_unsigned(secs(0), 100, secs(10)), None);
        assert_eq!(t.observe_unsigned(secs(9), 200, secs(10)), None);
    }

    #[test]
    fn at_the_bound_it_fires_once_with_the_first_wall_reading() {
        let mut t = SigningGapTracker::default();
        assert_eq!(t.observe_unsigned(secs(5), 1_000, secs(10)), None);
        // exactly at the bound: fires, carrying the wall reading from when the head
        // first went unsigned, not the current one
        assert_eq!(t.observe_unsigned(secs(15), 2_000, secs(10)), Some(1_000));
        // until the caller marks it recorded, the condition still holds
        assert_eq!(t.observe_unsigned(secs(16), 2_100, secs(10)), Some(1_000));
        t.mark_recorded();
        assert_eq!(t.observe_unsigned(secs(100), 9_999, secs(10)), None);
    }

    #[test]
    fn after_caught_up_a_new_outage_starts_a_fresh_timer() {
        let mut t = SigningGapTracker::default();
        assert_eq!(t.observe_unsigned(secs(0), 100, secs(10)), None);
        assert_eq!(t.observe_unsigned(secs(10), 200, secs(10)), Some(100));
        t.mark_recorded();
        t.observe_caught_up();
        // a new outage: the timer restarts from the new first observation
        assert_eq!(t.observe_unsigned(secs(50), 5_000, secs(10)), None);
        assert_eq!(t.observe_unsigned(secs(59), 5_900, secs(10)), None);
        assert_eq!(t.observe_unsigned(secs(60), 6_000, secs(10)), Some(5_000));
    }

    #[test]
    fn a_zero_bound_never_fires() {
        let mut t = SigningGapTracker::default();
        assert_eq!(t.observe_unsigned(secs(0), 100, Duration::ZERO), None);
        assert_eq!(t.observe_unsigned(secs(86_400), 100, Duration::ZERO), None);
    }

    #[test]
    fn a_backwards_monotonic_reading_does_not_fire() {
        let mut t = SigningGapTracker::default();
        assert_eq!(t.observe_unsigned(secs(100), 100, secs(10)), None);
        // saturating subtraction: a backwards step is an elapsed time of zero
        assert_eq!(t.observe_unsigned(secs(50), 200, secs(10)), None);
        assert_eq!(t.observe_unsigned(secs(110), 300, secs(10)), Some(100));
    }

    #[test]
    fn signing_gap_bound_parses_and_defaults() {
        let base = ["--dir", "d", "--socket", "s", "--origin", "o", "--env", "e"];
        let args: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        let parsed = parse_serve(&args).unwrap();
        assert_eq!(
            parsed.signing_gap_bound,
            crate::limits::SIGNING_GAP_BOUND_DEFAULT
        );
        let mut with_zero = args.clone();
        with_zero.extend(["--signing-gap-bound".into(), "0".into()]);
        assert_eq!(
            parse_serve(&with_zero).unwrap().signing_gap_bound,
            Duration::ZERO
        );
        let mut with_seven = args;
        with_seven.extend(["--signing-gap-bound".into(), "7".into()]);
        assert_eq!(parse_serve(&with_seven).unwrap().signing_gap_bound, secs(7));
    }
}
