//! `cotj serve` and `cotj upload`: the writer and the one-pass uploader, as functions of
//! their arguments and environment (the style of `verify::cli`).
//!
//! * `serve` is ONE process: the bounded intake socket, and a loop every `--interval`
//!   (default 60 s, the cut's cadence) that signs the newest durable head when it is newer
//!   than the last signed one, then uploads the growth. Records are acknowledged against
//!   the LOCAL durable UNSIGNED head and never wait for the signer; a signer that refuses
//!   (exit non-zero, timeout, bad answer, wrong key) publishes nothing, the intake goes
//!   on, the loop retries next interval, and the process prints a counter line and ONE
//!   line per change of signer state, not per attempt. Restart reads the last durable
//!   head, signed or not. SIGTERM stops accepting, finishes the batch in hand and exits 0.
//! * `upload` is one pass and exit: 0 when the store holds what the log holds, 1 on an
//!   error a retry would not cure, 3 on an error the next pass should retry.
//!
//! Secrets only from the environment (`COT_S3_ACCESS_KEY` / `COT_S3_SECRET_KEY`, the same
//! variables `cotj verify --s3` reads) or a 0600 file path given as an argument (see
//! [`crate::secret`]); never from the command line, never printed.

use crate::limits::{GAP_TICK, INTERVAL_DEFAULT, VKEY_MAX_BYTES};
use crate::signer::SignerSpec;
use intake::server::Server;
use intake::{Config as IntakeConfig, Intake, Moment};
use journal::note::{Checkpoint, Verifier};
use journal::record::Ident;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use store::FsLog;
use upload::{DirStore, ObjectStore, S3Config, S3Store, UploadError, Uploader};

pub const SERVE_USAGE: &str = "usage: cotj serve --dir <log dir> --socket <path> --origin <origin> --env <environment> [--signer <spec>] [--vkey <vkey|@file>] [--interval <seconds>] [--retry-window <seconds>] [--allow-fixture-signer] [--s3 <endpoint> --bucket <bucket> [--prefix <p>] [--region <r>] | --store dir:<directory> --allow-dir-store]";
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

/// SIGTERM/SIGINT flag. `unsafe` is confined to this one handler install; the handler
/// itself only sets an atomic (async-signal-safe).
static TERMINATE: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn terminate_flag() -> Arc<AtomicBool> {
    TERMINATE
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// Install the SIGTERM/SIGINT handlers that set `flag`. Returns false if a previous
/// install already owns the handlers (a second `run_serve` in one process).
fn install_signal_handlers(flag: &Arc<AtomicBool>) -> bool {
    // A handler address must be a plain function pointer; the flag it sets is the static.
    static SET: std::sync::Once = std::sync::Once::new();
    let mut first = false;
    SET.call_once(|| {
        first = true;
        extern "C" fn on_signal(_sig: i32) {
            if let Some(f) = TERMINATE.get() {
                f.store(true, Ordering::SeqCst);
            }
        }
        // SAFETY: `signal` with a plain extern fn pointer; the handler touches only the
        // static atomic. This is the sole unsafe in the crate.
        #[allow(unsafe_code)]
        unsafe {
            libc::signal(
                libc::SIGTERM,
                on_signal as *const () as usize as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGINT,
                on_signal as *const () as usize as libc::sighandler_t,
            );
        }
    });
    let _ = flag;
    first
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
    /// `--vkey` spec, if any.
    pub vkey_spec: Option<String>,
    /// Sign/upload interval.
    pub interval: Duration,
    /// Producer retry window.
    pub retry_window: Duration,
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
}

fn parse_serve(args: &[String]) -> Result<ServeArgs, String> {
    let mut dir = None;
    let mut socket = None;
    let mut origin = None;
    let mut env_name = None;
    let mut signer_spec = None;
    let mut vkey_spec = None;
    let mut interval_secs: Option<u64> = None;
    let mut retry_secs: Option<u64> = None;
    let mut allow_fixture = false;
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
            "--socket" => socket = it.next(),
            "--origin" => origin = it.next(),
            "--env" => env_name = it.next(),
            "--signer" => signer_spec = it.next(),
            "--vkey" => vkey_spec = it.next(),
            "--interval" => interval_secs = parse_u64_flag(&mut it, "--interval")?,
            "--retry-window" => retry_secs = parse_u64_flag(&mut it, "--retry-window")?,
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
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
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
        vkey_spec,
        interval: Duration::from_secs(interval_secs.unwrap_or(INTERVAL_DEFAULT.as_secs())),
        retry_window: Duration::from_secs(retry_secs.unwrap_or(RETRY_WINDOW_DEFAULT_SECS)),
        allow_fixture,
        s3_endpoint,
        bucket,
        prefix,
        region,
        dir_store,
    })
}

fn strip_dir_store(v: &str) -> Result<PathBuf, String> {
    v.strip_prefix("dir:")
        .map(PathBuf::from)
        .ok_or_else(|| format!("--store {v:?}: expected dir:<directory>"))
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
    let server = match Server::start_shared(
        &cfg.socket,
        shared.clone(),
        GAP_TICK,
        intake::limits::Limits::default(),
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
    enum Store {
        S3(S3Store),
        Dir(DirStore),
    }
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

    let terminate = terminate_flag();
    install_signal_handlers(&terminate);

    // Sign/upload loop state.
    let mut state = if signer.is_none() {
        SignerState::None
    } else {
        SignerState::Healthy
    };
    let mut attempts: u64 = 0;

    // One cycle: snapshot (head, signed) under the lock; sign+verify outside it;
    // publish under the lock; upload outside it. The intake is never held across the
    // signer, so a sealed or hung signer cannot stop acknowledgements.
    macro_rules! cycle {
        () => {{
            let snapshot = {
                let g = lock(&shared);
                g.log()
                    .head()
                    .map(|h| (h.size, h.root, g.log().signed_size()))
            };
            if let Some((head_size, head_root, signed)) = snapshot {
                if head_size > signed {
                    match &signer {
                        None => {}
                        Some(s) => {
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
                                            match &store {
                                                Some(Store::S3(st)) => {
                                                    if let Some(v) = &upload_verifier {
                                                        let up = Uploader {
                                                            store: st,
                                                            dir: cfg.dir.clone(),
                                                            verifier: v.clone(),
                                                            origin: cfg.origin.clone(),
                                                            retry: Default::default(),
                                                        };
                                                        match up.upload() {
                                                            Ok(u) => {
                                                                let _ = writeln!(out, "uploaded\told {} new {} puts {}", u.old, u.new, u.puts);
                                                            }
                                                            Err(e) => {
                                                                let _ = writeln!(out, "upload_error\t{e}");
                                                            }
                                                        }
                                                    }
                                                }
                                                Some(Store::Dir(st)) => {
                                                    if let Some(v) = &upload_verifier {
                                                        let up = Uploader {
                                                            store: st,
                                                            dir: cfg.dir.clone(),
                                                            verifier: v.clone(),
                                                            origin: cfg.origin.clone(),
                                                            retry: Default::default(),
                                                        };
                                                        match up.upload() {
                                                            Ok(u) => {
                                                                let _ = writeln!(out, "uploaded\told {} new {} puts {}", u.old, u.new, u.puts);
                                                            }
                                                            Err(e) => {
                                                                let _ = writeln!(out, "upload_error\t{e}");
                                                            }
                                                        }
                                                    }
                                                }
                                                None => {}
                                            }
                                            SignerState::Healthy
                                        }
                                        Err(e) => {
                                            let _ = writeln!(out, "signer_refused\tpublish: {e}");
                                            SignerState::Refused
                                        }
                                    }
                                }
                                Err(e) => {
                                    let _ = writeln!(out, "signer_refused\t{e}");
                                    SignerState::Refused
                                }
                            };
                            if outcome != state {
                                state = outcome;
                                let _ = writeln!(
                                    out,
                                    "signer_state_change\t{} attempts {}",
                                    state_word(state),
                                    attempts
                                );
                                let _ = writeln!(out, "signer_attempts\t{attempts} state {}", state_word(state));
                                let _ = out.flush();
                            }
                        }
                    }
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
    let up = Uploader {
        store,
        dir: cfg.dir.clone(),
        verifier,
        origin: cfg.origin.clone(),
        retry: Default::default(),
    };
    match up.upload() {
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
