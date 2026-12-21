//! The intake behind a local Unix socket.
//!
//! One connection can carry any number of requests, one line each ([`crate::wire`]). The writer is
//! single: connections are served by their own threads but the intake sits behind one lock, so
//! batches are appended one at a time. A second thread records gaps whose window has ended.
//!
//! The bounds (see [`crate::limits`]) are part of this module's contract: a request line is
//! bounded *while* it is read (a line longer than the bound is refused and its connection
//! closed, never buffered whole), a started line that stops making progress closes its
//! connection, and the number of connections is bounded (one thread each). Between requests
//! an idle connection is held without a timer: producers send when they have records. There is
//! no rate limit: a slow producer waits on the intake lock. Every refusal is counted on the
//! [`Server`], readable beside [`Server::tick_failures`].
//!
//! The socket file is made with mode 0660: owned by the writer's user, usable by the group the
//! producers share. The writer's lock on the log (held by the [`Intake`]'s log) is what keeps two
//! writers apart, so a stale socket file left by a crash is simply replaced.
//!
//! When the server is started with [`crate::peer::PeerPolicy::ByGid`] (see
//! [`Server::start_shared_with_policy`]), the accept loop also reads each peer's credentials
//! (`SO_PEERCRED`, [`crate::peer::peer_cred`]) before spawning a worker: a peer whose group is
//! not configured, or whose credentials cannot be read, is closed at once and counted in
//! [`Server::unauthorized_peers`]. A configured peer may then send only as its configured
//! producers; anything else is refused per record with `unauthorized_producer` and stages
//! nothing. [`crate::peer::PeerPolicy::AllowAll`] (the default) skips the check, leaving the
//! socket file's mode as the sole gate.

use crate::limits::Limits;
use crate::peer::{PeerAccess, PeerPolicy};
use crate::wire::{self, REQUEST};
use crate::{Intake, Moment};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Reads the clocks.
#[derive(Clone, Copy)]
struct Clock(Instant);

impl Clock {
    fn now(&self) -> Moment {
        Moment {
            mono: self.0.elapsed(),
            wall_ns: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
        }
    }
}

fn lock(m: &Mutex<Intake>) -> MutexGuard<'_, Intake> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Counters for refusals that close or never open a connection, readable by the owner of the
/// [`Server`] beside [`Server::tick_failures`]. No logging crate: the counters are the record.
struct Refusals {
    /// Request lines longer than the bound, refused while being read.
    overlong: Arc<AtomicU64>,
    /// Started lines that stopped making progress and were closed.
    stalled: Arc<AtomicU64>,
    /// Connections refused because the connection bound was reached.
    connections: Arc<AtomicU64>,
    /// Peers closed at once because their group is not configured (or their
    /// credentials could not be read) under a [`PeerPolicy::ByGid`] server.
    unauthorized_peers: Arc<AtomicU64>,
}

impl Refusals {
    fn new() -> Refusals {
        Refusals {
            overlong: Arc::new(AtomicU64::new(0)),
            stalled: Arc::new(AtomicU64::new(0)),
            connections: Arc::new(AtomicU64::new(0)),
            unauthorized_peers: Arc::new(AtomicU64::new(0)),
        }
    }

    fn clone_counters(&self) -> Refusals {
        Refusals {
            overlong: self.overlong.clone(),
            stalled: self.stalled.clone(),
            connections: self.connections.clone(),
            unauthorized_peers: self.unauthorized_peers.clone(),
        }
    }
}

/// Observables of the worker threads, read through [`Server::live_workers`] and
/// [`Server::tracked_handles`]. They change no behaviour: the accept loop and the workers only
/// publish into them.
#[derive(Clone)]
struct Workers {
    /// Workers started and not yet exited (a worker leaves this count as its last act).
    live: Arc<AtomicUsize>,
    /// The length of the accept loop's handle list, as of its last accept.
    handles: Arc<AtomicUsize>,
    /// The peer policy the accept loop enforces (also kept here so the counters
    /// and the policy travel together into the accept thread).
    policy: PeerPolicy,
}

/// Counts a worker out of [`Workers::live`] when it ends, however it ends.
struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A running intake.
pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    intake: Arc<Mutex<Intake>>,
    accept: JoinHandle<()>,
    ticker: JoinHandle<()>,
    tick_failures: Arc<AtomicU64>,
    refusals: Refusals,
    workers: Workers,
}

impl Server {
    /// Bind `path` and serve `intake` on it with the default [`Limits`]. `tick` is how often
    /// the writer looks for gaps whose window has ended.
    pub fn start(path: &Path, intake: Intake, tick: Duration) -> io::Result<Server> {
        Self::start_with(path, intake, tick, Limits::default())
    }

    /// Like [`Server::start`], but the intake is already shared: the caller keeps a clone
    /// of the same lock (see [`Server::intake_handle`]) so a second thread can sign and
    /// upload from the durable head while batches are appended. `stop` still returns the
    /// intake only when no other clone survives; callers that hold one must drop it first.
    /// No peer authentication: see [`Server::start_shared_with_policy`].
    pub fn start_shared(
        path: &Path,
        intake: Arc<Mutex<Intake>>,
        tick: Duration,
        limits: Limits,
    ) -> io::Result<Server> {
        Self::start_shared_with_policy(path, intake, tick, limits, PeerPolicy::AllowAll)
    }

    /// Like [`Server::start_shared`], with a [`PeerPolicy`]: under
    /// [`PeerPolicy::ByGid`] every peer's group (`SO_PEERCRED`) must be configured
    /// before a worker starts (fail closed; see the module docs), and each peer
    /// may then send only as its configured producers.
    pub fn start_shared_with_policy(
        path: &Path,
        intake: Arc<Mutex<Intake>>,
        tick: Duration,
        limits: Limits,
        policy: PeerPolicy,
    ) -> io::Result<Server> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        let clock = Clock(Instant::now());
        let stop = Arc::new(AtomicBool::new(false));
        let refusals = Refusals::new();
        let workers = Workers {
            live: Arc::new(AtomicUsize::new(0)),
            handles: Arc::new(AtomicUsize::new(0)),
            policy,
        };
        let accept = {
            let (stop, intake, refusals, workers) = (
                stop.clone(),
                intake.clone(),
                refusals.clone_counters(),
                workers.clone(),
            );
            thread::spawn(move || {
                accept_loop(listener, stop, intake, clock, limits, refusals, workers)
            })
        };
        let tick_failures = Arc::new(AtomicU64::new(0));
        let ticker = {
            let (stop, intake, failures) = (stop.clone(), intake.clone(), tick_failures.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    thread::park_timeout(tick);
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if lock(&intake).tick(clock.now()).is_err() {
                        failures.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        };
        Ok(Server {
            path: path.to_path_buf(),
            stop,
            intake,
            accept,
            ticker,
            tick_failures,
            refusals,
            workers,
        })
    }

    /// Like [`Server::start`], with explicit `limits` (tests pass a short stall bound and a
    /// small line so they are fast; production uses the constants).
    pub fn start_with(
        path: &Path,
        intake: Intake,
        tick: Duration,
        limits: Limits,
    ) -> io::Result<Server> {
        Self::start_shared(path, Arc::new(Mutex::new(intake)), tick, limits)
    }

    /// The intake behind its lock, shared with the owner (the sign/upload loop of
    /// `cotj serve`): signing reads the durable head from disk, so the loop never needs
    /// the intake itself, but the lock is the one place a tick and a checkpoint agree on
    /// the log. Returns a clone; the `Server` keeps the original.
    pub fn intake_handle(&self) -> Arc<Mutex<Intake>> {
        self.intake.clone()
    }

    /// How many ticks failed so far (gaps then stay pending until a tick succeeds).
    pub fn tick_failures(&self) -> u64 {
        self.tick_failures.load(Ordering::SeqCst)
    }

    /// Request lines refused for exceeding the line bound (their connection was closed).
    pub fn overlong_lines(&self) -> u64 {
        self.refusals.overlong.load(Ordering::SeqCst)
    }

    /// Started lines closed for making no progress within the stall bound.
    pub fn stalled_lines(&self) -> u64 {
        self.refusals.stalled.load(Ordering::SeqCst)
    }

    /// Connections refused because the connection bound was reached.
    pub fn refused_connections(&self) -> u64 {
        self.refusals.connections.load(Ordering::SeqCst)
    }

    /// Peers closed at once under a [`PeerPolicy::ByGid`] server because their
    /// group is not configured or their credentials could not be read (no worker
    /// was spawned for them).
    pub fn unauthorized_peers(&self) -> u64 {
        self.refusals.unauthorized_peers.load(Ordering::SeqCst)
    }

    /// Connection workers that have started and not yet exited. A worker ends once its peer has
    /// closed (or a bound closed it); it is *reaped* from the handle list at the next accept.
    pub fn live_workers(&self) -> usize {
        self.workers.live.load(Ordering::SeqCst)
    }

    /// The length of the accept loop's handle list as of its last accept, the new connection
    /// included: finished workers are joined and dropped from it on every accept, so it never
    /// exceeds the connection bound.
    pub fn tracked_handles(&self) -> usize {
        self.workers.handles.load(Ordering::SeqCst)
    }

    /// Stop serving, close every connection, remove the socket and give the intake back (its log
    /// is released when it is dropped).
    pub fn stop(self) -> Intake {
        self.stop.store(true, Ordering::SeqCst);
        self.ticker.thread().unpark();
        // Wake the accept loop, which is blocked in accept().
        let _ = UnixStream::connect(&self.path);
        let _ = self.accept.join();
        let _ = self.ticker.join();
        let _ = std::fs::remove_file(&self.path);
        match Arc::try_unwrap(self.intake) {
            Ok(m) => m.into_inner().unwrap_or_else(|p| p.into_inner()),
            Err(_) => unreachable!("every thread holding the intake has been joined"),
        }
    }
}

fn accept_loop(
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    intake: Arc<Mutex<Intake>>,
    clock: Clock,
    limits: Limits,
    refusals: Refusals,
    workers: Workers,
) {
    // Live workers, bounded by `limits.max_connections`. On every accept the finished ones
    // are joined and dropped first, so this structure never holds more than the bound and no
    // worker thread is ever detached. Each entry keeps a clone of the stream so `stop` can
    // shut the worker down.
    let mut connections: Vec<(UnixStream, JoinHandle<()>)> = Vec::new();
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        // Reap finished workers (joining them) before deciding whether there is room.
        let mut i = 0;
        while i < connections.len() {
            if connections[i].1.is_finished() {
                let (_, worker) = connections.swap_remove(i);
                let _ = worker.join();
            } else {
                i += 1;
            }
        }
        workers.handles.store(connections.len(), Ordering::SeqCst);
        let Ok(stream) = stream else { continue };
        if connections.len() >= limits.max_connections {
            refusals.connections.fetch_add(1, Ordering::SeqCst);
            drop(stream);
            continue;
        }
        // Peer authentication, before any worker exists: under `ByGid` the peer's
        // group must be configured, and unreadable credentials refuse just like an
        // unconfigured group (fail closed). The allowed producer set rides along
        // to the worker; `AllowAll` passes `None` and reads no credentials.
        let allowed = match &workers.policy {
            PeerPolicy::AllowAll => None,
            PeerPolicy::ByGid(_) => match crate::peer::peer_cred(&stream) {
                Ok(cred) => match workers.policy.allowed_for(cred.gid) {
                    PeerAccess::AllowSet(set) => Some(std::sync::Arc::new(set)),
                    _ => {
                        refusals.unauthorized_peers.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                        continue;
                    }
                },
                Err(_) => {
                    refusals.unauthorized_peers.fetch_add(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
            },
        };
        let Ok(handle) = stream.try_clone() else {
            continue;
        };
        // The worker gets its own clone to shut down on exit; the accept loop keeps `handle`.
        let Ok(worker_handle) = stream.try_clone() else {
            continue;
        };
        let intake = intake.clone();
        let worker_refusals = refusals.clone_counters();
        // Counted in before the thread exists and out by its guard, so the count never reads
        // zero while a worker is about to run; the handle count is published before the peer
        // can have an answer.
        workers.live.fetch_add(1, Ordering::SeqCst);
        workers
            .handles
            .store(connections.len() + 1, Ordering::SeqCst);
        let live = LiveGuard(workers.live.clone());
        let worker = thread::spawn(move || {
            let _live = live;
            serve(
                stream,
                worker_handle,
                &intake,
                clock,
                limits,
                &worker_refusals,
                allowed.as_deref(),
            )
        });
        connections.push((handle, worker));
    }
    for (stream, worker) in connections {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let _ = worker.join();
    }
}

/// Serve one connection until the peer closes it, a line exceeds the bound, or a started line
/// stalls. The line is bounded *while* reading: at most `limits.max_request_line_bytes` bytes
/// of a line are ever held. Between requests there is no deadline (see [`crate::limits`]).
/// `handle` is the accept loop's clone of the same socket: the worker owns the read side, the
/// write side is a clone, and `handle` is shut down when the worker finishes so the peer sees
/// the close at once (a socket with a live clone elsewhere stays open).
fn serve(
    mut reader: UnixStream,
    handle: UnixStream,
    intake: &Mutex<Intake>,
    clock: Clock,
    limits: Limits,
    refusals: &Refusals,
    allowed: Option<&std::collections::BTreeSet<journal::record::Producer>>,
) {
    let Ok(mut writer) = reader.try_clone() else {
        let _ = handle.shutdown(std::net::Shutdown::Both);
        return;
    };
    // A peer that sends requests and never reads answers must not park this worker on a write
    // for good, holding one of the bounded connection slots: the write timeout is the stall
    // bound, for the same reason (a local producer reads its answer promptly). Set once on
    // this clone; writes on it time out where a healthy producer succeeds.
    let _ = writer.set_write_timeout(Some(limits.stall_timeout));
    let mut line: Vec<u8> = Vec::new();
    let mut carry: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        line.clear();
        match read_line_bounded(
            &mut reader,
            &mut line,
            &mut carry,
            &mut chunk,
            limits.max_request_line_bytes,
            limits.stall_timeout,
        ) {
            LineOutcome::Line => {}
            LineOutcome::EofOrError => break,
            LineOutcome::Overlong => {
                refusals.overlong.fetch_add(1, Ordering::SeqCst);
                break;
            }
            LineOutcome::Stalled => {
                refusals.stalled.fetch_add(1, Ordering::SeqCst);
                break;
            }
        }
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        // Parse (and with it enforce the batch bound) *before* taking the intake lock, so an
        // over-long batch is refused with `E-JOURNAL-BATCH` without holding the lock and
        // without materialising its elements (see `wire::parse_request`). The lock is taken
        // only to append an accepted batch, which is the single-writer serialisation the
        // lock exists for.
        let response = match wire::parse_request(text, &limits) {
            Ok(parsed) => {
                if parsed.request_name() != REQUEST {
                    wire::error_line(&format!("unknown request {:?}", parsed.request_name()))
                } else {
                    let mut guard = lock(intake);
                    parsed.append_to_for(&mut guard, allowed, clock.now())
                }
            }
            Err(e) => e.to_error_line(&limits),
        };
        if writeln!(writer, "{response}").is_err() {
            break;
        }
    }
    // Closing our clones from this side makes the peer's next read see EOF at once; the
    // accept loop's own clone is dropped when it reaps this worker.
    let _ = handle.shutdown(std::net::Shutdown::Both);
}

enum LineOutcome {
    /// A complete line (without its newline) is in the buffer.
    Line,
    /// The peer closed, or a read failed for another reason.
    EofOrError,
    /// The line exceeded the bound before its newline arrived.
    Overlong,
    /// A started line made no progress within the stall bound.
    Stalled,
}

/// Read one newline-terminated line into `line` (newline excluded), never holding more than
/// `max` bytes of it. The read deadline is set only once the line has started (some bytes
/// read, no newline yet): before that the connection may idle between requests indefinitely.
/// A line longer than `max` is `Overlong` without buffering the rest; a started line whose
/// next read times out is `Stalled`.
fn read_line_bounded(
    reader: &mut UnixStream,
    line: &mut Vec<u8>,
    carry: &mut Vec<u8>,
    chunk: &mut [u8; 8192],
    max: usize,
    stall: Duration,
) -> LineOutcome {
    // A line has started if some of it is already buffered: either bytes in `line` from an
    // earlier read, or bytes left in `carry` past a previous newline (a partial next line
    // that arrived in the same write as the previous one). Only then does the stall deadline
    // apply; between requests the connection may idle indefinitely.
    let mut started = !carry.is_empty();
    loop {
        // Drain the carry first: it holds bytes read past a previous newline. A newline in
        // it completes a line without touching the socket (and so without any deadline).
        if !carry.is_empty() {
            if let Some(pos) = carry.iter().position(|&b| b == b'\n') {
                if line.len() + pos > max {
                    return LineOutcome::Overlong;
                }
                line.extend_from_slice(&carry[..pos]);
                carry.drain(..=pos);
                return LineOutcome::Line;
            }
            if line.len() + carry.len() > max {
                return LineOutcome::Overlong;
            }
            line.extend_from_slice(carry);
            carry.clear();
            started = true;
        }
        let _ = reader.set_read_timeout(if started { Some(stall) } else { None });
        match reader.read(chunk) {
            Ok(0) => return LineOutcome::EofOrError,
            Ok(n) => {
                let data = &chunk[..n];
                if let Some(pos) = data.iter().position(|&b| b == b'\n') {
                    // Bytes after the newline belong to the next line: they stay in `carry`
                    // for the next call, counted against that line's bound when drained.
                    // The line in progress plus at most one read chunk is ever held beyond
                    // `max`, and the carry is at most the remainder of one chunk.
                    let take = &data[..pos];
                    if line.len() + take.len() > max {
                        return LineOutcome::Overlong;
                    }
                    line.extend_from_slice(take);
                    carry.extend_from_slice(&data[pos + 1..]);
                    return LineOutcome::Line;
                }
                if line.len() + data.len() > max {
                    return LineOutcome::Overlong;
                }
                line.extend_from_slice(data);
                started = true;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if started {
                    return LineOutcome::Stalled;
                }
                return LineOutcome::EofOrError;
            }
            Err(_) => return LineOutcome::EofOrError,
        }
    }
}
