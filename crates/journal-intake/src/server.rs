//! The intake behind a local Unix socket.
//!
//! One connection can carry any number of requests, one line each ([`crate::wire`]). The writer is
//! single: connections are served by their own threads but the intake sits behind one lock, so
//! batches are appended one at a time. A second thread records gaps whose window has ended.
//!
//! The socket file is made with mode 0660: owned by the writer's user, usable by the group the
//! producers share. The writer's lock on the log (held by the [`Intake`]'s log) is what keeps two
//! writers apart, so a stale socket file left by a crash is simply replaced.

use crate::wire::handle_line;
use crate::{Intake, Moment};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// A running intake.
pub struct Server {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    intake: Arc<Mutex<Intake>>,
    accept: JoinHandle<()>,
    ticker: JoinHandle<()>,
    tick_failures: Arc<AtomicU64>,
}

impl Server {
    /// Bind `path` and serve `intake` on it. `tick` is how often the writer looks for gaps whose
    /// window has ended.
    pub fn start(path: &Path, intake: Intake, tick: Duration) -> io::Result<Server> {
        // Replace a stale socket, but never delete anything else that sits at a mistyped path.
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
        let intake = Arc::new(Mutex::new(intake));

        let accept = {
            let (stop, intake) = (stop.clone(), intake.clone());
            thread::spawn(move || accept_loop(listener, stop, intake, clock))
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
                    // A failed tick leaves the gaps pending; the next tick tries again, and the
                    // count is there for whoever watches the writer.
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
        })
    }

    /// How many ticks failed so far (gaps then stay pending until a tick succeeds).
    pub fn tick_failures(&self) -> u64 {
        self.tick_failures.load(Ordering::SeqCst)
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
) {
    let mut connections: Vec<(UnixStream, JoinHandle<()>)> = Vec::new();
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = stream else { continue };
        let Ok(handle) = stream.try_clone() else {
            continue;
        };
        let intake = intake.clone();
        let worker = thread::spawn(move || serve(stream, &intake, clock));
        connections.retain(|(_, w)| !w.is_finished());
        connections.push((handle, worker));
    }
    for (stream, worker) in connections {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let _ = worker.join();
    }
}

/// Serve one connection until the peer closes it.
fn serve(stream: UnixStream, intake: &Mutex<Intake>, clock: Clock) {
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    let mut writer = writer;
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let response = {
            let mut guard = lock(intake);
            handle_line(&mut guard, text, clock.now())
        };
        if writeln!(writer, "{response}").is_err() {
            return;
        }
    }
}
