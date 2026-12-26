//! The uploader bounds (J8): the stall bound on `S3Store`, no total timeout, and the
//! caller's bounded retry with backoff. All servers are loopback fakes in this file.

#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use upload::limits::{BACKOFF_FIRST, BACKOFF_MAX, Limits, MAX_ATTEMPTS, backoff_after};
use upload::{ObjectStore, RetryPolicy, S3Config, S3Store, StoreError, Uploader};

fn fake_store(endpoint: String, limits: Limits) -> S3Store {
    S3Store::with_limits(
        S3Config {
            endpoint,
            bucket: "bound".into(),
            prefix: String::new(),
            region: "us-east-1".into(),
            access_key: "test-access".into(),
            secret_key: "test-secret-0001".into(),
        },
        limits,
    )
}

fn fast_limits() -> Limits {
    Limits {
        connect_timeout: Duration::from_secs(2),
        stall_timeout: Duration::from_millis(300),
    }
}

/// The first line of a request (`METHOD SP path SP HTTP/1.1`), the identity of a store call for
/// the stall-on-first-attempt fake below.
fn request_line(req: &[u8]) -> String {
    String::from_utf8_lossy(req)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

/// Read a request head (through the blank line) before handing the connection to a handler. A
/// single `read` can return a partial head, which would key the stall fake on a truncated
/// request line and stall the retry as if it were a first attempt.
fn read_request_head(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 1_000_000 {
                    break;
                }
            }
        }
    }
    buf
}

/// Serves `handler` on each accepted connection in its own thread, passing the request bytes
/// read so far. The `seen` set holds every request line this server has served; handlers that
/// stall *the first request of each line* consult and extend it through the closure below, so
/// the stall is keyed by what was asked, not by accept order (ureq's connection pool does not
/// guarantee that accept order matches call order). Returns the endpoint and the number of
/// connections accepted.
fn serve_loop<F>(handler: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(std::net::TcpStream, Vec<u8>, &Arc<Mutex<HashSet<String>>>) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let seen: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            let seen = seen.clone();
            let handler = handler.clone();
            std::thread::spawn(move || {
                let buf = read_request_head(&mut stream);
                handler(stream, buf, &seen);
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), accepted)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // `into_inner` on poison: a panicking test must not poison the others sharing `SERIAL` /
    // `SLEEPS` (the flake's second failure mode was exactly that).
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn never_answers(
    mut stream: std::net::TcpStream,
    _req: Vec<u8>,
    _seen: &Arc<Mutex<HashSet<String>>>,
) {
    // Accept, take the request, then say nothing until the client goes away.
    let mut buf = [0u8; 1];
    let _ = stream.read(&mut buf);
    std::thread::sleep(Duration::from_secs(30));
}

fn stall_first_then_ok(
    mut stream: std::net::TcpStream,
    req: Vec<u8>,
    seen: &Arc<Mutex<HashSet<String>>>,
) {
    // Stall the FIRST request seen for each request line (the first attempt of the checkpoint
    // GET, then of each PUT key); retries and later calls for the same line answer. Keyed by
    // request line, not accept index, because ureq's connection pool does not guarantee accept
    // order matches call order.
    let line = request_line(&req);
    let first = {
        let mut guard = lock(seen);
        guard.insert(line.clone())
    };
    if first {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }
    if line.starts_with("PUT") {
        let _ =
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else {
        // GET checkpoint: no remote checkpoint yet.
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    let _ = stream.flush();
}

fn trickle(mut stream: std::net::TcpStream, _req: Vec<u8>, _seen: &Arc<Mutex<HashSet<String>>>) {
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
    // One body byte every half stall bound (150 ms against the 300 ms stall), far longer in
    // total than the stall bound: only a per-byte stall bound lets this succeed.
    for b in b"hello" {
        std::thread::sleep(Duration::from_millis(150));
        let _ = stream.write_all(&[*b]);
    }
    let _ = stream.flush();
}

#[test]
fn backoff_sequence_is_the_stated_one() {
    assert_eq!(backoff_after(1), Duration::from_secs(1));
    assert_eq!(backoff_after(2), Duration::from_secs(2));
    assert_eq!(backoff_after(3), Duration::from_secs(4));
    assert_eq!(backoff_after(4), BACKOFF_MAX);
    assert_eq!(backoff_after(99), BACKOFF_MAX);
    assert_eq!(BACKOFF_FIRST, Duration::from_secs(1));
    assert_eq!(MAX_ATTEMPTS, 4);
}

#[test]
fn a_silent_server_hits_the_stall_bound_within_the_stated_worst_case() {
    let (endpoint, accepted) = serve_loop(never_answers);
    let store = fake_store(endpoint, fast_limits());
    let started = Instant::now();
    let err = store.get("checkpoint").unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(err, StoreError::Transport(_)),
        "{err:?} ({elapsed:?})"
    );
    // One call in the store: it returned at about the stall bound, and accepted exactly
    // one connection (the retry loop lives in the caller, not the store).
    assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn no_total_timeout_a_trickling_body_succeeds() {
    let (endpoint, _) = serve_loop(trickle);
    let store = fake_store(endpoint, fast_limits());
    let started = Instant::now();
    let body = store.get("checkpoint").unwrap().expect("present");
    assert_eq!(body, b"hello");
    // Five bytes at half the stall bound each: total well past one stall bound.
    assert!(
        started.elapsed() > Duration::from_millis(600),
        "{:?}",
        started.elapsed()
    );
}

// ---- the caller's retry, through `Uploader::upload` on a tiny signed log ----

static SLEEPS: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
/// Serializes the two tests that record waits in `SLEEPS` (the sleep hook is a plain
/// function pointer, so the record has to be global; tests in one binary run in parallel).
static SERIAL: Mutex<()> = Mutex::new(());

fn record_sleep(d: Duration) {
    lock(&SLEEPS).push(d);
}

fn recording_policy(max_attempts: u32) -> RetryPolicy {
    lock(&SLEEPS).clear();
    RetryPolicy {
        max_attempts,
        backoff: backoff_after,
        sleep: record_sleep,
    }
}

fn waits_recorded() -> Vec<Duration> {
    lock(&SLEEPS).clone()
}

/// Answers every request with `status` (the body is empty); counts the requests seen.
fn status_server(status: u16) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let counter = counter.clone();
            std::thread::spawn(move || {
                let _ = read_request_head(&mut stream);
                counter.fetch_add(1, Ordering::SeqCst);
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    403 => "Forbidden",
                    429 => "Too Many Requests",
                    503 => "Service Unavailable",
                    _ => "Status",
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                );
                let _ = stream.flush();
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), count)
}

/// Answers the first request with 503, then 200 (for a GET and for a PUT alike).
fn fail_once_then_ok() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let calls = calls.clone();
            std::thread::spawn(move || {
                let _ = read_request_head(&mut stream);
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// One store call through `Uploader::call` over a fake answering `status`: `get` on a store
/// whose endpoint answers `status`. Returns (result is error, requests seen).
fn get_once(status: u16) -> (bool, usize) {
    let _serial = lock(&SERIAL);
    let (endpoint, count) = status_server(status);
    let store = fake_store(endpoint, fast_limits());
    let dir = tiny_signed_log("retry-status");
    let up = Uploader {
        store: &store,
        dir: dir.clone(),
        verifier: verifier(),
        origin: origin(),
        retry: recording_policy(4),
    };
    // The first store call of an upload is the remote-checkpoint GET; a non-200 answer that is
    // not retried (403, 400) fails the upload at once. Classify by whether the error is the
    // `get` status error, and count the requests the server saw.
    let err = up.upload().unwrap_err();
    let is_status = matches!(
        err,
        upload::UploadError::Store(StoreError::Status { status: s, .. }) if s == status
    );
    (is_status, count.load(Ordering::SeqCst))
}

#[test]
fn a_403_from_the_store_is_not_retried() {
    let (is_status, requests) = get_once(403);
    assert!(
        is_status,
        "403 must reach the caller as the store status error"
    );
    assert_eq!(requests, 1, "403 must be requested exactly once");
}

#[test]
fn a_400_from_the_store_is_not_retried() {
    let (is_status, requests) = get_once(400);
    assert!(is_status);
    assert_eq!(requests, 1);
}

#[test]
fn a_503_then_200_succeeds_on_retry_and_a_429_is_retried() {
    // 503 then 200: the upload's first call (checkpoint GET) is answered 503 once, then 200
    // with an empty body — which is not a signed checkpoint, so the upload then fails as a
    // remote-checkpoint error, after exactly one retry wait. What matters is the retry
    // happened (two requests, one wait) rather than failing at the 503.
    let _serial = lock(&SERIAL);
    let endpoint = fail_once_then_ok();
    let store = fake_store(endpoint, fast_limits());
    let dir = tiny_signed_log("retry-503");
    let up = Uploader {
        store: &store,
        dir: dir.clone(),
        verifier: verifier(),
        origin: origin(),
        retry: recording_policy(4),
    };
    let err = up.upload().unwrap_err();
    // The failure after the retry is the empty checkpoint, not the 503 status.
    assert!(
        matches!(err, upload::UploadError::RemoteCheckpoint(_)),
        "{err:?}"
    );
    assert_eq!(waits_recorded(), vec![Duration::from_secs(1)]);

    // 429 is retried to exhaustion like a 503: four attempts, waits 1 s, 2 s, 4 s.
    let (endpoint, count) = status_server(429);
    let store = fake_store(endpoint, fast_limits());
    let up = Uploader {
        store: &store,
        dir: dir.clone(),
        verifier: verifier(),
        origin: origin(),
        retry: recording_policy(4),
    };
    let err = up.upload().unwrap_err();
    assert!(
        matches!(
            err,
            upload::UploadError::Store(StoreError::Status { status: 429, .. })
        ),
        "{err:?}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 4);
    assert_eq!(
        waits_recorded(),
        vec![
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(4)
        ]
    );
}

#[test]
fn the_agent_carries_the_resolve_and_connect_bounds() {
    // F4: `timeout_connect` does not cover local target-hostname resolution (ureq 3.6.0:
    // `timeout_connect` starts after local resolution), so the agent must carry
    // `timeout_resolve` at the same bound. Asserted on the config, no DNS call.
    let limits = fast_limits();
    let store = fake_store("http://127.0.0.1:1".into(), limits);
    let timeouts = store.timeouts();
    assert_eq!(timeouts.resolve, Some(limits.connect_timeout));
    assert_eq!(timeouts.connect, Some(limits.connect_timeout));
}

#[test]
fn retry_policy_defaults_are_the_stated_constants() {
    let policy = RetryPolicy::default();
    assert_eq!(policy.max_attempts, MAX_ATTEMPTS);
    assert_eq!((policy.backoff)(1), Duration::from_secs(1));
    assert_eq!((policy.backoff)(2), Duration::from_secs(2));
    assert_eq!((policy.backoff)(3), Duration::from_secs(4));
}

#[test]
fn a_stalled_first_attempt_succeeds_on_retry_over_http() {
    let _serial = lock(&SERIAL);
    // First connection stalls (the store's stall bound aborts it); the retry answers.
    let (endpoint, accepted) = serve_loop(stall_first_then_ok);
    let store = fake_store(endpoint, fast_limits());
    let dir = tiny_signed_log("retry-http");
    let up = Uploader {
        store: &store,
        dir: dir.clone(),
        verifier: verifier(),
        origin: origin(),
        retry: recording_policy(4),
    };
    let uploaded = up.upload().expect("second attempt succeeds");
    assert!(uploaded.new > 0, "{uploaded:?}");
    assert!(accepted.load(Ordering::SeqCst) >= 2);
    // The fake stalls the first request of *each* request line, so every store call in this
    // upload stalls once and succeeds on its retry: one 1 s wait per call (the checkpoint GET,
    // then each PUT of the growth and the two checkpoint keys) — independent of accept order
    // and of ureq's connection pool, which is what made the accept-index version flaky.
    let waits = waits_recorded();
    assert!(
        !waits.is_empty() && waits.iter().all(|w| *w == Duration::from_secs(1)),
        "{waits:?}"
    );
    // One wait per store call: the remote-checkpoint GET plus one PUT per object written.
    assert_eq!(waits.len(), uploaded.puts + 1, "{waits:?} vs {uploaded:?}");
}

#[test]
fn persistent_stall_exhausts_attempts_with_the_stated_backoff() {
    let _serial = lock(&SERIAL);
    let (endpoint, accepted) = serve_loop(never_answers);
    let store = fake_store(endpoint, fast_limits());
    let dir = tiny_signed_log("retry-exhaust");
    let up = Uploader {
        store: &store,
        dir: dir.clone(),
        verifier: verifier(),
        origin: origin(),
        retry: recording_policy(3),
    };
    let started = Instant::now();
    let err = up.upload().unwrap_err();
    // The first store call is the remote-checkpoint GET: three attempts, waits 1 s then
    // 2 s between them (recorded, not slept), then the error reaches the caller — the
    // next upload cycle retries again.
    assert!(
        matches!(err, upload::UploadError::Store(StoreError::Transport(_))),
        "{err:?}"
    );
    assert_eq!(
        waits_recorded(),
        vec![Duration::from_secs(1), Duration::from_secs(2)]
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

// ---- a tiny signed log for the two tests above ----

fn origin() -> String {
    journal::note::origin("test")
}

fn signer() -> journal::note::Ed25519Signer {
    use sha2::{Digest, Sha256};
    let seed: [u8; 32] = Sha256::digest(b"cotj j8 fixture key, not a secret").into();
    journal::note::Ed25519Signer::from_seed(origin(), seed).unwrap()
}

fn verifier() -> journal::note::Verifier {
    journal::note::Verifier::from_vkey(&signer().vkey()).unwrap()
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testsupport/folders.rs"
));

fn tiny_signed_log(name: &str) -> std::path::PathBuf {
    use journal::record::{
        Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Text, Verdict, VerdictWord,
    };
    let dir = std::env::temp_dir().join(format!("cotjt{}-retry-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    gone_with_the_test(&dir);
    let mut log = store::FsLog::open(&dir, &origin()).unwrap();
    let batch: Vec<Vec<u8>> = (1..=3u64)
        .map(|seq| {
            Record {
                schema: Schema,
                producer: Producer::R,
                producer_seq: JsInt::new(seq).unwrap(),
                service: Ident::new("svc.a").unwrap(),
                at_ns: Nanos(1_766_102_400_000_000_000 + seq),
                recorded_at_ns: Nanos(1_766_102_400_500_000_000 + seq),
                refs: vec![],
                body: Body::Verdict(Verdict {
                    from: None,
                    to: VerdictWord::Healthy,
                    reason: Text::new("ok").unwrap(),
                    generation: Hex32(journal::Hash([1; 32])),
                }),
            }
            .canonical_bytes()
            .unwrap()
        })
        .collect();
    log.append(&batch).unwrap();
    log.sign_head(&signer()).unwrap();
    dir
}
