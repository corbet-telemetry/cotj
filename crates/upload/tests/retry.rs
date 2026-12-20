//! The uploader bounds (J8): the stall bound on `S3Store`, no total timeout, and the
//! caller's bounded retry with backoff. All servers are loopback fakes in this file.

#![allow(clippy::unwrap_used)]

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

/// Serves `handler` on each accepted connection in its own thread, passing the request
/// bytes read so far. Returns the endpoint and the number of connections accepted.
fn serve_loop(handler: fn(std::net::TcpStream, usize, Vec<u8>)) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let n = counter.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 8192];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let nread = stream.read(&mut buf).unwrap_or(0);
                buf.truncate(nread);
                handler(stream, n, buf);
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), accepted)
}

fn never_answers(mut stream: std::net::TcpStream, _n: usize, _req: Vec<u8>) {
    // Accept, take the request, then say nothing until the client goes away.
    let mut buf = [0u8; 1];
    let _ = stream.read(&mut buf);
    std::thread::sleep(Duration::from_secs(30));
}

fn stall_first_then_ok(mut stream: std::net::TcpStream, n: usize, req: Vec<u8>) {
    if n == 0 || n == 2 {
        // Connections 0 and 2 stall (the first attempt of the checkpoint GET, then of the
        // first PUT); every retry and later call answers. `n` is the accept order, which
        // ureq's connection pool does not guarantee matches call order — but with a
        // request/response per connection on a fresh store the stalled connections are
        // exactly the ones whose answers the store waits on, and the assertion below
        // counts the waits those stalls caused, not the connection indices.
        std::thread::sleep(Duration::from_secs(30));
        return;
    }
    let text = String::from_utf8_lossy(&req);
    if text.starts_with("PUT") {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    } else {
        // GET checkpoint: no remote checkpoint yet.
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    }
    let _ = stream.flush();
}

fn trickle(mut stream: std::net::TcpStream, _n: usize, _req: Vec<u8>) {
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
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
    SLEEPS.lock().unwrap().push(d);
}

fn recording_policy(max_attempts: u32) -> RetryPolicy {
    SLEEPS.lock().unwrap().clear();
    RetryPolicy {
        max_attempts,
        backoff: backoff_after,
        sleep: record_sleep,
    }
}

fn waits_recorded() -> Vec<Duration> {
    SLEEPS.lock().unwrap().clone()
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
    let _serial = SERIAL.lock().unwrap();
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
    // The upload succeeded after stalling: at least the initial GET's retry waits once.
    // (How many later calls also stall on their first pooled connection depends on the
    // pool; the exact sequence is pinned by the persistent-stall test below.)
    let waits = waits_recorded();
    assert!(
        !waits.is_empty() && waits.iter().all(|w| *w == Duration::from_secs(1)),
        "{waits:?}"
    );
}

#[test]
fn persistent_stall_exhausts_attempts_with_the_stated_backoff() {
    let _serial = SERIAL.lock().unwrap();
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

fn tiny_signed_log(name: &str) -> std::path::PathBuf {
    use journal::record::{
        Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Text, Verdict, VerdictWord,
    };
    let dir = std::env::temp_dir().join(format!("cotjt{}-retry-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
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
