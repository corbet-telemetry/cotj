//! Slice J4: the object-store upload and `cotj verify` over the uploaded store.
//!
//! Every case runs over the in-memory fake, and again over a real S3-compatible server (MinIO,
//! started locally with versioning and a compliance-mode object lock) when `COT_MINIO_BIN` names
//! its binary; without it the MinIO runs are skipped. The tests share one server, each under a
//! prefix of its own. It listens on localhost only, with its web console off, its data directory
//! is inside the build's temporary directory, and its credentials are made up here. Nothing in
//! this file contacts anything else.

#![allow(clippy::unwrap_used)]

use journal::note::{Checkpoint, Ed25519Signer, Verifier, origin, sign_checkpoint};
use journal::record::{
    Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Text, Verdict, VerdictWord,
};
use journal::tile;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};
use store::FsLog;
use upload::{
    FailAfter, MemStore, ObjectStore, RetryPolicy, S3Config, S3Store, StoreError, UploadError,
    Uploader,
};
use verify::{Config, ObjectSource, Reason, verify};

fn log_origin() -> String {
    origin("test")
}

/// A fixed fixture key (never a real key).
fn signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj j4 fixture key, not a secret").into();
    Ed25519Signer::from_seed(log_origin(), seed).unwrap()
}

fn verifier() -> Verifier {
    Verifier::from_vkey(&signer().vkey()).unwrap()
}

fn config() -> Config {
    Config {
        origin: log_origin(),
        verifier: verifier(),
        check_records: true,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn verdict(seq: u64) -> Vec<u8> {
    verdict_saying(seq, "first")
}

/// The same record with another reason: a log made of these has the same shape and another tree.
fn verdict_saying(seq: u64, reason: &str) -> Vec<u8> {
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
            reason: Text::new(reason).unwrap(),
            generation: Hex32(journal::Hash([1; 32])),
        }),
    }
    .canonical_bytes()
    .unwrap()
}

/// A log on disk that grows in signed steps: `step(n)` appends records up to `n` and signs.
struct Local {
    dir: PathBuf,
    log: FsLog,
}

impl Local {
    fn new(name: &str) -> Local {
        let dir = scratch(name);
        let log = FsLog::open(&dir, &log_origin()).unwrap();
        Local { dir, log }
    }

    /// Appends records so that the log has `size` entries, and signs the head.
    fn step(&mut self, size: u64) {
        let have = self.log.head().map_or(0, |h| h.size);
        let batch: Vec<Vec<u8>> = (have + 1..=size).map(verdict).collect();
        self.log.append(&batch).unwrap();
        self.log.sign_head(&signer()).unwrap();
    }

    /// Like `step`, for a log that differs from the ordinary one in every record.
    fn step_forked(&mut self, size: u64) {
        let have = self.log.head().map_or(0, |h| h.size);
        let batch: Vec<Vec<u8>> = (have + 1..=size)
            .map(|n| verdict_saying(n, "forked"))
            .collect();
        self.log.append(&batch).unwrap();
        self.log.sign_head(&signer()).unwrap();
    }

    /// Appends records without signing: the durable head runs ahead of the signature.
    fn grow_unsigned(&mut self, size: u64) {
        let have = self.log.head().map_or(0, |h| h.size);
        let batch: Vec<Vec<u8>> = (have + 1..=size).map(verdict).collect();
        self.log.append(&batch).unwrap();
    }

    fn uploader<'a, S: ObjectStore>(&self, store: &'a S) -> Uploader<'a, S> {
        // One attempt: the `FailAfter` cases below count writes up to a kill, so a retry
        // would blur exactly where the kill landed. (Retry itself is tested in
        // `upload/tests/retry.rs`.)
        Uploader {
            store,
            dir: self.dir.clone(),
            verifier: verifier(),
            origin: log_origin(),
            retry: RetryPolicy {
                max_attempts: 1,
                ..RetryPolicy::default()
            },
        }
    }

    fn file(&self, rel: &str) -> Vec<u8> {
        fs::read(self.dir.join(rel)).unwrap()
    }
}

fn clean<S: ObjectStore>(store: &S) -> verify::Report {
    let report = verify(&ObjectSource(store), &config()).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    report
}

/// The per-size checkpoints reported as `signing_incomplete` notes.
fn incomplete(report: &verify::Report) -> Vec<String> {
    report
        .notes
        .iter()
        .filter(|n| n.reason == Reason::SigningIncomplete)
        .map(|n| n.detail.split(' ').next().unwrap().to_string())
        .collect()
}

fn reasons<S: ObjectStore>(store: &S) -> Vec<Reason> {
    verify(&ObjectSource(store), &config()).unwrap().reasons()
}

// ---- the stores: a fake, and MinIO when COT_MINIO_BIN is set ----

const ACCESS: &str = "cotj-test-access";
const SECRET: &str = "cotj-test-secret-0001";
const BUCKET: &str = "cotj-evidence";

/// A MinIO server on localhost with one bucket that has versioning and a compliance-mode lock.
struct Minio {
    child: Child,
    port: u16,
    next: AtomicUsize,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Minio {
    /// The server every test of this program shares, or `None` when `COT_MINIO_BIN` is not set.
    /// The tests run side by side, so a server per test means servers started side by side, and
    /// a port that one start has probed and released can be taken by another before the first
    /// one's server binds it. One server at a time cannot meet that.
    fn shared() -> Option<Arc<Minio>> {
        static SERVER: Mutex<Weak<Minio>> = Mutex::new(Weak::new());
        let bin = std::env::var("COT_MINIO_BIN").ok()?;
        // a test that panicked while starting must show its own message, not a poisoned lock
        let mut server = SERVER.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = server.upgrade() {
            return Some(running);
        }
        let started = Arc::new(Minio::start(&bin));
        *server = Arc::downgrade(&started);
        Some(started)
    }

    /// Starts a server and makes its bucket.
    fn start(bin: &str) -> Minio {
        // A port is free when probed, not reserved: a program outside this one can still take
        // it, and then our server says so and exits. Only that is worth another port.
        for _ in 0..3 {
            if let Some(server) = Minio::start_on(bin, free_port()) {
                server.make_bucket();
                return server;
            }
        }
        panic!("MinIO found its port taken three times")
    }

    /// A server on this port, or `None` when the port is taken. What answers on a port proves
    /// nothing about whose it is, so the server counts as up only when our own process says
    /// that it serves there.
    fn start_on(bin: &str, port: u16) -> Option<Minio> {
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        let dir = scratch(&format!("minio-{}", STARTS.fetch_add(1, Ordering::SeqCst)));
        let said = dir.join("minio.log");
        let log = fs::File::create(&said).unwrap();
        let child = Command::new(bin)
            .arg("server")
            .arg(dir.join("data"))
            .arg("--address")
            .arg(format!("127.0.0.1:{port}"))
            .env("MINIO_ROOT_USER", ACCESS)
            .env("MINIO_ROOT_PASSWORD", SECRET)
            // no web console: the tests never use it, and it is a second port that answers
            // 200 to any health check and 400 to any S3 request
            .env("MINIO_BROWSER", "off")
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        // from here on, dropping `server` ends the process, also when a check below fails
        let mut server = Minio {
            child,
            port,
            next: AtomicUsize::new(0),
        };
        let serving = format!("API: http://127.0.0.1:{port}");
        let up = Instant::now();
        loop {
            // asked before the log is read, so that the log of an ended process is complete
            let ended = server.child.try_wait().unwrap();
            let text = String::from_utf8_lossy(&fs::read(&said).unwrap()).into_owned();
            if let Some(status) = ended {
                assert!(
                    text.contains("port is already in use"),
                    "MinIO ended ({status}): {text}"
                );
                return None;
            }
            if text.contains(&serving) {
                return Some(server);
            }
            assert!(
                up.elapsed() < Duration::from_secs(60),
                "MinIO did not start: {text}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The bucket, with versioning and a default compliance-mode object lock.
    fn make_bucket(&self) {
        let admin = self.store("");
        let up = Instant::now();
        // it may serve before it takes writes: retry while it says "not initialized" (503)
        let r = loop {
            let r = admin
                .request(
                    "PUT",
                    None,
                    &[],
                    &[("x-amz-bucket-object-lock-enabled".into(), "true".into())],
                    &[],
                )
                .unwrap();
            if r.status != 503 {
                break r;
            }
            assert!(
                up.elapsed() < Duration::from_secs(60),
                "MinIO did not initialize"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let lock = br#"<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#;
        let r = admin
            .request(
                "PUT",
                None,
                &[("object-lock".into(), String::new())],
                &[],
                lock,
            )
            .unwrap();
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }

    /// A store under a prefix of its own, so cases do not meet.
    fn store(&self, prefix: &str) -> S3Store {
        S3Store::new(S3Config {
            endpoint: format!("http://127.0.0.1:{}", self.port),
            bucket: BUCKET.into(),
            prefix: prefix.into(),
            region: "us-east-1".into(),
            access_key: ACCESS.into(),
            secret_key: SECRET.into(),
        })
    }

    fn fresh(&self) -> S3Store {
        self.store(&format!("log{}", self.next.fetch_add(1, Ordering::SeqCst)))
    }
}

impl Drop for Minio {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs `case` over the fake, and over MinIO when it is available.
fn on_every_store(name: &str, case: impl Fn(&dyn Fn() -> Box<dyn ObjectStore>, &str)) {
    case(&|| Box::new(MemStore::new()), &format!("{name}-mem"));
    if let Some(minio) = Minio::shared() {
        case(&|| Box::new(minio.fresh()), &format!("{name}-minio"));
    }
}

/// A port somebody else holds is reported as taken, whoever answers on it: the stranger here
/// says 200 to everything, as another server's web console does to the health check.
#[test]
fn a_port_that_somebody_else_answers_on_is_not_our_server() {
    let Ok(bin) = std::env::var("COT_MINIO_BIN") else {
        return;
    };
    let stranger = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = stranger.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in stranger.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    assert!(Minio::start_on(&bin, port).is_none());
}

// ---- the cases of the J4 row ----

/// Section 3's layout and order: every tile and bundle of the signed size, partial ones included,
/// each under its own key; per-size checkpoint and `checkpoint` last, and in that order.
#[test]
fn the_layout_and_the_order_of_section_3() {
    on_every_store("layout", |mk, tag| {
        let mut local = Local::new(&format!("layout-{tag}"));
        let remote = mk();
        let mut sizes = vec![];
        for size in [100, 300, 600] {
            local.step(size);
            let up = local.uploader(&remote).upload().unwrap();
            assert_eq!((up.old, up.new), (sizes.last().copied().unwrap_or(0), size));
            sizes.push(size);
            clean(&remote);
        }
        // every file the local log has, up to the last signed size, is there with the same bytes
        let mut want: Vec<String> = vec!["checkpoint".into()];
        want.extend(sizes.iter().map(|s| format!("checkpoints/{s}")));
        let mut prev = 0;
        for size in &sizes {
            want.extend(tile::growth(prev, *size).iter().map(|t| t.path()));
            prev = *size;
        }
        want.sort();
        want.dedup();
        assert_eq!(remote.list("").unwrap(), want);
        for key in &want {
            assert_eq!(remote.get(key).unwrap().unwrap(), local.file(key), "{key}");
        }
        // partial tiles of older sizes are there under their own keys
        assert!(want.contains(&"tile/0/000.p/100".to_string()), "{want:?}");
        assert!(
            want.contains(&"tile/entries/001.p/44".to_string()),
            "{want:?}"
        );
    });
}

/// Tiles and bundles before the checkpoint that covers them: on the fake the write order is
/// recorded, so it can be read off.
#[test]
fn tiles_come_before_the_per_size_checkpoint_and_that_before_checkpoint() {
    let mut local = Local::new("order");
    let remote = MemStore::new();
    local.step(300);
    local.uploader(&remote).upload().unwrap();
    let order = remote.order();
    let n = order.len();
    assert_eq!(order[n - 2], "checkpoints/300");
    assert_eq!(order[n - 1], "checkpoint");
    assert!(order[..n - 2].iter().all(|k| k.starts_with("tile/")));
    assert_eq!(order.len() - 2, tile::growth(0, 300).len());
}

/// It uploads only growth(old, new) between SIGNED sizes, never files beyond a signed checkpoint:
/// the head runs ahead of its signature, and a crashed write left debris on disk.
#[test]
fn only_growth_between_signed_sizes_and_never_files_beyond() {
    on_every_store("growth", |mk, tag| {
        let mut local = Local::new(&format!("growth-{tag}"));
        let remote = mk();
        local.step(300);
        local.uploader(&remote).upload().unwrap();
        // the head moves to 700 but is not signed; a crash left a stray partial tile too
        local.grow_unsigned(700);
        fs::write(local.dir.join("tile/0/002.p/99"), vec![9u8; 99 * 32]).unwrap();
        let again = local.uploader(&remote).upload().unwrap();
        assert_eq!(
            again.puts, 0,
            "nothing signed beyond 300: nothing to upload"
        );
        let keys = remote.list("tile/").unwrap();
        assert!(!keys.contains(&"tile/0/002.p/99".to_string()));
        assert!(!keys.iter().any(|k| k.contains("tile/0/002")), "{keys:?}");
        // signing 700 uploads exactly growth(300, 700), the debris still stays behind
        local.log.sign_head(&signer()).unwrap();
        let up = local.uploader(&remote).upload().unwrap();
        assert_eq!((up.old, up.new), (300, 700));
        assert_eq!(up.puts, tile::growth(300, 700).len() + 2);
        let keys = remote.list("tile/").unwrap();
        assert!(!keys.contains(&"tile/0/002.p/99".to_string()));
        clean(&remote);
    });
}

/// A kill at any point of an upload leaves a remote that verifies, and the next upload completes
/// it. Tried at every write index of the first upload and of a later one.
#[test]
fn a_kill_at_any_write_leaves_a_consistent_remote_and_the_next_upload_completes_it() {
    on_every_store("kill", |mk, tag| {
        for (first, second) in [(0u64, 300u64), (100, 300)] {
            // how many writes the interrupted upload needs
            let total = tile::growth(first, second).len() + 2;
            for k in 0..=total {
                let mut local = Local::new(&format!("kill-{tag}-{first}-{k}"));
                let remote = mk();
                if first > 0 {
                    local.step(first);
                    local.uploader(&remote).upload().unwrap();
                }
                local.step(second);
                let killed = FailAfter::new(&remote, k);
                let result = local.uploader(&killed).upload();
                if k < total {
                    assert!(matches!(
                        result,
                        Err(UploadError::Store(StoreError::Killed(_)))
                    ));
                } else {
                    result.unwrap();
                }
                // whatever state it was left in, the remote verifies (a remote that no
                // checkpoint reached yet has no log to verify: `checkpoint_missing`, with any
                // tiles it holds listed as pending)
                let report = verify(&ObjectSource(&remote), &config()).unwrap();
                if first == 0 && k <= total - 2 {
                    assert_eq!(report.reasons(), [Reason::CheckpointMissing]);
                    local.uploader(&remote).upload().unwrap();
                    clean(&remote);
                    continue;
                }
                assert!(
                    report.findings.is_empty(),
                    "first {first}, killed after {k} of {total} writes: {:?}",
                    report.findings
                );
                let tiles_only = k > 0 && k <= total - 2;
                if tiles_only {
                    assert!(!report.pending_tiles.is_empty(), "k {k}");
                }
                // the next upload completes it
                let rest = local.uploader(&remote).upload().unwrap();
                assert_eq!(rest.new, second);
                let report = clean(&remote);
                assert!(report.pending_tiles.is_empty());
                assert_eq!(report.size, Some(second));
                // nothing was lost: every key holds the local bytes in every version, and a key
                // written twice has two versions
                for key in remote.list("").unwrap() {
                    let versions = remote.versions(&key).unwrap();
                    assert!(!versions.is_empty());
                    if key != "checkpoint" {
                        assert!(versions.iter().all(|v| *v == local.file(&key)), "{key}");
                    }
                }
                if k > 0 && k < total {
                    // the first key written before the kill was written again
                    let first_key = if first == 0 && k == total - 1 {
                        "checkpoints/300".to_string()
                    } else {
                        tile::growth(first, second)[0].path()
                    };
                    assert_eq!(remote.versions(&first_key).unwrap().len(), 2, "{first_key}");
                }
            }
        }
    });
}

/// A second upload of a key makes a new version, never a lost one.
#[test]
fn a_second_upload_of_a_key_is_a_new_version_never_a_lost_one() {
    on_every_store("versions", |mk, _| {
        let remote = mk();
        remote.put("tile/0/000", b"first").unwrap();
        remote.put("tile/0/000", b"second").unwrap();
        remote.put("tile/0/001", b"other").unwrap();
        assert_eq!(
            remote.versions("tile/0/000").unwrap(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(remote.get("tile/0/000").unwrap().unwrap(), b"second");
        // a key that is a prefix of another does not borrow its versions
        assert_eq!(remote.versions("tile/0/00").unwrap().len(), 0);
        assert_eq!(remote.versions("tile/0/001").unwrap().len(), 1);
        assert_eq!(remote.get("tile/missing").unwrap(), None);
    });
}

/// With the versioned store, cotj verify checks EVERY `checkpoint` version: it needs its
/// per-size file and must be a prefix of the tree; their order shows a rollback.
#[test]
fn every_checkpoint_version_is_checked() {
    on_every_store("chain", |mk, tag| {
        let mut local = Local::new(&format!("chain-{tag}"));
        let remote = mk();
        for size in [100, 300, 600] {
            local.step(size);
            local.uploader(&remote).upload().unwrap();
        }
        let report = clean(&remote);
        assert_eq!(report.size, Some(600));
        assert_eq!(remote.versions("checkpoint").unwrap().len(), 3);

        let forged = |size: u64, root: u8| {
            sign_checkpoint(
                &Checkpoint {
                    origin: log_origin(),
                    size,
                    root: journal::Hash([root; 32]),
                },
                &signer(),
            )
            .unwrap()
            .into_bytes()
        };
        // a rollback: an older signed checkpoint put again as the newest version
        let r = mk();
        copy_all(&*remote, &*r);
        r.put("checkpoint", &local.file("checkpoints/100")).unwrap();
        assert!(
            reasons(&r).contains(&Reason::RolledBack),
            "{:?}",
            reasons(&r)
        );

        // a version of a size that was never listed per size
        let r = mk();
        copy_all(&*remote, &*r);
        r.put("checkpoint", &forged(700, 7)).unwrap();
        assert!(
            reasons(&r).contains(&Reason::CheckpointUnlisted),
            "{:?}",
            reasons(&r)
        );

        // a version whose root differs from its per-size file
        let r = mk();
        copy_all(&*remote, &*r);
        r.put("checkpoint", &forged(600, 7)).unwrap();
        assert!(reasons(&r).contains(&Reason::Fork), "{:?}", reasons(&r));

        // a forked history: an older size with another root, in per-size file and version alike
        let r = mk();
        copy_all(&*remote, &*r);
        r.put("checkpoints/100", &forged(100, 7)).unwrap();
        r.put("checkpoint", &forged(100, 7)).unwrap();
        assert!(reasons(&r).contains(&Reason::Fork), "{:?}", reasons(&r));
    });
}

/// What a store holds: every key with all its versions.
fn snapshot(store: &dyn ObjectStore) -> Vec<(String, Vec<Vec<u8>>)> {
    store
        .list("")
        .unwrap()
        .into_iter()
        .map(|k| {
            let v = store.versions(&k).unwrap();
            (k, v)
        })
        .collect()
}

/// Copies every key and every version of `from` into `to` (oldest first).
fn copy_all(from: &dyn ObjectStore, to: &dyn ObjectStore) {
    for key in from.list("").unwrap() {
        for v in from.versions(&key).unwrap() {
            to.put(&key, &v).unwrap();
        }
    }
}

/// A kill between the two checkpoint writes (per-size written, `checkpoint` not) and a first
/// upload cut before `checkpoint` ever existed both read as pending, not as a rollback or a
/// missing checkpoint; a rollback by order is still caught (above).
#[test]
fn the_checkpoint_may_lag_the_per_size_file_only_in_a_staged_store() {
    let mut local = Local::new("lag");
    let remote = MemStore::new();
    local.step(100);
    local.uploader(&remote).upload().unwrap();
    local.step(300);
    let total = tile::growth(100, 300).len() + 2;
    let killed = FailAfter::new(&remote, total - 1);
    assert!(local.uploader(&killed).upload().is_err());
    assert!(remote.get("checkpoints/300").unwrap().is_some());
    assert_eq!(
        verify(&ObjectSource(&remote), &config()).unwrap().size,
        Some(300)
    );
    let report = clean(&remote);
    assert_eq!(incomplete(&report), ["checkpoints/300"]);
    assert!(report.pending_tiles.is_empty());
    // the next upload finishes the signing
    local.uploader(&remote).upload().unwrap();
    assert!(incomplete(&clean(&remote)).is_empty());

    // a first upload cut after `checkpoints/<n>` but before `checkpoint` ever existed
    let mut first = Local::new("lag-first");
    let remote = MemStore::new();
    first.step(100);
    let total = tile::growth(0, 100).len() + 2;
    assert!(
        first
            .uploader(&FailAfter::new(&remote, total - 1))
            .upload()
            .is_err()
    );
    assert!(remote.get("checkpoint").unwrap().is_none());
    let report = clean(&remote);
    assert_eq!(incomplete(&report), ["checkpoints/100"]);
    assert_eq!(report.size, Some(100));
}

/// A per-size checkpoint above `checkpoint` is verified as an extension of the log, not trusted
/// because it is pending: one whose tiles belong to another history is a finding.
#[test]
fn a_signing_incomplete_size_must_extend_the_signed_log() {
    let mut local = Local::new("ext");
    let mut other = Local::new("ext-forked");
    let remote = MemStore::new();
    local.step(100);
    local.uploader(&remote).upload().unwrap();
    other.step_forked(300);
    // the forked log's growth and per-size checkpoint, but no `checkpoint`
    for id in tile::all_for_size(300) {
        remote.put(&id.path(), &other.file(&id.path())).unwrap();
    }
    remote
        .put("checkpoints/300", &other.file("checkpoints/300"))
        .unwrap();
    let r = reasons(&remote);
    assert!(!r.is_empty(), "a forked extension passed");
    // an honest extension of the same shape passes
    let remote = MemStore::new();
    local.uploader(&remote).upload().unwrap();
    local.step(300);
    let killed = FailAfter::new(&remote, tile::growth(100, 300).len() + 1);
    assert!(local.uploader(&killed).upload().is_err());
    let report = clean(&remote);
    assert_eq!(incomplete(&report), ["checkpoints/300"]);
    // a second upload cut short the same way, before the first was finished (it starts from
    // `checkpoint` again): two per-size checkpoints ahead are two notes, not a rollback
    local.step(600);
    let total = tile::growth(100, 600).len() + 2;
    assert!(
        local
            .uploader(&FailAfter::new(&remote, total - 1))
            .upload()
            .is_err()
    );
    let report = clean(&remote);
    assert_eq!(incomplete(&report), ["checkpoints/300", "checkpoints/600"]);
    local.uploader(&remote).upload().unwrap();
    assert!(incomplete(&clean(&remote)).is_empty());
}

/// The uploader refuses to run over a remote it cannot trust.
#[test]
fn the_uploader_refuses_a_remote_that_is_ahead_forked_or_unreadable() {
    let mut local = Local::new("refuse");
    let remote = MemStore::new();
    local.step(300);
    local.uploader(&remote).upload().unwrap();
    // a second, shorter local log with the same key: the remote is ahead
    let mut other = Local::new("refuse-short");
    other.step(100);
    assert!(matches!(
        other.uploader(&remote).upload(),
        Err(UploadError::RemoteAhead {
            local: 100,
            remote: 300
        })
    ));
    // the same size with another root
    let fork = MemStore::new();
    fork.put(
        "checkpoint",
        sign_checkpoint(
            &Checkpoint {
                origin: log_origin(),
                size: 300,
                root: journal::Hash([7; 32]),
            },
            &signer(),
        )
        .unwrap()
        .as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        local.uploader(&fork).upload(),
        Err(UploadError::Fork(300))
    ));
    // a remote checkpoint nobody signed
    let bad = MemStore::new();
    bad.put("checkpoint", b"garbage").unwrap();
    assert!(matches!(
        local.uploader(&bad).upload(),
        Err(UploadError::RemoteCheckpoint(_))
    ));
    // nothing signed locally yet
    let empty = Local::new("refuse-empty");
    assert!(matches!(
        empty.uploader(&MemStore::new()).upload(),
        Err(UploadError::LocalCheckpoint(_))
    ));
    // an upload that has nothing new writes nothing
    let up = local.uploader(&remote).upload().unwrap();
    assert_eq!((up.old, up.new, up.puts), (300, 300, 0));
}

/// A local log that is not the remote's log is refused before anything is written, whatever the
/// sizes (the remote one is shorter), and the remote is left as it was.
#[test]
fn a_fork_is_refused_before_anything_is_written() {
    on_every_store("fork", |mk, tag| {
        let mut local = Local::new(&format!("fork-{tag}"));
        let mut forked = Local::new(&format!("fork-{tag}-other"));
        for old in [100u64, 256, 300] {
            let remote = mk();
            local.step(old);
            local.uploader(&remote).upload().unwrap();
            let before = snapshot(&*remote);
            forked.step_forked(old + 400);
            match forked.uploader(&remote).upload() {
                Err(UploadError::Fork(n)) => assert_eq!(n, old),
                other => panic!("old {old}: {other:?}"),
            }
            assert_eq!(snapshot(&*remote), before, "old {old}: the remote changed");
            forked = Local::new(&format!("fork-{tag}-other-{old}"));
        }
    });
}

/// The fork check's root comes from the stored subtree hashes: for every kind of remote size (the
/// binary shapes around tile and level boundaries) the honest local log is accepted, and a
/// forked one is refused.
#[test]
fn the_fork_check_root_matches_the_tree_at_every_shape_of_size() {
    let sizes = [
        1u64, 2, 3, 7, 8, 100, 255, 256, 257, 300, 511, 512, 513, 1000, 4097, 65_535, 65_536,
        65_537,
    ];
    let mut local = Local::new("shapes");
    let mut forked = Local::new("shapes-forked");
    let top = 66_000u64;
    for size in sizes {
        local.step(size);
    }
    local.step(top);
    forked.step_forked(65_537);
    forked.step_forked(top);
    for size in sizes {
        let remote = MemStore::new();
        remote
            .put("checkpoint", &local.file(&format!("checkpoints/{size}")))
            .unwrap();
        // the honest local log is accepted: the upload goes through
        let up = local.uploader(&remote).upload().unwrap();
        assert_eq!((up.old, up.new), (size, top), "size {size}");
        // the forked one is refused with the remote untouched
        let remote = MemStore::new();
        remote
            .put("checkpoint", &local.file(&format!("checkpoints/{size}")))
            .unwrap();
        let before = snapshot(&remote);
        assert!(
            matches!(forked.uploader(&remote).upload(), Err(UploadError::Fork(n)) if n == size),
            "size {size}"
        );
        assert_eq!(snapshot(&remote), before);
    }
}

/// The stray-tile scan lists only keys at the end of the log: the number of keys it reads does
/// not grow with the signed history before the last tile.
#[test]
fn the_stray_scan_skips_what_the_signed_size_already_covers() {
    on_every_store("scan", |mk, tag| {
        let mut local = Local::new(&format!("scan-{tag}"));
        let remote = mk();
        for size in (1..=12u64).map(|n| n * 300) {
            local.step(size);
            local.uploader(&remote).upload().unwrap();
        }
        let tiles = remote.list("tile/").unwrap().len();
        let counted = Counting::new(&*remote);
        let report = verify(&ObjectSource(&counted), &config()).unwrap();
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(counted.after_calls.get() > 0, "start-after was never used");
        assert!(
            counted.keys.get() < tiles / 2,
            "listed {} of {tiles} tile keys",
            counted.keys.get()
        );
        // what lies beyond is still found: a tile an upload wrote past the last checkpoint
        local.step(3900);
        let killed = FailAfter::new(&remote, 2);
        assert!(local.uploader(&killed).upload().is_err());
        let report = clean(&remote);
        assert!(!report.pending_tiles.is_empty());
    });
}

/// Past 1000 tiles the names have two path components (`x001/000`); the scan still reads only
/// the end of the log, finds a tile an upload left beyond it, and the fork check still works.
#[test]
fn the_scan_works_past_one_thousand_tiles() {
    let mut local = Local::new("scan-deep");
    let remote = MemStore::new();
    let size = 257_000u64; // 1004 level 0 tiles: index 1003 is `x001/003.p/..`
    local.step(size);
    local.uploader(&remote).upload().unwrap();
    let config = Config {
        check_records: false,
        ..config()
    };
    let tiles = remote.list("tile/").unwrap().len();
    assert!(tiles > 2000, "{tiles}");
    let counted = Counting::new(&remote);
    let report = verify(&ObjectSource(&counted), &config).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(counted.after_calls.get() > 0);
    assert!(
        counted.keys.get() < 300,
        "listed {} of {tiles}",
        counted.keys.get()
    );
    // an upload killed after some tiles of the next growth leaves them beyond the covered size
    local.step(size + 600);
    let killed = FailAfter::new(&remote, 3);
    assert!(local.uploader(&killed).upload().is_err());
    let counted = Counting::new(&remote);
    let report = verify(&ObjectSource(&counted), &config).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(!report.pending_tiles.is_empty());
    assert!(counted.keys.get() < 300, "listed {}", counted.keys.get());
    // and the fork check reads the local tiles only for the root at the remote size
    local.uploader(&remote).upload().unwrap();
    clean(&remote);
}

/// Counts the keys a listing returns (and the `start-after` calls).
struct Counting<'a> {
    inner: &'a dyn ObjectStore,
    keys: std::cell::Cell<usize>,
    after_calls: std::cell::Cell<usize>,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Counting<'a> {
        Counting {
            inner,
            keys: 0.into(),
            after_calls: 0.into(),
        }
    }
}

impl ObjectStore for Counting<'_> {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.inner.put(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let out = self.inner.list(prefix)?;
        self.keys.set(self.keys.get() + out.len());
        Ok(out)
    }
    fn list_after(&self, prefix: &str, start_after: &str) -> Result<Vec<String>, StoreError> {
        let out = self.inner.list_after(prefix, start_after)?;
        self.keys.set(self.keys.get() + out.len());
        self.after_calls.set(self.after_calls.get() + 1);
        Ok(out)
    }
    fn versions(&self, key: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        self.inner.versions(key)
    }
}

/// The command line reads the store too: exit 0 on the uploaded log, and 1 once a tile is altered.
#[test]
fn the_command_line_reads_the_object_store() {
    let Some(minio) = Minio::shared() else {
        return;
    };
    let mut local = Local::new("cli");
    let remote = minio.store("cli-log");
    local.step(100);
    local.uploader(&remote).upload().unwrap();
    local.step(300);
    local.uploader(&remote).upload().unwrap();
    let run = |remote_prefix: &str| {
        let args: Vec<String> = [
            "--vkey",
            &signer().vkey(),
            "--s3",
            &format!("http://127.0.0.1:{}", minio.port),
            "--bucket",
            BUCKET,
            "--prefix",
            remote_prefix,
        ]
        .iter()
        .map(|a| (*a).to_string())
        .collect();
        let env = |name: &str| match name {
            "COT_S3_ACCESS_KEY" => Some(ACCESS.to_string()),
            "COT_S3_SECRET_KEY" => Some(SECRET.to_string()),
            _ => None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = verify::cli::run(&args, &env, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap())
    };
    let (code, out) = run("cli-log");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("consistent\tsize 300"));
    // the writer (or whoever holds its credential) uploads an altered tile as a new version
    let mut tile = local.file("tile/0/000");
    tile[40] ^= 1;
    remote.put("tile/0/000", &tile).unwrap();
    let (code, out) = run("cli-log");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("root_mismatch"));
    // a prefix with nothing in it has no checkpoint
    let (code, out) = run("nothing-here");
    assert_eq!(code, 1, "{out}");
}

/// The store the evidence needs: versioning and a compliance-mode lock. A version of an uploaded
/// key cannot be deleted by the credential that wrote it (cut 3, Open 3).
#[test]
fn the_server_keeps_every_version_locked() {
    let Some(minio) = Minio::shared() else {
        return;
    };
    let remote = minio.store("lock-log");
    remote.put("checkpoint", b"one").unwrap();
    remote.put("checkpoint", b"two").unwrap();
    // list the versions and try to delete the oldest
    let r = remote
        .request(
            "GET",
            None,
            &[
                ("versions".into(), String::new()),
                ("prefix".into(), "lock-log/checkpoint".into()),
            ],
            &[],
            &[],
        )
        .unwrap();
    let xml = String::from_utf8(r.body).unwrap();
    let ids: Vec<&str> = xml
        .split("<VersionId>")
        .skip(1)
        .map(|s| s.split("</VersionId>").next().unwrap())
        .collect();
    assert_eq!(ids.len(), 2, "{xml}");
    for id in ids {
        let r = remote
            .request(
                "DELETE",
                Some("checkpoint"),
                &[("versionId".into(), id.to_string())],
                &[],
                &[],
            )
            .unwrap();
        // MinIO answers 400 "Object is WORM protected"; other stores say 403
        assert!(
            r.status == 400 || r.status == 403,
            "{} {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        );
    }
    assert_eq!(remote.versions("checkpoint").unwrap().len(), 2);
}

/// `cotj verify --s3 ... --write-result` writes `verify/<size>.json` into MinIO and reads it back
/// verbatim for both consistent and inconsistent runs, and writes nothing when no checkpoint exists.
#[test]
fn the_command_line_writes_verify_result_to_minio() {
    let Some(minio) = Minio::shared() else {
        return;
    };
    let mut local = Local::new("cli-res");
    let remote = minio.store("res-log");
    local.step(100);
    local.uploader(&remote).upload().unwrap();
    local.step(300);
    local.uploader(&remote).upload().unwrap();
    let run = |remote_prefix: &str| {
        let args: Vec<String> = [
            "--vkey",
            &signer().vkey(),
            "--s3",
            &format!("http://127.0.0.1:{}", minio.port),
            "--bucket",
            BUCKET,
            "--prefix",
            remote_prefix,
            "--write-result",
        ]
        .iter()
        .map(|a| (*a).to_string())
        .collect();
        let env = |name: &str| match name {
            "COT_S3_ACCESS_KEY" => Some(ACCESS.to_string()),
            "COT_S3_SECRET_KEY" => Some(SECRET.to_string()),
            _ => None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = verify::cli::run(&args, &env, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    };

    // Consistent run writes verify/300.json with consistent: true and findings: []
    let (code, out, err) = run("res-log");
    assert_eq!(code, 0, "out={out} err={err}");
    assert_eq!(err, "");
    assert!(out.contains("consistent\tsize 300\n"), "{out}");
    assert!(out.contains("result_written\tverify/300.json\n"), "{out}");
    let raw = remote.get("verify/300.json").unwrap().unwrap();
    let parsed: verify::VerifyResult = serde_json::from_slice(&raw).unwrap();
    assert!(parsed.is_usable());
    assert!(parsed.consistent);
    assert!(parsed.findings.is_empty());
    assert_eq!(parsed.checkpoint.size, 300);
    assert_eq!(parsed.verifier, verify::VERIFIER_VERSION);
    assert_eq!(raw, parsed.to_canonical_json().unwrap());

    // Corrupt a tile -> inconsistent run exits 1 and writes a new version of verify/300.json
    let mut tile = local.file("tile/0/000");
    tile[40] ^= 1;
    remote.put("tile/0/000", &tile).unwrap();
    let (code, out, err) = run("res-log");
    assert_eq!(code, 1, "out={out} err={err}");
    assert!(out.contains("root_mismatch\t"), "{out}");
    assert!(out.contains("result_written\tverify/300.json\n"), "{out}");
    let raw_bad = remote.get("verify/300.json").unwrap().unwrap();
    let parsed_bad: verify::VerifyResult = serde_json::from_slice(&raw_bad).unwrap();
    assert!(!parsed_bad.is_usable());
    assert!(!parsed_bad.consistent);
    assert!(!parsed_bad.findings.is_empty());
    assert_eq!(parsed_bad.checkpoint.size, 300);
    assert_eq!(raw_bad, parsed_bad.to_canonical_json().unwrap());
    assert_eq!(remote.versions("verify/300.json").unwrap().len(), 2);

    // Empty prefix with no signed checkpoint -> writes nothing, exits 1
    let empty = minio.store("res-empty");
    let (code, out, err) = run("res-empty");
    assert_eq!(code, 1, "out={out} err={err}");
    assert!(!out.contains("result_written"), "{out}");
    assert!(err.contains("no verified signed checkpoint"), "{err}");
    assert!(empty.list("verify/").unwrap().is_empty());
}
