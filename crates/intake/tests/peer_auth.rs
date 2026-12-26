//! Producer peer authentication over the real socket: a `ByGid` policy keyed on
//! this test process's own effective group id. The allowed producer is appended,
//! any other is refused with `unauthorized_producer` and stages nothing (the
//! sequence survives for its real owner), `writer` stays `reserved_producer`,
//! and a group that is not configured is closed before a worker starts.

#![allow(clippy::unwrap_used)]

use intake::limits::Limits;
use intake::peer::{PeerPolicy, peer_cred};
use intake::server::Server;
use intake::wire::REQUEST;
use intake::{Config, Intake, Moment};
use journal::Hash;
use journal::note::origin;
use journal::record::{
    Alert, AlertEvent, Body, Hex32, Ident, JsInt, Nanos, ObservedElsewhere, Producer, Record,
    Schema, Text, Verdict, VerdictWord,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::FsLog;

const WRITER_SERVICE: &str = "corbet.cot.writer@test";

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testsupport/folders.rs"
));

/// A short temp dir for the socket (its path must fit `sun_path`).
fn sock_scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cotjt-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    gone_with_the_test(&dir);
    dir
}

fn config() -> Config {
    Config {
        writer_service: Ident::new(WRITER_SERVICE).unwrap(),
        retry_window: Duration::from_secs(10),
    }
}

fn at(secs: u64) -> Moment {
    Moment {
        mono: Duration::from_secs(secs),
        wall_ns: 1_766_102_400_000_000_000 + secs * 1_000_000_000,
    }
}

fn open(dir: &Path) -> Intake {
    let log = FsLog::open(dir, &origin("test")).unwrap();
    Intake::open(log, config(), at(0)).unwrap()
}

/// This test process's effective group id, read from its own socket pair rather
/// than a libc call: exactly what the server will see for a connection from here.
fn my_gid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().gid
}

fn record(producer: Producer, service: &str, seq: u64, body: Body) -> Vec<u8> {
    Record {
        schema: Schema,
        producer,
        producer_seq: JsInt::new(seq).unwrap(),
        service: Ident::new(service).unwrap(),
        at_ns: Nanos(1_766_102_400_000_000_000 + seq),
        recorded_at_ns: Nanos(1_766_102_400_500_000_000 + seq),
        refs: vec![],
        body,
    }
    .canonical_bytes()
    .unwrap()
}

fn verdict(service: &str, seq: u64) -> Vec<u8> {
    record(
        Producer::R,
        service,
        seq,
        Body::Verdict(Verdict {
            from: None,
            to: VerdictWord::Healthy,
            reason: Text::new("first").unwrap(),
            generation: Hex32(Hash([1; 32])),
        }),
    )
}

fn alert(seq: u64) -> Vec<u8> {
    record(
        Producer::N,
        "corbet.cot.n@test",
        seq,
        Body::Alert(Alert {
            alert_id: Ident::new("a1").unwrap(),
            event: AlertEvent::Raised,
        }),
    )
}

fn writer_record(seq: u64) -> Vec<u8> {
    record(
        Producer::Writer,
        WRITER_SERVICE,
        seq,
        Body::ObservedElsewhere(ObservedElsewhere {
            source: Ident::new("relay").unwrap(),
            observation_hash: Hex32(Hash([2; 32])),
        }),
    )
}

struct Client {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    fn connect(path: &Path) -> Client {
        let stream = UnixStream::connect(path).unwrap();
        let reader = BufReader::new(stream.try_clone().unwrap());
        Client { stream, reader }
    }

    fn append(&mut self, records: &[Vec<u8>]) -> Value {
        let body: Vec<&str> = records
            .iter()
            .map(|r| std::str::from_utf8(r).unwrap())
            .collect();
        writeln!(
            self.stream,
            r#"{{"request":"{REQUEST}","records":[{}]}}"#,
            body.join(",")
        )
        .unwrap();
        let mut answer = String::new();
        let n = self.reader.read_line(&mut answer).unwrap();
        assert!(n > 0, "connection closed with no answer: {answer:?}");
        serde_json::from_str(&answer).unwrap()
    }

    /// A line, or `None` when the server closed the connection (`ByGid` refusal).
    fn try_append(&mut self, records: &[Vec<u8>]) -> Option<Value> {
        let body: Vec<&str> = records
            .iter()
            .map(|r| std::str::from_utf8(r).unwrap())
            .collect();
        if writeln!(
            self.stream,
            r#"{{"request":"{REQUEST}","records":[{}]}}"#,
            body.join(",")
        )
        .is_err()
        {
            return None;
        }
        let mut answer = String::new();
        match self.reader.read_line(&mut answer) {
            Ok(0) | Err(_) => None,
            Ok(_) => serde_json::from_str(&answer).ok(),
        }
    }
}

fn statuses(answer: &Value) -> Vec<String> {
    answer["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            if r["status"] == "refused" {
                format!("refused:{}", r["reason"].as_str().unwrap())
            } else {
                r["status"].as_str().unwrap().to_string()
            }
        })
        .collect()
}

fn start(name: &str, policy: PeerPolicy) -> (PathBuf, Server, PathBuf) {
    let dir = scratch(name);
    let sock = sock_scratch(name).join("s");
    let intake = Arc::new(Mutex::new(open(&dir)));
    let server = Server::start_shared_with_policy(
        &sock,
        intake,
        Duration::from_secs(60),
        Limits::default(),
        policy,
    )
    .unwrap();
    (sock, server, dir)
}

fn log_entries(dir: &Path) -> Vec<Vec<u8>> {
    let log = FsLog::open_read_only(dir, &origin("test")).unwrap();
    let mut all = Vec::new();
    log.for_each_entry(|_i, e| all.push(e.to_vec())).unwrap();
    all
}

#[test]
fn a_configured_group_sends_only_as_its_producers() {
    let gid = my_gid();
    let policy =
        PeerPolicy::from_gid_map(BTreeMap::from([(gid, BTreeSet::from([Producer::R]))])).unwrap();
    let (sock, server, dir) = start("peer-ok", policy);
    let mut client = Client::connect(&sock);

    // Its own producer: appended and in the log.
    let ans = client.append(&[verdict("svc.a", 1)]);
    assert_eq!(statuses(&ans), ["appended"], "{ans}");
    assert_eq!(log_entries(&dir), [verdict("svc.a", 1)]);

    // Another producer on the same socket: refused, nothing appended.
    let ans = client.append(&[alert(1)]);
    assert_eq!(statuses(&ans), ["refused:unauthorized_producer"], "{ans}");
    assert_eq!(ans["tree_size"], 1);
    assert_eq!(log_entries(&dir).len(), 1);

    // Mixed batch: the two `r` records append, `n` is refused, and the `n`
    // sequence is untouched (a later `n` record still appends as seq 1 would
    // have; here seq stays 1's slot free by sending seq 2 next and checking
    // no gap bookkeeping was corrupted: tree grows by exactly the two `r`s).
    let ans = client.append(&[verdict("svc.a", 2), alert(2), verdict("svc.a", 3)]);
    assert_eq!(
        statuses(&ans),
        ["appended", "refused:unauthorized_producer", "appended"],
        "{ans}"
    );
    assert_eq!(ans["tree_size"], 3);
    assert_eq!(log_entries(&dir).len(), 3);

    // The refused `n` arrival staged nothing: seq 1 is still free for its real
    // owner. Proven directly against the state machine under the same policy.
    let mut direct = open(&scratch("peer-direct"));
    let allowed = BTreeSet::from([Producer::R]);
    let a = direct
        .append_batch_for(&[&alert(1)], Some(&allowed), at(1))
        .unwrap();
    assert_eq!(a.outcomes.len(), 1);
    // Not staged: tree unchanged, and the same bytes through an unrestricted
    // append now land as the first record (had the refusal staged it, this
    // would be a duplicate/conflict instead of an append at index 0).
    assert_eq!(a.tree_size, 0);
    let b = direct.append(&[&alert(1)], at(2)).unwrap();
    assert_eq!(
        b.outcomes,
        [intake::Outcome::Appended { index: 0 }],
        "{b:?}"
    );

    // `writer` stays the reserved producer, whatever the peer's group allows.
    let ans = client.append(&[writer_record(1)]);
    assert_eq!(statuses(&ans), ["refused:reserved_producer"], "{ans}");
    assert_eq!(log_entries(&dir).len(), 3);

    server.stop();
}

#[test]
fn an_unconfigured_group_is_closed_before_a_worker_starts() {
    let other = my_gid().wrapping_add(1);
    let policy =
        PeerPolicy::from_gid_map(BTreeMap::from([(other, BTreeSet::from([Producer::R]))])).unwrap();
    let (sock, server, dir) = start("peer-deny", policy);
    let mut client = Client::connect(&sock);
    // Closed at once: no answer line, nothing appended, counted.
    assert!(client.try_append(&[verdict("svc.a", 1)]).is_none());
    assert!(log_entries(&dir).is_empty());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.unauthorized_peers() < 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "unauthorized peer was never counted"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.live_workers(), 0);
    server.stop();
}
