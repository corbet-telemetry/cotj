//! The batch bound is enforced while parsing, so a pathological over-long batch costs a bounded
//! amount of memory (J8, finding F3).
//!
//! This is its own test file, with exactly one test, on purpose: the measure is the process's
//! peak resident set size (`VmHWM`), which is process-wide. Beside the other tests of the
//! `intake` binary, running in parallel, it measured their allocations too (it failed 2 of 6
//! and 1 of 12 whole-binary runs with about 49 MiB growth, against 16.4 MiB alone). An
//! integration test file is its own process, and with one test in it nothing else runs.

#![allow(clippy::unwrap_used)]

use intake::limits::{Limits, MAX_REQUEST_LINE_BYTES};
use intake::server::Server;
use intake::wire::REQUEST;
use intake::{Config, Intake, Moment};
use journal::Hash;
use journal::note::origin;
use journal::record::{
    Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Text, Verdict, VerdictWord,
};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use store::FsLog;

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testsupport/folders.rs"
));

/// A Unix socket path is limited to about 108 bytes, so the scratch directory is short.
fn sock_scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cotjt-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    gone_with_the_test(&dir);
    dir
}

fn svc(seq: u64) -> Vec<u8> {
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
            reason: Text::new("first").unwrap(),
            generation: Hex32(Hash([1; 32])),
        }),
    }
    .canonical_bytes()
    .unwrap()
}

/// Peak resident set size (`VmHWM`) from `/proc/self/status`, in KiB.
fn vm_hwm_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .parse()
                .expect("VmHWM value");
        }
    }
    panic!("no VmHWM in /proc/self/status");
}

#[test]
fn a_pathological_overlong_batch_is_refused_while_parsing_and_memory_stays_bounded() {
    // F3: a ~16,776,055-byte line of 8.4 million tiny record entries. Before the fix the whole
    // line was parsed into a `Vec` of every element (peak +~165 MiB) before the batch bound was
    // checked, under the intake lock. Now the visitor errors at element MAX_BATCH_RECORDS+1,
    // the server refuses before taking the lock, and nothing past the bound is materialised.
    //
    // The line is 8,388,000 entries of `0` (1 byte each + comma) inside the request framing:
    // 54 (prefix) + 8,388,000 + 8,387,999 (commas) + 2 (suffix) bytes, within
    // MAX_REQUEST_LINE_BYTES, so the line bound itself does not fire: the batch bound does.
    let dir = sock_scratch("bound-batch-pathological");
    let sock = dir.join("s");
    let log = FsLog::open(&dir, &origin("test")).unwrap();
    let intake = Intake::open(
        log,
        Config {
            writer_service: Ident::new("corbet.cot.writer@test").unwrap(),
            retry_window: Duration::from_secs(10),
        },
        Moment {
            mono: Duration::ZERO,
            wall_ns: 1_766_102_400_000_000_000,
        },
    )
    .unwrap();
    let server =
        Server::start_with(&sock, intake, Duration::from_secs(3600), Limits::default()).unwrap();
    let mut stream = UnixStream::connect(&sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());

    let tiny_count = 8_388_000usize;
    let mut line_bytes: Vec<u8> = Vec::with_capacity(16_800_000);
    line_bytes.extend_from_slice(format!(r#"{{"request":"{REQUEST}","records":["#).as_bytes());
    for i in 0..tiny_count {
        if i > 0 {
            line_bytes.push(b',');
        }
        line_bytes.push(b'0');
    }
    line_bytes.extend_from_slice(b"]}");
    assert!(
        line_bytes.len() <= MAX_REQUEST_LINE_BYTES,
        "{} > {MAX_REQUEST_LINE_BYTES}",
        line_bytes.len()
    );

    // VmHWM is a high-water mark: it never goes down, so measure before the refusal and after.
    // Growth is asserted < 32 MiB: the accepted prefix is 256 tiny entries plus serde's
    // per-element bookkeeping, and the line itself is already held by the server as the read
    // buffer (that is the counted line bound, not batch materialisation). Without the fix this
    // grew by ~165 MiB; 32 MiB leaves headroom for allocator arenas while still failing the
    // old code by a wide margin.
    let before = vm_hwm_kib();
    stream.write_all(&line_bytes).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
    let mut answer = String::new();
    reader.read_line(&mut answer).unwrap();
    let v: Value = serde_json::from_str(&answer).unwrap();
    let after = vm_hwm_kib();
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("E-JOURNAL-BATCH")),
        "{v}"
    );
    assert!(v.get("results").is_none(), "{v}");
    // The connection stays open and the next valid request is served.
    let body = String::from_utf8(svc(1)).unwrap();
    writeln!(stream, r#"{{"request":"{REQUEST}","records":[{body}]}}"#).unwrap();
    let mut answer = String::new();
    reader.read_line(&mut answer).unwrap();
    let v2: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(v2["results"][0]["status"], "appended", "{v2}");
    let growth_kib = after.saturating_sub(before);
    eprintln!("F3 VmHWM: before {before} KiB, after {after} KiB, growth {growth_kib} KiB");
    assert!(
        growth_kib < 32 * 1024,
        "VmHWM grew {growth_kib} KiB (allowed < 32768 KiB): before {before} KiB, after {after} KiB"
    );
    drop(reader);
    drop(stream);
    server.stop();
}
