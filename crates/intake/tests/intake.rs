//! The writer's intake: scripted producers (retries, lost acknowledgements, duplicates with the
//! same and with different content, gaps filled late and never filled) talk to it over a real
//! Unix socket or directly, the writer restarts between batches, and in the end the log must hold
//! every acknowledged record exactly once, record every gap, and pass `cotj verify`.

#![allow(clippy::unwrap_used)]

use intake::limits::{Limits, MAX_BATCH_RECORDS, MAX_REQUEST_LINE_BYTES};
use intake::server::Server;
use intake::wire::REQUEST;
use intake::{Config, Intake, Moment, Outcome};
use journal::note::{Checkpoint, Ed25519Signer, Verifier, origin};
use journal::record::{
    Alert, AlertEvent, Body, Decision, Hex32, Ident, IncidentEffect, JsInt, Nanos, Producer,
    Record, Schema, Text, Verdict, VerdictWord,
};
use journal::{Hash, MAX_RECORD_BYTES};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use store::FsLog;
use verify::{Config as VerifyConfig, DirSource, Reason, Report, verify};

const WRITER_SERVICE: &str = "corbet.cot.writer@test";
/// The retry window of these tests (a test value only; production sets its own).
const WINDOW: Duration = Duration::from_secs(10);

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

/// Like [`scratch`], but under a short directory in the system temp dir. A Unix socket path is
/// limited to about 108 bytes, so a socket must never sit under a long `CARGO_TARGET_TMPDIR`.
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
        retry_window: WINDOW,
    }
}

/// A moment `secs` seconds into the test; the wall clock follows.
fn at(secs: u64) -> Moment {
    Moment {
        mono: Duration::from_secs(secs),
        wall_ns: 1_766_102_400_000_000_000 + secs * 1_000_000_000,
    }
}

fn open(dir: &Path, now: Moment) -> Intake {
    let log = FsLog::open(dir, &origin("test")).unwrap();
    Intake::open(log, config(), now).unwrap()
}

/// The fixture key: derived from a fixed phrase, never a real key.
fn signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj j5 fixture key, not a secret").into();
    Ed25519Signer::from_seed(origin("test"), seed).unwrap()
}

/// Sign the durable head and run cotj verify over the directory.
fn verified(intake: &Intake, dir: &Path) -> Report {
    intake.log().sign_head(&signer()).unwrap();
    fs::write(dir.join("vkey"), signer().vkey()).unwrap();
    verify(
        &DirSource(dir.to_path_buf()),
        &VerifyConfig {
            origin: origin("test"),
            verifier: Verifier::from_vkey(&signer().vkey()).unwrap(),
            check_records: true,
        },
    )
    .unwrap()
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

/// A verdict of r about `service`; `why` makes two records of one sequence differ.
fn verdict(service: &str, seq: u64, why: &str) -> Vec<u8> {
    record(
        Producer::R,
        service,
        seq,
        Body::Verdict(Verdict {
            from: None,
            to: VerdictWord::Healthy,
            reason: Text::new(why).unwrap(),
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

fn svc(seq: u64) -> Vec<u8> {
    verdict("svc.a", seq, "first")
}

/// Every entry of the log, by leaf index.
fn entries(intake: &Intake) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    intake
        .log()
        .for_each_entry(|i, e| {
            assert_eq!(i as usize, all.len());
            all.push(e.to_vec());
        })
        .unwrap();
    all
}

fn parsed(intake: &Intake) -> Vec<Record> {
    entries(intake)
        .iter()
        .map(|e| Record::parse(e).unwrap())
        .collect()
}

fn appended(o: &Outcome) -> u64 {
    match o {
        Outcome::Appended { index } => *index,
        other => panic!("expected appended, got {other:?}"),
    }
}

// ---- the checkpoint signing gap (review K2) ----

/// The one `evidence_lost` record about a signing outage, checked field by field.
fn signing_gap_record(intake: &Intake) -> Record {
    let recs = parsed(intake);
    let found: Vec<&Record> = recs
        .iter()
        .filter(|r| {
            matches!(&r.body, Body::EvidenceLost(l) if l.lost.store.as_str() == "checkpoint_signing")
        })
        .collect();
    assert_eq!(found.len(), 1, "signing-gap records: {recs:?}");
    found[0].clone()
}

#[test]
fn record_signing_gap_appends_a_writer_evidence_lost_record_verify_accepts() {
    let dir = scratch("signing-gap");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(2)], at(1)).unwrap();
    let head_root = intake.log().head().unwrap().root;
    let from_ns = at(1).wall_ns;
    let index = intake
        .record_signing_gap(
            from_ns,
            head_root,
            "checkpoint signing gap exceeded bound",
            at(11),
        )
        .unwrap();
    assert_eq!(index, 2, "the signing-gap record is leaf 2");
    let rec = signing_gap_record(&intake);
    assert_eq!(rec.producer, Producer::Writer);
    assert_eq!(rec.producer_seq.get(), 1, "the writer's first own number");
    assert_eq!(rec.service.as_str(), WRITER_SERVICE);
    let Body::EvidenceLost(lost) = &rec.body else {
        panic!("{:?}", rec.body)
    };
    assert_eq!(lost.lost.store.as_str(), "checkpoint_signing");
    assert_eq!(lost.lost.from_ns, Some(Nanos(from_ns)));
    assert_eq!(lost.lost.to_ns, Some(Nanos(at(11).wall_ns)));
    assert_eq!(lost.lost.hash, Hex32(head_root));
    assert_eq!(
        lost.gap, None,
        "a signing gap silences no producer sequence"
    );
    assert_eq!(lost.found_at_ns, Nanos(at(11).wall_ns));
    assert_eq!(lost.why.as_str(), "checkpoint signing gap exceeded bound");
    // the original records are untouched and in place
    assert_eq!(entries(&intake)[..2], [svc(1), svc(2)]);
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(
        r.recorded_gaps.is_empty(),
        "no producer sequence gap is recorded: {:?}",
        r.recorded_gaps
    );
    assert_eq!(r.size, Some(3));
}

#[test]
fn a_signing_gap_record_survives_restart_without_a_writer_sequence_gap() {
    let dir = scratch("signing-gap-restart");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1)], at(1)).unwrap();
    let head_root = intake.log().head().unwrap().root;
    assert_eq!(
        intake
            .record_signing_gap(at(1).wall_ns, head_root, "outage", at(2))
            .unwrap(),
        1
    );
    drop(intake);

    // Reopened: the writer's numbering carries on at 2 — no gap, no repeat — and a
    // second outage record takes the next leaf.
    let mut intake = open(&dir, at(100));
    assert!(
        intake.pending_gaps().is_empty(),
        "the signing-gap record opens no producer gap: {:?}",
        intake.pending_gaps()
    );
    let head_root = intake.log().head().unwrap().root;
    let second = intake
        .record_signing_gap(at(100).wall_ns, head_root, "outage again", at(101))
        .unwrap();
    assert_eq!(second, 2);
    let recs = parsed(&intake);
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[2].producer_seq.get(), 2, "writer seq carries on");
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.recorded_gaps.is_empty(), "{:?}", r.recorded_gaps);
    assert_eq!(r.size, Some(3));
}

#[test]
fn record_signing_gap_clamps_a_backwards_wall_clock_reading() {
    let dir = scratch("signing-gap-clamp");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1)], at(1)).unwrap();
    let head_root = intake.log().head().unwrap().root;
    // The outage start was read from a wall clock that has since stepped backwards.
    let index = intake
        .record_signing_gap(
            at(1).wall_ns + 5_000_000_000,
            head_root,
            "skewed clock",
            at(2),
        )
        .unwrap();
    assert_eq!(index, 1);
    let rec = signing_gap_record(&intake);
    let Body::EvidenceLost(lost) = &rec.body else {
        panic!("{:?}", rec.body)
    };
    assert_eq!(
        lost.lost.from_ns,
        Some(Nanos(at(2).wall_ns)),
        "from_ns is clamped to now"
    );
    assert_eq!(lost.lost.to_ns, Some(Nanos(at(2).wall_ns)));
    assert_eq!(lost.lost.hash, Hex32(head_root));
    // still a canonical, verify-clean record
    rec.canonical_bytes().unwrap();
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.recorded_gaps.is_empty(), "{:?}", r.recorded_gaps);
}

#[test]
fn a_failed_signing_gap_write_rolls_the_writer_state_back() {
    // The same rollback discipline as append/tick: a write that stops halfway must
    // not advance `writer_seq` in memory past what the log holds.
    let dir = scratch("signing-gap-fault");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1)], at(1)).unwrap();
    let head_root = intake.log().head().unwrap().root;
    intake.inject_fault(store::Fault {
        target: store::Target::File(0),
        point: store::Point::MidTmp,
    });
    let err = intake
        .record_signing_gap(at(1).wall_ns, head_root, "outage", at(2))
        .unwrap_err();
    assert!(
        matches!(
            err,
            intake::IntakeError::Store(store::StoreError::Injected(_))
        ),
        "{err:?}"
    );
    // The state was rebuilt from the log: the retry (fault spent) takes writer
    // seq 1 at the same next leaf — no hole, no repeat.
    let index = intake
        .record_signing_gap(at(1).wall_ns, head_root, "outage", at(3))
        .unwrap();
    assert_eq!(index, 1);
    let recs = parsed(&intake);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[1].producer, Producer::Writer);
    assert_eq!(recs[1].producer_seq.get(), 1);
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.recorded_gaps.is_empty(), "{:?}", r.recorded_gaps);
}

// ---- the core, driven directly ----

#[test]
fn a_batch_is_acknowledged_with_index_and_tree_size() {
    let dir = scratch("ack");
    let mut intake = open(&dir, at(0));
    let a = intake.append(&[&svc(1), &svc(2)], at(1)).unwrap();
    assert_eq!(a.tree_size, 2);
    assert_eq!(
        a.outcomes,
        [
            Outcome::Appended { index: 0 },
            Outcome::Appended { index: 1 }
        ]
    );
    let b = intake.append(&[&alert(1), &svc(3)], at(2)).unwrap();
    assert_eq!(b.tree_size, 4);
    assert_eq!(
        b.outcomes,
        [
            Outcome::Appended { index: 2 },
            Outcome::Appended { index: 3 }
        ]
    );
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.size, Some(4));
}

#[test]
fn the_same_bytes_again_are_acknowledged_with_the_existing_index() {
    let dir = scratch("dup-same");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(2)], at(1)).unwrap();
    // later, and twice inside one batch, including a copy of a record of that very batch
    let a = intake
        .append(&[&svc(2), &svc(3), &svc(3), &svc(1)], at(2))
        .unwrap();
    assert_eq!(
        a.outcomes,
        [
            Outcome::Duplicate { index: 1 },
            Outcome::Appended { index: 2 },
            Outcome::Duplicate { index: 2 },
            Outcome::Duplicate { index: 0 },
        ]
    );
    assert_eq!(a.tree_size, 3);
    // a batch of nothing new appends nothing
    let b = intake.append(&[&svc(1)], at(3)).unwrap();
    assert_eq!((b.tree_size, entries(&intake).len()), (3, 3));
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.conflicts.is_empty());
}

#[test]
fn different_bytes_for_a_number_in_the_log_make_one_conflict_and_are_refused() {
    let dir = scratch("dup-diff");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(2)], at(1)).unwrap();
    let other = verdict("svc.a", 2, "second thoughts");
    let a = intake.append(&[&other], at(2)).unwrap();
    assert_eq!(
        a.outcomes,
        [Outcome::Conflict {
            original_index: 1,
            conflict_index: 2
        }]
    );
    assert_eq!(a.tree_size, 3);
    // the refused record is nowhere in the log; the original is untouched
    let all = entries(&intake);
    assert!(!all.contains(&other));
    assert_eq!(all[1], svc(2));
    let recs = parsed(&intake);
    let Body::Conflict(c) = &recs[2].body else {
        panic!("entry 2 is {:?}", recs[2].body)
    };
    assert_eq!(
        c.original_hash.0.0,
        <[u8; 32]>::from(Sha256::digest(&all[1]))
    );
    assert_eq!(
        c.conflicting_hash.0.0,
        <[u8; 32]>::from(Sha256::digest(&other))
    );
    assert_eq!(c.subject.producer_seq.get(), 2);
    assert_eq!(
        (recs[2].producer, recs[2].producer_seq.get()),
        (Producer::Writer, 1)
    );
    // the producer retrying the refused bytes does not add a second conflict; the original's
    // bytes are still a duplicate
    let b = intake.append(&[&other, &svc(2)], at(3)).unwrap();
    assert_eq!(
        b.outcomes,
        [
            Outcome::Conflict {
                original_index: 1,
                conflict_index: 2
            },
            Outcome::Duplicate { index: 1 }
        ]
    );
    assert_eq!(entries(&intake).len(), 3);
    // a third version is another conflict
    let third = verdict("svc.a", 2, "third version");
    let c3 = intake.append(&[&third], at(4)).unwrap();
    assert_eq!(
        c3.outcomes,
        [Outcome::Conflict {
            original_index: 1,
            conflict_index: 3
        }]
    );
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.conflicts.len(), 2, "{:?}", r.conflicts);
}

#[test]
fn a_conflict_inside_one_batch_points_at_the_record_of_that_batch() {
    let dir = scratch("dup-diff-batch");
    let mut intake = open(&dir, at(0));
    let other = verdict("svc.a", 1, "other");
    let a = intake.append(&[&svc(1), &other], at(1)).unwrap();
    assert_eq!(
        a.outcomes,
        [
            Outcome::Appended { index: 0 },
            Outcome::Conflict {
                original_index: 0,
                conflict_index: 1
            }
        ]
    );
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn a_gap_filled_inside_the_window_is_never_recorded() {
    let dir = scratch("gap-filled");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(2), &svc(5)], at(1)).unwrap();
    assert_eq!(
        intake.pending_gaps(),
        [(Producer::R, "svc.a".to_string(), 3, 4)]
    );
    // 4 arrives: the gap shrinks; 3 arrives late but in time
    intake.append(&[&svc(4)], at(5)).unwrap();
    assert_eq!(
        intake.pending_gaps(),
        [(Producer::R, "svc.a".to_string(), 3, 3)]
    );
    intake.append(&[&svc(3)], at(9)).unwrap();
    assert!(intake.pending_gaps().is_empty());
    assert_eq!(intake.tick(at(100)).unwrap(), 0);
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.recorded_gaps.is_empty());
}

#[test]
fn a_gap_never_filled_is_recorded_when_the_window_ends() {
    let dir = scratch("gap-lost");
    let mut intake = open(&dir, at(0));
    // svc.a misses 1..=2 at the start and 4..=5 in the middle; a second space has none
    intake
        .append(&[&svc(3), &svc(6), &alert(1), &alert(2)], at(1))
        .unwrap();
    assert_eq!(intake.pending_gaps().len(), 2);
    // before the deadline (1 + 10 s): nothing is recorded, and the log is not yet consistent
    assert_eq!(intake.tick(at(10)).unwrap(), 0);
    assert_eq!(verified(&intake, &dir).reasons(), [Reason::ProducerSeqGap]);
    // at the deadline: both ranges become evidence_lost, one record each
    assert_eq!(intake.tick(at(11)).unwrap(), 2);
    assert!(intake.pending_gaps().is_empty());
    assert_eq!(intake.tick(at(12)).unwrap(), 0);
    let recs = parsed(&intake);
    assert_eq!(recs.len(), 6);
    let mut lost = Vec::new();
    for (i, r) in recs[4..].iter().enumerate() {
        assert_eq!(
            (r.producer, r.producer_seq.get()),
            (Producer::Writer, i as u64 + 1)
        );
        assert_eq!(r.service.as_str(), WRITER_SERVICE);
        let Body::EvidenceLost(l) = &r.body else {
            panic!("{:?}", r.body)
        };
        let g = l.gap.clone().unwrap();
        lost.push((
            g.producer,
            g.service.as_str().to_string(),
            g.from_seq.get(),
            g.to_seq.get(),
        ));
    }
    assert_eq!(
        lost,
        [
            (Producer::R, "svc.a".to_string(), 1, 2),
            (Producer::R, "svc.a".to_string(), 4, 5)
        ]
    );
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.recorded_gaps.len(), 2, "{:?}", r.recorded_gaps);
}

#[test]
fn a_partly_filled_gap_loses_only_what_is_still_missing_and_a_late_arrival_is_still_taken() {
    let dir = scratch("gap-partial");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(6)], at(1)).unwrap();
    intake.append(&[&svc(3)], at(2)).unwrap();
    assert_eq!(
        intake.pending_gaps(),
        [
            (Producer::R, "svc.a".to_string(), 2, 2),
            (Producer::R, "svc.a".to_string(), 4, 5)
        ]
    );
    assert_eq!(intake.tick(at(11)).unwrap(), 2);
    // the producer's retry brings 4 after all: it is in the log, and the log stays consistent
    let late = intake.append(&[&svc(4)], at(12)).unwrap();
    assert_eq!(appended(&late.outcomes[0]), 5);
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.recorded_gaps.len(), 2);
}

#[test]
fn a_first_record_above_one_is_a_gap_from_one() {
    let dir = scratch("gap-first");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(3)], at(1)).unwrap();
    assert_eq!(
        intake.pending_gaps(),
        [(Producer::R, "svc.a".to_string(), 1, 2)]
    );
}

#[test]
fn a_restart_keeps_what_was_acknowledged_and_the_gaps_still_open() {
    let dir = scratch("restart");
    let mut intake = open(&dir, at(0));
    intake.append(&[&svc(1), &svc(2), &svc(5)], at(1)).unwrap();
    intake
        .append(&[&verdict("svc.a", 2, "other")], at(2))
        .unwrap(); // a conflict: writer seq 1
    drop(intake);

    // the writer comes back much later: the gap's window starts again, from the restart
    let mut intake = open(&dir, at(1000));
    assert_eq!(
        intake.pending_gaps(),
        [(Producer::R, "svc.a".to_string(), 3, 4)]
    );
    // duplicates are still recognised: same bytes, the old index; the refused bytes, the old conflict
    let a = intake
        .append(&[&svc(2), &verdict("svc.a", 2, "other"), &svc(3)], at(1001))
        .unwrap();
    assert_eq!(
        a.outcomes,
        [
            Outcome::Duplicate { index: 1 },
            Outcome::Conflict {
                original_index: 1,
                conflict_index: 3
            },
            Outcome::Appended { index: 4 },
        ]
    );
    assert_eq!(intake.tick(at(1009)).unwrap(), 0);
    assert_eq!(intake.tick(at(1010)).unwrap(), 1); // 4..=4: writer seq 2
    drop(intake);

    // and once more: the writer's own numbers carry on without a gap or a repeat
    let mut intake = open(&dir, at(2000));
    assert!(intake.pending_gaps().is_empty());
    intake
        .append(&[&verdict("svc.a", 3, "again")], at(2001))
        .unwrap(); // conflict: writer seq 3
    let writer_seqs: Vec<u64> = parsed(&intake)
        .iter()
        .filter(|r| r.producer == Producer::Writer)
        .map(|r| r.producer_seq.get())
        .collect();
    assert_eq!(writer_seqs, [1, 2, 3]);
    let r = verified(&intake, &dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.recorded_gaps.len(), 1);
    assert_eq!(r.conflicts.len(), 2);
}

#[test]
fn what_the_writer_does_not_take_is_refused_by_name() {
    let dir = scratch("refused");
    let mut intake = open(&dir, at(0));
    let writer = record(
        Producer::Writer,
        WRITER_SERVICE,
        1,
        Body::ObservedElsewhere(journal::record::ObservedElsewhere {
            source: Ident::new("relay").unwrap(),
            observation_hash: Hex32(Hash([2; 32])),
        }),
    );
    let mut spaced = svc(1);
    spaced.insert(1, b' ');
    let oversize = {
        // a valid record made too long by a long reason text (Text allows what Ident does not)
        let long = "x".repeat(MAX_RECORD_BYTES);
        let r = Record {
            schema: Schema,
            producer: Producer::R,
            producer_seq: JsInt::new(1).unwrap(),
            service: Ident::new("svc.a").unwrap(),
            at_ns: Nanos(1),
            recorded_at_ns: Nanos(1),
            refs: vec![],
            body: Body::Verdict(Verdict {
                from: None,
                to: VerdictWord::Healthy,
                reason: Text::new(long).unwrap(),
                generation: Hex32(Hash([1; 32])),
            }),
        };
        assert!(r.canonical_bytes().is_err());
        serde_json::to_vec(&r).unwrap()
    };
    let a = intake
        .append(&[&writer, &spaced, &oversize, b"{}", &svc(1)], at(1))
        .unwrap();
    let reasons: Vec<_> = a
        .outcomes
        .iter()
        .map(|o| match o {
            Outcome::Refused { reason, .. } => *reason,
            Outcome::Appended { .. } => "appended",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        reasons,
        [
            "reserved_producer",
            "bad_record",
            "E-JOURNAL-SIZE",
            "bad_record",
            "appended"
        ]
    );
    assert_eq!(entries(&intake), [svc(1)]);
}

#[test]
fn a_decision_with_a_malformed_incident_id_is_refused_by_intake() {
    let dir = scratch("refused-decision-incident");
    let mut intake = open(&dir, at(0));
    let service = "svc.a";
    let bad = Record {
        schema: Schema,
        producer: Producer::Decide,
        producer_seq: JsInt::new(1).unwrap(),
        service: Ident::new(service).unwrap(),
        at_ns: Nanos(1_766_102_400_000_000_000),
        recorded_at_ns: Nanos(1_766_102_400_500_000_000),
        refs: vec![],
        body: Body::Decision(Decision {
            actor: Ident::new("actor-17").unwrap(),
            decided: Text::new("close after review").unwrap(),
            incident_id: Ident::new("inc-3").unwrap(),
            effect: IncidentEffect::Closes,
        }),
    };
    // canonical_bytes refuses it too, so build the wire bytes without it
    let bad_bytes = serde_json_canonicalizer::to_vec(&bad).unwrap();
    let good = record(
        Producer::Decide,
        service,
        2,
        Body::Decision(Decision {
            actor: Ident::new("actor-17").unwrap(),
            decided: Text::new("close after review").unwrap(),
            incident_id: Ident::new("svc.a#0").unwrap(),
            effect: IncidentEffect::Closes,
        }),
    );
    let a = intake.append(&[&bad_bytes, &good], at(1)).unwrap();
    let reasons: Vec<_> = a
        .outcomes
        .iter()
        .map(|o| match o {
            Outcome::Refused { reason, detail } => {
                assert!(
                    detail.contains("decision incident_id is not <service>#<first_index>"),
                    "{detail}"
                );
                *reason
            }
            Outcome::Appended { .. } => "appended",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(reasons, ["bad_record", "appended"]);
    assert_eq!(entries(&intake), [good]);
}

// ---- over the socket ----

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

    fn line(&mut self, line: &str) -> Value {
        writeln!(self.stream, "{line}").unwrap();
        let mut answer = String::new();
        self.reader.read_line(&mut answer).unwrap();
        serde_json::from_str(&answer).unwrap()
    }

    fn append(&mut self, records: &[Vec<u8>]) -> Value {
        let body: Vec<&str> = records
            .iter()
            .map(|r| std::str::from_utf8(r).unwrap())
            .collect();
        self.line(&format!(
            r#"{{"request":"{REQUEST}","records":[{}]}}"#,
            body.join(",")
        ))
    }
}

/// A producer with a bounded store of unacknowledged records, retrying until each is acknowledged.
struct Script {
    records: BTreeMap<u64, Vec<u8>>,
    unacked: Vec<u64>,
    acked: BTreeMap<u64, u64>,
}

impl Script {
    fn new(records: impl IntoIterator<Item = (u64, Vec<u8>)>) -> Script {
        let records: BTreeMap<_, _> = records.into_iter().collect();
        Script {
            unacked: records.keys().copied().collect(),
            records,
            acked: BTreeMap::new(),
        }
    }

    /// Send `seqs` (whatever is still unacknowledged among them). `lose_answer` drops the
    /// response, as a dying connection does.
    fn send(&mut self, client: &mut Client, seqs: &[u64], lose_answer: bool) {
        let batch: Vec<u64> = seqs
            .iter()
            .copied()
            .filter(|s| self.unacked.contains(s))
            .collect();
        let bytes: Vec<Vec<u8>> = batch.iter().map(|s| self.records[s].clone()).collect();
        let answer = client.append(&bytes);
        if lose_answer {
            return;
        }
        let tree_size = answer["tree_size"].as_u64().unwrap();
        for (seq, result) in batch.iter().zip(answer["results"].as_array().unwrap()) {
            match result["status"].as_str().unwrap() {
                "appended" | "duplicate" => {
                    let index = result["index"].as_u64().unwrap();
                    assert!(index < tree_size);
                    self.acked.insert(*seq, index);
                    self.unacked.retain(|s| s != seq);
                }
                other => panic!("seq {seq}: {other}: {result}"),
            }
        }
    }

    fn retry_until_acked(&mut self, client: &mut Client) {
        for _ in 0..3 {
            if self.unacked.is_empty() {
                return;
            }
            let all = self.unacked.clone();
            self.send(client, &all, false);
        }
        assert!(self.unacked.is_empty());
    }
}

fn sock(dir: &Path) -> PathBuf {
    let p = dir.join("s");
    assert!(p.as_os_str().len() < 100, "socket path too long: {p:?}");
    p
}

#[test]
fn producers_with_retries_and_lost_answers_end_in_a_log_with_every_record_once() {
    let dir = sock_scratch("sock-retries");
    let intake = open(&dir, at(0));
    let server = Server::start(&sock(&dir), intake, Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));

    let mut r = Script::new((1..=40).map(|s| (s, verdict("svc.a", s, "first"))));
    let mut b = Script::new((1..=25).map(|s| (s, verdict("svc.b", s, "first"))));
    let mut n = Script::new((1..=10).map(|s| (s, alert(s))));

    // answers lost: the producers do not know, and send the same records again
    r.send(&mut client, &(1..=15).collect::<Vec<_>>(), true);
    b.send(&mut client, &(1..=25).collect::<Vec<_>>(), true);
    // out of order and overlapping
    r.send(&mut client, &(10..=30).collect::<Vec<_>>(), false);
    n.send(&mut client, &[3, 1, 2], false);
    // a second connection (another producer process) retries what the first lost
    let mut other = Connection(Client::connect(&sock(&dir)));
    b.retry_until_acked(&mut other.0);
    // a record repeated over and over changes nothing
    for _ in 0..3 {
        n.send(&mut client, &[1, 2, 3], false);
    }
    r.retry_until_acked(&mut client);
    n.retry_until_acked(&mut client);
    drop((client, other));

    let intake = server.stop();
    let all = entries(&intake);
    assert_eq!(all.len(), 40 + 25 + 10);
    for script in [&r, &b, &n] {
        assert_eq!(script.acked.len(), script.records.len());
        for (seq, index) in &script.acked {
            assert_eq!(all[*index as usize], script.records[seq]);
        }
        // exactly once
        for bytes in script.records.values() {
            assert_eq!(all.iter().filter(|e| *e == bytes).count(), 1);
        }
    }
    let report = verified(&intake, &dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.recorded_gaps.is_empty() && report.conflicts.is_empty());
}

struct Connection(Client);

#[test]
fn an_acknowledgement_is_never_ahead_of_the_durable_head() {
    let dir = sock_scratch("sock-durable");
    let intake = open(&dir, at(0));
    let server = Server::start(&sock(&dir), intake, Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    for seq in 1..=6u64 {
        let answer = client.append(&[svc(seq)]);
        let size = answer["tree_size"].as_u64().unwrap();
        // the moment the producer has the answer, the head file on disk already covers it
        let head = Checkpoint::parse(&fs::read_to_string(dir.join("head")).unwrap()).unwrap();
        assert!(head.size >= size);
        assert_eq!(answer["results"][0]["index"].as_u64().unwrap(), seq - 1);
    }
    drop(client);
    server.stop();
}

#[test]
fn the_writer_restarts_between_batches_and_the_producers_just_retry() {
    let dir = sock_scratch("sock-restart");
    let mut script = Script::new((1..=9).map(|s| (s, svc(s))));

    let server = Server::start(&sock(&dir), open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    script.send(&mut client, &[1, 2, 3, 4], false);
    script.send(&mut client, &[5, 6], true); // the answer is lost with the writer
    drop(client);
    drop(server.stop());

    // writer down: the connection fails, the producer keeps its records
    assert!(UnixStream::connect(sock(&dir)).is_err());

    let server =
        Server::start(&sock(&dir), open(&dir, at(500)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    script.retry_until_acked(&mut client);
    script.send(&mut client, &[7, 8, 9], false);
    script.retry_until_acked(&mut client);
    drop(client);
    let intake = server.stop();

    assert_eq!(entries(&intake).len(), 9);
    assert_eq!(
        script.acked.keys().copied().collect::<Vec<_>>(),
        (1..=9).collect::<Vec<_>>()
    );
    // 5 and 6 were appended by the batch whose answer was lost, so the retries are duplicates
    assert_eq!(script.acked[&5], 4);
    assert_eq!(script.acked[&6], 5);
    let report = verified(&intake, &dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn conflicts_and_gaps_over_the_socket_are_in_the_log_and_listed_by_verify() {
    let dir = sock_scratch("sock-gaps");
    let server = Server::start(&sock(&dir), open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    let answer = client.append(&[svc(1), svc(2), svc(5)]);
    assert_eq!(answer["tree_size"], 3);
    let answer = client.append(&[verdict("svc.a", 2, "other")]);
    assert_eq!(answer["results"][0]["status"], "conflict");
    assert_eq!(answer["results"][0]["original_index"], 1);
    assert_eq!(answer["results"][0]["conflict_index"], 3);
    assert_eq!(answer["tree_size"], 4);
    drop(client);
    let mut intake = server.stop();
    // the window ends (clock handed in; the socket's own ticker is tested below)
    assert_eq!(intake.tick(at(10_000)).unwrap(), 1);
    let report = verified(&intake, &dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.recorded_gaps.len(), 1);
    assert!(
        report.recorded_gaps[0].contains("3 to 4"),
        "{:?}",
        report.recorded_gaps
    );
    assert_eq!(report.conflicts.len(), 1);
}

#[test]
fn the_server_records_a_lost_gap_by_itself_when_the_window_ends() {
    let dir = sock_scratch("sock-ticker");
    let log = FsLog::open(&dir, &origin("test")).unwrap();
    let cfg = Config {
        writer_service: Ident::new(WRITER_SERVICE).unwrap(),
        retry_window: Duration::from_millis(100),
    };
    let intake = Intake::open(log, cfg, at(0)).unwrap();
    let server = Server::start(&sock(&dir), intake, Duration::from_millis(20)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    client.append(&[svc(1), svc(3)]);
    // a retry that arrives inside the window fills part of it
    std::thread::sleep(Duration::from_millis(600));
    let answer = client.append(&[svc(2)]); // late: the gap is recorded already, 2 is still taken
    assert_eq!(answer["results"][0]["status"], "appended");
    drop(client);
    let intake = server.stop();
    let recs = parsed(&intake);
    assert!(
        recs.iter()
            .any(|r| matches!(&r.body, Body::EvidenceLost(l) if l.gap.is_some())),
        "no evidence_lost in the log"
    );
    let report = verified(&intake, &dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.recorded_gaps.len(), 1);
}

#[test]
fn bad_requests_get_an_error_line_and_the_connection_goes_on() {
    let dir = sock_scratch("sock-bad");
    let server = Server::start(&sock(&dir), open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    for line in [
        "not json".to_string(),
        r#"{"request":"corbet.cot.journal.append/9.9","records":[]}"#.to_string(),
        format!(r#"{{"request":"{REQUEST}"}}"#),
        format!(r#"{{"request":"{REQUEST}","records":[],"extra":1}}"#),
    ] {
        let answer = client.line(&line);
        assert!(answer["error"].is_string(), "{line}: {answer}");
        assert!(answer.get("results").is_none());
    }
    // the same connection still works, an empty batch is fine, and a bad record is refused
    assert_eq!(client.append(&[])["results"], json!([]));
    let answer = client.line(&format!(
        r#"{{"request":"{REQUEST}","records":[{{"a":1}}]}}"#
    ));
    assert_eq!(answer["results"][0]["status"], "refused");
    assert_eq!(answer["results"][0]["reason"], "bad_record");
    let answer = client.append(&[svc(1)]);
    assert_eq!(answer["results"][0]["status"], "appended");
    drop(client);
    server.stop();
}

// ---- J8r3: the request is the whole line ----

#[test]
fn bytes_after_the_request_object_are_refused_and_nothing_is_appended() {
    // `{valid} x` and two requests glued on one line (`{valid}{valid}`) are as malformed as they
    // were before the hand-written parse: the same refusal, nothing appended (not even the
    // first of two), and the connection goes on.
    let dir = sock_scratch("sock-trailing");
    let server = Server::start(&sock(&dir), open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    let one = request_line(&[svc(1)]);
    let two = request_line(&[svc(2)]);
    for line in [
        format!("{one} x"),
        format!("{one}{one}"),
        format!("{one}{two}"),
        format!("{one} {two}"),
        format!("{one}}}"),
        format!("{one},"),
    ] {
        let answer = client.line(&line);
        let error = answer["error"].as_str().unwrap_or_default();
        assert!(
            error.starts_with("not an append request: trailing characters"),
            "{line}: {answer}"
        );
        assert!(answer.get("results").is_none(), "{line}: {answer}");
    }
    // Nothing was appended, and the same connection serves the next request.
    let answer = client.append(&[svc(1)]);
    assert_eq!(answer["results"][0]["status"], "appended", "{answer}");
    assert_eq!(answer["tree_size"], 1, "{answer}");
    drop(client);
    let intake = server.stop();
    assert_eq!(entries(&intake), [svc(1)]);
}

#[test]
fn trailing_whitespace_and_the_final_newline_are_still_fine() {
    let dir = sock_scratch("sock-trailing-ws");
    let mut intake = open(&dir, at(0));
    let one = request_line(&[svc(1)]);
    let answer: Value = serde_json::from_str(&intake::wire::handle_line(
        &mut intake,
        format!("{one} \t \r\n").as_bytes(),
        at(1),
    ))
    .unwrap();
    assert_eq!(answer["results"][0]["status"], "appended", "{answer}");
    // Over the socket: the line's own newline, and a CR before it.
    let server = Server::start(&sock(&dir), intake, Duration::from_secs(3600)).unwrap();
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    stream
        .write_all(format!("{}  \r\n", request_line(&[svc(2)])).as_bytes())
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["results"][0]["status"], "appended", "{v}");
    drop(reader);
    drop(stream);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), 2);
}

#[test]
fn keys_written_with_json_escapes_are_accepted_as_they_were_by_the_derive() {
    // Every known key spelled with an escape: "\u0072equest" is "request", "\u0072ecords" is
    // "records" (and a letter in the middle for good measure).
    let dir = sock_scratch("wire-escaped-keys");
    let mut intake = open(&dir, at(0));
    let body = String::from_utf8(svc(1)).unwrap();
    for (n, line) in [
        format!(r#"{{"\u0072equest":"{REQUEST}","\u0072ecords":[{body}]}}"#),
        format!(r#"{{"req\u0075est":"{REQUEST}","rec\u006fr\u0064s":[{body}]}}"#),
        format!(
            r#"{{"\u0072\u0065\u0071\u0075\u0065\u0073\u0074":"{REQUEST}","records":[{body}]}}"#
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let answer: Value = serde_json::from_str(&intake::wire::handle_line(
            &mut intake,
            line.as_bytes(),
            at(1 + n as u64),
        ))
        .unwrap();
        // The first is appended, the repeats are duplicates of it: all three were *read*.
        assert!(answer["error"].is_null(), "{line}: {answer}");
        assert_eq!(answer["tree_size"], 1, "{line}: {answer}");
    }
    // An escaped key that spells a duplicate or an unknown field is still refused as such.
    for (line, word) in [
        (
            format!(r#"{{"request":"{REQUEST}","\u0072equest":"x","records":[]}}"#),
            "duplicate field",
        ),
        (
            format!(r#"{{"request":"{REQUEST}","records":[],"\u0065xtra":1}}"#),
            "unknown field `extra`",
        ),
    ] {
        let answer: Value = serde_json::from_str(&intake::wire::handle_line(
            &mut intake,
            line.as_bytes(),
            at(9),
        ))
        .unwrap();
        let error = answer["error"].as_str().unwrap_or_default();
        assert!(error.contains(word), "{line}: {answer}");
    }
    assert_eq!(entries(&intake), [svc(1)]);
}

#[test]
fn an_unknown_field_named_like_the_batch_word_is_an_ordinary_unknown_field() {
    // The batch refusal is the visitor's exact signal, not a word in the error text: a field
    // that merely carries the name gets the unknown-field refusal, not the batch line.
    let dir = sock_scratch("wire-batch-word-field");
    let server = Server::start(&sock(&dir), open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mut client = Client::connect(&sock(&dir));
    let answer = client.line(&format!(
        r#"{{"request":"{REQUEST}","records":[],"E-JOURNAL-BATCH":1}}"#
    ));
    let error = answer["error"].as_str().unwrap_or_default();
    assert!(
        error.starts_with("not an append request: unknown field `E-JOURNAL-BATCH`"),
        "{answer}"
    );
    assert!(!error.contains("over the limit"), "{answer}");
    // The real batch refusal is still the batch line, on the same connection.
    let records: Vec<Vec<u8>> = (1..=MAX_BATCH_RECORDS as u64 + 1).map(svc).collect();
    let answer = client.append(&records);
    let error = answer["error"].as_str().unwrap_or_default();
    assert!(
        error.starts_with("E-JOURNAL-BATCH: over the limit of"),
        "{answer}"
    );
    drop(client);
    server.stop();
}

#[test]
fn the_socket_is_for_the_owner_and_the_group_and_a_stale_one_is_replaced() {
    let dir = sock_scratch("sock-mode");
    let path = sock(&dir);
    // a socket left behind by a crash: bound once, never removed
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    let server = Server::start(&path, open(&dir, at(0)), Duration::from_secs(3600)).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);
    // a second writer on the same log is refused by the log's lock
    assert!(FsLog::open(&dir, &origin("test")).is_err());
    server.stop();
    assert!(!path.exists());
    // and the log can be opened again
    drop(open(&dir, at(0)));
}

#[test]
fn a_file_that_is_not_a_socket_is_never_removed() {
    let dir = sock_scratch("sock-file");
    let path = sock(&dir);
    fs::write(&path, b"not a socket").unwrap();
    let err = Server::start(&path, open(&dir, at(0)), Duration::from_secs(3600))
        .err()
        .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"not a socket");
}

#[test]
fn only_the_writer_may_record_a_gap() {
    let dir = scratch("gap-forged");
    let mut intake = open(&dir, at(0));
    intake.append(&[&alert(3)], at(1)).unwrap(); // n's 1..=2 are missing
    // r tries to cover n's missing numbers: the same record as the writer would write it, with
    // another sender (sorted compact JSON is the canonical form for this data)
    let as_writer = record(
        Producer::Writer,
        WRITER_SERVICE,
        1,
        Body::EvidenceLost(journal::record::EvidenceLost {
            lost: journal::record::Ref {
                store: Ident::new("producer_sequence").unwrap(),
                from_ns: None,
                to_ns: None,
                hash: Hex32(Hash([3; 32])),
            },
            gap: Some(journal::record::Gap {
                producer: Producer::N,
                service: Ident::new("corbet.cot.n@test").unwrap(),
                from_seq: JsInt::new(1).unwrap(),
                to_seq: JsInt::new(2).unwrap(),
            }),
            why: Text::new("not the sender's to say").unwrap(),
            found_at_ns: Nanos(1),
        }),
    );
    let mut forged: Value = serde_json::from_slice(&as_writer).unwrap();
    forged["producer"] = "r".into();
    let forged = serde_json::to_vec(&forged).unwrap();
    let a = intake.append(&[&forged], at(2)).unwrap();
    assert!(
        matches!(
            &a.outcomes[0],
            Outcome::Refused {
                reason: "bad_record",
                ..
            }
        ),
        "{:?}",
        a.outcomes
    );
    // n's numbers are still missing, and cotj verify says so
    assert_eq!(entries(&intake).len(), 1);
    assert_eq!(verified(&intake, &dir).reasons(), [Reason::ProducerSeqGap]);
}

// ---- the intake bounds (J8): line, stall, batch and connection limits ----

fn bound_limits() -> Limits {
    // Small, fast bounds: the line bound and the stall are what these tests exercise; the
    // batch and connection bounds have their own tests with the real constants where the
    // constant itself is the point.
    Limits {
        max_batch_records: MAX_BATCH_RECORDS,
        max_request_line_bytes: 4096,
        stall_timeout: Duration::from_millis(200),
        max_connections: 14,
    }
}

fn start_bounded(dir: &Path, limits: Limits) -> Server {
    Server::start_with(
        &sock(dir),
        open(dir, at(0)),
        Duration::from_secs(3600),
        limits,
    )
    .unwrap()
}

#[test]
fn an_overlong_line_closes_the_connection_and_is_counted() {
    let dir = sock_scratch("bound-overlong");
    let limits = bound_limits();
    let server = start_bounded(&dir, limits);
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    // Far more than the bound, and no newline: the writer must refuse while reading, not
    // buffer it all. (Memory staying bounded is the mechanism; the counter is the assertion.)
    let junk = vec![b'x'; limits.max_request_line_bytes + 8192];
    stream.write_all(&junk).unwrap();
    stream.flush().unwrap();
    // The connection is closed: a read sees EOF (or a reset once the unread tail is dropped).
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0u8; 1];
    let closed = loop {
        match stream.read(&mut byte) {
            Ok(0) => break true,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break true,
            Err(_) => break false,
        }
    };
    assert!(closed, "over-long line did not close the connection");
    drop(stream);
    // Counted, exactly once.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.overlong_lines() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.overlong_lines(), 1);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), 0);
}

#[test]
fn a_line_exactly_at_the_bound_is_served() {
    let dir = sock_scratch("bound-exact");
    // The real bound, exercised end to end: a request whose line is exactly
    // MAX_REQUEST_LINE_BYTES long (padding goes in a record that then refuses as a bad
    // record, which is still "served": an answer line comes back on an open connection).
    let server = start_bounded(&dir, Limits::default());
    let mut client = Client::connect(&sock(&dir));
    let prefix = format!(r#"{{"request":"{REQUEST}","records":[{{"pad":""#);
    let suffix = "\"}]}";
    let pad = MAX_REQUEST_LINE_BYTES - prefix.len() - suffix.len();
    let line = format!("{prefix}{}{suffix}", "x".repeat(pad));
    assert_eq!(line.len(), MAX_REQUEST_LINE_BYTES);
    let answer = client.line(&line);
    // Served (parse-level refusal of the padded record, not a connection close).
    assert!(answer["results"][0]["status"] == "refused", "{answer}");
    assert_eq!(server.overlong_lines(), 0);
    drop(client);
    server.stop();
}

#[test]
fn a_stalled_partial_line_is_closed_and_counted() {
    let dir = sock_scratch("bound-stall");
    let limits = bound_limits();
    let server = start_bounded(&dir, limits);
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    stream.write_all(b"{\"request\":").unwrap(); // a started line, no newline
    stream.flush().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0u8; 1];
    let closed = loop {
        match stream.read(&mut byte) {
            Ok(0) => break true,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break true,
            Err(_) => break false,
        }
    };
    assert!(closed, "stalled partial line did not close the connection");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.stalled_lines() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.stalled_lines(), 1);
    drop(stream);
    server.stop();
}

#[test]
fn an_idle_connection_between_requests_is_held() {
    // No idle timer: a connection that sent nothing for longer than the stall bound stays
    // open and can still send (the stall bound applies only to a started line).
    let dir = sock_scratch("bound-idle");
    let limits = bound_limits();
    let server = start_bounded(&dir, limits);
    let mut client = Client::connect(&sock(&dir));
    std::thread::sleep(limits.stall_timeout * 2);
    let answer = client.append(&[svc(1)]);
    assert_eq!(answer["results"][0]["status"], "appended");
    drop(client);
    server.stop();
}

#[test]
fn an_overlong_batch_is_refused_and_the_connection_stays_open() {
    let dir = sock_scratch("bound-batch");
    let server = start_bounded(&dir, Limits::default());
    let mut client = Client::connect(&sock(&dir));
    let records: Vec<Vec<u8>> = (1..=MAX_BATCH_RECORDS as u64 + 1).map(svc).collect();
    let answer = client.append(&records);
    assert!(
        answer["error"]
            .as_str()
            .is_some_and(|e| e.contains("E-JOURNAL-BATCH")),
        "{answer}"
    );
    assert!(answer.get("results").is_none());
    // Nothing was appended, and the next valid request on the same connection is served.
    let answer = client.append(&[svc(1)]);
    assert_eq!(answer["results"][0]["status"], "appended");
    assert_eq!(answer["tree_size"], 1);
    drop(client);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), 1);
}

#[test]
fn connections_over_the_bound_are_refused_and_counted() {
    let dir = sock_scratch("bound-connections");
    let limits = Limits {
        max_connections: 3,
        ..bound_limits()
    };
    let server = start_bounded(&dir, limits);
    let mut held: Vec<UnixStream> = Vec::new();
    for _ in 0..3 {
        held.push(UnixStream::connect(sock(&dir)).unwrap());
    }
    // Give the accept loop a moment to take the three.
    std::thread::sleep(Duration::from_millis(100));
    // The next connection is accepted and closed immediately (no thread spawned).
    let mut extra = UnixStream::connect(sock(&dir)).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0u8; 1];
    let closed = loop {
        match extra.read(&mut byte) {
            Ok(0) => break true,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break true,
            Err(_) => break false,
        }
    };
    assert!(closed, "connection over the bound was not refused");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.refused_connections() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.refused_connections(), 1);
    drop(extra);
    drop(held);
    server.stop();
}

/// How long the reap test waits for a finished connection's worker to exit.
const WORKER_EXIT_DEADLINE: Duration = Duration::from_secs(5);

/// Wait (bounded by [`WORKER_EXIT_DEADLINE`]) until the server has no live worker.
fn wait_for_no_live_workers(server: &Server) {
    let deadline = std::time::Instant::now() + WORKER_EXIT_DEADLINE;
    while server.live_workers() != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "{} worker(s) still live after {WORKER_EXIT_DEADLINE:?}",
            server.live_workers()
        );
        std::thread::yield_now();
    }
}

#[test]
fn finished_workers_are_reaped_and_the_handle_list_stays_bounded() {
    // Many short connections: each is joined and dropped as the next arrives, so the
    // accept loop's handle structure never grows past the connection bound. A worker is only
    // reaped after it has noticed its client's EOF, so the test waits for each worker's exit
    // (observed on the server, no sleeps) before the next connect: under load the next
    // connection is then never refused for want of a slot that is about to free.
    let dir = sock_scratch("bound-reap");
    let limits = Limits {
        max_connections: 3,
        ..bound_limits()
    };
    let server = start_bounded(&dir, limits);
    let mut most_handles = 0;
    for seq in 1..=30u64 {
        let mut client = Client::connect(&sock(&dir));
        let answer = client.append(&[svc(seq)]);
        assert_eq!(answer["results"][0]["status"], "appended", "seq {seq}");
        most_handles = most_handles.max(server.tracked_handles());
        assert!(
            server.tracked_handles() <= limits.max_connections,
            "seq {seq}: {} handles tracked",
            server.tracked_handles()
        );
        drop(client);
        wait_for_no_live_workers(&server);
    }
    // And the server is still serving normally afterwards.
    let mut client = Client::connect(&sock(&dir));
    assert_eq!(
        client.append(&[svc(31)])["results"][0]["status"],
        "appended"
    );
    drop(client);
    wait_for_no_live_workers(&server);
    assert_eq!(server.refused_connections(), 0);
    // 31 connections went through a list bounded by 3: the finished ones were reaped. Without
    // the reaping the list would hold all of them and the fourth connection would be refused.
    assert!(
        most_handles <= limits.max_connections,
        "the handle list reached {most_handles}"
    );
    assert!(server.tracked_handles() <= limits.max_connections);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), 31);
}

// ---- F1: two and a half lines in one write ----

/// Build the request line for `records` (canonical record bytes) as the wire format has it, no
/// newline.
fn request_line(records: &[Vec<u8>]) -> String {
    let body: Vec<&str> = records
        .iter()
        .map(|r| std::str::from_utf8(r).unwrap())
        .collect();
    format!(
        r#"{{"request":"{REQUEST}","records":[{}]}}"#,
        body.join(",")
    )
}

#[test]
fn two_and_a_half_lines_in_one_write_get_three_answers_in_order() {
    // F1: the bounded reader used to drop every byte after the first newline of a read, so two
    // request lines in one write got one answer (the second silently lost) and a partial third
    // line corrupted the next. Now the bytes past the newline stay in a per-connection carry.
    let dir = sock_scratch("bound-carry");
    let server = start_bounded(&dir, bound_limits());
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());

    let l1 = request_line(&[svc(1)]);
    let l2 = request_line(&[svc(2)]);
    let l3 = request_line(&[svc(3)]);
    let half = l3.len() / 2;
    // Two full lines and the first half of a third, in ONE write.
    stream
        .write_all(format!("{l1}\n{l2}\n{}", &l3[..half]).as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut answers: Vec<Value> = Vec::new();
    for expect_tree in [1u64, 2] {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["tree_size"], expect_tree, "{v}");
        assert_eq!(v["results"][0]["status"], "appended", "{v}");
        answers.push(v);
    }
    // The third line completes in a later write; the carry survives.
    stream
        .write_all(format!("{}\n", &l3[half..]).as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["tree_size"], 3, "{v}");
    assert_eq!(v["results"][0]["status"], "appended", "{v}");
    answers.push(v);
    assert_eq!(answers.len(), 3);
    drop(reader);
    drop(stream);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), 3);
}

#[test]
fn a_line_at_the_bound_followed_by_a_second_line_in_the_same_write_is_served() {
    let dir = sock_scratch("bound-carry-exact");
    // The real line bound, with the second line in the same write.
    let server = start_bounded(&dir, Limits::default());
    let prefix = format!(r#"{{"request":"{REQUEST}","records":[{{"pad":""#);
    let suffix = "\"}]}";
    let pad = MAX_REQUEST_LINE_BYTES - prefix.len() - suffix.len();
    let exact = format!("{prefix}{}{suffix}", "x".repeat(pad));
    assert_eq!(exact.len(), MAX_REQUEST_LINE_BYTES);
    let second = request_line(&[svc(1)]);
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    stream
        .write_all(format!("{exact}\n{second}\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["results"][0]["status"], "refused", "{v}");
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["results"][0]["status"], "appended", "{v}");
    assert_eq!(server.overlong_lines(), 0);
    drop(reader);
    drop(stream);
    server.stop();
}

#[test]
fn a_partial_line_left_in_the_carry_counts_as_started_for_the_stall_bound() {
    // Bytes left in the carry that are a partial line count as started: if the peer then sends
    // nothing, the stall bound closes the connection.
    let dir = sock_scratch("bound-carry-stall");
    let limits = bound_limits();
    let server = start_bounded(&dir, limits);
    let mut stream = UnixStream::connect(sock(&dir)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let l1 = request_line(&[svc(1)]);
    // One full line and a partial second line in one write; then nothing.
    stream
        .write_all(format!("{l1}\n{{\"request\":").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["results"][0]["status"], "appended", "{v}");
    // The partial line in the carry is started, so after the stall bound the connection closes:
    // the next read on the client sees EOF rather than a hang.
    let mut byte = [0u8; 1];
    let closed = loop {
        match reader.read(&mut byte) {
            Ok(0) => break true,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break true,
            Err(_) => break false,
        }
    };
    assert!(closed, "partial line in the carry did not stall-close");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while server.stalled_lines() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(server.stalled_lines(), 1);
    drop(reader);
    drop(stream);
    server.stop();
}

// ---- F3: the batch bound is enforced while parsing ----
// (the memory-bound test is in `memory_bound.rs`: it measures the whole process.)

#[test]
fn a_batch_of_exactly_max_records_is_accepted() {
    let dir = sock_scratch("bound-batch-exact");
    let server = start_bounded(&dir, Limits::default());
    let mut client = Client::connect(&sock(&dir));
    let records: Vec<Vec<u8>> = (1..=MAX_BATCH_RECORDS as u64).map(svc).collect();
    let answer = client.append(&records);
    assert_eq!(
        answer["results"].as_array().unwrap().len(),
        MAX_BATCH_RECORDS
    );
    assert!(
        answer["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "appended"),
        "{answer}"
    );
    drop(client);
    let intake = server.stop();
    assert_eq!(entries(&intake).len(), MAX_BATCH_RECORDS);
}

// ---- N3: a write timeout on the accepted stream ----

#[test]
fn a_peer_that_never_reads_answers_does_not_park_the_worker_for_good() {
    // N3: a peer that sends requests and never reads answers can fill the socket send buffer
    // and park its worker on a write, holding one of the bounded connection slots. The fix
    // sets a write timeout equal to the stall bound on the accepted stream, so the worker's
    // write fails after the bound and the connection closes — freeing the slot for a real
    // producer.
    //
    // Making the buffer fill: the server allows ONE connection here, and the peer floods
    // requests whose answers are large (a full MAX_BATCH_RECORDS batch, whose answer carries
    // 256 outcomes). The peer never reads, so the server's send buffer fills after a few
    // thousand answers; without the write timeout the worker parks on `writeln!` holding the
    // only slot (and the peer's writes keep succeeding into the kernel buffer until the
    // server stops reading — which it does, parked on the write). With the timeout the
    // worker's write fails after the stall bound, it exits and closes its side, and the
    // peer's writes then fail. The flood is bounded by count and by a deadline; the
    // assertion below names the count if the buffer never filled, rather than faking it.
    let dir = sock_scratch("bound-write-timeout");
    let limits = Limits {
        max_connections: 1,
        stall_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let server = start_bounded(&dir, limits);
    // A peer that never reads: it writes requests and discards nothing.
    let mut peer = UnixStream::connect(sock(&dir)).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let big: Vec<Vec<u8>> = (1..=MAX_BATCH_RECORDS as u64).map(svc).collect();
    let line = format!("{}\n", request_line(&big));
    // Flood until the server closes the connection (its write timed out and the worker
    // exited: the peer's writes then fail with BrokenPipe), or a generous bound is reached.
    // A peer-side write timeout (WouldBlock/TimedOut) is NOT the server closing: it means the
    // buffer filled but the server is still parked on its write holding the slot — exactly
    // the pre-fix behaviour. The deadline bounds the whole flood so the distinction is
    // observed promptly in both directions.
    let started = std::time::Instant::now();
    let mut sent = 0usize;
    let mut closed_by_server = false;
    let mut peer_timed_out = false;
    while started.elapsed() < Duration::from_secs(60) {
        match peer.write_all(line.as_bytes()) {
            Ok(()) => sent += 1,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                closed_by_server = true;
                break;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                peer_timed_out = true;
                break;
            }
            Err(_) => {
                closed_by_server = true;
                break;
            }
        }
        if sent > 500_000 {
            break;
        }
    }
    eprintln!(
        "write-timeout flood: sent {sent} requests in {:?}, closed_by_server={closed_by_server}, peer_timed_out={peer_timed_out}",
        started.elapsed()
    );
    // The server-side effect of the timeout is directly observable: the worker exited and
    // closed its side, so the peer's writes fail with BrokenPipe (or, if the buffer never
    // filled, this assertion fails and names the count — it is not faked).
    assert!(
        closed_by_server && !peer_timed_out,
        "peer wrote {sent} requests, closed_by_server={closed_by_server}, peer_timed_out={peer_timed_out}: \
         expected a server-side close (BrokenPipe), not a peer-side timeout"
    );
    std::thread::sleep(Duration::from_secs(1));
    drop(peer);
    // The slot is free: a new connection is served. (The flood's first batch already appended
    // svc(1), so this is a duplicate acknowledgement — either way it was served.)
    let mut client = Client::connect(&sock(&dir));
    let answer = client.append(&[svc(1)]);
    assert!(
        matches!(
            answer["results"][0]["status"].as_str(),
            Some("appended" | "duplicate")
        ),
        "{answer}"
    );
    drop(client);
    server.stop();
}

/// `record` with `from` in its bytes made `to`: the bytes of a record of another kind.
fn renamed(record: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(record).unwrap();
    assert!(text.contains(from), "{text}");
    text.replacen(from, to, 1).into_bytes()
}

#[test]
fn a_journal_with_unknown_kinds_is_opened_appended_to_and_verified() {
    let dir = scratch("unknown-kinds");
    let old = [
        alert(1),
        renamed(&alert(2), "\"raised\"", "\"acknowledged\""),
        renamed(&alert(3), "\"alert\"", "\"silenced\""),
    ];
    FsLog::open(&dir, &origin("test"))
        .unwrap()
        .append(&old)
        .unwrap();
    let mut intake = open(&dir, at(0));
    // a new record of such a kind is refused; the numbers the old ones hold are taken
    let answer = intake
        .append(&[&old[1], &alert(3), &alert(4)], at(1))
        .unwrap();
    let outcomes = &answer.outcomes;
    assert!(
        matches!(outcomes[0], Outcome::Refused { .. }),
        "{outcomes:?}"
    );
    assert!(
        matches!(outcomes[1], Outcome::Conflict { .. }),
        "{outcomes:?}"
    );
    appended(&outcomes[2]);
    assert_eq!(intake.pending_gaps(), []);
    let report = verified(&intake, &dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.notes.len(), 1);
    assert_eq!(report.notes[0].reason, Reason::UnknownKind);
}
