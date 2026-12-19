//! Crash and power loss (cut 2.2, slice J6). The writer is stopped at every named step of an
//! append and of signing (`journal_store::Fault`: during the temporary file, with the temporary
//! file complete, right after the rename), the process is dropped as a crash would, and the log is
//! opened again. After every restart `journal-verify` runs on the quiescent log and must be
//! consistent, no acknowledged append may be lost, and finishing the work must give exactly the
//! files a log that never crashed has.

#![allow(clippy::unwrap_used)]

use journal::Hash;
use journal::note::{Ed25519Signer, Verifier, origin};
use journal::record::{
    Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Text, Verdict, VerdictWord,
};
use journal_intake::{Config, Intake, IntakeError, Moment, Outcome};
use journal_store::{Fault, FsLog, Point, StoreError, Target};
use journal_verify::{Config as VerifyConfig, DirSource, Reason, Report, verify};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const POINTS: [Point; 3] = [Point::MidTmp, Point::TmpSynced, Point::Renamed];

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The fixture key: derived from a fixed phrase, never a real key.
fn signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj j6 fixture key, not a secret").into();
    Ed25519Signer::from_seed(origin("test"), seed).unwrap()
}

/// Run journal-verify on the log in `dir`. The writer is not running: the log is quiescent.
fn verified(dir: &Path, check_records: bool) -> Report {
    verify(
        &DirSource(dir.to_path_buf()),
        &VerifyConfig {
            origin: origin("test"),
            verifier: Verifier::from_vkey(&signer().vkey()).unwrap(),
            check_records,
        },
    )
    .unwrap()
}

/// Every file below `dir` except the writer's lock, by relative path.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(at).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
                if rel != "lock" {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn entry(i: u64) -> Vec<u8> {
    let mut e = format!("entry-{i:04}-").into_bytes();
    e.resize(e.len() + (i % 7) as usize, b'x');
    e
}

fn batch(from: u64, to: u64) -> Vec<Vec<u8>> {
    (from..to).map(entry).collect()
}

fn open_log(dir: &Path) -> FsLog {
    FsLog::open(dir, &origin("test")).unwrap()
}

fn entries_of(log: &FsLog) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    log.for_each_entry(|_, e| all.push(e.to_vec())).unwrap();
    all
}

/// A log that never crashed: `history`, signed after the first batch if `sign_first`, then
/// `rest`, signed at the end.
fn straight(
    name: &str,
    history: u64,
    sign_first: bool,
    rest: (u64, u64),
) -> BTreeMap<String, Vec<u8>> {
    let dir = scratch(name);
    let mut log = open_log(&dir);
    if history > 0 {
        log.append(&batch(0, history)).unwrap();
        if sign_first {
            log.sign_head(&signer()).unwrap();
        }
    }
    log.append(&batch(rest.0, rest.1)).unwrap();
    log.sign_head(&signer()).unwrap();
    files(&dir)
}

/// One crash: `old` entries acknowledged and signed, a batch to `new` stopped at `fault`.
/// Returns false when the batch has fewer writes than the fault names (it succeeded).
fn append_crash(name: &str, old: u64, new: u64, fault: Fault) -> bool {
    let dir = scratch(name);
    let mut log = open_log(&dir);
    if old > 0 {
        log.append(&batch(0, old)).unwrap();
        log.sign_head(&signer()).unwrap();
    }
    log.inject_fault(fault);
    match log.append(&batch(old, new)) {
        Ok(_) => return false,
        Err(StoreError::Injected(f)) => assert_eq!(f, fault),
        Err(e) => panic!("{name}: {e}"),
    }
    drop(log); // the crash: nothing else runs

    // ---- restart ----
    let mut log = open_log(&dir);
    let landed = log.head().is_some_and(|h| h.size == new);
    // the head is the one just before the batch or the one just after; it lands only when the
    // head file itself was renamed into place
    assert_eq!(
        landed,
        fault
            == Fault {
                target: Target::Head,
                point: Point::Renamed
            },
        "{name}: {fault:?}"
    );
    let size = log.head().map_or(0, |h| h.size);
    assert_eq!(size, if landed { new } else { old }, "{name}");
    // nothing acknowledged is lost, nothing unacknowledged is half there
    assert_eq!(entries_of(&log), batch(0, size), "{name}");
    if size == 0 {
        assert!(files(&dir).is_empty(), "{name}: {:?}", files(&dir).keys());
    } else {
        let report = verified(&dir, false);
        if old == 0 {
            // never signed: the only thing missing is a checkpoint
            assert_eq!(report.reasons(), [Reason::CheckpointMissing], "{name}");
        } else {
            assert!(
                report.findings.is_empty(),
                "{name} {fault:?}: {:?}",
                report.findings
            );
            assert_eq!(report.size, Some(size));
        }
    }
    // the producer's retry: finish what the crash cut short
    if !landed {
        log.append(&batch(old, new)).unwrap();
    }
    log.sign_head(&signer()).unwrap();
    assert_eq!(
        files(&dir),
        straight(&format!("{name}-straight"), old, true, (old, new)),
        "{name} {fault:?}: not the files of a log that never crashed"
    );
    let report = verified(&dir, false);
    assert!(report.findings.is_empty(), "{name}: {:?}", report.findings);
    assert_eq!(report.size, Some(new));
    true
}

fn crash_name(old: u64, new: u64, target: Target, point: Point) -> String {
    format!("crash-{old}-{new}-{target:?}-{point:?}").replace(['(', ')'], "")
}

#[test]
fn a_crash_at_every_step_of_an_append_loses_nothing_acknowledged() {
    // first batch; inside a partial tile; completing a tile (a level 1 tile appears); two bundles
    // and several tiles at once, one of them a different width than any older partial
    let mut cases = 0;
    for (old, new) in [(0, 3), (3, 10), (255, 258), (250, 700), (600, 900)] {
        for point in POINTS {
            // every file of the batch in turn, then the head
            let mut n = 0;
            loop {
                let target = Target::File(n);
                if !append_crash(
                    &crash_name(old, new, target, point),
                    old,
                    new,
                    Fault { target, point },
                ) {
                    break; // the batch has no more files; the head is next
                }
                cases += 1;
                n += 1;
            }
            let target = Target::Head;
            assert!(append_crash(
                &crash_name(old, new, target, point),
                old,
                new,
                Fault { target, point }
            ));
            cases += 1;
        }
    }
    assert!(cases > 60, "only {cases} crash cases ran");
}

/// One crash while signing: `head` entries acknowledged, signed at `signed_at` before (0 = never).
fn sign_crash(name: &str, head: u64, signed_at: u64, fault: Fault) {
    let dir = scratch(name);
    {
        let mut log = open_log(&dir);
        if signed_at > 0 {
            log.append(&batch(0, signed_at)).unwrap();
            log.sign_head(&signer()).unwrap();
        }
        // the key is sealed from here on: appends are acknowledged, nothing is signed
        log.append(&batch(signed_at, head)).unwrap();
        log.inject_fault(fault);
        match log.sign_head(&signer()) {
            Err(StoreError::Injected(f)) => assert_eq!(f, fault),
            other => panic!("{name}: {other:?}"),
        }
    } // the crash

    let log = open_log(&dir);
    assert_eq!(log.head().unwrap().size, head);
    assert_eq!(entries_of(&log), batch(0, head), "{name}");
    assert!(
        files(&dir).keys().all(|k| !k.ends_with(".tmp")),
        "{name}: a temporary file survived the restart"
    );
    // The log is consistent at once. Where the per-size checkpoint is in place and `checkpoint`
    // is not, it says so with a note (signing_incomplete) until signing runs again.
    let report = verified(&dir, false);
    let half_done = matches!(
        (fault.target, fault.point),
        (Target::PerSizeCheckpoint, Point::Renamed)
            | (Target::CurrentCheckpoint, Point::MidTmp | Point::TmpSynced)
    );
    // never signed and nothing of this signing reached the disk: the only thing missing is a
    // checkpoint
    let nothing_written =
        fault.target == Target::PerSizeCheckpoint && fault.point != Point::Renamed;
    let expected = if signed_at == 0 && nothing_written {
        vec![Reason::CheckpointMissing]
    } else {
        vec![]
    };
    assert_eq!(
        report.reasons(),
        expected,
        "{name} {fault:?}: {:?}",
        report.findings
    );
    let notes: Vec<Reason> = report.notes.iter().map(|n| n.reason).collect();
    assert_eq!(
        notes,
        if half_done {
            vec![Reason::SigningIncomplete]
        } else {
            vec![]
        },
        "{name} {fault:?}"
    );
    // the key is back: signing resumes from the durable head
    log.sign_head(&signer()).unwrap();
    let report = verified(&dir, false);
    assert!(report.findings.is_empty(), "{name}: {:?}", report.findings);
    assert!(report.notes.is_empty(), "{name}: {:?}", report.notes);
    assert_eq!(report.size, Some(head));
    drop(log);
    assert_eq!(
        files(&dir),
        {
            let straight_dir = scratch(&format!("{name}-straight"));
            let mut log = open_log(&straight_dir);
            if signed_at > 0 {
                log.append(&batch(0, signed_at)).unwrap();
                log.sign_head(&signer()).unwrap();
            }
            log.append(&batch(signed_at, head)).unwrap();
            log.sign_head(&signer()).unwrap();
            files(&straight_dir)
        },
        "{name}"
    );
}

#[test]
fn a_crash_while_signing_leaves_the_durable_head_and_signing_resumes() {
    for (head, signed_at) in [(600, 3), (600, 0), (258, 255)] {
        for target in [Target::PerSizeCheckpoint, Target::CurrentCheckpoint] {
            for point in POINTS {
                let name = format!("sign-{head}-{signed_at}-{target:?}-{point:?}");
                sign_crash(&name, head, signed_at, Fault { target, point });
            }
        }
    }
}

// ---- the intake ----

fn at(secs: u64) -> Moment {
    Moment {
        mono: Duration::from_secs(secs),
        wall_ns: 1_766_102_400_000_000_000 + secs * 1_000_000_000,
    }
}

fn open_intake(dir: &Path, now: Moment) -> Intake {
    Intake::open(
        open_log(dir),
        Config {
            writer_service: Ident::new("corbet.cot.writer@test").unwrap(),
            retry_window: Duration::from_secs(10),
        },
        now,
    )
    .unwrap()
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

fn slice(from: u64, to: u64) -> Vec<Vec<u8>> {
    (from..=to).map(svc).collect()
}

fn refs(records: &[Vec<u8>]) -> Vec<&[u8]> {
    records.iter().map(Vec::as_slice).collect()
}

fn all_entries(intake: &Intake) -> Vec<Vec<u8>> {
    entries_of(intake.log())
}

#[test]
fn acknowledgements_given_while_the_key_was_sealed_survive_a_crash() {
    let dir = scratch("sealed");
    let mut acked: Vec<(u64, Vec<u8>)> = Vec::new();
    {
        let mut intake = open_intake(&dir, at(0));
        let first = slice(1, 3);
        let a = intake.append(&refs(&first), at(1)).unwrap();
        intake.log().sign_head(&signer()).unwrap(); // signed while the key was there
        for (i, o) in a.outcomes.iter().enumerate() {
            let Outcome::Appended { index } = o else {
                panic!("{o:?}")
            };
            acked.push((*index, first[i].clone()));
        }
        // OpenBao is sealed: appends go on and are acknowledged, nothing is signed
        for (from, to) in [(4, 4), (5, 9), (10, 40)] {
            let records = slice(from, to);
            let a = intake.append(&refs(&records), at(2)).unwrap();
            for (i, o) in a.outcomes.iter().enumerate() {
                let Outcome::Appended { index } = o else {
                    panic!("{o:?}")
                };
                acked.push((*index, records[i].clone()));
            }
        }
    } // power loss: no signing since the first batch

    let mut intake = open_intake(&dir, at(1000));
    // every acknowledged record is in the log at the index it was acknowledged with
    let all = all_entries(&intake);
    assert_eq!(all.len(), 40);
    for (index, bytes) in &acked {
        assert_eq!(&all[*index as usize], bytes);
    }
    // the log is consistent although its head is ahead of the newest signed checkpoint
    let report = verified(&dir, true);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.size, Some(40));
    // retries of acknowledged batches are answered with the old indices
    let again = slice(5, 9);
    let a = intake.append(&refs(&again), at(1001)).unwrap();
    assert!(a.outcomes.iter().enumerate().all(|(i, o)| *o
        == Outcome::Duplicate {
            index: 4 + i as u64
        }));
    // the key is back: the signed checkpoint covers everything appended meanwhile
    intake.log().sign_head(&signer()).unwrap();
    let report = verified(&dir, true);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.size, Some(40));
    assert!(
        fs::read_to_string(dir.join("checkpoint"))
            .unwrap()
            .contains("\n40\n")
    );
}

/// One crash of the intake: batch A acknowledged, batch B stopped at `fault`. `None` when B has
/// fewer writes than the fault names. Otherwise whether B's head landed.
fn intake_crash(fault: Fault) -> Option<bool> {
    let name = format!("intake-crash-{:?}-{:?}", fault.target, fault.point).replace(['(', ')'], "");
    let dir = scratch(&name);
    let a_records = slice(1, 3);
    let b_records = slice(4, 8);
    let mut acked: Vec<(u64, Vec<u8>)> = Vec::new();
    {
        let mut intake = open_intake(&dir, at(0));
        let a = intake.append(&refs(&a_records), at(1)).unwrap();
        for (i, o) in a.outcomes.iter().enumerate() {
            let Outcome::Appended { index } = o else {
                panic!("{o:?}")
            };
            acked.push((*index, a_records[i].clone()));
        }
        intake.inject_fault(fault);
        match intake.append(&refs(&b_records), at(2)) {
            Err(IntakeError::Store(StoreError::Injected(f))) => assert_eq!(f, fault),
            Ok(_) => return None,
            Err(e) => panic!("{name}: {e}"),
        }
        // nothing of batch B was acknowledged: the producer keeps it
    } // the crash

    let mut intake = open_intake(&dir, at(500));
    let all = all_entries(&intake);
    let landed = all.len() == 8;
    assert_eq!(
        landed,
        fault
            == Fault {
                target: Target::Head,
                point: Point::Renamed
            },
        "{name}"
    );
    // acknowledged records are all still there, at their indices
    for (index, bytes) in &acked {
        assert_eq!(&all[*index as usize], bytes, "{name}");
    }
    // the quiescent log is consistent; the key is back, so it is signed from the durable head
    intake.log().sign_head(&signer()).unwrap();
    let report = verified(&dir, true);
    assert!(report.findings.is_empty(), "{name}: {:?}", report.findings);

    // the producer retries batch B: appended, or duplicate where the head did land
    let b = intake.append(&refs(&b_records), at(501)).unwrap();
    for (i, o) in b.outcomes.iter().enumerate() {
        let index = 3 + i as u64;
        let expect = if landed {
            Outcome::Duplicate { index }
        } else {
            Outcome::Appended { index }
        };
        assert_eq!(*o, expect, "{name}: record {}", i + 4);
    }
    // every record exactly once
    let all = all_entries(&intake);
    assert_eq!(all.len(), 8, "{name}");
    for r in a_records.iter().chain(&b_records) {
        assert_eq!(all.iter().filter(|e| *e == r).count(), 1, "{name}");
    }
    intake.log().sign_head(&signer()).unwrap();
    let report = verified(&dir, true);
    assert!(report.findings.is_empty(), "{name}: {:?}", report.findings);
    assert_eq!(report.size, Some(8));
    Some(landed)
}

#[test]
fn the_intake_after_a_crash_at_every_step_acknowledges_every_record_once() {
    let (mut landed, mut lost) = (0, 0);
    let mut count = |r: Option<bool>| match r {
        Some(true) => landed += 1,
        Some(false) => lost += 1,
        None => {}
    };
    for point in POINTS {
        let mut n = 0;
        loop {
            let fault = Fault {
                target: Target::File(n),
                point,
            };
            let result = intake_crash(fault);
            if result.is_none() {
                break;
            }
            count(result);
            n += 1;
        }
        count(intake_crash(Fault {
            target: Target::Head,
            point,
        }));
    }
    assert_eq!(landed, 1, "only a renamed head lands the batch");
    assert!(lost >= 8, "{lost}");
}
