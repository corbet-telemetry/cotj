//! cotj verify: a good log and, for each way a log can be wrong, a bad fixture refused with its
//! own reason. Tile fixtures are the J2 golden log (opaque entries, so records are not checked
//! there); producer_sequence fixtures are logs of real records.

#![allow(clippy::unwrap_used)]

use journal::note::{Checkpoint, Ed25519Signer, Verifier, origin, sign_checkpoint};
use journal::record::{
    Alert, AlertEvent, Body, Conflict, EvidenceLost, Gap, Hex32, Ident, JsInt, Nanos, Producer,
    Record, Ref, Schema, SeqKey, Text, Verdict, VerdictWord,
};
use journal::tile::{Kind, TileId};
use journal::{Hash, Tree};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use store::FsLog;
use verify::{
    Config, DirSource, Reason, SignedCheckpoint, Source, VERIFIER_VERSION, VerifyResult,
    VerifyResultCheckpoint, verify, write_result,
};

use Reason::*;

const STORE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../store/tests");

fn golden_origin() -> String {
    origin("test")
}

/// The fixture key of the J2 golden log (a fixed phrase, never a real key).
fn golden_signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj j2 fixture key, not a secret").into();
    Ed25519Signer::from_seed(golden_origin(), seed).unwrap()
}

fn config(signer: &Ed25519Signer, check_records: bool) -> Config {
    Config {
        origin: signer.name_for_tests(),
        verifier: Verifier::from_vkey(&signer.vkey()).unwrap(),
        check_records,
    }
}

trait Named {
    fn name_for_tests(&self) -> String;
}
impl Named for Ed25519Signer {
    fn name_for_tests(&self) -> String {
        use journal::note::NoteSigner;
        self.name().to_string()
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            fs::copy(e.path(), target).unwrap();
        }
    }
}

/// A fresh copy of the golden log to damage.
fn golden(name: &str) -> PathBuf {
    let dir = scratch(name);
    copy_dir(&Path::new(STORE).join("golden_log"), &dir);
    dir
}

fn run(dir: &Path, check_records: bool) -> Vec<Reason> {
    let report = verify(
        &DirSource(dir.to_path_buf()),
        &config(&golden_signer(), check_records),
    )
    .unwrap();
    report.reasons()
}

fn flip(path: &Path, at: usize) {
    let mut b = fs::read(path).unwrap();
    let at = if at == usize::MAX { b.len() - 1 } else { at };
    b[at] ^= 1;
    fs::write(path, b).unwrap();
}

// ---- the good log ----

#[test]
fn the_good_log_is_consistent() {
    let dir = golden("good");
    let report = verify(&DirSource(dir), &config(&golden_signer(), false)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.exit_code(), 0);
    // the size and root are the latest signed checkpoint's
    assert_eq!(report.size, Some(600));
    let cp = Verifier::from_vkey(&golden_signer().vkey())
        .unwrap()
        .open(&fs::read(Path::new(STORE).join("golden_log/checkpoint")).unwrap())
        .unwrap();
    assert_eq!(report.root, Some(cp.root));
}

#[test]
fn a_size_is_taken_from_the_signed_checkpoint_not_from_the_files() {
    // The tiles reach 600 but the newest signed checkpoint says 257: the verifier checks 257, and
    // the tiles past it are reported as beyond coverage, not trusted.
    let dir = golden("size-from-checkpoint");
    fs::copy(dir.join("checkpoints/257"), dir.join("checkpoint")).unwrap();
    fs::remove_file(dir.join("checkpoints/600")).unwrap();
    fs::remove_file(dir.join("head")).unwrap();
    let report = verify(&DirSource(dir), &config(&golden_signer(), false)).unwrap();
    assert_eq!(report.size, Some(257));
    // what lies past 257 is not looked into for its contents, only reported as beyond coverage
    assert!(!report.findings.is_empty());
    assert!(
        report.reasons().iter().all(|r| *r == TileBeyondCoverage),
        "{:?}",
        report.reasons()
    );
}

// ---- tiles ----

#[test]
fn an_altered_level_0_tile() {
    let dir = golden("alt-tile");
    flip(&dir.join("tile/0/000"), 40);
    let r = run(&dir, false);
    assert!(
        r.contains(&RootMismatch) && r.contains(&EntryHashMismatch),
        "{r:?}"
    );
    assert!(r.contains(&TileMismatch), "{r:?}");
}

#[test]
fn an_altered_upper_tile() {
    let dir = golden("alt-upper");
    flip(&dir.join("tile/1/000.p/2"), 3);
    assert_eq!(run(&dir, false), [TileMismatch]);
}

#[test]
fn an_altered_older_partial_tile() {
    let dir = golden("alt-partial");
    flip(&dir.join("tile/0/000.p/100"), 0);
    assert_eq!(run(&dir, false), [TileMismatch]);
}

#[test]
fn an_altered_entry() {
    let dir = golden("alt-entry");
    flip(&dir.join("tile/entries/002.p/88"), usize::MAX);
    assert_eq!(run(&dir, false), [EntryHashMismatch]);
}

#[test]
fn an_altered_older_partial_bundle() {
    let dir = golden("alt-bundle");
    flip(&dir.join("tile/entries/000.p/100"), usize::MAX);
    assert_eq!(run(&dir, false), [BundleMismatch]);
}

#[test]
fn a_missing_tile() {
    let dir = golden("missing-tile");
    fs::remove_file(dir.join("tile/0/001")).unwrap();
    assert_eq!(run(&dir, false), [TileMissing]);
}

#[test]
fn a_missing_older_partial_tile() {
    // every per-size checkpoint covers only tiles that exist
    let dir = golden("missing-partial");
    fs::remove_file(dir.join("tile/1/000.p/1")).unwrap();
    assert_eq!(run(&dir, false), [TileMissing]);
}

#[test]
fn a_missing_bundle() {
    let dir = golden("missing-bundle");
    fs::remove_file(dir.join("tile/entries/001")).unwrap();
    assert_eq!(run(&dir, false), [BundleMissing]);
}

#[test]
fn malformed_tiles_and_bundles() {
    let dir = golden("malformed-tile");
    let p = dir.join("tile/0/002.p/88");
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..b.len() - 1]).unwrap();
    assert_eq!(run(&dir, false), [TileMalformed]);
    let dir = golden("malformed-bundle");
    let p = dir.join("tile/entries/002.p/88");
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..b.len() - 1]).unwrap();
    assert_eq!(run(&dir, false), [BundleMalformed]);
    // right bytes, wrong number of entries
    let dir = golden("short-bundle");
    let p = dir.join("tile/entries/002.p/88");
    let mut b = fs::read(&p).unwrap();
    b.truncate(b.len() - (2 + b"entry-0599-".len() + 599 % 7));
    fs::write(&p, b).unwrap();
    assert_eq!(run(&dir, false), [BundleMalformed]);
}

#[test]
fn tiles_beyond_what_any_checkpoint_covers() {
    // a crashed write: a partial tile and bundle for entries that were never acknowledged
    let dir = golden("beyond");
    fs::write(dir.join("tile/0/002.p/90"), vec![9u8; 90 * 32]).unwrap();
    assert_eq!(run(&dir, false), [TileBeyondCoverage]);
    let dir = golden("beyond-bundle");
    fs::write(dir.join("tile/entries/002.p/90"), b"\0\x01x").unwrap();
    assert_eq!(run(&dir, false), [TileBeyondCoverage]);
    let dir = golden("beyond-level");
    fs::create_dir_all(dir.join("tile/2/000.p")).unwrap();
    fs::write(dir.join("tile/2/000.p/1"), vec![9u8; 32]).unwrap();
    assert_eq!(run(&dir, false), [TileBeyondCoverage]);
    // a whole new tile past the end
    let dir = golden("beyond-full");
    fs::write(dir.join("tile/0/003"), vec![9u8; 256 * 32]).unwrap();
    assert_eq!(run(&dir, false), [TileBeyondCoverage]);
}

#[test]
fn a_superseded_partial_tile_must_still_agree() {
    // Partial tiles of sizes that were never signed stay on disk; they must be prefixes.
    let dir = golden("stray-ok");
    let full = fs::read(dir.join("tile/0/000")).unwrap();
    fs::write(dir.join("tile/0/000.p/50"), &full[..50 * 32]).unwrap();
    assert_eq!(run(&dir, false), []);
    fs::write(dir.join("tile/0/000.p/50"), vec![9u8; 50 * 32]).unwrap();
    assert_eq!(run(&dir, false), [TileMismatch]);
    // the same for a bundle
    let dir = golden("stray-bundle-ok");
    let full = fs::read(dir.join("tile/entries/000")).unwrap();
    let first = journal::tile::decode_bundle(&full).unwrap();
    let prefix = journal::tile::encode_bundle(first[..7].iter().copied()).unwrap();
    fs::write(dir.join("tile/entries/000.p/7"), &prefix).unwrap();
    assert_eq!(run(&dir, false), []);
    let mut bad = prefix;
    *bad.last_mut().unwrap() ^= 1;
    fs::write(dir.join("tile/entries/000.p/7"), bad).unwrap();
    assert_eq!(run(&dir, false), [BundleMismatch]);
    // names that are not tile names are not tiles
    let dir = golden("stray-names");
    fs::write(dir.join("tile/0/000.tmp"), b"half a write").unwrap();
    fs::write(dir.join("tile/0/0000"), b"x").unwrap();
    assert_eq!(run(&dir, false), []);
}

// ---- checkpoints ----

fn note(signer: &Ed25519Signer, origin: &str, size: u64, root: Hash) -> String {
    sign_checkpoint(
        &Checkpoint {
            origin: origin.to_string(),
            size,
            root,
        },
        signer,
    )
    .unwrap()
}

/// The report on a tile fixture (opaque entries, so records are not checked).
fn tiles_report(dir: &Path) -> verify::Report {
    verify(
        &DirSource(dir.to_path_buf()),
        &config(&golden_signer(), false),
    )
    .unwrap()
}

#[test]
fn a_rolled_back_checkpoint() {
    // `checkpoint` is two or more sizes behind the per-size checkpoints that exist
    let dir = golden("rolled-back");
    fs::copy(dir.join("checkpoints/100"), dir.join("checkpoint")).unwrap();
    let r = tiles_report(&dir);
    assert_eq!(r.reasons(), [RolledBack]);
    assert!(r.notes.is_empty());
}

#[test]
fn exactly_one_checkpoint_ahead_is_an_incomplete_signing_and_stays_consistent() {
    // a crash after `checkpoints/600` and before `checkpoint` was replaced
    let dir = golden("signing-incomplete");
    fs::copy(dir.join("checkpoints/257"), dir.join("checkpoint")).unwrap();
    let r = tiles_report(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.size, Some(600));
    assert_eq!(r.notes.len(), 1);
    assert_eq!(r.notes[0].reason, SigningIncomplete);
    assert!(
        r.notes[0].detail.contains("checkpoints/600"),
        "{}",
        r.notes[0].detail
    );

    // the very first signing: the per-size file is there, `checkpoint` never was
    let dir = golden("signing-incomplete-first");
    for n in [1, 100, 256, 257] {
        fs::remove_file(dir.join(format!("checkpoints/{n}"))).unwrap();
    }
    fs::remove_file(dir.join("checkpoint")).unwrap();
    let r = tiles_report(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.notes.len(), 1);

    // a complete pair says nothing
    assert!(tiles_report(&golden("signing-complete")).notes.is_empty());
}

/// A source whose `checkpoint` has the given versions, oldest first.
struct Versions(DirSource, Vec<Vec<u8>>);

impl Source for Versions {
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        self.0.read(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }
    fn checkpoint_versions(&self) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.1.clone())
    }
}

#[test]
fn checkpoint_versions_in_the_wrong_order() {
    let dir = golden("versions");
    let at = |s: u64| fs::read(dir.join(format!("checkpoints/{s}"))).unwrap();
    let cfg = config(&golden_signer(), false);
    let ok = Versions(DirSource(dir.clone()), vec![at(100), at(257), at(600)]);
    assert!(verify(&ok, &cfg).unwrap().findings.is_empty());
    // an older size signed after a newer one
    let back = Versions(DirSource(dir.clone()), vec![at(257), at(600), at(100)]);
    let r = verify(&back, &cfg).unwrap();
    assert!(r.reasons().contains(&RolledBack), "{:?}", r.reasons());
    // the same size with two different roots
    let root = Hash([7; 32]);
    let other = note(&golden_signer(), &golden_origin(), 600, root).into_bytes();
    let forked = Versions(DirSource(dir.clone()), vec![at(600), other]);
    assert!(verify(&forked, &cfg).unwrap().reasons().contains(&Fork));
}

#[test]
fn a_checkpoint_that_is_not_a_prefix_of_the_log() {
    let dir = golden("fork");
    let forged = note(&golden_signer(), &golden_origin(), 100, Hash([7; 32]));
    fs::write(dir.join("checkpoints/100"), forged).unwrap();
    assert_eq!(run(&dir, false), [Fork]);
    // a newest checkpoint whose root the tiles do not give
    let dir = golden("wrong-root");
    let forged = note(&golden_signer(), &golden_origin(), 600, Hash([7; 32]));
    fs::write(dir.join("checkpoints/600"), &forged).unwrap();
    fs::write(dir.join("checkpoint"), &forged).unwrap();
    // the durable head (the true root) disagrees with the forged checkpoint too
    assert_eq!(run(&dir, false), [HeadMismatch, RootMismatch]);
    fs::remove_file(dir.join("head")).unwrap();
    assert_eq!(run(&dir, false), [RootMismatch]);
}

#[test]
fn checkpoint_notes_are_checked() {
    // an altered note
    let dir = golden("cp-altered");
    let p = dir.join("checkpoints/100");
    fs::write(
        &p,
        fs::read_to_string(&p)
            .unwrap()
            .replacen("\n100\n", "\n101\n", 1),
    )
    .unwrap();
    assert_eq!(run(&dir, false), [CheckpointSignature]);
    // signed by another key
    let dir = golden("cp-wrong-key");
    let other = Ed25519Signer::from_seed(golden_origin(), [5; 32]).unwrap();
    let root = Tree::new().root();
    fs::write(
        dir.join("checkpoints/100"),
        note(&other, &golden_origin(), 100, root),
    )
    .unwrap();
    assert_eq!(run(&dir, false), [CheckpointSignature]);
    // right key, another log's origin
    let dir = golden("cp-origin");
    let root = Tree::new().root();
    fs::write(
        dir.join("checkpoints/100"),
        note(&golden_signer(), "other.invalid/log", 100, root),
    )
    .unwrap();
    assert_eq!(run(&dir, false), [CheckpointOrigin]);
    // a note of one size under another size's name
    let dir = golden("cp-size-name");
    fs::copy(dir.join("checkpoints/100"), dir.join("checkpoints/101")).unwrap();
    assert_eq!(run(&dir, false), [CheckpointSizeMismatch]);
    // not a note at all
    let dir = golden("cp-garbage");
    fs::write(dir.join("checkpoints/100"), b"garbage").unwrap();
    assert_eq!(run(&dir, false), [CheckpointMalformed]);
    // `checkpoint` missing
    let dir = golden("cp-missing");
    fs::remove_file(dir.join("checkpoint")).unwrap();
    assert_eq!(run(&dir, false), [CheckpointMissing]);
    // `checkpoint` has a size nobody listed
    let dir = golden("cp-unlisted");
    fs::remove_file(dir.join("checkpoints/600")).unwrap();
    assert_eq!(run(&dir, false), [CheckpointUnlisted]);
}

#[test]
fn an_empty_or_absent_log_has_no_checkpoint() {
    let dir = scratch("empty");
    assert_eq!(run(&dir, false), [CheckpointMissing]);
    assert_eq!(run(&dir.join("nowhere"), false), [CheckpointMissing]);
}

// ---- the durable head ----

#[test]
fn the_head_may_be_ahead_of_the_signed_checkpoint() {
    // hostone: 600 entries signed, then 10 appended while the key was sealed (unsigned head)
    let dir = golden("head-ahead");
    let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
    let entries: Vec<Vec<u8>> = (600..610)
        .map(|i| format!("entry-{i:04}-").into_bytes())
        .collect();
    log.append(&entries).unwrap();
    drop(log);
    let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), false)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.size, Some(610));
    // and its tiles are required
    fs::remove_file(dir.join("tile/0/002.p/98")).unwrap();
    assert_eq!(run(&dir, false), [TileMissing]);
}

#[test]
fn a_head_that_disagrees() {
    let dir = golden("head-behind");
    let cp = Checkpoint {
        origin: golden_origin(),
        size: 300,
        root: Tree::new().root(),
    };
    fs::write(dir.join("head"), cp.text()).unwrap();
    assert_eq!(run(&dir, false), [HeadBehindCheckpoint]);
    let dir = golden("head-mismatch");
    let cp = Checkpoint {
        origin: golden_origin(),
        size: 600,
        root: Hash([1; 32]),
    };
    fs::write(dir.join("head"), cp.text()).unwrap();
    assert_eq!(run(&dir, false), [HeadMismatch]);
    let dir = golden("head-malformed");
    fs::write(dir.join("head"), b"nonsense").unwrap();
    assert_eq!(run(&dir, false), [HeadMalformed]);
    let dir = golden("head-origin");
    let cp = Checkpoint {
        origin: "other.invalid/x".into(),
        size: 600,
        root: Hash([1; 32]),
    };
    fs::write(dir.join("head"), cp.text()).unwrap();
    assert_eq!(run(&dir, false), [HeadMalformed]);
}

// ---- producer sequences ----

fn rec(producer: Producer, service: &str, seq: u64, body: Body) -> Vec<u8> {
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
    rec(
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
    rec(
        Producer::N,
        "corbet.cot.n@production",
        seq,
        Body::Alert(Alert {
            alert_id: Ident::new("a1").unwrap(),
            event: AlertEvent::Raised,
        }),
    )
}

const WRITER_SERVICE: &str = "corbet.cot.writer@production";

/// The writer's record that `producer`/`service` numbers from..=to never arrived.
fn lost(seq: u64, producer: Producer, service: &str, from: u64, to: u64) -> Vec<u8> {
    rec(
        Producer::Writer,
        WRITER_SERVICE,
        seq,
        Body::EvidenceLost(EvidenceLost {
            lost: Ref {
                store: Ident::new("journal_evidence").unwrap(),
                from_ns: None,
                to_ns: None,
                hash: Hex32(Hash([3; 32])),
            },
            gap: Some(Gap {
                producer,
                service: Ident::new(service).unwrap(),
                from_seq: JsInt::new(from).unwrap(),
                to_seq: JsInt::new(to).unwrap(),
            }),
            why: Text::new("never arrived").unwrap(),
            found_at_ns: Nanos(1_766_102_400_400_000_000),
        }),
    )
}

/// The writer's record that a second, different record arrived for r/`service`/`seq`.
fn conflict(writer_seq: u64, service: &str, seq: u64) -> Vec<u8> {
    rec(
        Producer::Writer,
        WRITER_SERVICE,
        writer_seq,
        Body::Conflict(Conflict {
            subject: SeqKey {
                producer: Producer::R,
                service: Ident::new(service).unwrap(),
                producer_seq: JsInt::new(seq).unwrap(),
            },
            original_hash: Hex32(Hash([4; 32])),
            conflicting_hash: Hex32(Hash([5; 32])),
        }),
    )
}

/// A log of `entries`, signed once at the end with the golden fixture key, in `name`.
fn record_log(name: &str, entries: &[Vec<u8>]) -> PathBuf {
    let dir = scratch(name);
    let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
    log.append(entries).unwrap();
    log.sign_head(&golden_signer()).unwrap();
    dir
}

#[test]
fn producer_sequences_may_arrive_late_and_interleaved() {
    let dir = record_log(
        "seq-good",
        &[
            verdict("svc.a", 1),
            verdict("svc.b", 1),
            alert(1),
            verdict("svc.a", 2),
            verdict("svc.a", 4),
            verdict("svc.b", 2),
            verdict("svc.a", 3),
            alert(2),
        ],
    );
    assert_eq!(run(&dir, true), []);
}

#[test]
fn a_producer_sequence_gap() {
    let dir = record_log(
        "seq-gap",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 4),
            verdict("svc.b", 1),
            alert(1),
        ],
    );
    let report = verify(&DirSource(dir), &config(&golden_signer(), true)).unwrap();
    assert_eq!(report.reasons(), [ProducerSeqGap]);
    assert!(
        report.findings[0].detail.contains("svc.a")
            && report.findings[0].detail.contains("first 3")
    );
}

#[test]
fn a_producer_sequence_repeat() {
    let dir = record_log(
        "seq-repeat",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 2),
            verdict("svc.a", 3),
        ],
    );
    assert_eq!(run(&dir, true), [ProducerSeqRepeat]);
}

#[test]
fn a_gap_and_a_repeat_in_different_sequences() {
    let dir = record_log(
        "seq-both",
        &[alert(1), alert(1), verdict("svc.a", 1), verdict("svc.a", 3)],
    );
    assert_eq!(run(&dir, true), [ProducerSeqRepeat, ProducerSeqGap]);
}

fn report_of(dir: &Path) -> verify::Report {
    verify(
        &DirSource(dir.to_path_buf()),
        &config(&golden_signer(), true),
    )
    .unwrap()
}

#[test]
fn every_sequence_starts_at_1() {
    let dir = record_log("seq-start", &[verdict("svc.a", 2), verdict("svc.a", 3)]);
    let r = report_of(&dir);
    assert_eq!(r.reasons(), [ProducerSeqGap]);
    assert!(
        r.findings[0].detail.contains("first 1"),
        "{}",
        r.findings[0].detail
    );
    // a recorded gap 1..=1 covers it
    let dir = record_log(
        "seq-start-gap",
        &[
            verdict("svc.a", 2),
            verdict("svc.a", 3),
            lost(1, Producer::R, "svc.a", 1, 1),
        ],
    );
    let r = report_of(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.recorded_gaps.len(), 1);
}

#[test]
fn a_huge_sequence_number_is_a_range_not_a_walk() {
    let top = (1u64 << 53) - 1;
    let dir = record_log("seq-huge", &[verdict("svc.a", 1), verdict("svc.a", top)]);
    let r = report_of(&dir);
    assert_eq!(r.reasons(), [ProducerSeqGap]);
    let detail = &r.findings[0].detail;
    assert!(detail.contains(&format!("{} missing", top - 2)), "{detail}");
    assert!(detail.contains("first 2"), "{detail}");
}

#[test]
fn a_recorded_gap_is_listed_and_the_log_stays_consistent() {
    let dir = record_log(
        "gap-recorded",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 5),
            lost(1, Producer::R, "svc.a", 3, 4),
        ],
    );
    let r = report_of(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.recorded_gaps.len(), 1);
    let g = &r.recorded_gaps[0];
    assert!(
        g.contains("producer r") && g.contains("svc.a") && g.contains("3 to 4"),
        "{g}"
    );
    assert!(r.conflicts.is_empty());
}

#[test]
fn a_gap_that_no_evidence_lost_covers_is_still_a_finding() {
    // covers only part of the range
    let dir = record_log(
        "gap-partial",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 6),
            lost(1, Producer::R, "svc.a", 2, 3),
        ],
    );
    let r = report_of(&dir);
    assert_eq!(r.reasons(), [ProducerSeqGap]);
    assert!(
        r.findings[0].detail.contains("2 missing"),
        "{}",
        r.findings[0].detail
    );
    assert_eq!(r.recorded_gaps.len(), 1);
    // covers another service's space
    let dir = record_log(
        "gap-other-space",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            lost(1, Producer::R, "svc.b", 2, 2),
        ],
    );
    assert_eq!(run(&dir, true), [ProducerSeqGap]);
    // covers another producer's space
    let dir = record_log(
        "gap-other-producer",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            lost(1, Producer::N, "svc.a", 2, 2),
        ],
    );
    assert_eq!(run(&dir, true), [ProducerSeqGap]);
    // a gap recorded and then filled late is not an error
    let dir = record_log(
        "gap-filled",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            lost(1, Producer::R, "svc.a", 2, 2),
            verdict("svc.a", 2),
        ],
    );
    assert_eq!(run(&dir, true), []);
    // a recorded gap beside a different, unrecorded one: only the second is a finding
    let dir = record_log(
        "gap-two",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            verdict("svc.a", 5),
            lost(1, Producer::R, "svc.a", 2, 2),
        ],
    );
    let r = report_of(&dir);
    assert_eq!(r.reasons(), [ProducerSeqGap]);
    let d = &r.findings[0].detail;
    assert!(d.contains("first 4") && d.contains("1 missing"), "{d}");
}

#[test]
fn a_conflict_is_listed_and_is_not_a_repeat() {
    let dir = record_log(
        "conflict",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            conflict(1, "svc.a", 2),
            verdict("svc.a", 3),
        ],
    );
    let r = report_of(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.conflicts.len(), 1);
    assert!(
        r.conflicts[0].contains("sequence 2") && r.conflicts[0].contains("svc.a"),
        "{:?}",
        r.conflicts
    );
    // the writer's own records are a sequence of their own: two conflicts are writer 1 and 2
    let dir = record_log(
        "conflict-two",
        &[
            verdict("svc.a", 1),
            conflict(1, "svc.a", 1),
            conflict(2, "svc.a", 1),
        ],
    );
    let r = report_of(&dir);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.conflicts.len(), 2);
    // a duplicate that really was appended is still a repeat, conflict record or not
    let dir = record_log(
        "conflict-and-repeat",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 1),
            conflict(1, "svc.a", 1),
        ],
    );
    assert_eq!(run(&dir, true), [ProducerSeqRepeat]);
}

#[test]
fn an_entry_that_is_not_a_record() {
    let dir = record_log(
        "seq-invalid",
        &[
            verdict("svc.a", 1),
            b"not a record".to_vec(),
            verdict("svc.a", 2),
        ],
    );
    assert_eq!(run(&dir, true), [RecordInvalid]);
    // opaque entries pass when records are not checked
    assert_eq!(run(&dir, false), []);
}

// ---- reasons, exit codes, the binary ----

#[test]
fn reason_spellings_are_a_stable_interface() {
    let spelled: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        spelled,
        [
            "checkpoint_missing",
            "checkpoint_malformed",
            "checkpoint_signature",
            "checkpoint_origin",
            "checkpoint_size_mismatch",
            "checkpoint_unlisted",
            "rolled_back",
            "fork",
            "head_malformed",
            "head_behind_checkpoint",
            "head_mismatch",
            "tile_missing",
            "tile_malformed",
            "tile_mismatch",
            "tile_beyond_coverage",
            "bundle_missing",
            "bundle_malformed",
            "bundle_mismatch",
            "entry_hash_mismatch",
            "root_mismatch",
            "record_invalid",
            "producer_seq_gap",
            "producer_seq_repeat",
            "signing_incomplete",
            "unknown_kind",
        ]
    );
    assert_eq!(RolledBack.to_string(), "rolled_back");
    let unique: std::collections::BTreeSet<_> = spelled.iter().collect();
    assert_eq!(unique.len(), spelled.len());
}

fn binary(args: &[&str]) -> (i32, String, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = verify::cli::run(&args, &|_| None, &mut out, &mut err);
    (
        i32::from(code),
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn the_binary_exits_0_1_or_2() {
    let vkey = format!("@{STORE}/golden.vkey");
    // 0 consistent
    let good = golden("bin-good");
    let (code, out, _) = binary(&["--skip-records", "--vkey", &vkey, good.to_str().unwrap()]);
    assert_eq!((code, out.as_str()), (0, "consistent\tsize 600\n"));
    // the same log with its opaque entries is not a log of records
    let (code, out, _) = binary(&["--vkey", &vkey, good.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.starts_with("record_invalid\t"), "{out}");
    // recorded gaps and conflicts are listed and keep the log consistent
    let rec_dir = record_log(
        "bin-records",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            lost(1, Producer::R, "svc.a", 2, 2),
            conflict(2, "svc.a", 3),
        ],
    );
    let (code, out, _) = binary(&["--vkey", &vkey, rec_dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].starts_with("recorded_gap\t"), "{out}");
    assert!(lines[1].starts_with("conflict\t"), "{out}");
    assert_eq!(lines[2], "consistent\tsize 4", "{out}");
    // 1 inconsistent, with the reason name first on the line
    let bad = golden("bin-bad");
    fs::remove_file(bad.join("tile/0/001")).unwrap();
    let (code, out, _) = binary(&["--skip-records", "--vkey", &vkey, bad.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(out.lines().count(), 1);
    assert!(out.starts_with("tile_missing\ttile/0/001"), "{out}");
    // a vkey given inline and an explicit origin
    let inline = fs::read_to_string(format!("{STORE}/golden.vkey")).unwrap();
    let (code, _, _) = binary(&[
        "--skip-records",
        "--origin",
        &golden_origin(),
        "--vkey",
        inline.trim(),
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let (code, out, _) = binary(&[
        "--skip-records",
        "--origin",
        "other.invalid/x",
        "--vkey",
        inline.trim(),
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("checkpoint_origin"), "{out}");
    // 2 unreadable: a tile that cannot be read
    let locked = golden("bin-locked");
    let tile = locked.join("tile/0/001");
    fs::set_permissions(&tile, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let (code, _, err) = binary(&["--skip-records", "--vkey", &vkey, locked.to_str().unwrap()]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("unreadable"), "{err}");
    // 2 for a usage error and for a bad vkey
    assert_eq!(binary(&[]).0, 2);
    assert_eq!(binary(&["--vkey", "nonsense", good.to_str().unwrap()]).0, 2);
    assert_eq!(
        binary(&["--vkey", "@/nonexistent", good.to_str().unwrap()]).0,
        2
    );
    assert_eq!(
        binary(&["--bogus", "--vkey", &vkey, good.to_str().unwrap()]).0,
        2
    );
}

// With neither --write-result nor --result-dir given, argument handling stays as it was before
// those flags existed: a value-less flag contributes no value (for --prefix that meant the empty
// prefix) and a second positional <log dir> replaces the first. These spellings therefore run
// exactly like the plain form (exit 0, one consistent line) rather than failing as usage errors.
#[test]
fn legacy_argument_spellings_without_new_flags_behave_as_before() {
    let vkey = format!("@{STORE}/golden.vkey");
    let good = golden("bin-legacy");
    let plain = (0, "consistent\tsize 600\n".to_string(), String::new());
    let spellings: Vec<Vec<String>> = vec![
        // --prefix with no value at the end of the arguments fell back to the empty prefix;
        // the log dir before it is the source. (Here the path follows --skip-records, so the
        // prefix flag at the end takes nothing.)
        vec![
            "--skip-records".into(),
            "--vkey".into(),
            vkey.clone(),
            good.to_str().unwrap().into(),
            "--prefix".into(),
        ],
        // --origin with no value at the end of the arguments kept the vkey-derived origin;
        // the log dir before it is the source.
        vec![
            "--skip-records".into(),
            "--vkey".into(),
            vkey.clone(),
            good.to_str().unwrap().into(),
            "--origin".into(),
        ],
        // A second positional <log dir> replaces the first (here, a bad path then the good log).
        vec![
            "--skip-records".into(),
            "--vkey".into(),
            vkey.clone(),
            "does-not-exist.invalid".into(),
            good.to_str().unwrap().into(),
        ],
    ];
    for args in &spellings {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(binary(&refs), plain, "{args:?}");
    }
}

#[test]
fn an_unreadable_log_is_an_error_not_a_finding() {
    let dir = golden("unreadable");
    let tile = dir.join("tile/0/001");
    fs::set_permissions(&tile, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let err = verify(&DirSource(dir), &config(&golden_signer(), false)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

// ---- verify result object (verify/<size>.json) ----

#[test]
fn verify_result_canonical_json_schema_and_usability() {
    let dir = golden("result-schema");
    let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), false)).unwrap();
    assert!(report.findings.is_empty());

    // empty verifier string is refused
    assert!(
        report
            .result_object("", Nanos(1_797_897_600_000_000_000))
            .is_none()
    );

    let ts = Nanos(1_797_897_600_000_000_000);
    let res = report.result_object(VERIFIER_VERSION, ts).unwrap();
    assert!(res.is_usable());
    assert!(res.consistent);
    assert!(res.findings.is_empty());
    assert_eq!(res.checkpoint.size, 600);
    assert_eq!(res.checkpoint.root.len(), 64);
    assert!(
        res.checkpoint
            .root
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(res.checkpoint.signature.starts_with("\u{2014} "));
    assert!(!res.checkpoint.signature.ends_with('\n'));
    assert_eq!(res.verifier, VERIFIER_VERSION);
    assert_eq!(res.verified_at_ns, ts);

    let bytes = res.to_canonical_json().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    // Exact JCS key order, no whitespace around punctuation
    let expected = format!(
        r#"{{"checkpoint":{{"root":{},"signature":{},"size":600}},"consistent":true,"findings":[],"verified_at_ns":"{}","verifier":{}}}"#,
        serde_json::to_string(&res.checkpoint.root).unwrap(),
        serde_json::to_string(&res.checkpoint.signature).unwrap(),
        ts.0,
        serde_json::to_string(VERIFIER_VERSION).unwrap(),
    );
    assert_eq!(text, expected);

    // Exact 5 top-level keys, exact 3 checkpoint keys, the timestamp as a decimal string
    let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let obj = val.as_object().unwrap();
    let top_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        top_keys,
        vec![
            "checkpoint",
            "consistent",
            "findings",
            "verified_at_ns",
            "verifier"
        ]
    );
    let cp_obj = obj["checkpoint"].as_object().unwrap();
    let cp_keys: Vec<&str> = cp_obj.keys().map(String::as_str).collect();
    assert_eq!(cp_keys, vec!["root", "signature", "size"]);
    assert_eq!(obj["verified_at_ns"].as_str(), Some("1797897600000000000"));

    // is_usable fail-closed checks
    let mut bad_consistent = res.clone();
    bad_consistent.findings.push("root_mismatch\tbad".into());
    assert!(!bad_consistent.is_usable());

    let mut bad_flag = res.clone();
    bad_flag.consistent = false;
    assert!(!bad_flag.is_usable());

    let contradictory = VerifyResult {
        checkpoint: VerifyResultCheckpoint {
            root: res.checkpoint.root.clone(),
            signature: res.checkpoint.signature.clone(),
            size: 600,
        },
        consistent: true,
        findings: vec!["tile_missing\ttile/0/000".into()],
        verified_at_ns: ts,
        verifier: VERIFIER_VERSION.into(),
    };
    assert!(!contradictory.is_usable());
}

/// A time in a result is a decimal string, so nanoseconds above 2^53 survive RFC 8785; a result
/// written with the number held before is still read, and nothing else is.
#[test]
fn the_verification_time_is_written_as_a_string_and_read_as_either() {
    let result = VerifyResult {
        checkpoint: VerifyResultCheckpoint {
            root: "d".repeat(64),
            signature: "\u{2014} test AAAA".to_string(),
            size: 1,
        },
        consistent: true,
        findings: vec![],
        verified_at_ns: Nanos(1_800_000_000_123_456_789),
        verifier: VERIFIER_VERSION.into(),
    };
    let text = String::from_utf8(result.to_canonical_json().unwrap()).unwrap();
    let time = r#""verified_at_ns":"1800000000123456789""#;
    assert!(text.contains(time), "{text}");
    assert_eq!(serde_json::from_str::<VerifyResult>(&text).unwrap(), result);

    let read = |written: &str| {
        let line = text.replace(time, &format!(r#""verified_at_ns":{written}"#));
        serde_json::from_str::<VerifyResult>(&line).map(|r| r.verified_at_ns)
    };
    assert_eq!(
        read("1800000000000000000").unwrap(),
        Nanos(1_800_000_000_000_000_000)
    );
    for wrong in ["-1", "1.5", "null", r#""01""#, r#""1.5""#, r#""""#] {
        assert!(read(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn unsigned_head_ahead_never_populates_signed_checkpoint_or_result() {
    let dir = scratch("result-unsigned-head");
    let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
    log.append(&[verdict("svc.a", 1), verdict("svc.a", 2)])
        .unwrap();
    log.sign_head(&golden_signer()).unwrap();
    let signed_bytes = fs::read(dir.join("checkpoint")).unwrap();
    let (signed_cp, signed_sig) = Verifier::from_vkey(&golden_signer().vkey())
        .unwrap()
        .open_with_signature(&signed_bytes)
        .unwrap();
    assert_eq!(signed_cp.size, 2);

    // Append more records without signing: unsigned head is now 4, signed checkpoint stays 2.
    log.append(&[verdict("svc.a", 3), verdict("svc.a", 4)])
        .unwrap();
    drop(log);

    let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), true)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.size, Some(4));
    assert_eq!(
        report.signed_checkpoint,
        Some(SignedCheckpoint {
            size: 2,
            root: signed_cp.root,
            signature: signed_sig.clone(),
        })
    );
    let res = report
        .result_object(VERIFIER_VERSION, Nanos(1_797_897_600_000_000_000))
        .unwrap();
    assert!(res.is_usable());
    assert_eq!(res.checkpoint.size, 2);
    assert_eq!(res.checkpoint.root, signed_cp.root.to_hex());
    assert_eq!(res.checkpoint.signature, signed_sig);

    // Log with ONLY an unsigned head and no signed checkpoint at all: signed_checkpoint is None.
    let only_head = scratch("result-only-head");
    let mut log2 = FsLog::open(&only_head, &golden_origin()).unwrap();
    log2.append(&[verdict("svc.a", 1)]).unwrap();
    drop(log2);
    let report2 = verify(&DirSource(only_head), &config(&golden_signer(), true)).unwrap();
    assert_eq!(report2.size, Some(1));
    assert_eq!(report2.signed_checkpoint, None);
    assert!(
        report2
            .result_object(VERIFIER_VERSION, Nanos(1_797_897_600_000_000_000))
            .is_none()
    );
}

#[test]
fn non_finding_notes_gaps_and_conflicts_keep_result_consistent() {
    let dir = record_log(
        "result-non-findings",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 3),
            lost(1, Producer::R, "svc.a", 2, 2),
            conflict(2, "svc.a", 3),
        ],
    );
    // Remove `checkpoint` while leaving the single per-size checkpoint so signing_incomplete note fires
    fs::remove_file(dir.join("checkpoint")).unwrap();
    let report = verify(&DirSource(dir), &config(&golden_signer(), true)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.notes.len(), 1);
    assert_eq!(report.recorded_gaps.len(), 1);
    assert_eq!(report.conflicts.len(), 1);
    let res = report
        .result_object(VERIFIER_VERSION, Nanos(1_797_897_600_000_000_000))
        .unwrap();
    assert!(res.is_usable());
    assert!(res.consistent);
    assert!(res.findings.is_empty());
    assert_eq!(res.checkpoint.size, 4);
}

#[test]
fn write_result_and_cli_result_dir_and_dir_store() {
    use upload::{DirStore, MemStore, ObjectStore, Uploader};

    let vkey = format!("@{STORE}/golden.vkey");

    // 1. Direct write_result into MemStore
    let good = golden("res-mem-good");
    let report = verify(&DirSource(good.clone()), &config(&golden_signer(), false)).unwrap();
    let res = report
        .result_object(VERIFIER_VERSION, Nanos(1_797_897_600_000_000_000))
        .unwrap();
    let mem = MemStore::new();
    let key = write_result(&mem, &res).unwrap();
    assert_eq!(key, "verify/600.json");
    assert_eq!(
        mem.get("verify/600.json").unwrap().unwrap(),
        res.to_canonical_json().unwrap()
    );

    // 2. CLI --result-dir on consistent local log: exits 0, writes verify/600.json
    let rdir_good = scratch("res-cli-good");
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        rdir_good.to_str().unwrap(),
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "err={err}");
    assert_eq!(err, "");
    assert_eq!(
        out,
        "consistent\tsize 600\nresult_written\tverify/600.json\n"
    );
    let written = fs::read(rdir_good.join("verify/600.json")).unwrap();
    let parsed: VerifyResult = serde_json::from_slice(&written).unwrap();
    assert!(parsed.is_usable());
    assert_eq!(parsed.checkpoint.size, 600);
    assert_eq!(parsed.verifier, VERIFIER_VERSION);
    assert_eq!(written, parsed.to_canonical_json().unwrap());

    // 3. CLI --result-dir on inconsistent log with valid signed checkpoint: exits 1, writes verify/<size>.json
    let bad = golden("res-cli-bad");
    fs::remove_file(bad.join("tile/0/001")).unwrap();
    let rdir_bad = scratch("res-cli-bad-out");
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        rdir_bad.to_str().unwrap(),
        bad.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "err={err}");
    assert_eq!(err, "");
    assert!(out.contains("tile_missing\ttile/0/001"), "{out}");
    assert!(out.contains("result_written\tverify/600.json\n"), "{out}");
    let bad_written = fs::read(rdir_bad.join("verify/600.json")).unwrap();
    let bad_parsed: VerifyResult = serde_json::from_slice(&bad_written).unwrap();
    assert!(!bad_parsed.is_usable());
    assert!(!bad_parsed.consistent);
    assert_eq!(bad_parsed.checkpoint.size, 600);
    assert_eq!(bad_parsed.findings.len(), 1);
    assert!(bad_parsed.findings[0].starts_with("tile_missing\t"));

    // 4. Missing or bad-signature checkpoint: writes NO verify/*.json, notes on stderr, exits 1
    let no_cp = golden("res-cli-nocp");
    fs::remove_file(no_cp.join("checkpoint")).unwrap();
    fs::remove_dir_all(no_cp.join("checkpoints")).unwrap();
    let rdir_nocp = scratch("res-cli-nocp-out");
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        rdir_nocp.to_str().unwrap(),
        no_cp.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "out={out}");
    assert!(!out.contains("result_written"), "{out}");
    assert!(err.contains("no verified signed checkpoint"), "{err}");
    assert!(!rdir_nocp.join("verify").exists());

    let bad_sig = golden("res-cli-badsig");
    let mut cp_bytes = fs::read(bad_sig.join("checkpoint")).unwrap();
    let sig_idx = cp_bytes.len() - 6;
    cp_bytes[sig_idx] = if cp_bytes[sig_idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    fs::write(bad_sig.join("checkpoint"), cp_bytes).unwrap();
    fs::remove_dir_all(bad_sig.join("checkpoints")).unwrap();
    let rdir_badsig = scratch("res-cli-badsig-out");
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        rdir_badsig.to_str().unwrap(),
        bad_sig.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "out={out}");
    assert!(out.contains("checkpoint_signature\t"), "{out}");
    assert!(!out.contains("result_written"), "{out}");
    assert!(err.contains("no verified signed checkpoint"), "{err}");
    assert!(!rdir_badsig.join("verify").exists());

    // 5. --write-result on plain <log dir>: usage error exit 2
    let (code, _, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--write-result",
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "{err}");

    // 6. --store dir: without --allow-dir-store: usage error exit 2
    let store_dir = scratch("res-dirstore");
    let store_arg = format!("dir:{}", store_dir.display());
    let (code, _, err) = binary(&["--skip-records", "--vkey", &vkey, "--store", &store_arg]);
    assert_eq!(code, 2, "{err}");

    // 7. Mutually exclusive sources: <log dir> and --store together -> exit 2
    let (code, _, _) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--store",
        &store_arg,
        "--allow-dir-store",
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 2);

    // 8. --store dir:... --allow-dir-store --write-result (consistent, then inconsistent)
    let store = DirStore::open(&store_dir).unwrap();
    let rec_dir = record_log(
        "res-dirstore-src",
        &[verdict("svc.a", 1), verdict("svc.a", 2)],
    );
    Uploader {
        store: &store,
        dir: rec_dir.clone(),
        verifier: Verifier::from_vkey(&golden_signer().vkey()).unwrap(),
        origin: golden_origin(),
        retry: Default::default(),
    }
    .upload()
    .unwrap();
    let (code, out, err) = binary(&[
        "--vkey",
        &vkey,
        "--store",
        &store_arg,
        "--allow-dir-store",
        "--write-result",
    ]);
    assert_eq!(code, 0, "out={out} err={err}");
    assert_eq!(out, "consistent\tsize 2\nresult_written\tverify/2.json\n");
    let stored = store.get("verify/2.json").unwrap().unwrap();
    let stored_res: VerifyResult = serde_json::from_slice(&stored).unwrap();
    assert!(stored_res.is_usable());
    assert_eq!(stored_res.checkpoint.size, 2);
    assert_eq!(stored, stored_res.to_canonical_json().unwrap());

    // Corrupt a tile in the DirStore (as a new version) -> exits 1 and writes inconsistent verify/2.json
    let mut bad_tile = store.get("tile/0/000.p/2").unwrap().unwrap();
    bad_tile[0] ^= 1;
    store.put("tile/0/000.p/2", &bad_tile).unwrap();
    let (code, out, err) = binary(&[
        "--vkey",
        &vkey,
        "--store",
        &store_arg,
        "--allow-dir-store",
        "--write-result",
    ]);
    assert_eq!(code, 1, "out={out} err={err}");
    assert!(out.contains("root_mismatch\t"), "{out}");
    assert!(out.contains("result_written\tverify/2.json\n"), "{out}");
    let stored2 = store.get("verify/2.json").unwrap().unwrap();
    let stored_res2: VerifyResult = serde_json::from_slice(&stored2).unwrap();
    assert!(!stored_res2.is_usable());
    assert!(!stored_res2.consistent);
    assert!(!stored_res2.findings.is_empty());
    assert_eq!(store.versions("verify/2.json").unwrap().len(), 2);

    // 9. CheckpointUnlisted: `checkpoints/<size>` missing while `checkpoint` is validly signed
    // still captures the signature and writes an inconsistent verify result object.
    let unlisted = golden("res-cli-unlisted");
    fs::remove_file(unlisted.join("checkpoints/600")).unwrap();
    let rdir_unlisted = scratch("res-cli-unlisted-out");
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        rdir_unlisted.to_str().unwrap(),
        unlisted.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "out={out} err={err}");
    assert!(out.contains("checkpoint_unlisted\t"), "{out}");
    assert!(out.contains("result_written\tverify/600.json\n"), "{out}");
    let unlisted_res: VerifyResult =
        serde_json::from_slice(&fs::read(rdir_unlisted.join("verify/600.json")).unwrap()).unwrap();
    assert!(!unlisted_res.is_usable());
    assert!(!unlisted_res.consistent);
    assert_eq!(unlisted_res.checkpoint.size, 600);
    assert!(unlisted_res.checkpoint.signature.starts_with("\u{2014} "));
    assert!(
        unlisted_res
            .findings
            .iter()
            .any(|f| f.starts_with("checkpoint_unlisted\t"))
    );

    // 10. Combining --write-result and --result-dir writes both and emits one result_written line
    let rdir_both = scratch("res-cli-both-out");
    let (code, out, err) = binary(&[
        "--vkey",
        &vkey,
        "--store",
        &store_arg,
        "--allow-dir-store",
        "--write-result",
        "--result-dir",
        rdir_both.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "out={out} err={err}");
    assert_eq!(
        out.lines()
            .filter(|l| *l == "result_written\tverify/2.json")
            .count(),
        1,
        "{out}"
    );
    assert_eq!(
        fs::read(rdir_both.join("verify/2.json")).unwrap(),
        store.get("verify/2.json").unwrap().unwrap()
    );

    // 11. Write failure (result-dir points to a regular file) -> exit 2
    let blocker = scratch("res-write-fail").join("not-a-dir");
    fs::write(&blocker, b"file").unwrap();
    let (code, out, err) = binary(&[
        "--skip-records",
        "--vkey",
        &vkey,
        "--result-dir",
        blocker.to_str().unwrap(),
        good.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "out={out} err={err}");
    assert!(err.contains("write result"), "{err}");
    assert_eq!(out, "");
}

// ---- streamed verify: constant tree memory, exact sequence checks (slice 01) ----

/// Peak resident set of this process (KiB, Linux `/proc`).
fn peak_rss_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next().unwrap().parse().unwrap();
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

/// Appends `count` records for producer r / `service`, numbers `from..from + count`, in
/// batches (the test itself never holds the log), and signs at the end.
fn big_record_log(name: &str, service: &str, count: u64) -> PathBuf {
    let dir = scratch(name);
    let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
    let mut seq = 1u64;
    while seq <= count {
        let take = (count + 1 - seq).min(2048);
        let batch: Vec<Vec<u8>> = (seq..seq + take).map(|s| verdict(service, s)).collect();
        log.append(&batch).unwrap();
        seq += take;
    }
    log.sign_head(&golden_signer()).unwrap();
    dir
}

/// A generated log of 200k records, and the same log grown to 500k, verify with records
/// checked at both sizes: consistent, exit 0, and the verify pass's own peak-RSS growth
/// stays under one bound that does not depend on the log size. (The bound is on the growth
/// during `verify`, measured around the call; it must hold at both sizes.)
#[test]
fn a_large_log_verifies_in_bounded_memory_at_every_size() {
    const BOUND_KIB: u64 = 64 * 1024;
    const { assert!(cfg!(target_os = "linux")) }
    let dir = big_record_log("stream-200k", "svc.big", 200_000);
    for want in [200_000u64, 500_000] {
        if want > 200_000 {
            let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
            let mut seq = 200_001u64;
            while seq <= want {
                let take = (want + 1 - seq).min(2048);
                let batch: Vec<Vec<u8>> =
                    (seq..seq + take).map(|s| verdict("svc.big", s)).collect();
                log.append(&batch).unwrap();
                seq += take;
            }
            log.sign_head(&golden_signer()).unwrap();
        }
        let before = peak_rss_kib();
        let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), true)).unwrap();
        let growth = peak_rss_kib().saturating_sub(before);
        assert!(
            report.findings.is_empty(),
            "size {want}: {:?}",
            report.findings
        );
        assert_eq!(report.exit_code(), 0, "size {want}");
        assert_eq!(report.size, Some(want), "size {want}");
        assert!(
            growth < BOUND_KIB,
            "size {want}: verify peak RSS grew by {growth} KiB, bound {BOUND_KIB} KiB"
        );
        // The opaque path over the same log stays consistent too.
        let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), false)).unwrap();
        assert!(report.findings.is_empty(), "size {want} skip-records");
    }
}

/// One interior hole and one duplicate sequence in a large generated log: the findings are
/// exactly today's repeat (naming both leaf indices) and gap, in that order.
#[test]
fn a_large_log_with_a_hole_and_a_duplicate_reports_both_exactly() {
    let hole = 150_001u64;
    let dupe = 180_000u64;
    let top = 200_000u64;
    // Entries in order: sequences 1..=top except the hole, then the duplicate as the last
    // entry. The duplicate's first copy is at leaf index dupe - 2 (the hole before it
    // shifts everything after it down by one).
    let dir = scratch("stream-hole-dupe");
    let mut log = FsLog::open(&dir, &golden_origin()).unwrap();
    let mut seq = 1u64;
    loop {
        let mut batch: Vec<Vec<u8>> = Vec::new();
        for _ in 0..4096 {
            if seq > top {
                break;
            }
            if seq == hole {
                seq += 1;
                continue;
            }
            batch.push(verdict("svc.big", seq));
            seq += 1;
        }
        let done = seq > top && batch.is_empty();
        if !batch.is_empty() {
            log.append(&batch).unwrap();
        }
        if done {
            break;
        }
    }
    log.append(&[verdict_saying_big(dupe)]).unwrap();
    log.sign_head(&golden_signer()).unwrap();
    let report = verify(&DirSource(dir.clone()), &config(&golden_signer(), true)).unwrap();
    assert_eq!(
        report.reasons(),
        [ProducerSeqRepeat, ProducerSeqGap],
        "{:?}",
        report.findings
    );
    let first = dupe - 2;
    let second = top - 1; // total entries - 1: top numbers, minus the hole, plus the dupe
    assert_eq!(
        report.findings[0].detail,
        format!("producer r service \"svc.big\": sequence {dupe} at entries {first} and {second}")
    );
    assert_eq!(
        report.findings[1].detail,
        format!("producer r service \"svc.big\": 1 missing below {top}, first {hole}")
    );
}

/// A verdict record for `svc.big` with another reason (the second copy of a duplicate).
fn verdict_saying_big(seq: u64) -> Vec<u8> {
    rec(
        Producer::R,
        "svc.big",
        seq,
        Body::Verdict(Verdict {
            from: None,
            to: VerdictWord::Healthy,
            reason: Text::new("steady again").unwrap(),
            generation: Hex32(Hash([2; 32])),
        }),
    )
}

/// A source that counts reads of entry bundles, to pin the streamed pass's read volume:
/// the bundles are read once, plus one extra streamed read only when a repeat must be
/// resolved (option (a) of the slice: a second pass, and only for the repeats).
struct BundleCounter<'a> {
    inner: &'a DirSource,
    bundle_reads: std::cell::Cell<usize>,
}

impl Source for BundleCounter<'_> {
    fn read(&self, path: &str) -> io::Result<Option<Vec<u8>>> {
        if path.starts_with("tile/entries/") {
            self.bundle_reads.set(self.bundle_reads.get() + 1);
        }
        self.inner.read(path)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn the_bundles_are_read_once_unless_a_repeat_must_be_resolved() {
    // A consistent log: every bundle read exactly once by the streamed pass.
    let clean = record_log(
        "stream-count-clean",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 3),
        ],
    );
    let counter = BundleCounter {
        inner: &DirSource(clean),
        bundle_reads: 0.into(),
    };
    let report = verify(&counter, &config(&golden_signer(), true)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(counter.bundle_reads.get(), 1, "one bundle, read once");

    // A repeated sequence: one extra streamed read of the bundles resolves its first index.
    let repeated = record_log(
        "stream-count-repeat",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 2),
            verdict("svc.a", 3),
        ],
    );
    let counter = BundleCounter {
        inner: &DirSource(repeated),
        bundle_reads: 0.into(),
    };
    let report = verify(&counter, &config(&golden_signer(), true)).unwrap();
    assert_eq!(report.reasons(), [ProducerSeqRepeat]);
    assert_eq!(
        report.findings[0].detail,
        "producer r service \"svc.a\": sequence 2 at entries 1 and 2"
    );
    assert_eq!(
        counter.bundle_reads.get(),
        2,
        "the repeat costs one extra streamed read"
    );
}

// ---- review fixes: stray-tile coverage bounds and the third repeat ----

/// A stray tile whose leaf range does not fit in a `u64` (a full level-7 tile at index 0
/// spans exactly 2^64 leaves; a level-0 tile at index 2^56 wraps to leaf 0; an entry bundle
/// at a huge index) is beyond coverage, never a panic and never an alias of an in-coverage
/// tile: the baseline `hash_tile` simply found no such node and reported it beyond.
#[test]
fn a_stray_tile_whose_range_overflows_u64_is_beyond_coverage() {
    use journal::tile::{Kind, TileId};
    // a full level-7 tile at index 0: (0 * 256 + 256) * 2^56 == 2^64
    let dir = golden("beyond-overflow-l7");
    let p = dir.join("tile/7");
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join("000"), vec![9u8; 256 * 32]).unwrap();
    let r = tiles_report(&dir);
    assert_eq!(r.reasons(), [TileBeyondCoverage], "{:?}", r.findings);
    assert!(
        r.findings[0].detail.contains("tile/7/000"),
        "{}",
        r.findings[0].detail
    );
    // a full level-0 tile at index 2^56, holding leaf hashes 0..256: wrapping arithmetic
    // would alias it onto tile 0 and judge it by those hashes instead of beyond coverage
    let dir = golden("beyond-overflow-l0");
    let id = TileId {
        kind: Kind::Hashes(0),
        index: 1 << 56,
        width: 256,
    };
    let p = dir.join(id.path());
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::copy(dir.join("tile/0/000"), &p).unwrap();
    let r = tiles_report(&dir);
    assert_eq!(r.reasons(), [TileBeyondCoverage], "{:?}", r.findings);
    assert!(
        r.findings[0].detail.contains(id.path().as_str()),
        "{}",
        r.findings[0].detail
    );
    // a full entry bundle at index 2^62: index * 256 overflows
    let dir = golden("beyond-overflow-entries");
    let id = TileId {
        kind: Kind::Entries,
        index: 1 << 62,
        width: 256,
    };
    let p = dir.join(id.path());
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, b"\0\x01x").unwrap();
    let r = tiles_report(&dir);
    assert_eq!(r.reasons(), [TileBeyondCoverage], "{:?}", r.findings);
    assert!(
        r.findings[0].detail.contains(id.path().as_str()),
        "{}",
        r.findings[0].detail
    );
}

/// A sequence seen three times: the baseline kept the previous entry's index in its `seen`
/// slot (updated on every hit), so the findings name entries 1 and 2, then 2 and 3 — not
/// the first entry both times.
#[test]
fn a_sequence_repeated_three_times_names_the_previous_entry_each_time() {
    let dir = record_log(
        "seq-repeat3",
        &[
            verdict("svc.a", 1),
            verdict("svc.a", 2),
            verdict("svc.a", 2),
            verdict("svc.a", 2),
            verdict("svc.a", 3),
        ],
    );
    let r = report_of(&dir);
    assert_eq!(
        r.reasons(),
        [ProducerSeqRepeat, ProducerSeqRepeat],
        "{:?}",
        r.findings
    );
    assert_eq!(
        r.findings[0].detail,
        "producer r service \"svc.a\": sequence 2 at entries 1 and 2"
    );
    assert_eq!(
        r.findings[1].detail,
        "producer r service \"svc.a\": sequence 2 at entries 2 and 3"
    );
}

/// `record` with `from` in its bytes made `to`: the bytes of a record of another kind.
fn renamed(record: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(record).unwrap();
    assert!(text.contains(from), "{text}");
    text.replacen(from, to, 1).into_bytes()
}

/// An alert of `n` with an event, or a kind, that no program knows.
fn acknowledged(seq: u64) -> Vec<u8> {
    renamed(&alert(seq), "\"raised\"", "\"acknowledged\"")
}

fn of_kind(kind: &str, seq: u64) -> Vec<u8> {
    renamed(&alert(seq), "\"alert\"", &format!("\"{kind}\""))
}

fn checked(dir: &Path) -> verify::Report {
    verify(
        &DirSource(dir.to_path_buf()),
        &config(&golden_signer(), true),
    )
    .unwrap()
}

fn notes(report: &verify::Report) -> Vec<(Reason, &str)> {
    report
        .notes
        .iter()
        .map(|n| (n.reason, n.detail.as_str()))
        .collect()
}

#[test]
fn entries_of_unknown_kinds_are_counted_and_the_log_stays_consistent() {
    let dir = record_log(
        "unknown-good",
        &[
            verdict("svc.a", 1),
            alert(1),
            acknowledged(2),
            of_kind("silenced", 3),
            acknowledged(4),
            alert(5),
        ],
    );
    let report = checked(&dir);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        notes(&report),
        [(
            UnknownKind,
            "3 entries of unknown kind: alert.acknowledged 2, silenced 1"
        )]
    );
}

#[test]
fn the_names_in_the_note_are_bounded_in_number() {
    let entries: Vec<Vec<u8>> = (1..=20)
        .map(|n| of_kind(&format!("new_{n:02}"), n))
        .collect();
    let report = checked(&record_log("unknown-many", &entries));
    let detail = &report.notes[0].detail;
    assert!(
        detail.starts_with("20 entries of unknown kind: "),
        "{detail}"
    );
    assert!(
        detail.contains("new_16 1") && !detail.contains("new_17"),
        "{detail}"
    );
    assert!(detail.contains("other names 4"), "{detail}");
}

#[test]
fn an_unknown_entry_keeps_its_place_in_the_sequence() {
    let gap = checked(&record_log(
        "unknown-gap",
        &[alert(1), acknowledged(2), alert(4)],
    ));
    assert_eq!(gap.reasons(), [ProducerSeqGap], "{:?}", gap.findings);
    let repeat = checked(&record_log(
        "unknown-repeat",
        &[alert(1), acknowledged(2), alert(2)],
    ));
    assert_eq!(
        repeat.reasons(),
        [ProducerSeqRepeat],
        "{:?}",
        repeat.findings
    );
    assert!(
        repeat.findings[0].detail.ends_with("at entries 1 and 2"),
        "{:?}",
        repeat.findings
    );
}

#[test]
fn a_changed_unknown_entry_is_found() {
    let dir = record_log(
        "unknown-changed",
        &[alert(1), of_kind("silenced", 2), alert(3)],
    );
    let id = |kind, width| TileId {
        kind,
        index: 0,
        width,
    };
    let bundle = dir.join(id(Kind::Entries, 3).path());
    let hashes = dir.join(id(Kind::Hashes(0), 3).path());
    let good = (fs::read(&bundle).unwrap(), fs::read(&hashes).unwrap());

    // one byte of the unknown entry, the length kept
    let changed = renamed(&of_kind("silenced", 2), "silenced", "silencee");
    let at = |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).position(|w| w == part);
    let start = at(&good.0, &of_kind("silenced", 2)).unwrap();
    let mut new_bundle = good.0.clone();
    new_bundle[start..start + changed.len()].copy_from_slice(&changed);
    fs::write(&bundle, &new_bundle).unwrap();
    assert!(checked(&dir).reasons().contains(&EntryHashMismatch));

    // and its leaf hash with it: the signed root no longer fits
    let mut new_hashes = good.1.clone();
    new_hashes[32..64].copy_from_slice(&journal::leaf_hash(&changed).0);
    fs::write(&hashes, &new_hashes).unwrap();
    let report = checked(&dir);
    assert!(
        report.reasons().contains(&RootMismatch),
        "{:?}",
        report.findings
    );
    assert_eq!(report.exit_code(), 1);
}
