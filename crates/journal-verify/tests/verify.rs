//! journal-verify: a good log and, for each way a log can be wrong, a bad fixture refused with its
//! own reason. Tile fixtures are the J2 golden log (opaque entries, so records are not checked
//! there); producer-sequence fixtures are logs of real records.

#![allow(clippy::unwrap_used)]

use journal::note::{Checkpoint, Ed25519Signer, Verifier, origin, sign_checkpoint};
use journal::record::{
    Alert, AlertEvent, Body, Hex32, Ident, JsInt, Nanos, Producer, Record, Schema, Verdict,
    VerdictWord,
};
use journal::{Hash, Tree};
use journal_store::FsLog;
use journal_verify::{Config, DirSource, Reason, Source, verify};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use Reason::*;

const STORE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../journal-store/tests");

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
    copy_dir(&Path::new(STORE).join("golden-log"), &dir);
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
        .open(&fs::read(Path::new(STORE).join("golden-log/checkpoint")).unwrap())
        .unwrap();
    assert_eq!(report.root, Some(cp.root));
}

#[test]
fn a_size_is_taken_from_the_signed_checkpoint_not_from_the_files() {
    // The tiles reach 600 but the newest signed checkpoint says 257: the verifier checks 257 and
    // does not look past it.
    let dir = golden("size-from-checkpoint");
    fs::copy(dir.join("checkpoints/257"), dir.join("checkpoint")).unwrap();
    fs::remove_file(dir.join("checkpoints/600")).unwrap();
    fs::remove_file(dir.join("head")).unwrap();
    let report = verify(&DirSource(dir), &config(&golden_signer(), false)).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.size, Some(257));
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
}

#[test]
fn a_rolled_back_checkpoint() {
    // `checkpoint` is an older size while a newer per-size checkpoint exists
    let dir = golden("rolled-back");
    fs::copy(dir.join("checkpoints/257"), dir.join("checkpoint")).unwrap();
    assert_eq!(run(&dir, false), [RolledBack]);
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
    // srv: 600 entries signed, then 10 appended while the key was sealed (unsigned head)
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

fn rec(producer: Producer, service: Option<&str>, seq: u64, body: Body) -> Vec<u8> {
    Record {
        schema: Schema,
        producer,
        producer_seq: JsInt::new(seq).unwrap(),
        service: service.map(|s| Ident::new(s).unwrap()),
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
        Some(service),
        seq,
        Body::Verdict(Verdict {
            from: None,
            to: VerdictWord::Healthy,
            reason: journal::record::Text::new("first").unwrap(),
            generation: Hex32(Hash([1; 32])),
        }),
    )
}

fn alert(seq: u64) -> Vec<u8> {
    rec(
        Producer::N,
        None,
        seq,
        Body::Alert(Alert {
            alert_id: Ident::new("a1").unwrap(),
            event: AlertEvent::Raised,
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
            "bundle_missing",
            "bundle_malformed",
            "bundle_mismatch",
            "entry_hash_mismatch",
            "root_mismatch",
            "record_invalid",
            "producer_seq_gap",
            "producer_seq_repeat",
        ]
    );
    assert_eq!(RolledBack.to_string(), "rolled_back");
    let unique: std::collections::BTreeSet<_> = spelled.iter().collect();
    assert_eq!(unique.len(), spelled.len());
}

fn binary(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_journal-verify"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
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

#[test]
fn an_unreadable_log_is_an_error_not_a_finding() {
    let dir = golden("unreadable");
    let tile = dir.join("tile/0/001");
    fs::set_permissions(&tile, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let err = verify(&DirSource(dir), &config(&golden_signer(), false)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
