//! The filesystem log: byte-exact goldens (made by `tools/gen_golden_log.py`, which shares no code
//! with this crate, and accepted by transparency-dev's reader through `tools/oracle`), the order
//! and durability rules of cut 2.2, and signing from the durable head.

#![allow(clippy::unwrap_used)]

use journal::note::{Ed25519Signer, Verifier, origin};
use journal::tile::{self, TILE_WIDTH};
use journal::{Record, leaf_hash};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use store::{FsLog, StoreError};

const GOLDEN_SIZES: [u64; 5] = [1, 100, 256, 257, 600];

fn origin_t() -> String {
    origin("test")
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The fixture key: derived from a fixed phrase, generated here, never a real key.
fn fixture_signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj j2 fixture key, not a secret").into();
    Ed25519Signer::from_seed(origin_t(), seed).unwrap()
}

fn entry(i: u64) -> Vec<u8> {
    let mut e = format!("entry-{i:04}-").into_bytes();
    e.resize(e.len() + (i % 7) as usize, b'x');
    e
}

fn batch(from: u64, to: u64) -> Vec<Vec<u8>> {
    (from..to).map(entry).collect()
}

/// Every file below `dir` except the writer's lock, as relative path to bytes.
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

fn write_golden_log(dir: &Path) {
    let signer = fixture_signer();
    let mut log = FsLog::open(dir, &origin_t()).unwrap();
    let mut done = 0;
    for size in GOLDEN_SIZES {
        log.append(&batch(done, size)).unwrap();
        log.sign_head(&signer).unwrap();
        done = size;
    }
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden_log")
}

#[test]
fn the_log_is_byte_identical_to_the_independent_golden() {
    let dir = scratch("golden");
    write_golden_log(&dir);
    let ours = files(&dir);
    let golden = files(&golden_dir());
    assert_eq!(
        ours.keys().collect::<Vec<_>>(),
        golden.keys().collect::<Vec<_>>()
    );
    for (path, bytes) in &golden {
        assert_eq!(&ours[path], bytes, "{path}");
    }
    // and the committed vkey is the fixture key's
    let vkey = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden.vkey"))
        .unwrap();
    assert_eq!(vkey.trim(), fixture_signer().vkey());
}

#[test]
fn a_log_built_in_other_batches_is_the_same_log() {
    // Batch boundaries change which partial tiles exist, never the final tiles or the head.
    let one = scratch("one-batch");
    let mut a = FsLog::open(&one, &origin_t()).unwrap();
    a.append(&batch(0, 600)).unwrap();
    let many = scratch("many-batches");
    let mut b = FsLog::open(&many, &origin_t()).unwrap();
    for (from, to) in [
        (0, 1),
        (1, 255),
        (255, 256),
        (256, 300),
        (300, 513),
        (513, 600),
    ] {
        b.append(&batch(from, to)).unwrap();
    }
    assert_eq!(a.head(), b.head());
    let (fa, fb) = (files(&one), files(&many));
    for id in tile::all_for_size(600) {
        let path = id.path();
        assert_eq!(fa[&path], fb[&path], "{path}");
    }
    assert_eq!(fa["head"], fb["head"]);
}

#[test]
fn reopening_continues_the_same_log() {
    let dir = scratch("reopen");
    {
        let mut log = FsLog::open(&dir, &origin_t()).unwrap();
        log.append(&batch(0, 300)).unwrap();
    }
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert_eq!(log.head().unwrap().size, 300);
    assert_eq!(log.tree().size(), 300);
    log.append(&batch(300, 600)).unwrap();
    let straight = scratch("reopen-straight");
    let mut s = FsLog::open(&straight, &origin_t()).unwrap();
    s.append(&batch(0, 600)).unwrap();
    assert_eq!(log.head(), s.head());
    for id in tile::all_for_size(600) {
        assert_eq!(
            fs::read(dir.join(id.path())).unwrap(),
            fs::read(straight.join(id.path())).unwrap()
        );
    }
}

#[test]
fn proofs_from_the_stored_tree_verify_against_the_head() {
    let dir = scratch("proofs");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 90)).unwrap();
    let old = log.head().unwrap().clone();
    log.append(&batch(90, 400)).unwrap();
    let head = log.head().unwrap().clone();
    let proof = log.tree().consistency(old.size, head.size).unwrap();
    journal::verify_consistency(old.size, head.size, &old.root, &head.root, &proof).unwrap();
    for i in [0, 89, 90, 255, 256, 399] {
        let p = log.tree().inclusion(i, head.size).unwrap();
        journal::verify_inclusion(&leaf_hash(&entry(i)), i, head.size, &p, &head.root).unwrap();
    }
}

#[test]
fn the_head_is_the_unsigned_checkpoint_text() {
    let dir = scratch("head");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    let head = log.append(&batch(0, 3)).unwrap();
    let text = fs::read_to_string(dir.join("head")).unwrap();
    let cp = journal::note::Checkpoint::parse(&text).unwrap();
    assert_eq!(
        (cp.origin.as_str(), cp.size, cp.root),
        (origin_t().as_str(), 3, head.root)
    );
    assert!(!text.contains('\u{2014}'), "the head carries no signature");
    // nothing is signed until asked
    assert!(!dir.join("checkpoint").exists());
    assert!(!dir.join("checkpoints").exists());
}

#[test]
fn bundles_decode_back_to_the_entries_and_records() {
    let dir = scratch("records");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    let records: Vec<Vec<u8>> = ["verdict", "verdict_first", "level", "episode_sealed"]
        .iter()
        .map(|k| {
            fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join(format!("../journal/tests/goldens/{k}.json")),
            )
            .unwrap()
        })
        .collect();
    for r in &records {
        Record::parse(r).unwrap();
    }
    log.append(&records).unwrap();
    let bundle = fs::read(dir.join("tile/entries/000.p/4")).unwrap();
    let back = tile::decode_bundle(&bundle).unwrap();
    assert_eq!(back.len(), 4);
    for (got, want) in back.iter().zip(&records) {
        assert_eq!(got, &want.as_slice());
        assert_eq!(
            Record::parse(got).unwrap().canonical_bytes().unwrap(),
            *want
        );
    }
    let tile0 = fs::read(dir.join("tile/0/000.p/4")).unwrap();
    for (i, r) in records.iter().enumerate() {
        assert_eq!(&tile0[i * 32..i * 32 + 32], &leaf_hash(r).0);
    }
}

// ---- order, durability and failure (cut 2.2) ----

#[test]
fn one_writer_at_a_time() {
    let dir = scratch("lock");
    let log = FsLog::open(&dir, &origin_t()).unwrap();
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::Locked(_))
    ));
    drop(log);
    assert!(FsLog::open(&dir, &origin_t()).is_ok());
}

#[test]
fn the_head_is_replaced_only_if_unchanged() {
    let dir = scratch("cas");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 5)).unwrap();
    // someone else replaced the head file behind this writer's back
    let other = scratch("cas-other");
    let mut o = FsLog::open(&other, &origin_t()).unwrap();
    o.append(&batch(100, 108)).unwrap();
    fs::copy(other.join("head"), dir.join("head")).unwrap();
    assert!(matches!(
        log.append(&batch(5, 6)),
        Err(StoreError::HeadChanged)
    ));
    // the failed append left the in-memory tree where it was
    assert_eq!(log.tree().size(), 5);
}

#[test]
fn the_head_comes_after_the_tiles_it_covers() {
    // A failure while writing leaves no head ahead of its tiles: make the last stage (the head)
    // impossible by putting a directory where the head file goes, and check what is on disk.
    let dir = scratch("order");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 10)).unwrap();
    let before = fs::read(dir.join("head")).unwrap();
    fs::remove_file(dir.join("head")).unwrap();
    fs::create_dir(dir.join("head")).unwrap();
    let err = log.append(&batch(10, 20)).unwrap_err();
    assert!(
        matches!(err, StoreError::Io { .. } | StoreError::BadHead(_)),
        "{err}"
    );
    // the bundles and tiles of the failed batch were written before the head stage was reached
    assert!(dir.join("tile/entries/000.p/20").exists());
    assert!(dir.join("tile/0/000.p/20").exists());
    // the writer's memory is as before, so after the head is back the same batch can be retried
    assert_eq!(log.tree().size(), 10);
    fs::remove_dir(dir.join("head")).unwrap();
    fs::write(dir.join("head"), &before).unwrap();
    log.append(&batch(10, 20)).unwrap();
    assert_eq!(log.head().unwrap().size, 20);
}

#[test]
fn files_beyond_the_head_never_change_what_reopening_reads() {
    // A crash after tiles but before the head leaves orphan files; the head still rules.
    let dir = scratch("orphans");
    {
        let mut log = FsLog::open(&dir, &origin_t()).unwrap();
        log.append(&batch(0, 10)).unwrap();
    }
    fs::create_dir_all(dir.join("tile/0")).unwrap();
    fs::write(dir.join("tile/0/000.p/10.orphan"), b"junk").ok();
    fs::write(dir.join("tile/0/000.p/15"), vec![0u8; 15 * 32]).unwrap();
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert_eq!(log.head().unwrap().size, 10);
    // restart deleted the orphan tile beyond the head (J6-b)
    assert!(!dir.join("tile/0/000.p/15").exists());
    // appending the same 5 entries writes the real tile
    log.append(&batch(10, 15)).unwrap();
    assert_ne!(
        fs::read(dir.join("tile/0/000.p/15")).unwrap(),
        vec![0u8; 15 * 32]
    );
}

#[test]
fn an_entry_too_long_for_a_bundle_changes_nothing() {
    let dir = scratch("toolong");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 3)).unwrap();
    let before = files(&dir);
    let err = log.append(&[entry(3), vec![0u8; 65536]]).unwrap_err();
    assert!(matches!(err, StoreError::Bundle(_)), "{err}");
    assert_eq!(files(&dir), before);
    assert_eq!(log.tree().size(), 3);
    // the longest entry that fits works
    log.append(&[vec![1u8; 65535]]).unwrap();
    assert_eq!(log.head().unwrap().size, 4);
}

#[test]
fn an_empty_batch_is_not_a_new_head() {
    let dir = scratch("empty-batch");
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert!(matches!(log.append(&[]), Err(StoreError::NoHead)));
    let h = log.append(&batch(0, 2)).unwrap();
    let before = files(&dir);
    assert_eq!(log.append(&[]).unwrap(), h);
    assert_eq!(files(&dir), before);
}

#[test]
fn open_refuses_tiles_that_do_not_match_the_head() {
    let dir = scratch("corrupt");
    {
        let mut log = FsLog::open(&dir, &origin_t()).unwrap();
        log.append(&batch(0, 300)).unwrap();
    }
    // a changed hash in a level 0 tile
    let tile0 = dir.join("tile/0/000");
    let mut bytes = fs::read(&tile0).unwrap();
    bytes[5] ^= 1;
    fs::write(&tile0, &bytes).unwrap();
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::Inconsistent(_))
    ));
    bytes[5] ^= 1;
    fs::write(&tile0, &bytes).unwrap();
    // a changed entry in the tail bundle no longer matches its leaf hash
    let b = dir.join("tile/entries/001.p/44");
    let mut eb = fs::read(&b).unwrap();
    let last = eb.len() - 1;
    eb[last] ^= 1;
    fs::write(&b, &eb).unwrap();
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::Inconsistent(_))
    ));
    eb[last] ^= 1;
    fs::write(&b, &eb).unwrap();
    // a missing tile
    fs::remove_file(&tile0).unwrap();
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::Io { .. })
    ));
    fs::write(&tile0, &bytes).unwrap();
    assert!(FsLog::open(&dir, &origin_t()).is_ok());
    // the head of another log
    assert!(matches!(
        FsLog::open(&dir, &origin("other")),
        Err(StoreError::BadHead(_))
    ));
    fs::write(dir.join("head"), b"garbage").unwrap();
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::BadHead(_))
    ));
}

// ---- restart (J6) ----

/// A log of 600 entries built in three batches (so older partial tiles stay on disk).
fn log_600(name: &str) -> PathBuf {
    let dir = scratch(name);
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 550)).unwrap();
    log.append(&batch(550, 590)).unwrap();
    log.append(&batch(590, 600)).unwrap();
    dir
}

#[test]
fn restart_deletes_everything_beyond_the_head_and_keeps_the_older_partials() {
    let dir = log_600("restart-beyond");
    let straight = files(&dir);
    // the older partial tiles of the earlier heads are part of a straight log
    assert!(
        straight.contains_key("tile/0/002.p/38"),
        "{:?}",
        straight.keys()
    );
    assert!(straight.contains_key("tile/0/002.p/78"));

    // what a crash leaves: tiles of a batch that never got its head (another width than the next
    // append will write), tiles of levels the head does not reach yet, and temporary files
    for stale in [
        "tile/0/002.p/90",
        "tile/entries/002.p/90",
        "tile/0/003.p/5",
        "tile/entries/003.p/5",
        "tile/1/000.p/3",
        "tile/2/000.p/1",
        "head.tmp",
        "checkpoint.tmp",
        "checkpoints/600.tmp",
        "tile/0/002.p/88.tmp",
    ] {
        let path = dir.join(stale);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"stale").unwrap();
    }
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert_eq!(
        files(&dir),
        straight,
        "restart left a stale file or lost a good one"
    );
    assert!(
        !dir.join("tile/0/003.p").exists(),
        "an emptied .p directory stays"
    );

    // and the next append, of yet another width, gives the log a straight run would have
    log.append(&batch(600, 610)).unwrap();
    let straight_610 = scratch("restart-beyond-straight");
    {
        let mut log = FsLog::open(&straight_610, &origin_t()).unwrap();
        log.append(&batch(0, 550)).unwrap();
        log.append(&batch(550, 590)).unwrap();
        log.append(&batch(590, 600)).unwrap();
        log.append(&batch(600, 610)).unwrap();
    }
    assert_eq!(files(&dir), files(&straight_610));
}

#[test]
fn restart_with_no_head_deletes_a_first_batch_that_never_got_one() {
    let dir = scratch("restart-first");
    {
        let mut log = FsLog::open(&dir, &origin_t()).unwrap();
        log.append(&batch(0, 5)).unwrap();
    }
    fs::remove_file(dir.join("head")).unwrap();
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert!(log.head().is_none());
    assert!(files(&dir).is_empty(), "{:?}", files(&dir).keys());
    // a different first batch is written clean
    log.append(&batch(100, 103)).unwrap();
    assert_eq!(log.head().unwrap().size, 3);
}

#[test]
fn a_lost_or_older_head_with_a_signed_checkpoint_beyond_it_is_refused_and_nothing_is_deleted() {
    let make = |name: &str| {
        let dir = scratch(name);
        let mut log = FsLog::open(&dir, &origin_t()).unwrap();
        log.append(&batch(0, 5)).unwrap();
        let old_head = fs::read(dir.join("head")).unwrap();
        log.append(&batch(5, 20)).unwrap();
        log.sign_head(&fixture_signer()).unwrap();
        (dir, old_head)
    };
    // the head file is gone, a signed checkpoint of 20 stands
    let (dir, _) = make("head-lost");
    let before = files(&dir);
    fs::remove_file(dir.join("head")).unwrap();
    let before: BTreeMap<_, _> = before.into_iter().filter(|(k, _)| k != "head").collect();
    match FsLog::open(&dir, &origin_t()) {
        Err(StoreError::Inconsistent(m)) => {
            assert!(m.contains("no head file") && m.contains("size 20"), "{m}")
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(files(&dir), before, "a refused open deleted something");
    // the head file was replaced by an older one
    let (dir, old_head) = make("head-old");
    let before = files(&dir);
    fs::write(dir.join("head"), old_head).unwrap();
    let before: BTreeMap<_, _> = before
        .into_iter()
        .map(|(k, v)| {
            if k == "head" {
                (k, fs::read(dir.join("head")).unwrap())
            } else {
                (k, v)
            }
        })
        .collect();
    match FsLog::open(&dir, &origin_t()) {
        Err(StoreError::Inconsistent(m)) => {
            assert!(
                m.contains("head has size 5") && m.contains("size 20"),
                "{m}"
            )
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(files(&dir), before, "a refused open deleted something");
    // with the right head back, it opens
    let (dir, _) = make("head-fine");
    assert_eq!(
        FsLog::open(&dir, &origin_t()).unwrap().head().unwrap().size,
        20
    );
}

#[test]
fn restart_does_not_follow_symbolic_links() {
    let dir = log_600("restart-symlink");
    let outside = scratch("restart-symlink-outside");
    fs::write(outside.join("keep.tmp"), b"not ours").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("tile/link")).unwrap();
    FsLog::open(&dir, &origin_t()).unwrap();
    assert_eq!(fs::read(outside.join("keep.tmp")).unwrap(), b"not ours");
}

#[test]
fn open_checks_every_tile_the_head_covers_at_every_level() {
    let corrupt = |name: &str, rel: &str, expect_missing: bool| {
        let dir = log_600(name);
        let path = dir.join(rel);
        if expect_missing {
            fs::remove_file(&path).unwrap();
        } else {
            let mut bytes = fs::read(&path).unwrap();
            let at = bytes.len() / 2;
            bytes[at] ^= 1;
            fs::write(&path, bytes).unwrap();
        }
        let err = match FsLog::open(&dir, &origin_t()) {
            Err(e) => e,
            Ok(_) => panic!("{rel}: open accepted a damaged log"),
        };
        assert!(
            matches!(err, StoreError::Inconsistent(_) | StoreError::Bundle(_)),
            "{rel}: {err}"
        );
    };
    // a level above 0 (never rewritten by a later append)
    corrupt("lvl1-flip", "tile/1/000.p/2", false);
    corrupt("lvl1-gone", "tile/1/000.p/2", true);
    // a full entry bundle
    corrupt("bundle-flip", "tile/entries/000", false);
    corrupt("bundle-gone", "tile/entries/001", true);
    // an older partial tile and bundle that a signed checkpoint of that size would need
    corrupt("old-tile-flip", "tile/0/002.p/38", false);
    corrupt("old-bundle-flip", "tile/entries/002.p/78", false);
}

// ---- signing ----

#[test]
fn signed_checkpoints_cover_what_was_appended_while_unsigned() {
    // The key may be unavailable for several batches (sealed OpenBao): appends go on, the next
    // checkpoint covers them all, and the sizes in between simply have no checkpoint.
    let dir = scratch("sign-later");
    let signer = fixture_signer();
    let verifier = Verifier::from_vkey(&signer.vkey()).unwrap();
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, 10)).unwrap();
    log.sign_head(&signer).unwrap();
    log.append(&batch(10, 20)).unwrap();
    log.append(&batch(20, 35)).unwrap();
    assert_eq!(
        verifier
            .open(&fs::read(dir.join("checkpoint")).unwrap())
            .unwrap()
            .size,
        10
    );
    let note = log.sign_head(&signer).unwrap();
    let cp = verifier.open(note.as_bytes()).unwrap();
    assert_eq!((cp.size, cp.root), (35, log.head().unwrap().root));
    let mut sizes: Vec<_> = fs::read_dir(dir.join("checkpoints"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    sizes.sort();
    assert_eq!(sizes, ["10", "35"]);
    assert_eq!(
        fs::read(dir.join("checkpoint")).unwrap(),
        fs::read(dir.join("checkpoints/35")).unwrap()
    );
    // after a restart the head on disk, never an older signed checkpoint, is what gets signed
    drop(log);
    let log = FsLog::open(&dir, &origin_t()).unwrap();
    assert_eq!(
        verifier
            .open(log.sign_head(&signer).unwrap().as_bytes())
            .unwrap()
            .size,
        35
    );
}

#[test]
fn a_checkpoint_of_one_size_is_written_once() {
    let dir = scratch("sign-once");
    let signer = fixture_signer();
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    assert!(matches!(log.sign_head(&signer), Err(StoreError::NoHead)));
    log.append(&batch(0, 4)).unwrap();
    let first = log.sign_head(&signer).unwrap();
    // signing again is idempotent (Ed25519 is deterministic)
    assert_eq!(log.sign_head(&signer).unwrap(), first);
    // a different key for the same size does not replace the existing note
    let other = Ed25519Signer::from_seed(origin_t(), [3; 32]).unwrap();
    assert!(matches!(
        log.sign_head(&other),
        Err(StoreError::CheckpointExists(4))
    ));
    assert_eq!(
        fs::read(dir.join("checkpoints/4")).unwrap(),
        first.as_bytes()
    );
    assert_eq!(fs::read(dir.join("checkpoint")).unwrap(), first.as_bytes());
}

#[test]
fn per_size_checkpoints_are_consistent_with_each_other() {
    let dir = scratch("chain");
    let signer = fixture_signer();
    let verifier = Verifier::from_vkey(&signer.vkey()).unwrap();
    write_golden_log(&dir);
    let cps: Vec<_> = GOLDEN_SIZES
        .iter()
        .map(|s| {
            verifier
                .open(&fs::read(dir.join(format!("checkpoints/{s}"))).unwrap())
                .unwrap()
        })
        .collect();
    let log = FsLog::open(&dir, &origin_t()).unwrap();
    for (i, a) in cps.iter().enumerate() {
        assert_eq!(a.size, GOLDEN_SIZES[i]);
        for b in &cps[i + 1..] {
            let p = log.tree().consistency(a.size, b.size).unwrap();
            journal::verify_consistency(a.size, b.size, &a.root, &b.root, &p).unwrap();
        }
    }
    assert_eq!(TILE_WIDTH, 256);
}

// ---- publish_signed: the three refusals, each writes nothing ----

/// A signed note for `origin`/`size`/`root`, signed by a key named after that origin.
fn note_for(origin: &str, size: u64, root: journal::Hash) -> String {
    let seed: [u8; 32] = Sha256::digest(b"cotj d1fix publish_signed key, not a secret").into();
    let signer = Ed25519Signer::from_seed(origin, seed).unwrap();
    journal::note::sign_checkpoint(
        &journal::note::Checkpoint {
            origin: origin.to_string(),
            size,
            root,
        },
        &signer,
    )
    .unwrap()
}

/// A log of `n` entries in a fresh directory, with the writer still open on it.
fn log_with(name: &str, n: u64) -> (PathBuf, FsLog) {
    let dir = scratch(name);
    let mut log = FsLog::open(&dir, &origin_t()).unwrap();
    log.append(&batch(0, n)).unwrap();
    (dir, log)
}

fn refused_text(result: Result<(), StoreError>) -> String {
    match result {
        Err(StoreError::Inconsistent(why)) => why,
        other => panic!("expected an Inconsistent refusal, got {other:?}"),
    }
}

#[test]
fn publish_signed_accepts_a_note_for_this_log_and_a_prefix_of_it() {
    // The control for the three refusals below: a right note IS written, so "nothing written"
    // there is the refusal and not a store that never writes.
    let (dir, log) = log_with("pubsigned-ok", 8);
    let root_at_5 = log.tree().root_at(5).unwrap();
    let prefix = note_for(&origin_t(), 5, root_at_5);
    log.publish_signed(&prefix).unwrap();
    assert_eq!(
        fs::read(dir.join("checkpoints/5")).unwrap(),
        prefix.as_bytes()
    );
    assert_eq!(fs::read(dir.join("checkpoint")).unwrap(), prefix.as_bytes());
    let head = log.head().unwrap().clone();
    let full = note_for(&origin_t(), 8, head.root);
    log.publish_signed(&full).unwrap();
    assert_eq!(fs::read(dir.join("checkpoint")).unwrap(), full.as_bytes());
    assert_eq!(log.signed_size(), 8);
}

#[test]
fn publish_signed_refuses_a_note_of_another_origin_and_writes_nothing() {
    let (dir, log) = log_with("pubsigned-origin", 8);
    let before = files(&dir);
    // Right size, right root: only the origin is wrong.
    let head = log.head().unwrap().clone();
    let other = origin("someone-else");
    assert_ne!(other, origin_t());
    let why = refused_text(log.publish_signed(&note_for(&other, head.size, head.root)));
    assert!(why.contains("is not for this log"), "{why}");
    assert_eq!(
        files(&dir),
        before,
        "a refused note changed the log directory"
    );
    assert!(!dir.join("checkpoint").exists());
    assert!(!dir.join("checkpoints/8").exists());
    assert_eq!(log.signed_size(), 0);
}

#[test]
fn publish_signed_refuses_a_note_above_the_head_and_writes_nothing() {
    // A note for a log that is longer than this one (its size 9 is above our head 8). The
    // refusal must come from the size test: the message names "is not for this log at size",
    // not the root test's "does not match the log at that size".
    let (dir, log) = log_with("pubsigned-size", 8);
    let longer = scratch("pubsigned-size-longer");
    let mut other = FsLog::open(&longer, &origin_t()).unwrap();
    other.append(&batch(0, 9)).unwrap();
    let root_9 = other.head().unwrap().root;
    let before = files(&dir);
    let why = refused_text(log.publish_signed(&note_for(&origin_t(), 9, root_9)));
    assert!(why.contains("is not for this log at size 8"), "{why}");
    assert_eq!(
        files(&dir),
        before,
        "a refused note changed the log directory"
    );
    assert!(!dir.join("checkpoint").exists());
    assert!(!dir.join("checkpoints/9").exists());
    assert_eq!(log.signed_size(), 0);
}

#[test]
fn publish_signed_refuses_a_root_that_is_not_the_logs_and_writes_nothing() {
    let (dir, log) = log_with("pubsigned-root", 8);
    let before = files(&dir);
    // Right origin, a size within the head, the root of some other tree of that size.
    let elsewhere = scratch("pubsigned-root-elsewhere");
    let mut other = FsLog::open(&elsewhere, &origin_t()).unwrap();
    other.append(&batch(100, 105)).unwrap();
    let foreign_root = other.head().unwrap().root;
    assert_ne!(foreign_root, log.tree().root_at(5).unwrap());
    let why = refused_text(log.publish_signed(&note_for(&origin_t(), 5, foreign_root)));
    assert!(why.contains("does not match the log at that size"), "{why}");
    assert_eq!(
        files(&dir),
        before,
        "a refused note changed the log directory"
    );
    assert!(!dir.join("checkpoint").exists());
    assert!(!dir.join("checkpoints/5").exists());
    assert_eq!(log.signed_size(), 0);
}
