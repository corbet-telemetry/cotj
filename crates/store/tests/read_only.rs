//! The read-only open (`FsLog::open_read_only`): a reader works while the writer is alive, takes no
//! lock, creates and deletes nothing, refuses every write, and sees a consistent log however the
//! writer appends meanwhile.

#![allow(clippy::unwrap_used)]

use journal::Tree;
use journal::note::{Ed25519Signer, origin};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Barrier, atomic::AtomicBool, atomic::Ordering};
use store::{FsLog, StoreError};

fn origin_t() -> String {
    origin("test")
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture_signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj d3 fixture key, not a secret").into();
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

/// Every file below `dir`, the writer's `lock` included, as relative path to bytes.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(at).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_str().unwrap().to_string();
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn read_all(log: &FsLog) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    log.for_each_entry(|i, e| {
        assert_eq!(i as usize, got.len());
        got.push(e.to_vec());
    })
    .unwrap();
    got
}

#[test]
fn a_reader_opens_beside_a_live_writer_and_sees_its_log() {
    let dir = scratch("ro-live-writer");
    let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
    writer.append(&batch(0, 3)).unwrap();
    // the writer's lock is held: a second writer is refused, a reader is not
    assert!(matches!(
        FsLog::open(&dir, &origin_t()),
        Err(StoreError::Locked(_))
    ));
    let reader = FsLog::open_read_only(&dir, &origin_t()).unwrap();
    assert_eq!(reader.head(), writer.head());
    assert_eq!(reader.head().unwrap().size, 3);
    assert_eq!(reader.tree().root(), writer.tree().root());
    assert_eq!(read_all(&reader), batch(0, 3));
}

#[test]
fn a_reader_changes_nothing_on_disk() {
    let dir = scratch("ro-changes-nothing");
    {
        let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
        writer.append(&batch(0, 3)).unwrap();
        writer.sign_head(&fixture_signer()).unwrap();
        // imitate a crashed writer: stale temporary files and an over-wide tile past the head
        fs::write(dir.join("head.tmp"), b"half a head").unwrap();
        fs::write(dir.join("tile/0/000.tmp"), b"half a tile").unwrap();
        fs::write(dir.join("tile/0/000.p/3.tmp"), b"half a partial").unwrap();
        fs::write(dir.join("tile/0/000.p/9"), vec![7u8; 9 * 32]).unwrap();
        fs::create_dir_all(dir.join("tile/entries/000.p")).unwrap();
        fs::write(dir.join("tile/entries/000.p/9"), b"beyond the head").unwrap();
    }
    // the writer is gone but its lock file stays; the planted files are what a crash leaves
    let before = snapshot(&dir);
    assert!(before.contains_key("lock"));
    for planted in [
        "head.tmp",
        "tile/0/000.tmp",
        "tile/0/000.p/3.tmp",
        "tile/0/000.p/9",
        "tile/entries/000.p/9",
    ] {
        assert!(before.contains_key(planted), "{planted}");
    }
    {
        let reader = FsLog::open_read_only(&dir, &origin_t()).unwrap();
        assert_eq!(reader.head().unwrap().size, 3);
        assert_eq!(read_all(&reader), batch(0, 3));
        assert_eq!(reader.signed_size(), 3);
    }
    assert_eq!(snapshot(&dir), before);
    // and only now does a writer's restart repair the directory
    let _w = FsLog::open(&dir, &origin_t()).unwrap();
    let after = snapshot(&dir);
    assert!(!after.contains_key("tile/0/000.p/9"));
    assert!(!after.contains_key("head.tmp"));
}

#[test]
fn a_missing_directory_is_an_error_and_is_not_created() {
    let parent = scratch("ro-missing-dir");
    let dir = parent.join("not-there/log");
    let err = FsLog::open_read_only(&dir, &origin_t()).err().unwrap();
    assert!(matches!(err, StoreError::Io { .. }));
    assert!(err.to_string().contains("not-there"), "{err}");
    assert!(!dir.exists());
    assert!(!parent.join("not-there").exists());
    assert!(fs::read_dir(&parent).unwrap().next().is_none());
}

#[test]
fn writes_on_a_reader_are_refused_and_change_nothing() {
    let dir = scratch("ro-refuses-writes");
    let signer = fixture_signer();
    let note = {
        let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
        writer.append(&batch(0, 3)).unwrap();
        writer.sign_head(&signer).unwrap()
    };
    let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
    writer.append(&batch(3, 5)).unwrap();
    let before = snapshot(&dir);
    let mut reader = FsLog::open_read_only(&dir, &origin_t()).unwrap();
    assert!(matches!(
        reader.append(&batch(5, 6)),
        Err(StoreError::ReadOnly)
    ));
    assert!(matches!(reader.append(&[]), Err(StoreError::ReadOnly)));
    assert!(matches!(
        reader.sign_head(&signer),
        Err(StoreError::ReadOnly)
    ));
    assert!(matches!(
        reader.publish_signed(&note),
        Err(StoreError::ReadOnly)
    ));
    assert_eq!(StoreError::ReadOnly.to_string(), "log opened read-only");
    assert_eq!(snapshot(&dir), before);
    assert_eq!(reader.head().unwrap().size, 5);
    // the live writer still works
    writer.append(&batch(5, 6)).unwrap();
}

/// The root a verifier gets from the entries alone.
fn recomputed_root(entries: &[Vec<u8>]) -> journal::Hash {
    let mut t = Tree::new();
    for e in entries {
        t.append(e);
    }
    t.root()
}

#[test]
fn a_reader_is_consistent_while_the_writer_appends() {
    const BATCHES: u64 = 300;
    let dir = scratch("ro-concurrent");
    let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
    let signer = fixture_signer();
    let start = Barrier::new(2);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            let mut next = 0;
            for n in 0..BATCHES {
                let count = 1 + (n * 5 + n / 3) % 7; // 1..=7, a fixed sequence
                writer.append(&batch(next, next + count)).unwrap();
                next += count;
                if n % 2 == 0 {
                    // a signed checkpoint appears between the reader's two reads
                    writer.sign_head(&signer).unwrap();
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        start.wait();
        let mut last = 0;
        let mut opens = 0;
        while opens < BATCHES || !done.load(Ordering::SeqCst) {
            // opens run until the writer is done, so the last ones see the final log
            let reader = FsLog::open_read_only(&dir, &origin_t()).unwrap();
            opens += 1;
            let size = reader.head().map_or(0, |h| h.size);
            assert!(size >= last, "size went down: {last} -> {size}");
            last = size;
            let got = read_all(&reader);
            assert_eq!(got.len() as u64, size);
            assert_eq!(got, batch(0, size));
            assert_eq!(reader.tree().size(), size);
            assert_eq!(reader.tree().root(), recomputed_root(&got));
        }
        assert!(opens >= BATCHES);
    });
    let reader = FsLog::open_read_only(&dir, &origin_t()).unwrap();
    assert_eq!(reader.head(), writer.head());
}

#[test]
fn a_reader_keeps_its_snapshot_and_a_second_open_sees_more() {
    let dir = scratch("ro-snapshot");
    let mut writer = FsLog::open(&dir, &origin_t()).unwrap();
    writer.append(&batch(0, 3)).unwrap();
    let first = FsLog::open_read_only(&dir, &origin_t()).unwrap();
    let root3 = first.tree().root();
    // 3 -> 600 crosses full tiles and a new partial width
    writer.append(&batch(3, 300)).unwrap();
    writer.append(&batch(300, 600)).unwrap();
    assert_eq!(first.head().unwrap().size, 3);
    assert_eq!(first.tree().size(), 3);
    assert_eq!(first.tree().root(), root3);
    assert_eq!(read_all(&first), batch(0, 3));
    let second = FsLog::open_read_only(&dir, &origin_t()).unwrap();
    assert_eq!(second.head().unwrap().size, 600);
    assert_eq!(read_all(&second), batch(0, 600));
    assert_eq!(second.head(), writer.head());
    // the older snapshot still verifies a prefix of the newer tree
    assert_eq!(second.tree().root_at(3).unwrap(), root3);
}
