//! Tile names, contents and growth; entry bundles; checkpoint text and signed notes.

#![allow(clippy::unwrap_used)]

use journal::note::{
    Checkpoint, Ed25519Signer, NoteError, NoteSigner, Verifier, origin, sign_checkpoint,
};
use journal::tile::{
    BundleError, Kind, TILE_WIDTH, TileError, TileId, all_for_size, decode_bundle, encode_bundle,
    growth, hash_tile, index_path,
};
use journal::{Hash, Tree, empty_root, leaf_hash, node_hash};
use sha2::{Digest, Sha256};

fn tree(n: u64) -> Tree {
    let mut t = Tree::new();
    for i in 0..n {
        t.append(format!("e{i}").as_bytes());
    }
    t
}

fn hashes(id: Kind, index: u64, width: u16) -> TileId {
    TileId {
        kind: id,
        index,
        width,
    }
}

// ---- names (C2SP tlog-tiles) ----

#[test]
fn index_paths_follow_the_spec() {
    // "index 1234067 will be encoded as x001/x234/067"
    assert_eq!(index_path(1_234_067), "x001/x234/067");
    assert_eq!(index_path(0), "000");
    assert_eq!(index_path(7), "007");
    assert_eq!(index_path(999), "999");
    assert_eq!(index_path(1000), "x001/000");
    assert_eq!(index_path(1_000_000), "x001/x000/000");
}

#[test]
fn tile_paths_full_and_partial() {
    assert_eq!(hashes(Kind::Hashes(0), 3, 256).path(), "tile/0/003");
    assert_eq!(
        hashes(Kind::Hashes(2), 1_234_067, 256).path(),
        "tile/2/x001/x234/067"
    );
    assert_eq!(hashes(Kind::Hashes(0), 3, 255).path(), "tile/0/003.p/255");
    assert_eq!(hashes(Kind::Hashes(1), 0, 1).path(), "tile/1/000.p/1");
    assert_eq!(hashes(Kind::Entries, 0, 256).path(), "tile/entries/000");
    assert_eq!(hashes(Kind::Entries, 12, 9).path(), "tile/entries/012.p/9");
}

#[test]
fn tile_paths_parse_back() {
    for id in [
        hashes(Kind::Hashes(0), 0, 256),
        hashes(Kind::Hashes(0), 3, 255),
        hashes(Kind::Hashes(7), 1_234_067, 1),
        hashes(Kind::Entries, 999, 256),
        hashes(Kind::Entries, 1000, 9),
    ] {
        assert_eq!(TileId::parse(&id.path()), Some(id), "{}", id.path());
    }
    for bad in [
        "",
        "tile",
        "tile/0",
        "tile/0/00",
        "tile/0/0000",
        "tile/0/x000",
        "tile/0/001/002",
        "tile/0/x001/002.p",
        "tile/64/000",
        "tile/-1/000",
        "tile/0/000.p/0",
        "tile/0/000.p/256",
        "tile/0/000.p/01",
        "tile/0/000.p/9/9",
        "tile/0/000.tmp",
        "tile/entries/x000",
        "tile/x/000",
        "/tile/0/000",
        "checkpoint",
        "tile/0/x001/x234/067/extra",
        "tile/0/x00a",
        "tile/0/+01",
    ] {
        assert_eq!(TileId::parse(bad), None, "{bad}");
    }
}

#[test]
fn a_tree_of_70000_is_the_spec_example() {
    // "273 full level 0 tiles, one partial level 0 tile of width 112, one full level 1 tile, one
    // partial level 1 tile of width 17, and one partial level 2 tile of width 1"
    let all: Vec<TileId> = all_for_size(70_000)
        .into_iter()
        .filter(|t| t.kind != Kind::Entries)
        .collect();
    let at = |level| all.iter().filter(move |t| t.kind == Kind::Hashes(level));
    assert_eq!(at(0).filter(|t| t.width == 256).count(), 273);
    assert_eq!(at(0).filter(|t| t.width == 112).count(), 1);
    assert_eq!(at(0).count(), 274);
    assert_eq!(at(1).filter(|t| t.width == 256).count(), 1);
    assert_eq!(at(1).filter(|t| t.width == 17).count(), 1);
    assert_eq!(at(1).count(), 2);
    assert_eq!(
        at(2).map(|t| (t.index, t.width)).collect::<Vec<_>>(),
        vec![(0, 1)]
    );
    assert_eq!(at(3).count(), 0);
}

#[test]
fn a_tree_of_256_is_a_full_tile_and_a_partial_level_1_tile() {
    let ids: Vec<(Kind, u64, u16)> = all_for_size(256)
        .iter()
        .map(|t| (t.kind, t.index, t.width))
        .collect();
    assert_eq!(
        ids,
        vec![
            (Kind::Entries, 0, 256),
            (Kind::Hashes(0), 0, 256),
            (Kind::Hashes(1), 0, 1)
        ]
    );
}

#[test]
fn growth_writes_only_what_changed() {
    let w = |old, new| {
        growth(old, new)
            .iter()
            .map(|t| (t.kind, t.index, t.width))
            .collect::<Vec<_>>()
    };
    assert!(w(5, 5).is_empty());
    assert!(w(6, 5).is_empty());
    assert_eq!(
        w(0, 1),
        vec![(Kind::Entries, 0, 1), (Kind::Hashes(0), 0, 1)]
    );
    assert_eq!(
        w(1, 100),
        vec![(Kind::Entries, 0, 100), (Kind::Hashes(0), 0, 100)]
    );
    // completing a tile writes it full, and the level above gets its first hash
    assert_eq!(
        w(100, 256),
        vec![
            (Kind::Entries, 0, 256),
            (Kind::Hashes(0), 0, 256),
            (Kind::Hashes(1), 0, 1)
        ]
    );
    // the first leaf of a new tile; the level above did not change
    assert_eq!(
        w(256, 257),
        vec![(Kind::Entries, 1, 1), (Kind::Hashes(0), 1, 1)]
    );
    // one batch that completes a tile and starts the next, and grows level 1
    assert_eq!(
        w(255, 513),
        vec![
            (Kind::Entries, 0, 256),
            (Kind::Entries, 1, 256),
            (Kind::Entries, 2, 1),
            (Kind::Hashes(0), 0, 256),
            (Kind::Hashes(0), 1, 256),
            (Kind::Hashes(0), 2, 1),
            (Kind::Hashes(1), 0, 2),
        ]
    );
    // level 1 completes at 65536 leaves
    let big = growth(65_535, 65_536);
    assert!(big.contains(&hashes(Kind::Hashes(1), 0, 256)));
    assert!(big.contains(&hashes(Kind::Hashes(2), 0, 1)));
    assert!(big.contains(&hashes(Kind::Hashes(0), 255, 256)));
}

#[test]
fn growth_in_steps_covers_the_tiles_of_the_final_size() {
    // Whatever the batch sizes, the union of what was written is every tile a reader of the final
    // checkpoint needs (and also the earlier partial tiles, which stay).
    for steps in [
        vec![1, 255, 256, 257, 600],
        vec![300, 700],
        vec![1, 2, 3, 4, 5, 70_000],
    ] {
        let mut written = std::collections::BTreeSet::new();
        let mut old = 0;
        for new in &steps {
            written.extend(growth(old, *new));
            old = *new;
        }
        for needed in all_for_size(old) {
            assert!(written.contains(&needed), "{steps:?}: missing {needed:?}");
        }
    }
}

// ---- contents ----

#[test]
fn hash_tiles_hold_the_tree_nodes() {
    let t = tree(600);
    let full = hash_tile(&t, &hashes(Kind::Hashes(0), 0, 256)).unwrap();
    assert_eq!(full.len(), 256 * 32);
    assert_eq!(&full[..32], &leaf_hash(b"e0").0);
    assert_eq!(&full[32..64], &leaf_hash(b"e1").0);
    let part = hash_tile(&t, &hashes(Kind::Hashes(0), 2, 88)).unwrap();
    assert_eq!(part.len(), 88 * 32);
    assert_eq!(&part[..32], &leaf_hash(b"e512").0);
    // level 1: hash i is the root of the full level-0 tile i
    let l1 = hash_tile(&t, &hashes(Kind::Hashes(1), 0, 2)).unwrap();
    assert_eq!(l1.len(), 64);
    assert_eq!(&l1[..32], &t.root_at(256).unwrap().0);
    let second = {
        let mut sub = Tree::new();
        for i in 256..512 {
            sub.append(format!("e{i}").as_bytes());
        }
        sub.root()
    };
    assert_eq!(&l1[32..], &second.0);
    // the top of a one-tile tree: level 1 of size 256 is its root
    assert_eq!(
        hash_tile(&tree(256), &hashes(Kind::Hashes(1), 0, 1)).unwrap(),
        tree(256).root().0.to_vec()
    );
    // refused: more than the tree holds, and bundles
    assert_eq!(
        hash_tile(&t, &hashes(Kind::Hashes(0), 2, 89)),
        Err(TileError::Missing {
            level: 0,
            index: 2,
            width: 89
        })
    );
    assert_eq!(
        hash_tile(&t, &hashes(Kind::Hashes(1), 0, 3)),
        Err(TileError::Missing {
            level: 1,
            index: 0,
            width: 3
        })
    );
    assert_eq!(
        hash_tile(&t, &hashes(Kind::Entries, 0, 1)),
        Err(TileError::NotHashes)
    );
    // a tile's width constant is the spec's
    assert_eq!(TILE_WIDTH, 256);
}

#[test]
fn tree_node_and_truncate() {
    let mut t = tree(10);
    assert_eq!(t.node(0, 3), Some(leaf_hash(b"e3")));
    assert_eq!(
        t.node(1, 0),
        Some(node_hash(&leaf_hash(b"e0"), &leaf_hash(b"e1")))
    );
    assert_eq!(t.node(1, 5), None);
    assert_eq!(t.node(9, 0), None);
    let r7 = tree(7).root();
    t.truncate(7);
    assert_eq!(t.size(), 7);
    assert_eq!(t.root(), r7);
    assert_eq!(t.node(3, 0), None);
    t.truncate(100);
    assert_eq!(t.size(), 7);
    // appending after a truncate gives the same tree as never having gone further
    t.append(b"e7");
    assert_eq!(t.root(), tree(8).root());
    t.truncate(0);
    assert_eq!(t.size(), 0);
    assert_eq!(t.root(), empty_root());
}

#[test]
fn entry_bundles_are_uint16_length_prefixed() {
    let bytes = encode_bundle([b"ab".as_slice(), b"".as_slice(), b"xyz".as_slice()]).unwrap();
    assert_eq!(bytes, [0, 2, b'a', b'b', 0, 0, 0, 3, b'x', b'y', b'z']);
    assert_eq!(
        decode_bundle(&bytes).unwrap(),
        vec![b"ab".as_slice(), b"", b"xyz"]
    );
    assert!(decode_bundle(&[]).unwrap().is_empty());
    // the longest entry the prefix can carry, and one more
    let max = vec![7u8; 65535];
    let enc = encode_bundle([max.as_slice()]).unwrap();
    assert_eq!(&enc[..2], &[0xff, 0xff]);
    assert_eq!(decode_bundle(&enc).unwrap(), vec![max.as_slice()]);
    assert_eq!(
        encode_bundle([vec![0u8; 65536].as_slice()]),
        Err(BundleError::TooLong(65536))
    );
    // cut-off input
    assert_eq!(decode_bundle(&[0]), Err(BundleError::Truncated(0)));
    assert_eq!(decode_bundle(&[0, 3, 1, 2]), Err(BundleError::Truncated(0)));
    assert_eq!(decode_bundle(&[0, 1, 9, 0]), Err(BundleError::Truncated(3)));
}

// ---- checkpoint and signed note ----

fn signer() -> Ed25519Signer {
    let seed: [u8; 32] = Sha256::digest(b"cotj tiles_and_notes fixture key, not a secret").into();
    Ed25519Signer::from_seed(origin("t"), seed).unwrap()
}

fn cp(size: u64) -> Checkpoint {
    Checkpoint {
        origin: origin("t"),
        size,
        root: tree(size).root(),
    }
}

#[test]
fn checkpoint_text_is_three_lines() {
    let c = Checkpoint {
        origin: "example.com/log".into(),
        size: 3,
        root: Hash([0xab; 32]),
    };
    assert_eq!(
        c.text(),
        "example.com/log\n3\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=\n"
    );
    assert_eq!(Checkpoint::parse(&c.text()).unwrap(), c);
    // size 0 is a checkpoint too (the root is then the empty root)
    let z = Checkpoint {
        origin: "o".into(),
        size: 0,
        root: empty_root(),
    };
    assert_eq!(Checkpoint::parse(&z.text()).unwrap(), z);
}

#[test]
fn checkpoint_parse_refuses_what_the_spec_forbids() {
    let ok_root = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";
    assert!(Checkpoint::parse(&format!("o\n1\n{ok_root}\n")).is_ok());
    for (what, text) in [
        ("no final newline", format!("o\n1\n{ok_root}")),
        ("extension line", format!("o\n1\n{ok_root}\nextra\n")),
        ("two lines", "o\n1\n".to_string()),
        ("empty origin", format!("\n1\n{ok_root}\n")),
        ("empty size", format!("o\n\n{ok_root}\n")),
        ("leading zero", format!("o\n01\n{ok_root}\n")),
        ("plus sign", format!("o\n+1\n{ok_root}\n")),
        ("minus", format!("o\n-1\n{ok_root}\n")),
        (
            "size too big",
            format!("o\n18446744073709551616\n{ok_root}\n"),
        ),
        ("hex size", format!("o\n0x1\n{ok_root}\n")),
        ("not base64", "o\n1\n!!!!\n".to_string()),
        ("short root", "o\n1\nq6s=\n".to_string()),
        (
            "unpadded root",
            "o\n1\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s\n".to_string(),
        ),
        (
            "non-canonical trailing bits",
            "o\n1\nq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6t=\n".to_string(),
        ),
    ] {
        assert!(Checkpoint::parse(&text).is_err(), "accepted: {what}");
    }
}

#[test]
fn the_spec_example_note_verifies() {
    // C2SP signed-note, "Example": this verifier key verifies this note.
    let vkey = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
    let note = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
    let v = Verifier::from_vkey(vkey).unwrap();
    assert_eq!(
        v.open_text(note.as_bytes()).unwrap(),
        "This is an example message.\n"
    );
    // it is not a checkpoint, so `open` refuses it for that reason
    assert!(matches!(
        v.open(note.as_bytes()),
        Err(NoteError::Checkpoint(_))
    ));
    // one changed byte of the text breaks the signature
    let bad = note.replace("example message", "example massage");
    assert_eq!(v.open_text(bad.as_bytes()), Err(NoteError::BadSignature));
}

#[test]
fn signed_checkpoint_roundtrip() {
    let s = signer();
    let v = Verifier::from_vkey(&s.vkey()).unwrap();
    for size in [0, 1, 2, 255, 256, 257] {
        let c = cp(size);
        let note = sign_checkpoint(&c, &s).unwrap();
        assert!(note.starts_with(&c.text()));
        assert!(note.contains("\n\n\u{2014} cotj-journal.invalid/t "));
        assert!(note.ends_with('\n'));
        assert_eq!(v.open(note.as_bytes()).unwrap(), c);
    }
    // Ed25519 is deterministic: the same checkpoint signs to the same bytes
    assert_eq!(
        sign_checkpoint(&cp(5), &s).unwrap(),
        sign_checkpoint(&cp(5), &s).unwrap()
    );
    assert_ne!(
        sign_checkpoint(&cp(5), &s).unwrap(),
        sign_checkpoint(&cp(6), &s).unwrap()
    );
}

#[test]
fn signature_rules_of_signed_notes() {
    let s = signer();
    let v = Verifier::from_vkey(&s.vkey()).unwrap();
    let note = sign_checkpoint(&cp(3), &s).unwrap();
    let (text, sig_lines) = note.split_at(note.find("\n\n").unwrap() + 1);

    // a changed size or root: signature fails
    let tampered = note.replacen("\n3\n", "\n4\n", 1);
    assert_eq!(v.open(tampered.as_bytes()), Err(NoteError::BadSignature));
    let other_root = note.replacen(&B64(&tree(3).root()), &B64(&tree(4).root()), 1);
    assert_eq!(v.open(other_root.as_bytes()), Err(NoteError::BadSignature));

    // a signature from an unknown key (other name, other id) is ignored when a known one verifies
    let junk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let unknown = format!("{text}{sig_lines}\u{2014} other.example/log {junk}\n");
    assert_eq!(v.open(unknown.as_bytes()).unwrap(), cp(3));
    // only unknown signatures: refused
    let only_unknown = format!(
        "{text}\n\u{2014} other.example/log AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    );
    assert_eq!(
        v.open(only_unknown.as_bytes()),
        Err(NoteError::NoValidSignature)
    );
    // no signature lines at all
    assert!(v.open(format!("{text}\n").as_bytes()).is_err());
    // same name, different key id: unknown, so ignored (and then nothing verifies)
    let other_key = Ed25519Signer::from_seed(origin("t"), [9; 32]).unwrap();
    let forged = sign_checkpoint(&cp(3), &other_key).unwrap();
    assert_eq!(v.open(forged.as_bytes()), Err(NoteError::NoValidSignature));
    // a known key's bad signature rejects the note even beside a good one
    let good_sig = sig_lines.trim_start_matches('\n').to_string();
    let mut flipped = good_sig.clone().into_bytes();
    let at = flipped.len() - 6;
    flipped[at] = if flipped[at] == b'A' { b'B' } else { b'A' };
    let both = format!("{text}\n{}{good_sig}", String::from_utf8(flipped).unwrap());
    assert!(v.open(both.as_bytes()).is_err());

    // format refusals
    assert!(v.open(b"\xff\xfe").is_err());
    assert!(v.open(note.replace('\u{2014}', "-").as_bytes()).is_err());
    assert!(v.open(note.trim_end().as_bytes()).is_err());
    assert!(
        v.open(format!("a\u{7}b\n{}", &note[2..]).as_bytes())
            .is_err()
    );
    assert!(v.open(note.replacen("\n\n", "\n", 1).as_bytes()).is_err());
}

#[test]
fn verifier_keys_are_checked() {
    let s = signer();
    let vkey = s.vkey();
    assert!(Verifier::from_vkey(&vkey).is_ok());
    let parts: Vec<&str> = vkey.splitn(3, '+').collect();
    let bad = [
        ("two parts", format!("{}+{}", parts[0], parts[2])),
        ("four parts", format!("{vkey}+x")),
        ("wrong id", format!("{}+00000000+{}", parts[0], parts[2])),
        ("short id", format!("{}+abcd+{}", parts[0], parts[2])),
        (
            "uppercase id",
            format!("{}+{}+{}", parts[0], parts[1].to_uppercase(), parts[2]),
        ),
        ("empty name", format!("+{}+{}", parts[1], parts[2])),
        ("space in name", format!("a b+{}+{}", parts[1], parts[2])),
        ("not base64", format!("{}+{}+!!", parts[0], parts[1])),
        (
            "wrong type byte",
            format!("{}+{}+{}", parts[0], parts[1], "AqrN3A=="),
        ),
        ("short key", format!("{}+{}+{}", parts[0], parts[1], "AQEC")),
    ];
    for (what, v) in bad {
        assert!(Verifier::from_vkey(&v).is_err(), "accepted: {what}");
    }
    assert!(Ed25519Signer::from_seed("has space", [0; 32]).is_err());
    assert!(Ed25519Signer::from_seed("a+b", [0; 32]).is_err());
    assert!(Ed25519Signer::from_seed("", [0; 32]).is_err());
    assert_eq!(s.name(), "cotj-journal.invalid/t");
    assert_eq!(origin("2027"), "cotj-journal.invalid/2027");
}

#[test]
fn open_with_signature_returns_exact_matching_line() {
    let s = signer();
    let v = Verifier::from_vkey(&s.vkey()).unwrap();
    let c = cp(5);
    let note = sign_checkpoint(&c, &s).unwrap();
    let expected_sig = note
        .split_once("\n\n")
        .unwrap()
        .1
        .strip_suffix('\n')
        .unwrap()
        .to_string();
    assert!(expected_sig.starts_with("\u{2014} cotj-journal.invalid/t "));
    assert!(!expected_sig.ends_with('\n'));

    // single signature
    let (got_cp, got_sig) = v.open_with_signature(note.as_bytes()).unwrap();
    assert_eq!(got_cp, c);
    assert_eq!(got_sig, expected_sig);

    // multi-signature: another key's signature before and after ours
    let other_signer = Ed25519Signer::from_seed("other.example/log", [7; 32]).unwrap();
    let other_note = sign_checkpoint(&c, &other_signer).unwrap();
    let other_sig = other_note
        .split_once("\n\n")
        .unwrap()
        .1
        .strip_suffix('\n')
        .unwrap();
    let same_name_other_key = Ed25519Signer::from_seed(origin("t"), [9; 32]).unwrap();
    let same_name_sig = sign_checkpoint(&c, &same_name_other_key)
        .unwrap()
        .split_once("\n\n")
        .unwrap()
        .1
        .strip_suffix('\n')
        .unwrap()
        .to_string();

    let before = format!("{}\n{other_sig}\n{expected_sig}\n", c.text());
    assert_eq!(
        v.open_with_signature(before.as_bytes()).unwrap(),
        (c.clone(), expected_sig.clone())
    );

    let after = format!("{}\n{expected_sig}\n{other_sig}\n", c.text());
    assert_eq!(
        v.open_with_signature(after.as_bytes()).unwrap(),
        (c.clone(), expected_sig.clone())
    );

    let sandwiched = format!(
        "{}\n{other_sig}\n{same_name_sig}\n{expected_sig}\n{other_sig}\n",
        c.text()
    );
    assert_eq!(
        v.open_with_signature(sandwiched.as_bytes()).unwrap(),
        (c.clone(), expected_sig.clone())
    );

    // only another key's signature is refused
    let only_other = format!("{}\n{other_sig}\n", c.text());
    assert_eq!(
        v.open_with_signature(only_other.as_bytes()),
        Err(NoteError::NoValidSignature)
    );

    // valid signature followed by a bad signature for this key is still rejected
    let mut bad_sig = expected_sig.clone().into_bytes();
    let idx = bad_sig.len() - 6;
    bad_sig[idx] = if bad_sig[idx] == b'A' { b'B' } else { b'A' };
    let good_then_bad = format!(
        "{}\n{expected_sig}\n{}\n",
        c.text(),
        String::from_utf8(bad_sig).unwrap()
    );
    assert_eq!(
        v.open_with_signature(good_then_bad.as_bytes()),
        Err(NoteError::BadSignature)
    );
}

#[allow(non_snake_case)]
fn B64(h: &Hash) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(h.0)
}
