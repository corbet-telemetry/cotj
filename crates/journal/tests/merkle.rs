//! Merkle tree tests: published vectors, an independent implementation as oracle, and exhaustive
//! negative tests of the verifiers.
//!
//! Vector sources:
//! * `LEAVES`, `INCLUSION`, `CONSISTENCY`: the known-answer vectors of the transparency-dev/merkle
//!   project (`testonly/reference_test.go`, commit e739733c8ca2b89cfc49f35b161e81e16b5957d7),
//!   exactly as copied into the `ct-merkle` 0.3.0 crate's `tests/known_answer.rs` (MIT/Apache-2.0).
//! * `ROOTS`: the roots of the first 1..=8 leaves of the same reference tests. They are not in
//!   ct-merkle's test file; they are checked here against two implementations (this one and
//!   ct-merkle) and against the RFC 6962 definition re-implemented naively below.
//! * The empty root `e3b0c442...b855` is SHA-256 of the empty string (RFC 6962 section 2.1).

#![allow(clippy::unwrap_used)]

use ct_merkle::mem_backed_tree::MemoryBackedTree;
use journal::{
    Frontier, Hash, ProofError, Tree, empty_root, leaf_hash, node_hash, verify_consistency,
    verify_inclusion,
};
use sha2::Sha256;

const LEAVES: &[&str] = &[
    "",
    "00",
    "10",
    "2021",
    "3031",
    "40414243",
    "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
];

const ROOTS: &[&str] = &[
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

// (size, index, proof)
const INCLUSION: &[(u64, u64, &str)] = &[
    (1, 0, ""),
    (
        2,
        0,
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
    ),
    (
        2,
        1,
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    ),
    (
        3,
        2,
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    ),
    (
        5,
        1,
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d\
         5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e\
         bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    ),
    (
        8,
        0,
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7\
         5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e\
         6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ),
    (
        8,
        5,
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b\
         ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0\
         d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ),
];

// (old, new, proof)
const CONSISTENCY: &[(u64, u64, &str)] = &[
    (1, 1, ""),
    (
        1,
        8,
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7\
         5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e\
         6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ),
    (
        2,
        5,
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e\
         bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    ),
    (
        6,
        8,
        "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a\
         ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0\
         d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ),
];

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hashes(s: &str) -> Vec<Hash> {
    unhex(s)
        .chunks(32)
        .map(|c| Hash(c.try_into().expect("32 bytes")))
        .collect()
}

fn hash(s: &str) -> Hash {
    Hash::from_hex(s).expect("hash")
}

fn tree_of(entries: &[Vec<u8>]) -> Tree {
    let mut t = Tree::new();
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(t.append(e), i as u64);
    }
    t
}

fn vector_tree(n: usize) -> Tree {
    let entries: Vec<Vec<u8>> = LEAVES.iter().take(n).map(|l| unhex(l)).collect();
    tree_of(&entries)
}

/// A deterministic entry for size sweeps.
fn entry(i: u64) -> Vec<u8> {
    format!("entry-{i}").into_bytes()
}

/// RFC 6962 section 2.1 MTH, written the textbook way, as a second oracle.
fn naive_mth(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            node_hash(&naive_mth(&leaves[..k]), &naive_mth(&leaves[k..]))
        }
    }
}

#[test]
fn empty_root_is_sha256_of_nothing() {
    assert_eq!(
        empty_root().to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(Tree::new().root(), empty_root());
    assert_eq!(Tree::new().size(), 0);
}

#[test]
fn leaf_and_node_prefixes() {
    // SHA-256(0x00 || "") and SHA-256(0x01 || a || b), computed with sha256sum independently.
    assert_eq!(
        leaf_hash(b"").to_hex(),
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
    let a = leaf_hash(b"");
    let b = leaf_hash(&[0x00]);
    assert_eq!(
        node_hash(&a, &b).to_hex(),
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"
    );
    // A leaf and a node over the same bytes must differ (domain separation).
    assert_ne!(
        leaf_hash(&[0u8; 64]),
        node_hash(&Hash([0; 32]), &Hash([0; 32]))
    );
}

#[test]
fn reference_roots() {
    for (i, want) in ROOTS.iter().enumerate() {
        let t = vector_tree(i + 1);
        assert_eq!(t.root(), hash(want), "root of {} leaves", i + 1);
        assert_eq!(vector_tree(8).root_at(i as u64 + 1).unwrap(), hash(want));
    }
}

#[test]
fn reference_inclusion_vectors() {
    for (size, index, want) in INCLUSION {
        let t = vector_tree(*size as usize);
        let proof = t.inclusion(*index, *size).unwrap();
        assert_eq!(proof, hashes(want), "proof for {index} of {size}");
        let leaf = t.leaf_hash_at(*index).unwrap();
        verify_inclusion(&leaf, *index, *size, &proof, &t.root()).unwrap();
    }
}

#[test]
fn reference_consistency_vectors() {
    for (old, new, want) in CONSISTENCY {
        let t = vector_tree(*new as usize);
        let proof = t.consistency(*old, *new).unwrap();
        assert_eq!(proof, hashes(want), "proof {old} to {new}");
        let old_root = t.root_at(*old).unwrap();
        verify_consistency(*old, *new, &old_root, &t.root(), &proof).unwrap();
    }
}

#[test]
fn matches_ct_merkle_and_the_textbook_definition() {
    const MAX: u64 = 70;
    let mut ours = Tree::new();
    let mut oracle = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    let mut leaf_hashes = Vec::new();
    for i in 0..MAX {
        let e = entry(i);
        ours.append(&e);
        oracle.push(e.clone());
        leaf_hashes.push(leaf_hash(&e));
        let n = i + 1;
        assert_eq!(ours.size(), n);
        assert_eq!(
            ours.root().0.as_slice(),
            oracle.root().as_bytes().as_slice(),
            "root {n}"
        );
        assert_eq!(ours.root(), naive_mth(&leaf_hashes), "naive root {n}");
    }
    for n in 1..=MAX {
        // ct-merkle can only prove against its full tree, so rebuild the oracle per size.
        let mut o = MemoryBackedTree::<Sha256, Vec<u8>>::new();
        (0..n).for_each(|i| o.push(entry(i)));
        for idx in 0..n {
            let ours_proof = ours.inclusion(idx, n).unwrap();
            let theirs = o.prove_inclusion(idx as usize);
            let flat: Vec<u8> = ours_proof.iter().flat_map(|h| h.0).collect();
            assert_eq!(flat, theirs.as_bytes(), "inclusion {idx} of {n}");
        }
        for old in 1..n {
            let ours_proof = ours.consistency(old, n).unwrap();
            let theirs = o.prove_consistency((n - old) as usize);
            let flat: Vec<u8> = ours_proof.iter().flat_map(|h| h.0).collect();
            assert_eq!(flat, theirs.as_bytes(), "consistency {old} to {n}");
        }
    }
}

#[test]
fn every_proof_verifies() {
    const MAX: u64 = 70;
    let t = tree_of(&(0..MAX).map(entry).collect::<Vec<_>>());
    for n in 1..=MAX {
        let root = t.root_at(n).unwrap();
        for idx in 0..n {
            let proof = t.inclusion(idx, n).unwrap();
            let leaf = leaf_hash(&entry(idx));
            verify_inclusion(&leaf, idx, n, &proof, &root).unwrap();
        }
        for old in 0..=n {
            let proof = t.consistency(old, n).unwrap();
            verify_consistency(old, n, &t.root_at(old).unwrap(), &root, &proof).unwrap();
        }
    }
}

fn flip(h: &Hash, bit: usize) -> Hash {
    let mut x = *h;
    x.0[bit / 8] ^= 1 << (bit % 8);
    x
}

#[test]
fn inclusion_verifier_refuses_everything_wrong() {
    const MAX: u64 = 40;
    let t = tree_of(&(0..MAX).map(entry).collect::<Vec<_>>());
    for n in 1..=MAX {
        let root = t.root_at(n).unwrap();
        for idx in 0..n {
            let proof = t.inclusion(idx, n).unwrap();
            let leaf = leaf_hash(&entry(idx));
            let ok = |leaf: &Hash, i: u64, s: u64, p: &[Hash], r: &Hash| {
                verify_inclusion(leaf, i, s, p, r).is_ok()
            };
            assert!(ok(&leaf, idx, n, &proof, &root));
            // wrong root, wrong leaf
            assert!(!ok(&leaf, idx, n, &proof, &flip(&root, 3)));
            assert!(!ok(&flip(&leaf, 200), idx, n, &proof, &root));
            // any single changed bit in any proof hash
            for p in 0..proof.len() {
                let mut bad = proof.clone();
                bad[p] = flip(&bad[p], (p * 37) % 256);
                assert!(
                    !ok(&leaf, idx, n, &bad, &root),
                    "tampered proof {idx}/{n}/{p}"
                );
            }
            // too short, too long, reordered
            if !proof.is_empty() {
                assert!(!ok(&leaf, idx, n, &proof[1..], &root));
                assert!(!ok(&leaf, idx, n, &proof[..proof.len() - 1], &root));
            }
            let mut longer = proof.clone();
            longer.push(root);
            assert!(!ok(&leaf, idx, n, &longer, &root));
            if proof.len() >= 2 && proof[0] != proof[1] {
                let mut swapped = proof.clone();
                swapped.swap(0, 1);
                assert!(!ok(&leaf, idx, n, &swapped, &root));
            }
            // wrong index: every other index with a proof of the same length must fail
            for other in 0..n {
                if other != idx {
                    assert!(
                        !ok(&leaf, other, n, &proof, &root),
                        "index {other} accepted for {idx}/{n}"
                    );
                }
            }
            // The claimed size is NOT bound by the proof alone: the root of 3 leaves also
            // verifies leaf 0 "at size 4" when the last sibling is the third leaf. The size is
            // bound by the signed checkpoint (root and size together), not by this verifier.
        }
    }
    // an index outside the tree is refused with its own error
    assert_eq!(
        verify_inclusion(&leaf_hash(b""), 5, 5, &[], &empty_root()),
        Err(ProofError::IndexOutOfRange { index: 5, size: 5 })
    );
}

#[test]
fn consistency_verifier_refuses_everything_wrong() {
    const MAX: u64 = 40;
    let t = tree_of(&(0..MAX).map(entry).collect::<Vec<_>>());
    for new in 1..=MAX {
        let new_root = t.root_at(new).unwrap();
        for old in 1..new {
            let old_root = t.root_at(old).unwrap();
            let proof = t.consistency(old, new).unwrap();
            let ok = |o: u64, n: u64, or: &Hash, nr: &Hash, p: &[Hash]| {
                verify_consistency(o, n, or, nr, p).is_ok()
            };
            assert!(ok(old, new, &old_root, &new_root, &proof));
            assert!(!ok(old, new, &flip(&old_root, 1), &new_root, &proof));
            assert!(!ok(old, new, &old_root, &flip(&new_root, 1), &proof));
            for p in 0..proof.len() {
                let mut bad = proof.clone();
                bad[p] = flip(&bad[p], (p * 41) % 256);
                assert!(
                    !ok(old, new, &old_root, &new_root, &bad),
                    "tampered {old}->{new}/{p}"
                );
            }
            assert!(!ok(old, new, &old_root, &new_root, &proof[1..]));
            assert!(!ok(
                old,
                new,
                &old_root,
                &new_root,
                &proof[..proof.len() - 1]
            ));
            let mut longer = proof.clone();
            longer.push(new_root);
            assert!(!ok(old, new, &old_root, &new_root, &longer));
            assert!(!ok(old, new, &old_root, &new_root, &[]));
            // a different (forked) old tree is not a prefix
            let forked = flip(&old_root, 77);
            assert!(!ok(old, new, &forked, &new_root, &proof));
            // As for inclusion, the sizes are bound by the signed checkpoints, not by the proof.
        }
    }
}

#[test]
fn consistency_edge_cases() {
    let t = tree_of(&(0..9).map(entry).collect::<Vec<_>>());
    let r9 = t.root();
    // equal sizes: empty proof, equal roots
    verify_consistency(9, 9, &r9, &r9, &[]).unwrap();
    assert!(verify_consistency(9, 9, &r9, &flip(&r9, 0), &[]).is_err());
    assert!(verify_consistency(9, 9, &r9, &r9, &[r9]).is_err());
    // empty old tree: empty proof and the empty root only
    verify_consistency(0, 9, &empty_root(), &r9, &[]).unwrap();
    verify_consistency(0, 0, &empty_root(), &empty_root(), &[]).unwrap();
    assert!(verify_consistency(0, 9, &r9, &r9, &[]).is_err());
    assert!(verify_consistency(0, 9, &empty_root(), &r9, &[r9]).is_err());
    // old larger than new
    assert_eq!(
        verify_consistency(9, 5, &r9, &r9, &[]),
        Err(ProofError::SizeOutOfRange {
            requested: 9,
            available: 5
        })
    );
    assert_eq!(
        t.consistency(9, 5),
        Err(ProofError::SizeOutOfRange {
            requested: 9,
            available: 5
        })
    );
    assert_eq!(
        t.consistency(1, 10),
        Err(ProofError::SizeOutOfRange {
            requested: 10,
            available: 9
        })
    );
    assert!(t.consistency(0, 9).unwrap().is_empty());
    assert!(t.consistency(9, 9).unwrap().is_empty());
}

#[test]
fn tree_accessors_refuse_out_of_range() {
    let t = tree_of(&(0..5).map(entry).collect::<Vec<_>>());
    assert_eq!(
        t.inclusion(5, 5),
        Err(ProofError::IndexOutOfRange { index: 5, size: 5 })
    );
    assert_eq!(
        t.inclusion(0, 6),
        Err(ProofError::SizeOutOfRange {
            requested: 6,
            available: 5
        })
    );
    assert_eq!(
        t.inclusion(3, 3),
        Err(ProofError::IndexOutOfRange { index: 3, size: 3 })
    );
    assert_eq!(
        t.root_at(6),
        Err(ProofError::SizeOutOfRange {
            requested: 6,
            available: 5
        })
    );
    assert_eq!(
        t.leaf_hash_at(5),
        Err(ProofError::IndexOutOfRange { index: 5, size: 5 })
    );
    assert_eq!(t.root_at(0).unwrap(), empty_root());
    assert_eq!(t.leaf_hash_at(2).unwrap(), leaf_hash(&entry(2)));
    // appending a pre-hashed leaf is the same as appending the entry
    let mut a = Tree::new();
    let mut b = Tree::new();
    a.append(&entry(0));
    assert_eq!(b.append_leaf_hash(leaf_hash(&entry(0))), 0);
    assert_eq!(a.root(), b.root());
}

#[test]
fn old_roots_never_change_as_the_tree_grows() {
    let mut t = Tree::new();
    let mut seen = Vec::new();
    for i in 0..50 {
        t.append(&entry(i));
        seen.push(t.root());
        for (j, r) in seen.iter().enumerate() {
            assert_eq!(t.root_at(j as u64 + 1).unwrap(), *r);
        }
    }
}

#[test]
fn hash_hex_roundtrip() {
    let h = leaf_hash(b"x");
    assert_eq!(Hash::from_hex(&h.to_hex()), Some(h));
    assert_eq!(h.to_string(), h.to_hex());
    assert!(format!("{h:?}").contains(&h.to_hex()));
    assert_eq!(Hash::from_hex("zz"), None);
    assert_eq!(Hash::from_hex(&"g".repeat(64)), None);
    assert_eq!(Hash::from_hex(&"é".repeat(32)), None);
    // exactly [0-9a-f]{64}: no uppercase, no sign inside a pair, wrong length
    let good = "ab".repeat(32);
    assert!(Hash::from_hex(&good).is_some());
    assert_eq!(Hash::from_hex(&good.to_uppercase()), None);
    assert_eq!(Hash::from_hex(&format!("+a{}", "ab".repeat(31))), None);
    assert_eq!(Hash::from_hex(&format!("-a{}", "ab".repeat(31))), None);
    assert_eq!(Hash::from_hex(&format!(" a{}", "ab".repeat(31))), None);
    assert_eq!(Hash::from_hex(&"ab".repeat(31)), None);
    assert_eq!(Hash::from_hex(&"ab".repeat(33)), None);
    assert_eq!(Hash::from_hex(""), None);
    assert_eq!(Hash::from_hex(&"0".repeat(64)), Some(Hash([0; 32])));
    assert_eq!(Hash::from_hex(&"f".repeat(64)), Some(Hash([255; 32])));
    assert_eq!(Hash::from_hex(&format!("g{}", "0".repeat(63))), None);
    assert_eq!(Hash::from_hex(&format!("{}g", "0".repeat(63))), None);
    assert_eq!(Hash::from_hex(&format!("0{}", "g".repeat(63))), None);
}

/// The streaming frontier folds to the same roots as `Tree` at every size, and hands back the
/// tile-height subtree hashes in the same order `Tree::node` exposes them. Sizes run past two
/// full tile heights (256 leaves each) so cascades at height 8 occur; height 16 would need
/// 65,536 leaves and is not exercised here.
#[test]
fn the_frontier_folds_to_the_same_roots_and_nodes_as_the_tree() {
    let mut tree = Tree::new();
    let mut frontier = Frontier::new();
    assert_eq!(frontier.root(), tree.root());
    assert_eq!(frontier.root(), empty_root());
    // Completed tile-height hashes, per height, in completion order.
    let mut streamed: Vec<(u32, Hash)> = Vec::new();
    for i in 0..600u64 {
        let leaf = leaf_hash(format!("frontier-leaf-{i}").as_bytes());
        tree.append_leaf_hash(leaf);
        streamed.extend(frontier.append_leaf_hash(leaf));
        assert_eq!(frontier.size(), tree.size(), "size after leaf {i}");
        assert_eq!(frontier.root(), tree.root(), "root after leaf {}", i + 1);
        assert_eq!(
            frontier.root(),
            tree.root_at(i + 1).unwrap(),
            "root_at after leaf {}",
            i + 1
        );
    }
    for (height, _hash) in &streamed {
        assert_eq!(height % 8, 0);
        assert!(*height > 0);
    }
    // The streamed completions are exactly Tree's nodes at those heights, in order.
    let mut level_next: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    for (height, hash) in &streamed {
        let index = level_next.entry(*height).or_insert(0);
        assert_eq!(
            tree.node(*height, *index),
            Some(*hash),
            "height {height} index {index}"
        );
        *index += 1;
    }
    for (height, count) in &level_next {
        assert_eq!(tree.node(*height, *count), None, "height {height}");
    }
    // The frontier retains O(log n) hashes: at most one per set bit of the size.
    let bits = frontier.size().count_ones();
    let retained = format!("{frontier:?}").matches("Hash(").count();
    assert_eq!(
        retained, bits as usize,
        "frontier keeps one hash per set bit"
    );
}
