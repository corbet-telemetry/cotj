//! The Merkle tree exactly as RFC 6962 section 2.1 and C2SP tlog-tiles define it:
//!
//! * `leaf = SHA-256(0x00 || entry)`
//! * `node = SHA-256(0x01 || left || right)`
//! * the empty tree hashes to `SHA-256("")`
//! * a tree of `n > 1` leaves splits at `k`, the largest power of two smaller than `n`.
//!
//! Proof generation follows RFC 6962 section 2.1.1 (`PATH`) and 2.1.2 (`SUBPROOF`). The verifiers
//! follow the iterative algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2, which are the same
//! trees and the same proofs with a stricter statement of the checks.

use sha2::{Digest, Sha256};
use std::fmt;

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// The lowercase hex form.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parse exactly 64 lowercase hex digits (`[0-9a-f]{64}`): no uppercase, no sign, no spaces.
    pub fn from_hex(s: &str) -> Option<Hash> {
        fn nibble(b: u8) -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            }
        }
        let b = s.as_bytes();
        if b.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = nibble(b[2 * i])? << 4 | nibble(b[2 * i + 1])?;
        }
        Some(Hash(out))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.to_hex())
    }
}

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// The root of the empty tree: `SHA-256("")`.
pub fn empty_root() -> Hash {
    Hash(Sha256::digest([]).into())
}

/// The leaf hash of one log entry: `SHA-256(0x00 || entry)`.
pub fn leaf_hash(entry: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(entry);
    Hash(h.finalize().into())
}

/// The hash of an interior node: `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left.0);
    h.update(right.0);
    Hash(h.finalize().into())
}

/// Why a proof could not be produced or did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// The leaf index is not inside the tree.
    #[error("leaf index {index} is not inside a tree of size {size}")]
    IndexOutOfRange {
        /// The requested leaf index.
        index: u64,
        /// The tree size.
        size: u64,
    },
    /// A requested tree size is larger than the tree, or the old size is larger than the new one.
    #[error("tree size {requested} is not valid here (tree has {available} leaves)")]
    SizeOutOfRange {
        /// The size asked for.
        requested: u64,
        /// The number of leaves the tree actually has (or the new size, for an ordering error).
        available: u64,
    },
    /// The proof has the wrong number of hashes, or the hashes do not lead to the claimed root.
    #[error("proof does not verify: {0}")]
    Mismatch(&'static str),
}

/// An append-only RFC 6962 Merkle tree that keeps every complete subtree hash, so any root and
/// any proof is computed from stored hashes in `O(log n)` hash lookups.
///
/// `levels[0]` holds the leaf hashes; `levels[k][j]` is the hash of the complete subtree over
/// leaves `j * 2^k .. (j + 1) * 2^k`.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    levels: Vec<Vec<Hash>>,
}

/// The largest power of two strictly smaller than `n` (`n >= 2`).
fn split(n: u64) -> u64 {
    debug_assert!(n >= 2);
    let k = 1u64 << (63 - (n - 1).leading_zeros());
    // k < n <= 2k: a wrong split would recurse forever, so fail loudly instead.
    debug_assert!(k.is_power_of_two() && k < n && n - k <= k);
    k
}

impl Tree {
    /// An empty tree.
    pub fn new() -> Tree {
        Tree::default()
    }

    /// The number of leaves.
    pub fn size(&self) -> u64 {
        self.levels.first().map_or(0, |l| l.len() as u64)
    }

    /// Append one entry (raw bytes: leaf hashing is done here). Returns its leaf index.
    pub fn append(&mut self, entry: &[u8]) -> u64 {
        self.append_leaf_hash(leaf_hash(entry))
    }

    /// Append an already hashed leaf. Returns its leaf index.
    pub fn append_leaf_hash(&mut self, leaf: Hash) -> u64 {
        let index = self.size();
        let mut level = 0;
        let mut h = leaf;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(h);
            let n = self.levels[level].len();
            if n % 2 == 1 {
                break;
            }
            h = node_hash(&self.levels[level][n - 2], &self.levels[level][n - 1]);
            level += 1;
        }
        index
    }

    /// The leaf hash stored at `index`.
    pub fn leaf_hash_at(&self, index: u64) -> Result<Hash, ProofError> {
        let size = self.size();
        if index >= size {
            return Err(ProofError::IndexOutOfRange { index, size });
        }
        Ok(self.levels[0][index as usize])
    }

    /// The hash of the complete subtree of `2^height` leaves at position `index` (leaves
    /// `index * 2^height ..`), if the tree holds it. Height 0 is a leaf hash. Tiles are built from
    /// these nodes.
    pub fn node(&self, height: u32, index: u64) -> Option<Hash> {
        self.levels
            .get(height as usize)?
            .get(usize::try_from(index).ok()?)
            .copied()
    }

    /// Drop every leaf from `size` on, so the tree is exactly what it was at that size. A `size`
    /// above the current one changes nothing.
    pub fn truncate(&mut self, size: u64) {
        for (height, level) in self.levels.iter_mut().enumerate() {
            let keep = size.checked_shr(height as u32).unwrap_or(0);
            level.truncate(usize::try_from(keep).unwrap_or(usize::MAX));
        }
        while self.levels.last().is_some_and(Vec::is_empty) {
            self.levels.pop();
        }
    }

    /// The root of the whole tree.
    pub fn root(&self) -> Hash {
        self.mth(0, self.size())
    }

    /// The root the tree had when it held exactly `size` leaves.
    pub fn root_at(&self, size: u64) -> Result<Hash, ProofError> {
        self.check_size(size)?;
        Ok(self.mth(0, size))
    }

    fn check_size(&self, size: u64) -> Result<(), ProofError> {
        if size > self.size() {
            return Err(ProofError::SizeOutOfRange {
                requested: size,
                available: self.size(),
            });
        }
        Ok(())
    }

    /// The Merkle tree hash of `n` leaves starting at `start` (RFC 6962 MTH). `start` is always a
    /// multiple of the power of two at or above `n`, so complete subtrees are plain lookups.
    fn mth(&self, start: u64, n: u64) -> Hash {
        if n == 0 {
            return empty_root();
        }
        if n.is_power_of_two() {
            let level = n.trailing_zeros() as usize;
            return self.levels[level][(start >> level) as usize];
        }
        let k = split(n);
        debug_assert!(k >= 1 && k < n);
        node_hash(&self.mth(start, k), &self.mth(start + k, n - k))
    }

    /// The audit path of leaf `index` in the tree of the first `size` leaves (RFC 6962 `PATH`),
    /// ordered from the leaf upwards.
    pub fn inclusion(&self, index: u64, size: u64) -> Result<Vec<Hash>, ProofError> {
        self.check_size(size)?;
        if index >= size {
            return Err(ProofError::IndexOutOfRange { index, size });
        }
        let mut out = Vec::new();
        self.path(index, 0, size, &mut out);
        Ok(out)
    }

    fn path(&self, m: u64, start: u64, n: u64, out: &mut Vec<Hash>) {
        if n == 1 {
            return;
        }
        let k = split(n);
        debug_assert!(k >= 1 && k < n);
        if m < k {
            self.path(m, start, k, out);
            out.push(self.mth(start + k, n - k));
        } else {
            self.path(m - k, start + k, n - k, out);
            out.push(self.mth(start, k));
        }
    }

    /// The consistency proof between the tree of the first `old` leaves and the tree of the first
    /// `new` leaves (RFC 6962 `PROOF`). It is empty when `old == new` and when `old == 0`.
    pub fn consistency(&self, old: u64, new: u64) -> Result<Vec<Hash>, ProofError> {
        self.check_size(new)?;
        if old > new {
            return Err(ProofError::SizeOutOfRange {
                requested: old,
                available: new,
            });
        }
        let mut out = Vec::new();
        if old != 0 && old != new {
            self.subproof(old, 0, new, true, &mut out);
        }
        Ok(out)
    }

    fn subproof(&self, m: u64, start: u64, n: u64, whole: bool, out: &mut Vec<Hash>) {
        if m == n {
            if !whole {
                out.push(self.mth(start, n));
            }
            return;
        }
        let k = split(n);
        debug_assert!(k >= 1 && k < n);
        if m <= k {
            self.subproof(m, start, k, whole, out);
            out.push(self.mth(start + k, n - k));
        } else {
            self.subproof(m - k, start + k, n - k, false, out);
            out.push(self.mth(start, k));
        }
    }
}

/// A streaming Merkle fold that retains only the frontier: one complete-subtree hash per set bit
/// of the current size, `O(log n)` hashes in all. Leaves are appended in order; the root after
/// any prefix is [`Frontier::root`], identical to [`Tree::root_at`] for the same leaves, and
/// every hash completed at a tile height (a multiple of 8) is handed back as it completes, in
/// leaf order — exactly the sequence [`Tree::node`] exposes at those heights. Nothing about
/// earlier leaves is retained once their subtree has folded.
#[derive(Clone, Debug, Default)]
pub struct Frontier {
    /// `slots[h]` is the open complete subtree of height `h`, present exactly when bit `h` of
    /// `size` is set.
    slots: Vec<Option<Hash>>,
    size: u64,
}

impl Frontier {
    /// An empty frontier (the root of zero leaves).
    pub fn new() -> Frontier {
        Frontier::default()
    }

    /// The number of leaves appended so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Append one leaf hash, folding complete subtrees exactly as
    /// [`Tree::append_leaf_hash`] folds them. Returns the subtrees completed at tile heights
    /// (height a positive multiple of 8) by this leaf, as `(height, hash)` pairs in increasing
    /// height — at most one per height, in the order the tiles at those heights complete.
    pub fn append_leaf_hash(&mut self, leaf: Hash) -> Vec<(u32, Hash)> {
        let mut done = Vec::new();
        let mut height = 0usize;
        let mut h = leaf;
        loop {
            if self.slots.len() == height {
                self.slots.push(None);
            }
            if let Some(left) = self.slots[height].take() {
                h = node_hash(&left, &h);
                height += 1;
                if height.is_multiple_of(8) {
                    done.push((height as u32, h));
                }
            } else {
                self.slots[height] = Some(h);
                break;
            }
        }
        self.size += 1;
        done
    }

    /// The root of the leaves appended so far: the frontier's complete subtrees (the binary
    /// decomposition of the size, in leaf order) recombined by the same split recursion as
    /// [`Tree::mth`]. A plain left fold of the parts is *not* the RFC 6962 root at
    /// non-power-of-two sizes.
    pub fn root(&self) -> Hash {
        // Parts in leaf order: descending height (the largest subtree is leftmost).
        let mut parts: Vec<(u32, Hash)> = Vec::new();
        for (height, slot) in self.slots.iter().enumerate().rev() {
            if let Some(h) = slot {
                parts.push((height as u32, *h));
            }
        }
        let total = self.size;
        fn combine(parts: &[(u32, Hash)], total: u64) -> Hash {
            if total == 0 {
                return empty_root();
            }
            if parts.len() == 1 {
                return parts[0].1;
            }
            // total > 1: split at the largest power of two below it, as `Tree::mth` does; the
            // parts left of the split are the widest ones whose sizes sum to it.
            let k = split(total);
            let mut acc = 0u64;
            let mut at = 0;
            while acc < k {
                acc += 1u64 << parts[at].0;
                at += 1;
            }
            debug_assert!(acc == k && at >= 1 && at < parts.len());
            node_hash(&combine(&parts[..at], k), &combine(&parts[at..], total - k))
        }
        combine(&parts, total)
    }
}

/// Verify that `leaf` (a leaf hash) is leaf number `index` of the tree of `size` leaves whose root
/// is `root`, given the audit `proof` (RFC 9162 section 2.1.3.2).
pub fn verify_inclusion(
    leaf: &Hash,
    index: u64,
    size: u64,
    proof: &[Hash],
    root: &Hash,
) -> Result<(), ProofError> {
    if index >= size {
        return Err(ProofError::IndexOutOfRange { index, size });
    }
    let mut fnode = index;
    let mut snode = size - 1;
    let mut r = *leaf;
    for p in proof {
        if snode == 0 {
            return Err(ProofError::Mismatch("proof is longer than the path"));
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                // Shift both until the lowest bit of `fnode` is set (or it is zero).
                let shift = if fnode == 0 {
                    0
                } else {
                    fnode.trailing_zeros()
                };
                fnode >>= shift;
                snode >>= shift;
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode != 0 {
        return Err(ProofError::Mismatch("proof is shorter than the path"));
    }
    if r != *root {
        return Err(ProofError::Mismatch(
            "computed root differs from the claimed root",
        ));
    }
    Ok(())
}

/// Verify that the tree of `old_size` leaves with root `old_root` is a prefix of the tree of
/// `new_size` leaves with root `new_root`, given the consistency `proof` (RFC 9162 section
/// 2.1.4.2). A proof from the empty tree is empty, and `old_root` must then be the empty root.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<(), ProofError> {
    if old_size > new_size {
        return Err(ProofError::SizeOutOfRange {
            requested: old_size,
            available: new_size,
        });
    }
    if old_size == 0 {
        if !proof.is_empty() {
            return Err(ProofError::Mismatch(
                "a proof from the empty tree must be empty",
            ));
        }
        if *old_root != empty_root() {
            return Err(ProofError::Mismatch(
                "the root of the empty tree is SHA-256 of nothing",
            ));
        }
        return Ok(());
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(ProofError::Mismatch("equal sizes need an empty proof"));
        }
        if old_root != new_root {
            return Err(ProofError::Mismatch("equal sizes with different roots"));
        }
        return Ok(());
    }
    let mut nodes: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        nodes.push(*old_root);
    }
    nodes.extend_from_slice(proof);
    let mut fnode = old_size - 1;
    let mut snode = new_size - 1;
    // Shift both past the low one-bits of `fnode` (`old_size - 1` is never all ones).
    let shift = fnode.trailing_ones();
    fnode >>= shift;
    snode >>= shift;
    let Some((first, rest)) = nodes.split_first() else {
        return Err(ProofError::Mismatch("proof is empty"));
    };
    let mut fr = *first;
    let mut sr = *first;
    for c in rest {
        if snode == 0 {
            return Err(ProofError::Mismatch("proof is longer than needed"));
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fnode & 1 == 0 {
                // Shift both until the lowest bit of `fnode` is set (or it is zero).
                let shift = if fnode == 0 {
                    0
                } else {
                    fnode.trailing_zeros()
                };
                fnode >>= shift;
                snode >>= shift;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode != 0 {
        return Err(ProofError::Mismatch("proof is shorter than needed"));
    }
    if fr != *old_root {
        return Err(ProofError::Mismatch(
            "old root does not follow from the proof",
        ));
    }
    if sr != *new_root {
        return Err(ProofError::Mismatch(
            "new root does not follow from the proof",
        ));
    }
    Ok(())
}
