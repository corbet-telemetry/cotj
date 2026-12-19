//! C2SP tlog-tiles: tile and entry-bundle names, tile contents, and which tiles a growing tree
//! needs written.
//!
//! Tiles are 256 hashes wide. A tile at level `l`, index `n` holds the tree nodes of height `8 * l`
//! at positions `n * 256 ..`. A tile with fewer than 256 hashes is partial and lives under its own
//! name (`.p/<width>`), so a file name is written once and never changes.

use crate::merkle::{Hash, Tree};

/// Hashes per full tile, and entries per full bundle.
pub const TILE_WIDTH: u64 = 256;

/// Which resource a name belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A hash tile at this level (0 to 7).
    Hashes(u8),
    /// An entry bundle (the entries behind the level 0 tile of the same index).
    Entries,
}

/// One tile or bundle: its kind, index within its level, and width (1 to 256; 256 is full).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TileId {
    /// Hash tile or entry bundle.
    pub kind: Kind,
    /// The index of the tile within its level.
    pub index: u64,
    /// The number of hashes or entries it holds.
    pub width: u16,
}

/// `N` as zero-padded 3-digit path elements, every one but the last prefixed `x`:
/// 1234067 is `x001/x234/067`.
pub fn index_path(index: u64) -> String {
    let mut groups = vec![index % 1000];
    let mut rest = index / 1000;
    while rest > 0 {
        groups.push(rest % 1000);
        rest /= 1000;
    }
    groups.reverse();
    let last = groups.len() - 1;
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            if i == last {
                format!("{g:03}")
            } else {
                format!("x{g:03}")
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

impl TileId {
    /// The path below the log prefix: `tile/<L>/<N>[.p/<W>]` or `tile/entries/<N>[.p/<W>]`.
    pub fn path(&self) -> String {
        let head = match self.kind {
            Kind::Hashes(level) => format!("tile/{level}/{}", index_path(self.index)),
            Kind::Entries => format!("tile/entries/{}", index_path(self.index)),
        };
        if u64::from(self.width) == TILE_WIDTH {
            head
        } else {
            format!("{head}.p/{}", self.width)
        }
    }
}

impl TileId {
    /// The inverse of [`TileId::path`]: `None` for any path that is not exactly the canonical
    /// name of a tile or bundle (wrong level, padding, width 0 or 256 as a partial, and so on).
    pub fn parse(path: &str) -> Option<TileId> {
        let rest = path.strip_prefix("tile/")?;
        let (kind, rest) = rest.split_once('/')?;
        let kind = if kind == "entries" {
            Kind::Entries
        } else {
            Kind::Hashes(kind.parse().ok().filter(|l| *l < 64)?)
        };
        let (index_part, width) = match rest.split_once(".p/") {
            Some((i, w)) => (i, w.parse::<u16>().ok()?),
            None => (rest, TILE_WIDTH as u16),
        };
        let mut index: u64 = 0;
        for group in index_part.split('/') {
            let digits = group.strip_prefix('x').unwrap_or(group);
            if digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            index = index.checked_mul(1000)?.checked_add(digits.parse().ok()?)?;
        }
        let id = TileId { kind, index, width };
        (id.path() == path && (1..=TILE_WIDTH as u16).contains(&width)).then_some(id)
    }
}

/// The tiles and bundles that must exist for a tree of `new` leaves but did not for `old`: every
/// tile that completed, and the partial tile each level now ends in. Entry bundles come first,
/// then hash tiles from level 0 up (the order the writer puts them on disk).
pub fn growth(old: u64, new: u64) -> Vec<TileId> {
    let mut out = Vec::new();
    if new <= old {
        return out;
    }
    let mut kinds = vec![Kind::Entries];
    kinds.extend((0..8).map(Kind::Hashes));
    for kind in kinds {
        let level = match kind {
            Kind::Entries => 0,
            Kind::Hashes(l) => u32::from(l),
        };
        let shift = 8 * level;
        let (c_old, c_new) = (old >> shift, new >> shift);
        if c_new == c_old {
            continue;
        }
        for index in c_old / TILE_WIDTH..=(c_new - 1) / TILE_WIDTH {
            let width = (c_new - index * TILE_WIDTH).min(TILE_WIDTH) as u16;
            out.push(TileId { kind, index, width });
        }
    }
    out
}

/// Every tile and bundle that a tree of `size` leaves is made of (what a reader of that tree's
/// checkpoint may fetch).
pub fn all_for_size(size: u64) -> Vec<TileId> {
    growth(0, size)
}

/// Why a tile could not be built.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TileError {
    /// The tree does not hold the nodes this tile needs.
    #[error("the tree does not hold the {width} hashes of tile {index} at level {level}")]
    Missing {
        /// The level of the tile.
        level: u8,
        /// Its index.
        index: u64,
        /// Its width.
        width: u16,
    },
    /// An entry bundle is not a hash tile.
    #[error("an entry bundle is not built from the tree")]
    NotHashes,
}

/// The bytes of a hash tile: its hashes, 32 bytes each, in order.
pub fn hash_tile(tree: &Tree, id: &TileId) -> Result<Vec<u8>, TileError> {
    let Kind::Hashes(level) = id.kind else {
        return Err(TileError::NotHashes);
    };
    let mut out = Vec::with_capacity(usize::from(id.width) * 32);
    for i in 0..u64::from(id.width) {
        let node: Hash = tree
            .node(8 * u32::from(level), id.index * TILE_WIDTH + i)
            .ok_or(TileError::Missing {
                level,
                index: id.index,
                width: id.width,
            })?;
        out.extend_from_slice(&node.0);
    }
    Ok(out)
}

/// Why an entry could not be put in a bundle.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// The entry does not fit the uint16 length prefix.
    #[error("entry of {0} bytes does not fit a bundle (at most 65535)")]
    TooLong(usize),
    /// The bytes are not a sequence of length-prefixed entries.
    #[error("entry bundle is cut off at byte {0}")]
    Truncated(usize),
}

/// The bytes of an entry bundle: each entry as a big-endian uint16 length and the entry.
pub fn encode_bundle<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, BundleError> {
    let mut out = Vec::new();
    for e in entries {
        let len = u16::try_from(e.len()).map_err(|_| BundleError::TooLong(e.len()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(e);
    }
    Ok(out)
}

/// Split an entry bundle back into its entries.
pub fn decode_bundle(bytes: &[u8]) -> Result<Vec<&[u8]>, BundleError> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let Some(prefix) = bytes.get(at..at + 2) else {
            return Err(BundleError::Truncated(at));
        };
        let len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        let Some(entry) = bytes.get(at + 2..at + 2 + len) else {
            return Err(BundleError::Truncated(at));
        };
        out.push(entry);
        at += 2 + len;
    }
    Ok(out)
}
