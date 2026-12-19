// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The tree of the lines of a group state (format 6.2): the Merkle tree of RFC 9162, Section 2.1.1,
//! over the encoded lines in order of line index, with the hash of the cipher suite. A leaf is
//! `Hash(0x00 || line)` and a node `Hash(0x01 || left || right)`; an inclusion proof is checked as
//! in RFC 9162, Section 2.1.3.2.

use crate::codec::{EncodeError, Place, Sink};
use crate::crypto::{CryptoError, SuiteCrypto};

/// The byte before a leaf (RFC 9162, Section 2.1.1).
const LEAF_PREFIX: u8 = 0x00;
/// The byte before the two children of a node (RFC 9162, Section 2.1.1).
const NODE_PREFIX: u8 = 0x01;

/// The longest hash of a cipher suite in bytes, `CPB_MAX_HASH_LENGTH`.
pub const MAX_TREE_HASH: usize = 64;

/// Levels of a tree whose number of leaves is a `u64`: one complete subtree per bit.
const LEVELS: usize = 64;

/// A hash of the tree, as long as the hash of the suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeHash {
    bytes: [u8; MAX_TREE_HASH],
    length: usize,
}

impl TreeHash {
    /// The hash, `Nh` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    /// A hash given as bytes, or `None` if it is longer than any suite's.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut hash = Self { bytes: [0; MAX_TREE_HASH], length: bytes.len() };
        hash.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(hash)
    }

    fn of(crypto: &dyn SuiteCrypto, parts: &[&[u8]]) -> Result<Self, CryptoError> {
        let length = crypto.suite().lengths().hash;
        let mut hash = Self { bytes: [0; MAX_TREE_HASH], length };
        crypto.hash(parts, hash.bytes.get_mut(..length).ok_or(CryptoError::Length)?)?;
        Ok(hash)
    }
}

/// The hash of a leaf: `Hash(0x00 || line)`.
///
/// # Errors
///
/// [`CryptoError`] if the suite's hash fails.
pub fn leaf_hash(crypto: &dyn SuiteCrypto, line: &[u8]) -> Result<TreeHash, CryptoError> {
    TreeHash::of(crypto, &[&[LEAF_PREFIX], line])
}

/// Passes what a writer of the codec writes on to the hash being fed.
struct FeedSink<'f> {
    feed: &'f mut dyn FnMut(&[u8]),
}

impl Sink for FeedSink<'_> {
    fn put(&mut self, bytes: &[u8], _place: Place) -> Result<(), EncodeError> {
        (self.feed)(bytes);
        Ok(())
    }
}

/// The hash of a leaf whose line `write` writes, without holding the line whole: a line with
/// the longest permissions is longer than any area the core lends to hashing.
///
/// # Errors
///
/// [`CryptoError`] if the suite's hash fails; [`CryptoError::Length`] if the line cannot be
/// written, which a line read by the codec always can.
pub fn written_leaf_hash(
    crypto: &dyn SuiteCrypto,
    write: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
) -> Result<TreeHash, CryptoError> {
    let length = crypto.suite().lengths().hash;
    let mut hash = TreeHash { bytes: [0; MAX_TREE_HASH], length };
    let mut written = Ok(());
    crypto.hash_fed(
        &mut |feed| {
            feed(&[LEAF_PREFIX]);
            written = write(&mut FeedSink { feed });
        },
        hash.bytes.get_mut(..length).ok_or(CryptoError::Length)?,
    )?;
    written.map_err(|_| CryptoError::Length)?;
    Ok(hash)
}

/// The hash of a node: `Hash(0x01 || left || right)`.
///
/// # Errors
///
/// [`CryptoError`] if the suite's hash fails.
pub fn node_hash(crypto: &dyn SuiteCrypto, left: &TreeHash, right: &TreeHash) -> Result<TreeHash, CryptoError> {
    TreeHash::of(crypto, &[&[NODE_PREFIX], left.as_bytes(), right.as_bytes()])
}

/// Whether `path` proves that the leaf `leaf` is at `leaf_index` of a tree of `tree_size` leaves
/// whose root is `root` (RFC 9162, Section 2.1.3.2). `path` holds the hashes one after another,
/// each `Nh` bytes.
///
/// # Errors
///
/// [`CryptoError`] if the suite's hash fails; a proof that does not lead to the root is `Ok(false)`.
pub fn proves_inclusion(
    crypto: &dyn SuiteCrypto,
    leaf: &TreeHash,
    leaf_index: u64,
    tree_size: u64,
    path: &[u8],
    root: &[u8],
) -> Result<bool, CryptoError> {
    let hash_length = crypto.suite().lengths().hash;
    if leaf_index >= tree_size || hash_length == 0 || path.len().checked_rem(hash_length) != Some(0) {
        return Ok(false);
    }
    // Step 2: fn is the index, sn the last index.
    let mut index = leaf_index;
    let mut last = tree_size.saturating_sub(1);
    let mut hash = *leaf;
    for sibling in path.chunks_exact(hash_length) {
        let sibling = TreeHash::from_bytes(sibling).ok_or(CryptoError::Length)?;
        // Step 4a: a proof longer than the tree is high does not verify.
        if last == 0 {
            return Ok(false);
        }
        if index & 1 == 1 || index == last {
            hash = node_hash(crypto, &sibling, &hash)?;
            if index & 1 == 0 {
                // Step 4b ii: up past the levels where the node has no right sibling.
                while index & 1 == 0 && index != 0 {
                    index >>= 1;
                    last >>= 1;
                }
            }
        } else {
            hash = node_hash(crypto, &hash, &sibling)?;
        }
        index >>= 1;
        last >>= 1;
    }
    Ok(last == 0 && crate::crypto::equal_in_constant_time(hash.as_bytes(), root))
}

/// The root of the tree over `count` leaves, the hash of each given by `leaf(index)`
/// (RFC 9162, Section 2.1.1); `None` for an empty tree, which no group state has.
///
/// The tree is folded from the left as leaves come, holding one hash per level: at most 64 hashes
/// whatever the number of leaves.
///
/// # Errors
///
/// [`CryptoError`] if the suite's hash or `leaf` fails.
pub fn root_of(
    crypto: &dyn SuiteCrypto,
    count: u64,
    mut leaf: impl FnMut(u64) -> Result<TreeHash, CryptoError>,
) -> Result<Option<TreeHash>, CryptoError> {
    // `stack[level]` holds the root of a complete subtree of 2^level leaves still waiting for its
    // right neighbour; the bits of the number of leaves taken say which levels are full.
    let mut stack: [Option<TreeHash>; LEVELS] = [None; LEVELS];
    for index in 0..count {
        let mut carry = leaf(index)?;
        let mut level = 0_usize;
        while let Some(slot) = stack.get_mut(level) {
            if let Some(left) = slot.take() {
                carry = node_hash(crypto, &left, &carry)?;
                level = level.saturating_add(1);
            } else {
                *slot = Some(carry);
                break;
            }
        }
    }
    // The subtrees left, smallest first, join from the right (the split of RFC 9162 at the
    // largest power of two below the size).
    let mut root: Option<TreeHash> = None;
    for subtree in stack.iter().flatten() {
        root = Some(match root {
            Some(right) => node_hash(crypto, subtree, &right)?,
            None => *subtree,
        });
    }
    Ok(root)
}

#[cfg(test)]
mod tests;
