// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The tree against the definitions of RFC 9162, Section 2.1, written out as the RFC writes them:
//! `MTH` and `PATH` by recursion, for every leaf of every tree up to a size past three powers of two.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use std::collections::HashMap;

use super::*;
use crate::codec::{MAX_MEMBERS, REGISTERED_SUITES};
use crate::crypto::suite_crypto;

/// The largest tree the tests build: past 16, so that trees of 1, 2, 4, 8 and 16 leaves and every
/// size between them are covered.
const LARGEST_TREE: u64 = 17;
/// The bit changed in a hash to make it another.
const FLIPPED_BIT: u8 = 1;
/// The factor between the sizes of two levels of the tree.
const BRANCHES: usize = 2;

/// The hashes of every suite this build has: they are 32 or 48 bytes long.
fn every_crypto() -> impl Iterator<Item = &'static dyn SuiteCrypto> {
    REGISTERED_SUITES.into_iter().filter_map(suite_crypto)
}

/// The bytes of leaf `index`, distinct for each.
fn line(index: u64) -> [u8; 8] {
    index.to_be_bytes()
}

/// The largest power of two smaller than `n` (RFC 9162, Section 2.1.1).
fn split(n: usize) -> usize {
    let mut k: usize = 1;
    while k.checked_mul(BRANCHES).unwrap() < n {
        k = k.checked_mul(BRANCHES).unwrap();
    }
    k
}

/// `MTH(D[n])` of RFC 9162, Section 2.1.1.
fn mth(crypto: &dyn SuiteCrypto, leaves: &[TreeHash]) -> TreeHash {
    if let [leaf] = leaves {
        return *leaf;
    }
    let k = split(leaves.len());
    node_hash(crypto, &mth(crypto, &leaves[..k]), &mth(crypto, &leaves[k..])).unwrap()
}

/// `PATH(m, D[n])` of RFC 9162, Section 2.1.3.1, as the hashes one after another.
fn path(crypto: &dyn SuiteCrypto, m: usize, leaves: &[TreeHash]) -> Vec<u8> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    if m < k {
        let mut proof = path(crypto, m, &leaves[..k]);
        proof.extend_from_slice(mth(crypto, &leaves[k..]).as_bytes());
        proof
    } else {
        let mut proof = path(crypto, m.checked_sub(k).unwrap(), &leaves[k..]);
        proof.extend_from_slice(mth(crypto, &leaves[..k]).as_bytes());
        proof
    }
}

fn leaves(crypto: &dyn SuiteCrypto, size: u64) -> Vec<TreeHash> {
    (0..size).map(|index| leaf_hash(crypto, &line(index)).unwrap()).collect()
}

#[test]
fn the_root_is_the_tree_hash_of_rfc_9162() {
    for crypto in every_crypto() {
        assert_eq!(root_of(crypto, 0, |_| unreachable_leaf()).unwrap(), None);
        for size in 1..=LARGEST_TREE {
            let all = leaves(crypto, size);
            let root = root_of(crypto, size, |index| leaf_hash(crypto, &line(index))).unwrap().unwrap();
            assert_eq!(root, mth(crypto, &all), "size {size}");
        }
    }
}

fn unreachable_leaf() -> Result<TreeHash, CryptoError> {
    Err(CryptoError::Length)
}

#[test]
fn every_leaf_of_every_tree_is_proved_and_nothing_else() {
    for crypto in every_crypto() {
        let hash_length = crypto.suite().lengths().hash;
        for size in 1..=LARGEST_TREE {
            let all = leaves(crypto, size);
            let root = mth(crypto, &all);
            for index in 0..size {
                let at = usize::try_from(index).unwrap();
                let proof = path(crypto, at, &all);
                let leaf = &all[at];
                assert!(
                    proves_inclusion(crypto, leaf, index, size, &proof, root.as_bytes()).unwrap(),
                    "{index} of {size}"
                );
                // Another index, another size, another leaf, a root changed, a path cut or grown.
                let other = index.checked_add(1).unwrap().checked_rem(size).unwrap();
                if other != index {
                    assert!(!proves_inclusion(crypto, leaf, other, size, &proof, root.as_bytes()).unwrap());
                    assert!(
                        !proves_inclusion(
                            crypto,
                            &all[usize::try_from(other).unwrap()],
                            index,
                            size,
                            &proof,
                            root.as_bytes()
                        )
                        .unwrap()
                    );
                }
                let mut changed_root = root.as_bytes().to_vec();
                changed_root[0] ^= FLIPPED_BIT;
                assert!(!proves_inclusion(crypto, leaf, index, size, &proof, &changed_root).unwrap());
                let mut longer = proof.clone();
                longer.extend_from_slice(root.as_bytes());
                assert!(!proves_inclusion(crypto, leaf, index, size, &longer, root.as_bytes()).unwrap());
                if !proof.is_empty() {
                    let shorter = &proof[..proof.len().checked_sub(hash_length).unwrap()];
                    assert!(!proves_inclusion(crypto, leaf, index, size, shorter, root.as_bytes()).unwrap());
                    let ragged = &proof[..proof.len().checked_sub(1).unwrap()];
                    assert!(!proves_inclusion(crypto, leaf, index, size, ragged, root.as_bytes()).unwrap());
                }
                assert!(
                    !proves_inclusion(crypto, leaf, size, size, &proof, root.as_bytes()).unwrap(),
                    "index past the tree"
                );
            }
        }
    }
}

/// Bytes of a line longer than any area the core lends to hashing: the longest permissions of a
/// line are a bitmap of 8 KiB (format 5).
const LONG_LINE: usize = 9000;
/// The byte the long line is made of.
const LINE_BYTE: u8 = 0x5A;
/// Bytes a writer gives at a time, so that the line comes in several pieces.
const PIECE: usize = 1000;

#[test]
fn a_line_hashed_as_it_is_written_has_the_hash_of_the_line_held_whole() {
    for crypto in every_crypto() {
        let whole = vec![LINE_BYTE; LONG_LINE];
        let written = written_leaf_hash(crypto, &|sink| {
            for piece in whole.chunks(PIECE) {
                sink.put(piece, Place::new("test", "line", "6.2"))?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(written, leaf_hash(crypto, &whole).unwrap());
        let mut other = whole.clone();
        other[LONG_LINE - 1] ^= FLIPPED_BIT;
        assert_ne!(written, leaf_hash(crypto, &other).unwrap());
    }
}

/// Bytes of a path of the largest tree the tests build: more than enough hashes.
const PATH_BUFFER: usize = 4096;

#[test]
fn the_path_made_is_the_path_of_rfc_9162_and_reads_the_leaves_once_in_order() {
    for crypto in every_crypto() {
        for size in 1..=LARGEST_TREE {
            let all = leaves(crypto, size);
            for index in 0..size {
                let mut out = [0; PATH_BUFFER];
                let mut asked = Vec::new();
                let length = inclusion_path(
                    crypto,
                    index,
                    size,
                    |leaf| {
                        asked.push(leaf);
                        leaf_hash(crypto, &line(leaf))
                    },
                    &mut out,
                )
                .unwrap();
                assert_eq!(
                    &out[..length],
                    path(crypto, usize::try_from(index).unwrap(), &all).as_slice(),
                    "{index} of {size}"
                );
                assert!(asked.windows(BRANCHES).all(|pair| pair[0] < pair[1]), "leaves asked in order");
                assert!(!asked.contains(&index), "the leaf itself is not asked");
            }
            let mut out = [0; PATH_BUFFER];
            assert_eq!(inclusion_path(crypto, size, size, |_| unreachable_leaf(), &mut out), Err(CryptoError::Length));
        }
        let mut short = [0; 1];
        assert_eq!(
            inclusion_path(
                crypto,
                0,
                u64::try_from(BRANCHES).unwrap(),
                |leaf| leaf_hash(crypto, &line(leaf)),
                &mut short
            ),
            Err(CryptoError::Length)
        );
    }
}

#[test]
fn hashes_of_another_length_than_the_suite_prove_nothing() {
    for crypto in every_crypto() {
        let all = leaves(crypto, 1);
        let leaf = all[0];
        let root = mth(crypto, &all);
        assert!(proves_inclusion(crypto, &leaf, 0, 1, &[], root.as_bytes()).unwrap());
        let empty = TreeHash::from_bytes(&[]).unwrap();
        assert!(!proves_inclusion(crypto, &empty, 0, 1, &[], &[]).unwrap());
        // A leaf or a root one byte short of the hash of the suite.
        let short = TreeHash::from_bytes(&leaf.as_bytes()[1..]).unwrap();
        assert!(!proves_inclusion(crypto, &short, 0, 1, &[], short.as_bytes()).unwrap());
        assert!(!proves_inclusion(crypto, &leaf, 0, 1, &[], &root.as_bytes()[1..]).unwrap());
        // A short leaf with a path of the right hashes is refused before any node is hashed.
        let pair = leaves(crypto, 2);
        let pair_root = mth(crypto, &pair);
        let proof = path(crypto, 0, &pair);
        assert!(proves_inclusion(crypto, &pair[0], 0, 2, &proof, pair_root.as_bytes()).unwrap());
        assert_eq!(proves_inclusion(crypto, &short, 0, 2, &proof, pair_root.as_bytes()), Ok(false));
        // A node of children of another length is no node.
        assert_eq!(node_hash(crypto, &short, &leaf), Err(CryptoError::Length));
        assert_eq!(node_hash(crypto, &leaf, &short), Err(CryptoError::Length));
        assert!(node_hash(crypto, &leaf, &leaf).is_ok());
    }
}

/// The parts the largest number of leaves is divided into for a tree of whole halves.
const HALVES: u64 = 2;

/// The largest trees of a group state: of as many leaves as a group has members at most, of one leaf
/// fewer, and of half of 2^16 leaves, the only one of the three whose halves are whole (format 5).
fn largest_trees() -> [u64; 3] {
    let most = u64::from(MAX_MEMBERS);
    [most.div_ceil(HALVES), most.checked_sub(1).unwrap(), most]
}

/// `MTH` and `PATH` of RFC 9162, Section 2.1, over one set of leaves, each `MTH` computed once: the
/// paths of a large tree ask for the same subtrees again and again.
struct Remembered<'a> {
    crypto: &'a dyn SuiteCrypto,
    leaves: Vec<TreeHash>,
    /// `MTH` of the leaves from the first of the pair on, as many as the second says.
    roots: HashMap<(usize, usize), TreeHash>,
}

impl Remembered<'_> {
    fn mth(&mut self, first: usize, count: usize) -> TreeHash {
        if count == 1 {
            return self.leaves[first];
        }
        if let Some(root) = self.roots.get(&(first, count)) {
            return *root;
        }
        let k = split(count);
        let left = self.mth(first, k);
        let right = self.mth(first.checked_add(k).unwrap(), count.checked_sub(k).unwrap());
        let root = node_hash(self.crypto, &left, &right).unwrap();
        self.roots.insert((first, count), root);
        root
    }

    /// `PATH(m, D[n])` for the leaves from `first` on, `count` of them.
    fn path(&mut self, m: usize, first: usize, count: usize) -> Vec<u8> {
        if count == 1 {
            return Vec::new();
        }
        let k = split(count);
        let right = first.checked_add(k).unwrap();
        let rest = count.checked_sub(k).unwrap();
        if m < k {
            let mut proof = self.path(m, first, k);
            proof.extend_from_slice(self.mth(right, rest).as_bytes());
            proof
        } else {
            let mut proof = self.path(m.checked_sub(k).unwrap(), right, rest);
            proof.extend_from_slice(self.mth(first, k).as_bytes());
            proof
        }
    }
}

#[test]
fn the_largest_trees_have_the_root_and_the_paths_of_rfc_9162() {
    for crypto in every_crypto() {
        for size in largest_trees() {
            let count = usize::try_from(size).unwrap();
            let mut tree = Remembered { crypto, leaves: leaves(crypto, size), roots: HashMap::new() };
            let root = tree.mth(0, count);
            let all = tree.leaves.clone();
            let leaf_at = |index: u64| Ok(all[usize::try_from(index).unwrap()]);
            assert_eq!(root_of(crypto, size, leaf_at).unwrap(), Some(root), "size {size}");
            // The ends of the tree and of its left half, where the shape of the right half shows.
            let half = split(count);
            let last = count.checked_sub(1).unwrap();
            for at in [0, 1, half.checked_sub(1).unwrap(), half, last.checked_sub(1).unwrap(), last] {
                let index = u64::try_from(at).unwrap();
                let mut out = [0; PATH_BUFFER];
                let length = inclusion_path(crypto, index, size, leaf_at, &mut out).unwrap();
                let proof = tree.path(at, 0, count);
                assert_eq!(&out[..length], proof.as_slice(), "{index} of {size}");
                let leaf = &all[at];
                assert!(
                    proves_inclusion(crypto, leaf, index, size, &proof, root.as_bytes()).unwrap(),
                    "{index} of {size}"
                );
                let other = index.checked_add(1).unwrap().checked_rem(size).unwrap();
                assert!(!proves_inclusion(crypto, leaf, other, size, &proof, root.as_bytes()).unwrap());
                assert!(!proves_inclusion(crypto, leaf, size, size, &proof, root.as_bytes()).unwrap());
            }
        }
    }
}
