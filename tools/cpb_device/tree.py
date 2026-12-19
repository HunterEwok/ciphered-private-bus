# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The two hash trees of a group state (format.md, Sections 6.2 and 6.8): the Merkle tree of
[RFC9162], Section 2.1.1, over the encoded lines in order of line index, and the key tree over the
sorted key references, with the inclusion proofs of Section 2.1.3 and the proof of absence."""

from __future__ import annotations

from collections.abc import Callable, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
TWO = 2

Hash = Callable[[bytes], bytes]


def largest_power_of_two_below(size: int) -> int:
    """k of [RFC9162], Section 2.1.1: the largest power of two smaller than `size` (at least 2)."""
    power = 1
    while power * TWO < size:
        power *= TWO
    return power


def leaf_hash(digest: Hash, leaf: bytes) -> bytes:
    return digest(LEAF_PREFIX + leaf)


def node_hash(digest: Hash, left: bytes, right: bytes) -> bytes:
    return digest(NODE_PREFIX + left + right)


def root(digest: Hash, leaves: Sequence[bytes]) -> bytes:
    """MTH of [RFC9162], Section 2.1.1; a tree of no leaves has the hash of the empty string."""
    if not leaves:
        return digest(b"")
    if len(leaves) == 1:
        return leaf_hash(digest, leaves[0])
    split = largest_power_of_two_below(len(leaves))
    return node_hash(digest, root(digest, leaves[:split]), root(digest, leaves[split:]))


def inclusion_path(digest: Hash, leaves: Sequence[bytes], index: int) -> list[bytes]:
    """PATH(m, D[n]) of [RFC9162], Section 2.1.3.1, from the leaf up."""
    if len(leaves) <= 1:
        return []
    split = largest_power_of_two_below(len(leaves))
    if index < split:
        return [*inclusion_path(digest, leaves[:split], index), root(digest, leaves[split:])]
    return [*inclusion_path(digest, leaves[split:], index - split), root(digest, leaves[:split])]


def root_from_path(digest: Hash, leaf: bytes, index: int, size: int, path: Sequence[bytes]) -> bytes | None:
    """The root an inclusion proof leads to, as [RFC9162], Section 2.1.3.2, checks it; None if the
    proof has the wrong number of hashes for its index and tree size."""
    if index >= size:
        return None
    position, last = index, size - 1
    value = leaf_hash(digest, leaf)
    for sibling in path:
        if last == 0:
            return None
        if position % TWO == 1 or position == last:
            value = node_hash(digest, sibling, value)
            if position % TWO == 0:
                while position % TWO == 0 and position != 0:
                    position //= TWO
                    last //= TWO
        else:
            value = node_hash(digest, value, sibling)
        position //= TWO
        last //= TWO
    return value if last == 0 else None


def absence_neighbors(sorted_keys: Sequence[bytes], key: bytes) -> list[int] | None:
    """The positions in the key tree that show `key` absent (format.md, Section 6.8): the two
    leaves around it, or the first or the last alone; None if the key is a leaf."""
    if key in sorted_keys:
        return None
    above = next((position for position, leaf in enumerate(sorted_keys) if leaf > key), len(sorted_keys))
    if above == 0:
        return [0]
    if above == len(sorted_keys):
        return [len(sorted_keys) - 1]
    return [above - 1, above]
