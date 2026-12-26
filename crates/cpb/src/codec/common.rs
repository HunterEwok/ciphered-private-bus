// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Structures shared by many messages (format 5, 6.2, 6.5, 6.8).

use super::error::{DecodeError, EncodeError, EncodeProblem, Place};
use super::frame::{check_suite_for, read_suite, write_suite};
use super::line_set::LineSet;
use super::list::{Element, LengthWidth, List, read_opaque_list, write_elements, write_opaque_list};
use super::numbers::{
    MAX_ABSENCE_NEIGHBORS, MAX_DISPLAY_NAME_LENGTH, MAX_PATH_HASHES, MIN_DISPLAY_NAME_LENGTH, SALT_LENGTH,
};
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::{Sink, put_fixed, put_u16};

/// `Group` (format 5): the confirming key of an epoch, the epoch and the hash of the recovery key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group<'a> {
    /// `confirming_key`, Nko bytes (format 6.10).
    pub(crate) confirming_key: &'a [u8],
    /// `epoch`.
    pub(crate) epoch: u16,
    /// `recovery_key_hash`, Nh bytes (format 6.5).
    pub(crate) recovery_key_hash: &'a [u8],
}

const GROUP_CONFIRMING_KEY: Place = Place::new("Group", "confirming_key", "5");
const GROUP_EPOCH: Place = Place::new("Group", "epoch", "5");
const GROUP_NEXT: Place = Place::new("Group", "recovery_key_hash", "5");

impl<'a> Element<'a> for Group<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        Ok(Self {
            confirming_key: reader.bytes(lengths.owner_key, GROUP_CONFIRMING_KEY)?,
            epoch: reader.u16(GROUP_EPOCH)?,
            recovery_key_hash: reader.bytes(lengths.hash, GROUP_NEXT)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        put_fixed(sink, self.confirming_key, lengths.owner_key, GROUP_CONFIRMING_KEY)?;
        put_u16(sink, self.epoch, GROUP_EPOCH)?;
        put_fixed(sink, self.recovery_key_hash, lengths.hash, GROUP_NEXT)
    }
}

/// `RecoveryKey` (format 6.5): a public key of the group owner with the suite that sets its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryKey<'a> {
    /// `cipher_suite`.
    pub(crate) cipher_suite: CipherSuite,
    /// `public_key`, Nko bytes of that suite.
    pub(crate) public_key: &'a [u8],
}

const RECOVERY_KEY: Place = Place::new("RecoveryKey", "public_key", "6.5");

impl<'a> Element<'a> for RecoveryKey<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let cipher_suite = read_suite(reader, suite)?;
        Ok(Self { cipher_suite, public_key: reader.bytes(cipher_suite.lengths().owner_key, RECOVERY_KEY)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        write_suite(sink, self.cipher_suite)?;
        put_fixed(sink, self.public_key, self.cipher_suite.lengths().owner_key, RECOVERY_KEY)
    }
}

/// `DisplayName` (format 5): 1 to `max_display_name_length` bytes of UTF-8, which the bus
/// neither checks nor interprets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplayName<'a>(pub &'a [u8]);

const DISPLAY_NAME: Place = Place::new("DisplayName", "DisplayName", "5");

impl<'a> Element<'a> for DisplayName<'a> {
    fn read(reader: &mut Reader<'a>, _suite: CipherSuite) -> Result<Self, DecodeError> {
        read_opaque_list(reader, LengthWidth::One, MIN_DISPLAY_NAME_LENGTH, MAX_DISPLAY_NAME_LENGTH, DISPLAY_NAME)
            .map(Self)
    }

    fn write<S: Sink + ?Sized>(&self, _suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        write_opaque_list(
            sink,
            self.0,
            LengthWidth::One,
            MIN_DISPLAY_NAME_LENGTH,
            MAX_DISPLAY_NAME_LENGTH,
            DISPLAY_NAME,
        )
    }
}

/// `SaltedName` (format 5): a display name with the random salt the group owner chose for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SaltedName<'a> {
    /// `salt`, Nsalt bytes.
    pub(crate) salt: &'a [u8],
    /// `name`.
    pub(crate) name: DisplayName<'a>,
}

const SALTED_NAME_SALT: Place = Place::new("SaltedName", "salt", "5");

impl<'a> Element<'a> for SaltedName<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { salt: reader.bytes(SALT_LENGTH, SALTED_NAME_SALT)?, name: DisplayName::read(reader, suite)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        put_fixed(sink, self.salt, SALT_LENGTH, SALTED_NAME_SALT)?;
        self.name.write(suite, sink)
    }
}

/// `GroupStateLine` (format 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GroupStateLine<'a> {
    /// `member_key`, Nkd bytes.
    pub(crate) member_key: &'a [u8],
    /// `permissions`: the receivers this group member may send to.
    pub(crate) permissions: LineSet<'a>,
    /// `display_name_hash`, Nh bytes.
    pub(crate) display_name_hash: &'a [u8],
}

const LINE_MEMBER_KEY: Place = Place::new("GroupStateLine", "member_key", "6.2");
const HOST_LINE_PERMISSIONS: Place = Place::new("GroupStateLine", "permissions", "6.2");

impl GroupStateLine<'_> {
    /// The host's line has no permission: the host sends to every group member (format 6.2), and
    /// a `FullGroupState`, a group state update packet, a `HostLine` or a bootstrap packet whose host
    /// line has one is discarded.
    ///
    /// # Errors
    ///
    /// `permissions` is not empty.
    pub(crate) fn check_host_line(&self) -> Result<(), DecodeError> {
        if self.permissions.is_empty() { Ok(()) } else { Err(DecodeError::malformed(HOST_LINE_PERMISSIONS)) }
    }
}
const LINE_NAME_HASH: Place = Place::new("GroupStateLine", "display_name_hash", "6.2");
const LINE_PERMISSIONS: Place = Place::new("GroupStateLine", "permissions", "6.2");

impl GroupStateLine<'_> {
    /// The line at `own_index` may not send to itself: its `permissions` do not hold its own index
    /// (format 6.2). Where the message carries the `GroupState` of the line, `line_count` is that
    /// state's, and `permissions` must be a line set of it (format 5).
    ///
    /// # Errors
    ///
    /// `permissions` is not a line set of `line_count`, or holds `own_index`.
    pub(crate) fn check_permissions(&self, own_index: u16, line_count: Option<u16>) -> Result<(), DecodeError> {
        if let Some(line_count) = line_count {
            self.permissions.shape(line_count)?;
        }
        if self.permissions.contains(own_index) { Err(DecodeError::malformed(LINE_PERMISSIONS)) } else { Ok(()) }
    }
}

impl<'a> Element<'a> for GroupStateLine<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let lengths = suite.lengths();
        Ok(Self {
            member_key: reader.bytes(lengths.device_key, LINE_MEMBER_KEY)?,
            permissions: LineSet::read(reader)?,
            display_name_hash: reader.bytes(lengths.hash, LINE_NAME_HASH)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        put_fixed(sink, self.member_key, lengths.device_key, LINE_MEMBER_KEY)?;
        self.permissions.write(sink)?;
        put_fixed(sink, self.display_name_hash, lengths.hash, LINE_NAME_HASH)
    }
}

/// `InclusionProof` (format 6.2): a leaf index and the hashes of its path, at most
/// `max_path_hashes` of Nh bytes each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InclusionProof<'a> {
    /// `line_index`: the leaf index.
    pub(crate) line_index: u16,
    /// `path`: the encoded hashes, without the length.
    pub(crate) path: &'a [u8],
}

const PROOF_INDEX: Place = Place::new("InclusionProof", "line_index", "6.2");
const PROOF_PATH: Place = Place::new("InclusionProof", "path", "6.2");

impl InclusionProof<'_> {
    /// The hashes of the path, from the leaf up (format 6.2; RFC 9162, Section 2.1.3.2).
    #[cfg(test)]
    pub(crate) fn path_hashes(&self, suite: CipherSuite) -> impl Iterator<Item = &[u8]> {
        self.path.chunks_exact(suite.lengths().hash)
    }
}

impl<'a> Element<'a> for InclusionProof<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let hash = suite.lengths().hash;
        let line_index = reader.u16(PROOF_INDEX)?;
        let path = read_opaque_list(reader, LengthWidth::Two, 0, MAX_PATH_HASHES.saturating_mul(hash), PROOF_PATH)?;
        if path.len().checked_rem(hash) != Some(0) {
            return Err(DecodeError::malformed(PROOF_PATH));
        }
        Ok(Self { line_index, path })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let hash = suite.lengths().hash;
        if self.path.len().checked_rem(hash) != Some(0) {
            return Err(EncodeError::new(EncodeProblem::FieldLength, PROOF_PATH));
        }
        put_u16(sink, self.line_index, PROOF_INDEX)?;
        write_opaque_list(sink, self.path, LengthWidth::Two, 0, MAX_PATH_HASHES.saturating_mul(hash), PROOF_PATH)
    }
}

/// `ProvenLine` (format 6.2): a line with its inclusion proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenLine<'a> {
    /// `line`.
    pub(crate) line: GroupStateLine<'a>,
    /// `proof`.
    pub(crate) proof: InclusionProof<'a>,
}

impl ProvenLine<'_> {
    /// [`GroupStateLine::check_permissions`] with the line's own index from its proof.
    ///
    /// # Errors
    ///
    /// As [`GroupStateLine::check_permissions`].
    pub(crate) fn check_permissions(&self, line_count: Option<u16>) -> Result<(), DecodeError> {
        self.line.check_permissions(self.proof.line_index, line_count)
    }
}

impl<'a> Element<'a> for ProvenLine<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { line: GroupStateLine::read(reader, suite)?, proof: InclusionProof::read(reader, suite)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.line.write(suite, sink)?;
        self.proof.write(suite, sink)
    }
}

/// `NamedLine` (format 9.7): a proven line with the display name it hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NamedLine<'a> {
    /// `line`.
    pub(crate) line: ProvenLine<'a>,
    /// `name`.
    pub(crate) name: SaltedName<'a>,
}

impl<'a> Element<'a> for NamedLine<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { line: ProvenLine::read(reader, suite)?, name: SaltedName::read(reader, suite)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.line.write(suite, sink)?;
        self.name.write(suite, sink)
    }
}

/// `ProvenKey` (format 6.8): a key reference with its inclusion proof in the key tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProvenKey<'a> {
    /// `key`, Nh bytes.
    pub(crate) key: &'a [u8],
    /// `proof`; its `line_index` is the position in the key tree.
    pub(crate) proof: InclusionProof<'a>,
}

const PROVEN_KEY: Place = Place::new("ProvenKey", "key", "6.8");

impl<'a> Element<'a> for ProvenKey<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { key: reader.bytes(suite.lengths().hash, PROVEN_KEY)?, proof: InclusionProof::read(reader, suite)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        put_fixed(sink, self.key, suite.lengths().hash, PROVEN_KEY)?;
        self.proof.write(suite, sink)
    }
}

/// `KeyAbsenceProof` (format 6.8): none, one or two neighboring leaves of the key tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyAbsenceProof<'a> {
    /// `neighbors`.
    pub(crate) neighbors: List<'a, ProvenKey<'a>>,
}

/// A proof of absence at either end of the key tree has one neighbor (format 6.8).
const SINGLE_NEIGHBOR: usize = 1;

const NEIGHBORS: Place = Place::new("KeyAbsenceProof", "neighbors", "6.8");

impl KeyAbsenceProof<'_> {
    /// Checks the shape of a proof that shows an absence in a key tree of `line_count` leaves:
    /// two leaves at positions i and i + 1, one leaf at position 0, or one leaf at position
    /// `line_count` - 1 (format 6.8). Any other shape is malformed.
    ///
    /// # Errors
    ///
    /// The proof has another shape.
    pub(crate) fn check_absence_shape(&self, line_count: u16) -> Result<(), DecodeError> {
        let mut positions = [0_u16; MAX_ABSENCE_NEIGHBORS];
        let mut count: usize = 0;
        for neighbor in &self.neighbors {
            let neighbor = neighbor?;
            let slot = positions.get_mut(count).ok_or(DecodeError::malformed(NEIGHBORS))?;
            *slot = neighbor.proof.line_index;
            count = count.checked_add(1).ok_or(DecodeError::malformed(NEIGHBORS))?;
        }
        check_neighbor_positions(count, positions, line_count)
    }

    /// Checks that a proof standing beside a line the message carries has no neighbors
    /// (format 6.8, 7.4, 9.7).
    ///
    /// # Errors
    ///
    /// The proof has neighbors.
    pub(crate) const fn check_beside_line(&self) -> Result<(), DecodeError> {
        if self.neighbors.is_empty() { Ok(()) } else { Err(DecodeError::malformed(NEIGHBORS)) }
    }

    /// Writes a proof whose neighbors are `neighbors`, after the check of its shape in a key tree
    /// of `line_count` leaves (format 6.8).
    ///
    /// # Errors
    ///
    /// The neighbors have another shape, or the sink is full.
    pub(crate) fn write_neighbors<S: Sink + ?Sized>(
        neighbors: &[ProvenKey<'_>],
        line_count: u16,
        suite: CipherSuite,
        sink: &mut S,
    ) -> Result<(), EncodeError> {
        let mut positions = [0_u16; MAX_ABSENCE_NEIGHBORS];
        for (slot, neighbor) in positions.iter_mut().zip(neighbors) {
            *slot = neighbor.proof.line_index;
        }
        check_neighbor_positions(neighbors.len(), positions, line_count)
            .map_err(|error| EncodeError::new(EncodeProblem::ValueOutOfRange, error.place))?;
        write_elements(sink, suite, neighbors, LengthWidth::Two, MAX_ABSENCE_NEIGHBORS, NEIGHBORS)
    }
}

/// Checks the positions of the `count` neighbors of a proof of absence in a key tree of
/// `line_count` leaves: two at i and i + 1, one at 0, or one at `line_count` - 1 (format 6.8).
fn check_neighbor_positions(
    count: usize,
    positions: [u16; MAX_ABSENCE_NEIGHBORS],
    line_count: u16,
) -> Result<(), DecodeError> {
    let malformed = DecodeError::malformed(NEIGHBORS);
    let last = line_count.checked_sub(1).ok_or(malformed)?;
    let shaped = match (count, positions) {
        (SINGLE_NEIGHBOR, [only, _]) => only == 0 || only == last,
        (MAX_ABSENCE_NEIGHBORS, [first, second]) => first.checked_add(1) == Some(second) && second <= last,
        _ => false,
    };
    if shaped { Ok(()) } else { Err(malformed) }
}

impl<'a> Element<'a> for KeyAbsenceProof<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self { neighbors: List::read(reader, suite, LengthWidth::Two, MAX_ABSENCE_NEIGHBORS, NEIGHBORS)? })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        self.neighbors.write(sink, suite, LengthWidth::Two, MAX_ABSENCE_NEIGHBORS, NEIGHBORS)
    }
}
