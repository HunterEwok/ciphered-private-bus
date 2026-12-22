// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What carries a group to a device that becomes its host: the next owner key proof (format 6.9)
//! and the group copy (format 11.5). Neither is ever sent on the network.

use super::common::Group;
use super::error::{DecodeError, EncodeError, Place};
use super::frame::{
    Extent, SignatureField, check_suite_for, read_frame, read_suite, read_tail, write_message, write_suite,
};
use super::group_state::{FullGroupState, OwnerKeyUpdate};
use super::kinds::MessageKind;
use super::list::{Element, LengthWidth, List};
use super::numbers::MAX_OWNER_KEY_UPDATE_ELEMENTS;
use super::reader::Reader;
use super::suite::CipherSuite;
use super::writer::Sink;

const PROOF: Place = Place::new("NextOwnerKeyProof", "header", "6.9");
const PROOF_SIGNATURE: Place = Place::new("NextOwnerKeyProof", "owner_signature", "6.9");

/// `NextOwnerKeyProof` (format 6.9): the next owner key signs, once, the Group that names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextOwnerKeyProof<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`: the Group whose `next_owner_key_hash` names the signing key.
    pub group: Group<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
    /// `owner_signature`, made with the next owner key of `group`, Nso bytes.
    pub owner_signature: &'a [u8],
}

impl NextOwnerKeyProof<'_> {
    /// Writes `to_be_signed` (format 3.4).
    ///
    /// # Errors
    ///
    /// The message has no encoding, or the sink is full.
    pub fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        self.write_extent(sink, Extent::ToBeSigned)
    }

    fn write_extent<S: Sink + ?Sized>(&self, sink: &mut S, extent: Extent) -> Result<(), EncodeError> {
        let suite = self.cipher_suite;
        let signature = SignatureField {
            bytes: self.owner_signature,
            length: suite.lengths().owner_signature,
            place: PROOF_SIGNATURE,
        };
        write_message(
            sink,
            MessageKind::NextOwnerKeyProof,
            self.minor_version,
            self.tail,
            Some(signature),
            extent,
            &|sink| {
                write_suite(sink, suite)?;
                self.group.write(suite, sink)
            },
        )
    }
}

impl<'a> Element<'a> for NextOwnerKeyProof<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::NextOwnerKeyProof, PROOF, suite)?
            .signed(suite.lengths().owner_signature, PROOF_SIGNATURE)?;
        let mut fields = frame.fields;
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            group: Group::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
            owner_signature: frame.signature,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        self.write_extent(sink, Extent::Whole)
    }
}

const COPY: Place = Place::new("GroupCopy", "header", "11.5");
const COPY_UPDATES: Place = Place::new("GroupCopy", "owner_key_updates", "11.5");

/// `GroupCopy` (format 11.5): the full group state with the owner key updates the host keeps and
/// the proof of the latest next owner key. It has no signature of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupCopy<'a> {
    /// `minor_version` of the message.
    pub minor_version: u8,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `owner_key_updates`, in order of epoch.
    pub owner_key_updates: List<'a, OwnerKeyUpdate<'a>>,
    /// `full_group_state`.
    pub full_group_state: FullGroupState<'a>,
    /// `next_owner_key_proof`, of the latest Group of the copy.
    pub next_owner_key_proof: NextOwnerKeyProof<'a>,
    /// Fields of a later minor version.
    pub tail: &'a [u8],
}

impl<'a> Element<'a> for GroupCopy<'a> {
    fn read(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<Self, DecodeError> {
        let frame = read_frame(reader, MessageKind::GroupCopy, COPY, suite)?;
        let mut fields = frame.fields();
        Ok(Self {
            minor_version: frame.minor_version,
            cipher_suite: read_suite(&mut fields, suite)?,
            owner_key_updates: List::read(
                &mut fields,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                COPY_UPDATES,
            )?,
            full_group_state: FullGroupState::read(&mut fields, suite)?,
            next_owner_key_proof: NextOwnerKeyProof::read(&mut fields, suite)?,
            tail: read_tail(&mut fields, frame.minor_version)?,
        })
    }

    fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        check_suite_for(self.cipher_suite, suite)?;
        write_message(sink, MessageKind::GroupCopy, self.minor_version, self.tail, None, Extent::Whole, &|sink| {
            write_suite(sink, suite)?;
            self.owner_key_updates.write(
                sink,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                COPY_UPDATES,
            )?;
            self.full_group_state.write(suite, sink)?;
            self.next_owner_key_proof.write(suite, sink)
        })
    }
}
