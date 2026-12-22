// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The bytes of the bus: every message, packet content and derived input of the message format
//! (`docs/spec/format.md`), read from and written to byte slices.
//!
//! Reading is strict (format 3.5): a value is taken only in its one encoding, every list is
//! checked against its floor, ceiling and maximum, every enumeration against its values, and
//! bytes beyond the last field are refused unless a later minor version may have added them
//! (format 3.3). Reading never panics and never reads outside the given bytes. Writing produces
//! the one encoding of a value and refuses a value that has no encoding.
//!
//! A message read and written again gives the same bytes, its tail included, so that a message
//! the core passes on keeps its signature.

mod bootstrap;
mod common;
mod derived;
mod error;
mod frame;
mod group_state;
mod kinds;
mod line_set;
mod list;
mod numbers;
mod packet;
mod reader;
mod session;
mod suite;
mod tool;
mod writer;

pub use bootstrap::{
    AdmissionRequest, BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, BootstrappingCode,
    BootstrappingCodeFromDevice, BootstrappingCodeNamedDevice, NewDeviceAnnouncement, ShortCodeAnnouncement,
    ShortCodeConfirmation, ShortCodeDeviceAnnouncement, ShortCodeDeviceConfirmation, ShortCodeHostAnnouncement,
};
pub use common::{
    DisplayName, Group, GroupStateLine, InclusionProof, KeyAbsenceProof, NamedLine, NextOwnerKey, ProvenKey,
    ProvenLine, SaltedName,
};
pub use derived::{
    BinderInput, KdfContext, KdfLabel, KeyContext, Label, NewDeviceContentNamed, NewDeviceContentUnnamed,
    OwnerRequestInfo, RefHashInput, RefHashValue, ShortCodeContext, SignatureContentPrefix, label,
};
pub use error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
pub(crate) use frame::read_whole;
pub use frame::{
    AnyMessage, MESSAGE_HEADER_LENGTH, MessageHeader, named_cipher_suite, read_message_header, split_signature,
};
pub use group_state::{DisplayNames, FullGroupState, GroupClosure, GroupState, GroupStateCertificate, OwnerKeyUpdate};
pub use kinds::{Exchange, MessageKind, PacketKind};
pub use line_set::{
    LineRun, LineSet, LineSetForm, LineSetShape, bitmap_indexes, bitmap_length, encode_line_set, encode_line_set_of,
};
pub use list::{Element, LengthWidth, List, ListIter, write_elements};
pub use numbers::*;
pub use packet::{
    BootstrapAckPacketContent, BootstrapPacketContent, CertificatePacketContent, DataPacketContent,
    EvidencePacketContent, GroupStateUpdatePacketContent, LinePacketContent, PACKET_BLOCK_LENGTH, PACKET_HEADER_LENGTH,
    Packet, PacketContent, PacketHeader, SetupPacketContent, StateRequestPacketContent, UpdateUnavailablePacketContent,
    longer_than_any_packet, packet_blocks,
};
pub use reader::Reader;
pub use session::{
    AddressedSessionAnnouncement, AnnouncedSession, Announcement, AnnouncementWithLine, AnnouncementWithState,
    CopiedKeyEvidence, HostLine, KeyNotInGroup, SessionAnnouncement,
};
pub use suite::{
    CipherSuite, FailureUnit, MGM_LONGEST_PACKET_BLOCKS, REGISTERED_SUITES, SESPAKE_CODE_DIGITS,
    SPAKE2_PLUS_CODE_DIGITS, SuiteLengths,
};
pub use tool::{
    HostResponse, HostResponseContent, OwnerRequest, OwnerRequestAuthorization, OwnerRequestContent,
    OwnerRequestMessage, OwnerRequestMessages,
};
pub use writer::{Counter, Sink, SliceWriter};

#[cfg(test)]
mod unit_limits;
#[cfg(test)]
mod unit_samples;
#[cfg(test)]
mod unit_sizes;
#[cfg(test)]
mod unit_vectors;

/// Proofs that reading never panics, for the Kani model checker: every input of up to a few bytes
/// is tried, in every suite (format 3.5).
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Inputs of up to this many bytes are tried.
    const INPUT_LENGTH: usize = 12;

    fn any_suite() -> CipherSuite {
        let index: usize = kani::any();
        kani::assume(index < REGISTERED_SUITES.len());
        REGISTERED_SUITES[index]
    }

    fn any_input(bytes: &[u8; INPUT_LENGTH]) -> &[u8] {
        let length: usize = kani::any();
        kani::assume(length <= INPUT_LENGTH);
        &bytes[..length]
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn reading_any_message_never_panics() {
        let bytes: [u8; INPUT_LENGTH] = kani::any();
        let _ = AnyMessage::decode(any_input(&bytes), any_suite());
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn reading_any_packet_content_never_panics() {
        let bytes: [u8; INPUT_LENGTH] = kani::any();
        let _ = PacketContent::decode(any_input(&bytes), any_suite());
    }

    /// The longest tag of any suite (format 4.3 to 4.8).
    const LONGEST_TAG: usize = {
        let mut longest = 0;
        let mut index = 0;
        while index < REGISTERED_SUITES.len() {
            let tag = REGISTERED_SUITES[index].lengths().aead_tag;
            if tag > longest {
                longest = tag;
            }
            index += 1;
        }
        longest
    };

    /// Packets of up to this many bytes are tried: the header, the longest tag and one byte of
    /// ciphertext, so that the proof reaches `sealed` in every suite.
    const PACKET_INPUT_LENGTH: usize = PACKET_HEADER_LENGTH + LONGEST_TAG + 1;

    // The bound of the loops is one above `PACKET_INPUT_LENGTH` + 1; an attribute takes only a
    // literal.
    #[kani::proof]
    #[kani::unwind(38)]
    fn reading_any_packet_never_panics() {
        let bytes: [u8; PACKET_INPUT_LENGTH] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= PACKET_INPUT_LENGTH);
        let _ = Packet::decode(&bytes[..length], any_suite());
    }

    /// Bytes of a line set with three empty fields: the three two-byte lengths.
    const EMPTY_SET_LENGTH: usize = 6;

    /// The bytes a field of a line set holds in the harnesses below: one run or two list indexes.
    const FIELD_CONTENT: usize = 4;

    /// The bytes of a bitmap in the harness below: up to 16 lines.
    const BITMAP_CONTENT: usize = 2;

    /// The length of the field the harness fills, at the start of each two-byte length.
    const FIELD_LENGTH_HIGH: u8 = 0;

    /// A line set with one field of up to [`FIELD_CONTENT`] bytes.
    const ONE_FIELD_SET: usize = EMPTY_SET_LENGTH + FIELD_CONTENT;

    /// The three fields of a line set, in their order (format 5).
    const LIST_FIELD: usize = 0;
    const RUNS_FIELD: usize = 1;
    const BITMAP_FIELD: usize = 2;

    /// Bytes of the length of a field.
    const FIELD_LENGTH_BYTES: usize = 2;

    /// The bytes of a line set whose field `field` holds up to `most` bytes and whose other
    /// fields are empty.
    fn one_field_set(field: usize, most: usize) -> ([u8; ONE_FIELD_SET], usize) {
        let content: u8 = kani::any();
        kani::assume(usize::from(content) <= most);
        let mut bytes = [0_u8; ONE_FIELD_SET];
        let mut at = 0;
        for index in [LIST_FIELD, RUNS_FIELD, BITMAP_FIELD] {
            if index == field {
                bytes[at] = FIELD_LENGTH_HIGH;
                bytes[at + 1] = content;
                at += FIELD_LENGTH_BYTES;
                for _ in 0..content {
                    bytes[at] = kani::any();
                    at += 1;
                }
            } else {
                at += FIELD_LENGTH_BYTES;
            }
        }
        (bytes, at)
    }

    fn check_line_set(input: &[u8]) {
        let line_count: u16 = kani::any();
        if let Ok(set) = LineSet::read(&mut Reader::new(input)) {
            if let Ok(shape) = set.shape(line_count) {
                let _ = shape.form(line_count);
            }
            let _ = set.contains(kani::any());
        }
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn reading_any_line_set_never_panics() {
        let bytes: [u8; INPUT_LENGTH] = kani::any();
        let _ = LineSet::read(&mut Reader::new(any_input(&bytes)));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn checking_any_list_never_panics() {
        let (bytes, length) = one_field_set(LIST_FIELD, FIELD_CONTENT);
        check_line_set(&bytes[..length]);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn checking_any_run_never_panics() {
        let (bytes, length) = one_field_set(RUNS_FIELD, FIELD_CONTENT);
        check_line_set(&bytes[..length]);
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn checking_any_bitmap_never_panics() {
        let (bytes, length) = one_field_set(BITMAP_FIELD, BITMAP_CONTENT);
        check_line_set(&bytes[..length]);
    }
}
