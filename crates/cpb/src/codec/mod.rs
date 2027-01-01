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
mod group_copy;
mod group_state;
mod kinds;
mod line_set;
mod list;
mod numbers;
mod packet;
mod reader;
mod session;
mod suite;
mod writer;

pub(crate) use bootstrap::{
    BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, BootstrappingCode, BootstrappingCodeFromDevice,
    BootstrappingCodeNamedDevice, NewDeviceAnnouncement, ShortCodeAnnouncement, ShortCodeConfirmation,
    ShortCodeDeviceAnnouncement, ShortCodeDeviceConfirmation, ShortCodeHostAnnouncement,
};
pub(crate) use common::{
    DisplayName, Group, GroupStateLine, InclusionProof, KeyAbsenceProof, NamedLine, ProvenKey, ProvenLine, RecoveryKey,
    SaltedName,
};
pub(crate) use derived::{
    BinderInput, KdfContext, KdfLabel, KeyContext, Label, NewDeviceContentNamed, NewDeviceContentUnnamed, RefHashInput,
    RefHashValue, ShortCodeContext, label,
};
#[doc(hidden)]
pub use error::EncodeError;
pub(crate) use error::{Check, DecodeError, EncodeProblem, Place};
#[doc(hidden)]
pub use frame::{AnyMessage, MESSAGE_HEADER_LENGTH};
pub(crate) use frame::{is_later_minor_version, kind_defined, read_whole};
pub(crate) use frame::{message_header_bytes, named_cipher_suite, read_message_header, split_signature};
pub(crate) use group_copy::RecoveryKeyProof;
pub(crate) use group_state::{
    FullGroupState, GroupClosure, GroupStateCertificate, NewLine, OwnerKeyConfirmation, OwnerKeyUpdate,
    owner_key_confirmation_in, write_new_full_group_state,
};
pub use kinds::MessageKind;
pub(crate) use kinds::{Exchange, NamedParty, PacketKind};
pub(crate) use line_set::{LineSet, bitmap_length};
pub(crate) use list::{Element, List};
pub(crate) use numbers::*;
pub use numbers::{
    LineIndex, MAX_DISPLAY_NAME_LENGTH, MAX_PAYLOAD_LENGTH, MAX_PBKDF_ITERATIONS, MIN_PACKET_NUMBER,
    MIN_PBKDF_ITERATIONS, NotANumber, Number,
};
#[doc(hidden)]
pub use numbers::{OWN_MAJOR_VERSION, OWN_MINOR_VERSION};
#[doc(hidden)]
pub use packet::PacketContent;
pub(crate) use packet::{
    BootstrapAckPacketContent, BootstrapPacketContent, CertificatePacketContent, DataPacketContent,
    DisplayNamePacketContent, EvidencePacketContent, GroupStateUpdatePacketContent, LinePacketContent,
    PACKET_HEADER_LENGTH, Packet, PacketHeader, SetupPacketContent, StateRequestPacketContent,
    UpdateUnavailablePacketContent, longer_than_any_packet, packet_blocks,
};
pub(crate) use reader::Reader;
pub(crate) use session::{
    AddressedSessionAnnouncement, AnnouncedSession, Announcement, AnnouncementWithLine, AnnouncementWithState,
    CopiedKeyEvidence, KeyNotInGroup, SessionAnnouncement,
};
pub use suite::{CipherSuite, FailureUnit, REGISTERED_SUITES, SuiteLengths};
#[cfg(all(
    test,
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005"
    )
))]
pub(crate) use unit_samples::with_tail;
#[cfg(all(
    test,
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005",
        feature = "suite-0x0006"
    )
))]
pub(crate) use unit_vectors::{VECTOR_DIRECTORY, group_of, unhex};
#[doc(hidden)]
pub use writer::SliceWriter;
pub(crate) use writer::{Counter, Sink};

// The format names one field of each of these two messages after the message itself
// (`group_state_number`, `host_line`). Clippy takes such a name for a repetition unless the type and
// the field are open, so these two are, and the fields keep the names of the format.
#[doc(hidden)]
pub use {group_state::GroupState, session::HostLine};

// What only the tests of the crate take from here.
#[cfg(test)]
pub(crate) use {
    derived::SignatureContentPrefix,
    group_copy::GroupCopy,
    group_state::DisplayNames,
    line_set::{LineRun, LineSetForm, encode_line_set},
    list::{LengthWidth, write_elements},
    packet::PACKET_BLOCK_LENGTH,
    suite::MGM_LONGEST_PACKET_BLOCKS,
};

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
            if let Some(line_index) = LineIndex::new(kani::any()) {
                let _ = set.contains(line_index);
            }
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
