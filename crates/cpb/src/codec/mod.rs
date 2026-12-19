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
    BinderInput, KdfContext, KdfLabel, KeyContext, NewDeviceContentNamed, NewDeviceContentUnnamed, OwnerRequestInfo,
    RefHashInput, RefHashValue, ShortCodeContext, SignatureContentPrefix, label,
};
pub use error::{Check, DecodeError, EncodeError, EncodeProblem, Place};
pub use frame::{AnyMessage, MESSAGE_HEADER_LENGTH, MessageHeader, read_message_header, split_signature};
pub use group_state::{DisplayNames, FullGroupState, GroupClosure, GroupState, GroupStateCertificate, OwnerKeyUpdate};
pub use kinds::{Exchange, MessageKind, PacketKind};
pub use line_set::{LineRun, LineSet, LineSetForm, LineSetShape, bitmap_length, encode_line_set};
pub use list::{Element, LengthWidth, List, ListIter, write_elements};
pub use numbers::*;
pub use packet::{
    BootstrapAckPacketContent, BootstrapPacketContent, CertificatePacketContent, DataPacketContent,
    EvidencePacketContent, GroupStateUpdatePacketContent, LinePacketContent, PACKET_HEADER_LENGTH, Packet,
    PacketContent, PacketHeader, SetupPacketContent, StateRequestPacketContent, UpdateUnavailablePacketContent,
};
pub use reader::Reader;
pub use session::{
    AddressedSessionAnnouncement, AnnouncedSession, Announcement, AnnouncementWithLine, AnnouncementWithState,
    CopiedKeyEvidence, HostLine, KeyNotInGroup, SessionAnnouncement,
};
pub use suite::{CipherSuite, REGISTERED_SUITES, SESPAKE_CODE_DIGITS, SPAKE2_PLUS_CODE_DIGITS, SuiteLengths};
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

    #[kani::proof]
    #[kani::unwind(14)]
    fn reading_any_packet_never_panics() {
        let bytes: [u8; INPUT_LENGTH] = kani::any();
        let _ = Packet::decode(any_input(&bytes), any_suite());
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn reading_any_line_set_never_panics() {
        let bytes: [u8; INPUT_LENGTH] = kani::any();
        let line_count: u16 = kani::any();
        if let Ok(set) = LineSet::read(&mut Reader::new(any_input(&bytes))) {
            if let Ok(shape) = set.shape(line_count) {
                let _ = shape.form(line_count);
            }
            let _ = set.contains(kani::any());
        }
    }
}
