// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of the group owner's management of the group on this device: what the group owner
//! approved and the device has not taken yet, `CPB_RECORD_APPROVED_CHANGE` (format 11.3, 11.4), and
//! the next owner key proof of the Group held, `CPB_RECORD_NEXT_OWNER_KEY_PROOF` (format 6.9).
//!
//! | Kind | Index | Form | Fields after `kind` (u16) and `form` (u16) | Length | Secret |
//! | --- | --- | --- | --- | --- | --- |
//! | `CPB_RECORD_NEXT_OWNER_KEY_PROOF` (31) | 0 | 1 | `cipher_suite` (u16); `made_here` (u8): 1 for a proof asked for on this device, 0 for one of a group copy it took; the `NextOwnerKeyProof` (format 6.9) | 7 + the proof | no |
//! | `CPB_RECORD_APPROVED_CHANGE` (32) | 0 | 1 | `cipher_suite` (u16); a `FullGroupState` (format 6.4), or an `OwnerKeyUpdate` (format 6.5) and the `NextOwnerKeyProof` of the Group it reaches | 6 + the messages | no |
//!
//! `made_here` tells after a restart whether the group owner updated the owner key on the device since
//! it took a group copy: before that it begins no draft (format 11.6).
//!
//! The kind of the first message says which of the two was approved. An approved group state has the
//! bytes of the record of the full group state after the header, so the core takes it by writing
//! the same bytes under the other kind.

use super::config::Config;
use super::group::{close, encode_group_record, group_length, open, place, refused, with_header};
use super::host::{decode_full_group_state, longest_full_group_state_record};
use super::kept::longest_kept_update;
use super::names::RecordKind;
use super::records::RecordRefusal;
use crate::codec::{
    CipherSuite, Element, EncodeError, FullGroupState, MESSAGE_HEADER_LENGTH, MessageKind, NextOwnerKeyProof,
    OwnerKeyUpdate, Reader, Sink, read_message_header,
};
use crate::status::Status;

/// The form of `CPB_RECORD_NEXT_OWNER_KEY_PROOF` that this library writes.
pub(crate) const NEXT_OWNER_KEY_PROOF_FORM: u16 = 1;
/// The form of `CPB_RECORD_APPROVED_CHANGE` that this library writes.
pub(crate) const APPROVED_CHANGE_FORM: u16 = 1;

/// The names of the records in the places of their fields.
const NEXT_OWNER_KEY_PROOF_RECORD: &str = "NextOwnerKeyProofRecord";
const APPROVED_CHANGE_RECORD: &str = "ApprovedChangeRecord";

/// Bytes of `made_here`.
const MADE_HERE_LENGTH: usize = 1;
/// `made_here` of a proof of a group copy.
const FROM_COPY: u8 = 0;
/// `made_here` of a proof asked for on this device.
const MADE_HERE: u8 = 1;

/// Bytes of a `NextOwnerKeyProof` of `suite` in this minor version (format 6.9).
#[must_use]
pub(crate) fn next_owner_key_proof_length(suite: CipherSuite) -> usize {
    [size_of::<u16>(), group_length(suite), suite.lengths().owner_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the record of a next owner key proof that a host of `members` lines keeps; 0 for a
/// device that never hosts.
#[must_use]
pub(crate) fn next_owner_key_proof_record_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { with_header(next_owner_key_proof_length(suite)).saturating_add(MADE_HERE_LENGTH) }
}

/// Bytes of the longest record of an approved change that a host of `members` lines keeps; 0 for a
/// device that never hosts.
#[must_use]
pub(crate) fn longest_approved_change_record(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    let update = longest_kept_update(suite).saturating_add(next_owner_key_proof_length(suite));
    longest_full_group_state_record(suite, members).max(with_header(update))
}

/// Bytes of the area of what was approved on a host of `members` lines: the longest record of it, or the
/// record of the full group state of a group copy and after it that of its next owner key proof.
#[must_use]
pub(crate) fn approved_length(suite: CipherSuite, members: u16) -> usize {
    longest_full_group_state_record(suite, members)
        .saturating_add(next_owner_key_proof_record_length(suite, members))
        .max(longest_approved_change_record(suite, members))
}

/// What the group owner approved, as read from its record.
#[derive(Clone, Copy, Debug)]
pub(super) enum ApprovedChange<'a> {
    /// A group state.
    GroupState {
        /// The whole `FullGroupState` message.
        message: &'a [u8],
        /// The message read.
        full: FullGroupState<'a>,
        /// The bytes of the `GroupState` in it.
        state: &'a [u8],
    },
    /// An owner key update, with the proof of the Group it reaches.
    OwnerKeyUpdate(ApprovedUpdate<'a>),
}

/// An owner key update the group owner approved.
#[derive(Clone, Copy, Debug)]
pub(super) struct ApprovedUpdate<'a> {
    /// The whole `OwnerKeyUpdate` message.
    pub(super) message: &'a [u8],
    /// The message read.
    pub(super) update: OwnerKeyUpdate<'a>,
    /// The whole `NextOwnerKeyProof` message of the Group it reaches.
    pub(super) proof_message: &'a [u8],
    /// The message read.
    pub(super) proof: NextOwnerKeyProof<'a>,
}

/// Reads a message of `suite` at the start of `reader`: the message and its bytes.
pub(super) fn read_with_bytes<'a, T: Element<'a>>(
    reader: &mut Reader<'a>,
    suite: CipherSuite,
    record: &'static str,
) -> Result<(T, &'a [u8]), RecordRefusal> {
    let from = reader.peek_rest();
    let message = T::read(reader, suite).map_err(refused)?;
    let bytes = from.len().checked_sub(reader.remaining()).and_then(|length| from.get(..length));
    bytes.map(|bytes| (message, bytes)).ok_or(RecordRefusal::invalid(record))
}

/// Reads the record of an approved change whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a message that is malformed, longer than a host keeps or of another
/// kind, or followed by other bytes.
pub(super) fn decode_approved_change<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, ApprovedChange<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, APPROVED_CHANGE_RECORD, config)?;
    let messages = reader.peek_rest();
    let kind = read_message_header(messages).map_err(refused)?.kind;
    if kind == MessageKind::FullGroupState {
        let (suite, full, state) = decode_full_group_state(bytes, config)?;
        return Ok((suite, ApprovedChange::GroupState { message: messages, full, state }));
    }
    let (update, message) = read_with_bytes::<OwnerKeyUpdate<'_>>(&mut reader, suite, "owner_key_update")?;
    if message.len() > longest_kept_update(suite) {
        return Err(RecordRefusal::invalid("owner_key_update"));
    }
    let (proof, proof_message) = read_with_bytes(&mut reader, suite, "next_owner_key_proof")?;
    close(&reader)?;
    Ok((suite, ApprovedChange::OwnerKeyUpdate(ApprovedUpdate { message, update, proof_message, proof })))
}

/// The next owner key proof of a Group, as its record holds it.
#[derive(Clone, Copy, Debug)]
pub(super) struct KeptProof<'a> {
    /// The cipher suite.
    pub(super) suite: CipherSuite,
    /// Whether it was asked for on this device.
    pub(super) made_here: bool,
    /// The whole `NextOwnerKeyProof` message.
    pub(super) message: &'a [u8],
    /// The message read.
    pub(super) proof: NextOwnerKeyProof<'a>,
}

/// Reads the record of a next owner key proof whose header is checked.
///
/// # Errors
///
/// As [`decode_approved_change`], and `CPB_STATUS_INVALID_RECORD` for a mark that is none.
pub(super) fn decode_next_owner_key_proof<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<KeptProof<'a>, RecordRefusal> {
    let (mut reader, suite) = open(bytes, NEXT_OWNER_KEY_PROOF_RECORD, config)?;
    let made_here = match reader.u8(place(NEXT_OWNER_KEY_PROOF_RECORD, "made_here")).map_err(refused)? {
        FROM_COPY => false,
        MADE_HERE => true,
        _ => return Err(RecordRefusal::invalid("made_here")),
    };
    let message = reader.take_rest();
    let mut fields = Reader::new(message);
    let proof = NextOwnerKeyProof::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok(KeptProof { suite, made_here, message, proof })
}

/// Writes the record of a next owner key proof, whose bytes `message` writes, into `out`; its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, a defect.
pub(super) fn encode_next_owner_key_proof(
    suite: CipherSuite,
    made_here: bool,
    message: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
    out: &mut [u8],
) -> Result<usize, Status> {
    encode_group_record(
        RecordKind::NextOwnerKeyProof,
        suite,
        &|sink| {
            let mark = if made_here { MADE_HERE } else { FROM_COPY };
            sink.put(&[mark], place(NEXT_OWNER_KEY_PROOF_RECORD, "made_here"))?;
            message(sink)
        },
        out,
    )
}

/// The place of the next owner key proof in its record.
pub(super) const fn proof_place() -> crate::codec::Place {
    place(NEXT_OWNER_KEY_PROOF_RECORD, "next_owner_key_proof")
}
