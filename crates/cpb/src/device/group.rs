// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group a group member holds: the records `CPB_RECORD_GROUP` (3), `CPB_RECORD_GROUP_STATE` (4),
//! `CPB_RECORD_OWN_LINE` (5), `CPB_RECORD_HOST_LINE` (6) and `CPB_RECORD_CERTIFICATE_NUMBER` (7),
//! their lengths, and the checks the core makes before it takes them (`api.md` 5.2, A.3; format
//! 6.1, 6.2, 6.7; C.1, group member).
//!
//! Each record is read alone when it is given back, as strictly as a message (see [`super::records`]).
//! The records come in any order (`api.md` 3.1), so the set is checked as a whole when the first
//! session starts, as the core checks a group state it takes from a message:
//!
//! - the Group of the signed group state is the Group the device holds, and the group owner signed
//!   the group state with the owner key of that Group (format 3.4, 6.1);
//! - the device's own line holds its own device key, has no permission to itself and only line
//!   indexes of the group state, its display name hashes to the line's `display_name_hash`, and its
//!   inclusion proof leads to the signed root (format 5, 6.2);
//! - the host's line stands at the host's index, has no permission, and its proof leads to the
//!   signed root (format 6.2);
//! - the host number and the hash of the last group state certificate apply only to the group
//!   state they name: for any other the device has accepted none yet (format 6.7).
//!
//! A group state the core holds whole is at most the size of a `GroupState` of this minor version
//! with the longest tails (format 3.3).
//!
//! The records of the group state, the own line and the host's line belong together: each of them
//! carries a `generation`, one number for the three, and is written under the record index of its
//! generation, 0 or 1, in turn. A group member that takes a new group state writes the three
//! records of it under the other index, the record of the group state last, and acts on the new
//! group state only once that one is confirmed; a restart in between finds the earlier three whole
//! and takes them. Of two whole sets the core takes the one with the higher `generation`.
//!
//! A set is whole when its three records carry one `generation` and both lines lead to the root of its
//! group state, the host's at the index that the group state names. The application may write any part
//! of the three and lose the rest, and a group state taken after one that was not all written goes under
//! the same index with the same `generation`: what is left of the two is no whole set. A host keeps its
//! full group state and may have no set of a group member at all: when the records of a group member
//! given back to it hold no whole set, it starts as the host of that full group state, as before the
//! group state of another host came, and has those records deleted.
//!
//! The forms this library writes, after the record header and the cipher suite:
//!
//! - `CPB_RECORD_GROUP_STATE`: `uint32 generation`, `uint8 has_group_name` (0 or 1), the
//!   `SaltedName` of the group if it is 1, and the `GroupState` message as it came;
//! - `CPB_RECORD_OWN_LINE`: `uint32 generation`, the `ProvenLine`, `uint8 has_name` (0 or 1), and
//!   the `SaltedName` of the device if it is 1;
//! - `CPB_RECORD_HOST_LINE`: `uint32 generation` and the `ProvenLine`.
//!
//! A group state taken from a `HostLine` comes without names (format 7.4): of those held, each whose hash
//! stays is held in it too, and one that changed comes in a display name packet (format 9.15).

use crate::codec::{
    CipherSuite, Counter, DecodeError, Element, EncodeError, Group, GroupState, GroupStateLine, InclusionProof, Label,
    LineIndex, LineSet, MAX_DISPLAY_NAME_LENGTH, MAX_MEMBERS, MAX_PATH_HASHES, MAX_TAIL_LENGTH, MESSAGE_HEADER_LENGTH,
    Number, Place, ProvenLine, Reader, RefHashInput, RefHashValue, SALT_LENGTH, SaltedName, Sink, SliceWriter,
    bitmap_length, label, split_signature,
};
use crate::crypto::schedule::ref_hash;
use crate::crypto::{SuiteCrypto, suite_crypto};
use crate::signed::verify_group_state;
use crate::status::Status;
use crate::tree::{leaf_hash, proves_inclusion, written_leaf_hash};

use super::config::Config;
use super::epoch::is_recovery_key;
use super::failure::{Failure, SECTION_RECORDS, here};
use super::host_part::HostPart;
use super::log::MAX_HASH_LENGTH;
use super::names::{RecordKind, Rule};
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal, current_form};

/// The form of `CPB_RECORD_GROUP` that this library writes.
pub(crate) const GROUP_FORM: u16 = 1;
/// The form of `CPB_RECORD_GROUP_STATE` that this library writes.
pub(crate) const GROUP_STATE_FORM: u16 = 1;
/// The form of `CPB_RECORD_OWN_LINE` that this library writes.
pub(crate) const OWN_LINE_FORM: u16 = 1;
/// The form of `CPB_RECORD_HOST_LINE` that this library writes.
pub(crate) const HOST_LINE_FORM: u16 = 1;
/// The form of `CPB_RECORD_CERTIFICATE_NUMBER` that this library writes.
pub(crate) const CERTIFICATE_NUMBER_FORM: u16 = 1;

/// The one tail of a message that has no other message inside.
pub(crate) const OWN_TAIL: usize = 1;
/// The tails of a `GroupState`: its own and that of its owner key confirmation (format 6.1, 6.10).
pub(crate) const GROUP_STATE_TAILS: usize = OWN_TAIL + OWN_TAIL;

/// Bytes of a message of `length` bytes in this minor version with the longest tail of a later one in
/// `tails` of it and of the messages inside (format 3.3): the core holds a message whole wherever it
/// takes one, whatever tails it has.
#[must_use]
pub(crate) const fn with_tails(length: usize, tails: usize) -> usize {
    length.saturating_add(MAX_TAIL_LENGTH.saturating_mul(tails))
}

/// Bytes of a `CipherSuite` field (format 4.1).
const SUITE_FIELD: usize = 2;
/// Bytes of an epoch (format 5).
const EPOCH_FIELD: usize = 2;
/// Bytes of a `uint32` field: a group state number, a session lifetime, a host number.
const NUMBER_FIELD: usize = 4;
/// Bytes of a `LineIndex` or of `line_count` (format 5, 6.1).
const LINE_INDEX_FIELD: usize = 2;
/// Bytes of the length of a list with up to 2^16-1 bytes (format 2.2).
const TWO_BYTE_LENGTH: usize = 2;
/// Bytes of the length of a `DisplayName` (format 5: `<1..max_display_name_length>`).
const DISPLAY_NAME_LENGTH_FIELD: usize = 1;
/// The lists of a `LineSet`: `list`, `runs` and `bitmap` (format 5).
const LINE_SET_LISTS: usize = 3;

/// Bytes of an empty `LineSet`: its three lengths (format 5).
pub(crate) const EMPTY_LINE_SET: usize = LINE_SET_LISTS * TWO_BYTE_LENGTH;

/// Bytes of the longest `SaltedName` (format 5).
pub(crate) const LONGEST_SALTED_NAME: usize = SALT_LENGTH + DISPLAY_NAME_LENGTH_FIELD + MAX_DISPLAY_NAME_LENGTH;

/// Bytes of the `generation` of the records of a group state and its lines.
const GENERATION_FIELD: usize = 4;
/// Bytes of the mark that a name follows.
const NAME_MARK_FIELD: usize = 1;
/// The mark of a record that holds no name.
const NAME_ABSENT: u8 = 0;
/// The mark of a record that holds a name.
const NAME_PRESENT: u8 = 1;
/// The record index of the second of the two.
pub(crate) const NEXT_INDEX: u32 = 1;
/// The generations the core holds at once: one for each record index under which the records of a
/// group state and its lines are written in turn.
pub(crate) const GENERATIONS: usize = 2;

/// The names of the records in the places of their fields.
const GROUP_RECORD: &str = "GroupRecord";
const GROUP_STATE_RECORD: &str = "GroupStateRecord";
const OWN_LINE_RECORD: &str = "OwnLineRecord";
const HOST_LINE_RECORD: &str = "HostLineRecord";
const CERTIFICATE_NUMBER_RECORD: &str = "CertificateNumberRecord";

/// The section that states the records.
const RECORDS_SECTION: &str = "api 5.2";

/// Bytes of a `Group` of `suite` (format 5).
#[must_use]
pub(crate) fn group_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.owner_key.saturating_add(EPOCH_FIELD).saturating_add(lengths.hash)
}

/// Bytes of an `OwnerKeyConfirmation` of `suite` in this minor version, without a tail (format 6.10, 13.4).
#[must_use]
pub(crate) fn owner_key_confirmation_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [SUITE_FIELD, group_length(suite), lengths.owner_key, lengths.owner_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of a `GroupState` of `suite` in this minor version, without a tail (format 6.1, 13.4).
#[must_use]
pub(crate) fn group_state_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [
        owner_key_confirmation_length(suite),
        NUMBER_FIELD,
        LINE_INDEX_FIELD,
        NUMBER_FIELD,
        // `group_name_hash` and `application_data_hash`.
        lengths.hash,
        lengths.hash,
        LINE_INDEX_FIELD,
        // `root` and `key_root`.
        lengths.hash,
        lengths.hash,
        lengths.owner_signature,
    ]
    .into_iter()
    .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of a `GroupState` of `suite` before its `line_count`, in any minor version of it whose owner key
/// confirmation is of this minor version (format 6.1, 6.10).
#[must_use]
pub(crate) fn line_count_place(suite: CipherSuite) -> usize {
    let hash = suite.lengths().hash;
    // Before it stand `group_name_hash` and `application_data_hash`.
    [owner_key_confirmation_length(suite), NUMBER_FIELD, LINE_INDEX_FIELD, NUMBER_FIELD, hash, hash]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `LineSet`: the three lengths and the bitmap of `max_members` lines, which
/// no other form exceeds (format 5).
#[must_use]
pub(crate) fn longest_line_set() -> usize {
    LINE_SET_LISTS.saturating_mul(TWO_BYTE_LENGTH).saturating_add(bitmap_length(MAX_MEMBERS))
}

/// Bytes of the longest `GroupStateLine` of `suite` (format 6.2, 13.4).
#[must_use]
pub(crate) fn longest_line(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.device_key.saturating_add(longest_line_set()).saturating_add(lengths.hash)
}

/// Bytes of the longest `InclusionProof` of `suite`: `max_path_hashes` hashes (format 6.2, 13.4).
#[must_use]
pub(crate) fn longest_proof(suite: CipherSuite) -> usize {
    LINE_INDEX_FIELD
        .saturating_add(TWO_BYTE_LENGTH)
        .saturating_add(MAX_PATH_HASHES.saturating_mul(suite.lengths().hash))
}

/// Bytes of a record of `body` bytes after its header and its cipher suite.
pub(super) const fn with_header(body: usize) -> usize {
    RECORD_HEADER_LENGTH.saturating_add(SUITE_FIELD).saturating_add(body)
}

/// Bytes of the record of the Group of `suite`.
#[must_use]
pub(crate) fn group_record_length(suite: CipherSuite) -> usize {
    with_header(group_length(suite))
}

/// Bytes of the longest record of a group state of `suite`.
#[must_use]
pub(crate) fn longest_group_state_record(suite: CipherSuite) -> usize {
    with_header(
        [
            GENERATION_FIELD,
            NAME_MARK_FIELD,
            LONGEST_SALTED_NAME,
            with_tails(group_state_length(suite), GROUP_STATE_TAILS),
        ]
        .into_iter()
        .fold(0, usize::saturating_add),
    )
}

/// Bytes of the longest record of the device's own line of `suite`.
#[must_use]
pub(crate) fn longest_own_line_record(suite: CipherSuite) -> usize {
    with_header(
        [GENERATION_FIELD, longest_line(suite), longest_proof(suite), NAME_MARK_FIELD, LONGEST_SALTED_NAME]
            .into_iter()
            .fold(0, usize::saturating_add),
    )
}

/// Bytes of the longest record of the host's line of `suite`.
#[must_use]
pub(crate) fn longest_host_line_record(suite: CipherSuite) -> usize {
    with_header(GENERATION_FIELD.saturating_add(longest_line(suite)).saturating_add(longest_proof(suite)))
}

/// Bytes of the record of the host number and the hash of a group state certificate of `suite`.
#[must_use]
pub(crate) fn certificate_number_record_length(suite: CipherSuite) -> usize {
    let hash = suite.lengths().hash;
    with_header(hash.saturating_add(NUMBER_FIELD).saturating_add(hash))
}

/// The longest record of a group member's group with `suite`.
#[must_use]
pub(crate) fn longest_group_record(suite: CipherSuite) -> usize {
    [
        group_record_length(suite),
        longest_group_state_record(suite),
        longest_own_line_record(suite),
        longest_host_line_record(suite),
        certificate_number_record_length(suite),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
}

/// The host number and the hash of the last group state certificate a group member accepted,
/// with the group state it certifies (format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct CertificateNumber<'a> {
    /// `RefHash("CPB group state", to_be_signed)` of the group state certified.
    pub(crate) group_state_hash: &'a [u8],
    /// `host_number`.
    pub(crate) host_number: Number,
    /// `RefHash("CPB group state certificate", to_be_signed)` of the group state certificate.
    pub(crate) certificate_hash: &'a [u8],
}

/// The place of `field` of the record `record`.
pub(super) const fn place(record: &'static str, field: &'static str) -> Place {
    Place::new(record, field, RECORDS_SECTION)
}

/// The refusal of a record whose field fails to read.
pub(super) const fn refused(error: DecodeError) -> RecordRefusal {
    RecordRefusal::invalid(error.place.field)
}

/// Reads the header and the cipher suite of a record of `record`: a suite of the configuration.
pub(super) fn open<'a>(
    bytes: &'a [u8],
    record: &'static str,
    config: &Config,
) -> Result<(Reader<'a>, CipherSuite), RecordRefusal> {
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, place(record, "header")).map_err(refused)?;
    let value = reader.u16(place(record, "cipher_suite")).map_err(refused)?;
    let suite = CipherSuite::from_value(value).ok_or(RecordRefusal::invalid("cipher_suite"))?;
    if !config.supports(suite) {
        return Err(RecordRefusal { status: Status::UnsupportedCipherSuite, field: "cipher_suite" });
    }
    Ok((reader, suite))
}

/// Refuses bytes after the last field of a record.
pub(super) const fn close(reader: &Reader<'_>) -> Result<(), RecordRefusal> {
    if reader.is_empty() { Ok(()) } else { Err(RecordRefusal::invalid("end")) }
}

/// Checks that a device can hold `group` with a group state of the Group `of_state`: the same, or an
/// earlier one while the device has no group state of the epochs it reached by owner key updates alone
/// (format 6.5). The Group right before the one held names its owner key; those between them, if
/// there are any, are kept by no group member (format 13.3).
pub(super) fn check_follows_state(
    crypto: &dyn SuiteCrypto,
    of_state: &Group<'_>,
    group: &Group<'_>,
) -> Result<(), Failure> {
    if of_state == group {
        return Ok(());
    }
    if of_state.epoch >= group.epoch {
        return Err(refused_set(Rule::Epoch, here!()));
    }
    if of_state.epoch.checked_add(1) == Some(group.epoch) && !is_recovery_key(crypto, of_state, group.confirming_key)? {
        return Err(refused_set(Rule::RecoveryKey, here!()));
    }
    Ok(())
}

/// Checks that the Group `of_state` of a group state given back and the Group `group` given back beside it
/// are of one group: as [`check_follows_state`] says, or that of the group state is of a later epoch, whose
/// group state is written before its Group. If that epoch is the next one, its owner key is the one `group`
/// names (format 6.5).
pub(super) fn check_one_group(
    crypto: &dyn SuiteCrypto,
    of_state: &Group<'_>,
    group: &Group<'_>,
) -> Result<(), Failure> {
    if of_state.epoch <= group.epoch {
        return check_follows_state(crypto, of_state, group);
    }
    if group.epoch.checked_add(1) == Some(of_state.epoch) && !is_recovery_key(crypto, group, of_state.confirming_key)? {
        return Err(refused_set(Rule::RecoveryKey, here!()));
    }
    Ok(())
}

/// The Group of the group state whose record, of `length` bytes, is in `area`: the one held, or that
/// of an earlier epoch while the core holds no group state of its own (format 6.5).
pub(super) fn state_group<'a>(
    area: &'a [u8],
    length: Option<super::RecordLength>,
    config: &Config,
) -> Result<Group<'a>, Failure> {
    let bytes = length.and_then(|length| length.record_in(area)).ok_or_else(|| internal(here!()))?;
    decode_group_state(bytes, config).map(|record| record.state.group()).map_err(|_| internal(here!()))
}

/// Reads the record of the Group whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the fields.
#[doc(hidden)]
pub fn decode_group<'a>(bytes: &'a [u8], config: &Config) -> Result<(CipherSuite, Group<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, GROUP_RECORD, config)?;
    let group = Group::read(&mut reader, suite).map_err(refused)?;
    close(&reader)?;
    Ok((suite, group))
}

/// The record of a group state as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct GroupStateRecord<'a> {
    /// The cipher suite.
    pub(crate) suite: CipherSuite,
    /// The generation of the record and of the lines that belong to it.
    pub(crate) generation: u32,
    /// The display name of the group, once the core holds it (format 6.3, 9.7).
    pub(crate) group_name: Option<SaltedName<'a>>,
    /// The whole `GroupState` message as it came.
    pub(crate) message: &'a [u8],
    /// The message read.
    pub(crate) state: GroupState<'a>,
}

/// The record of the device's own line as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct OwnLineRecord<'a> {
    /// The cipher suite.
    pub(crate) suite: CipherSuite,
    /// The generation of the group state the line belongs to.
    pub(crate) generation: u32,
    /// The line with its proof.
    pub(crate) line: ReadLine<'a>,
    /// The device's display name, once the core holds it (format 6.3, 9.7).
    pub(crate) name: Option<SaltedName<'a>>,
}

/// The record of the host's line as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct HostLineRecord<'a> {
    /// The cipher suite.
    pub(crate) suite: CipherSuite,
    /// The generation of the group state the line belongs to.
    pub(crate) generation: u32,
    /// The line with its proof.
    pub(crate) line: ReadLine<'a>,
}

/// Reads the generation of a record of `record`.
fn read_generation(reader: &mut Reader<'_>, record: &'static str) -> Result<u32, RecordRefusal> {
    reader.u32(place(record, "generation")).map_err(refused)
}

/// Reads a mark and the `SaltedName` that follows it if the mark says so.
fn read_optional_name<'a>(
    reader: &mut Reader<'a>,
    suite: CipherSuite,
    record: &'static str,
) -> Result<Option<SaltedName<'a>>, RecordRefusal> {
    match reader.u8(place(record, "has_name")).map_err(refused)? {
        NAME_ABSENT => Ok(None),
        NAME_PRESENT => SaltedName::read(reader, suite).map(Some).map_err(refused),
        _ => Err(RecordRefusal::invalid("has_name")),
    }
}

/// Writes the mark of `name` and the name if there is one.
fn write_optional_name(
    sink: &mut dyn Sink,
    suite: CipherSuite,
    name: Option<&SaltedName<'_>>,
    record: &'static str,
) -> Result<(), EncodeError> {
    match name {
        None => sink.put(&[NAME_ABSENT], place(record, "has_name")),
        Some(name) => {
            sink.put(&[NAME_PRESENT], place(record, "has_name"))?;
            name.write(suite, sink)
        }
    }
}

/// Puts `name` into the record of `kind` in the first `length` bytes of `area`, which holds none: that of a
/// group state or that of the own line. Returns the length of the record with it.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` for a record that has a name or an area without room for it, a defect.
pub(super) fn put_name_in_record(
    kind: RecordKind,
    suite: CipherSuite,
    name: &SaltedName<'_>,
    area: &mut [u8],
    length: usize,
) -> Result<usize, Status> {
    // The mark stands before the message of a group state, and at the end of the record of the own line.
    let (record, mark) = match kind {
        RecordKind::GroupState => (GROUP_STATE_RECORD, with_header(GENERATION_FIELD)),
        _ => (OWN_LINE_RECORD, length.checked_sub(NAME_MARK_FIELD).ok_or(Status::Internal)?),
    };
    let mut counter = Counter::new();
    write_optional_name(&mut counter, suite, Some(name), record).map_err(|_| Status::Internal)?;
    let after_mark = mark.checked_add(NAME_MARK_FIELD).ok_or(Status::Internal)?;
    let after_name = mark.checked_add(counter.total()).ok_or(Status::Internal)?;
    let rest = length.checked_sub(after_mark).ok_or(Status::Internal)?;
    let new_length = after_name.checked_add(rest).ok_or(Status::Internal)?;
    if area.get(mark) != Some(&NAME_ABSENT) || area.len() < new_length {
        return Err(Status::Internal);
    }
    area.copy_within(after_mark..length, after_name);
    let mut writer = SliceWriter::new(area.get_mut(mark..after_name).ok_or(Status::Internal)?);
    write_optional_name(&mut writer, suite, Some(name), record).map_err(|_| Status::Internal)?;
    Ok(new_length)
}

/// Reads the record of a group state whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a group state that is malformed, or
/// followed by other bytes.
#[doc(hidden)]
pub fn decode_group_state<'a>(bytes: &'a [u8], config: &Config) -> Result<GroupStateRecord<'a>, RecordRefusal> {
    let (mut reader, suite) = open(bytes, GROUP_STATE_RECORD, config)?;
    let generation = read_generation(&mut reader, GROUP_STATE_RECORD)?;
    let group_name = read_optional_name(&mut reader, suite, GROUP_STATE_RECORD)?;
    let message = reader.take_rest();
    let mut fields = Reader::new(message);
    let state = GroupState::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok(GroupStateRecord { suite, generation, group_name, message, state })
}

/// A line read from a record, with the bytes it was read from: the leaf of the tree of lines is
/// hashed from them (format 6.2). The reader takes one encoding of each line, so these are the
/// bytes the host hashed when it made the group state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadLine<'a> {
    /// The line with its proof.
    pub(crate) line: ProvenLine<'a>,
    /// The encoded `GroupStateLine`.
    pub(crate) encoded: &'a [u8],
}

/// Reads a `ProvenLine` and keeps the bytes of its `GroupStateLine`.
fn read_line<'a>(reader: &mut Reader<'a>, suite: CipherSuite) -> Result<ReadLine<'a>, RecordRefusal> {
    let before = reader.peek_rest();
    let line = GroupStateLine::read(reader, suite).map_err(refused)?;
    let used = before.len().saturating_sub(reader.remaining());
    let encoded = before.get(..used).ok_or(RecordRefusal::invalid("line"))?;
    let proof = InclusionProof::read(reader, suite).map_err(refused)?;
    Ok(ReadLine { line: ProvenLine { line, proof }, encoded })
}

/// Reads the record of the device's own line whose header is checked: its line, the proof and the
/// display name if the record holds it.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a field out of its range or a length other than that of the
/// fields.
#[doc(hidden)]
pub fn decode_own_line<'a>(bytes: &'a [u8], config: &Config) -> Result<OwnLineRecord<'a>, RecordRefusal> {
    let (mut reader, suite) = open(bytes, OWN_LINE_RECORD, config)?;
    let generation = read_generation(&mut reader, OWN_LINE_RECORD)?;
    let line = read_line(&mut reader, suite)?;
    let name = read_optional_name(&mut reader, suite, OWN_LINE_RECORD)?;
    close(&reader)?;
    Ok(OwnLineRecord { suite, generation, line, name })
}

/// Reads the record of the host's line whose header is checked.
///
/// # Errors
///
/// As [`decode_own_line`].
#[doc(hidden)]
pub fn decode_host_line<'a>(bytes: &'a [u8], config: &Config) -> Result<HostLineRecord<'a>, RecordRefusal> {
    let (mut reader, suite) = open(bytes, HOST_LINE_RECORD, config)?;
    let generation = read_generation(&mut reader, HOST_LINE_RECORD)?;
    let line = read_line(&mut reader, suite)?;
    close(&reader)?;
    Ok(HostLineRecord { suite, generation, line })
}

/// Writes the record of a group state of `generation`: the whole `GroupState` message `message`
/// and the group's display name if the core holds it.
///
/// # Errors
///
/// As [`encode_group_state_record_with`].
pub(crate) fn encode_group_state_record(
    suite: CipherSuite,
    generation: u32,
    group_name: Option<&SaltedName<'_>>,
    message: &[u8],
    out: &mut [u8],
) -> Result<usize, Status> {
    encode_group_state_record_with(
        suite,
        generation,
        group_name,
        &|sink| sink.put(message, place(GROUP_STATE_RECORD, "group_state")),
        out,
    )
}

/// Writes the record of a group state of `generation` whose `GroupState` message `write` writes,
/// with the group's display name if the core holds it.
///
/// # Errors
///
/// As [`encode_group_record`].
pub(crate) fn encode_group_state_record_with(
    suite: CipherSuite,
    generation: u32,
    group_name: Option<&SaltedName<'_>>,
    write: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
    out: &mut [u8],
) -> Result<usize, Status> {
    encode_group_record(
        RecordKind::GroupState,
        suite,
        &|sink| {
            sink.put(&generation.to_be_bytes(), place(GROUP_STATE_RECORD, "generation"))?;
            write_optional_name(sink, suite, group_name, GROUP_STATE_RECORD)?;
            write(sink)
        },
        out,
    )
}

/// Writes the record of the device's own line of `generation`, with its display name if the core
/// holds it.
///
/// # Errors
///
/// As [`encode_group_record`].
pub(crate) fn encode_own_line_record(
    suite: CipherSuite,
    generation: u32,
    line: &ProvenLine<'_>,
    name: Option<&SaltedName<'_>>,
    out: &mut [u8],
) -> Result<usize, Status> {
    encode_group_record(
        RecordKind::OwnLine,
        suite,
        &|sink| {
            sink.put(&generation.to_be_bytes(), place(OWN_LINE_RECORD, "generation"))?;
            line.write(suite, sink)?;
            write_optional_name(sink, suite, name, OWN_LINE_RECORD)
        },
        out,
    )
}

/// Writes the record of the host's line of `generation`.
///
/// # Errors
///
/// As [`encode_group_record`].
pub(crate) fn encode_host_line_record(
    suite: CipherSuite,
    generation: u32,
    line: &ProvenLine<'_>,
    out: &mut [u8],
) -> Result<usize, Status> {
    encode_group_record(
        RecordKind::HostLine,
        suite,
        &|sink| {
            sink.put(&generation.to_be_bytes(), place(HOST_LINE_RECORD, "generation"))?;
            line.write(suite, sink)
        },
        out,
    )
}

/// Reads the record of the host number and the hash of a group state certificate whose header is
/// checked.
///
/// # Errors
///
/// As [`decode_group`].
#[doc(hidden)]
pub fn decode_certificate_number<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, CertificateNumber<'a>), RecordRefusal> {
    let record = CERTIFICATE_NUMBER_RECORD;
    let (mut reader, suite) = open(bytes, record, config)?;
    let hash = suite.lengths().hash;
    let number = CertificateNumber {
        group_state_hash: reader.bytes(hash, place(record, "group_state_hash")).map_err(refused)?,
        host_number: reader.number(place(record, "host_number")).map_err(refused)?,
        certificate_hash: reader.bytes(hash, place(record, "certificate_hash")).map_err(refused)?,
    };
    close(&reader)?;
    Ok((suite, number))
}

/// Writes a record of `kind` with `suite` in its current form into the start of `out`: its header,
/// the suite, then the fields `write` writes. Returns its length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short or a field has no encoding, which the core never
/// gives.
pub(crate) fn encode_group_record(
    kind: RecordKind,
    suite: CipherSuite,
    write: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
    out: &mut [u8],
) -> Result<usize, Status> {
    let form = current_form(kind).ok_or(Status::Internal)?;
    let kind_value = u16::try_from(kind.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(out);
    let header = place(GROUP_RECORD, "header");
    writer.put(&kind_value.to_be_bytes(), header).map_err(|_| Status::Internal)?;
    writer.put(&form.to_be_bytes(), header).map_err(|_| Status::Internal)?;
    writer.put(&suite.value().to_be_bytes(), place(GROUP_RECORD, "cipher_suite")).map_err(|_| Status::Internal)?;
    write(&mut writer).map_err(|_| Status::Internal)?;
    Ok(writer.written())
}

/// Makes the record at the start of `record` one of `kind` in its current form: its other fields are the
/// same in both kinds.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `record` is shorter than a header, a defect.
pub(super) fn mark_record(record: &mut [u8], kind: RecordKind) -> Result<(), Status> {
    let form = current_form(kind).ok_or(Status::Internal)?;
    let kind = u16::try_from(kind.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(record);
    for field in [kind, form] {
        writer.put(&field.to_be_bytes(), place(GROUP_RECORD, "header")).map_err(|_| Status::Internal)?;
    }
    Ok(())
}

/// Writes the record of the host number and the hash of a group state certificate.
///
/// # Errors
///
/// As [`encode_group_record`].
pub(crate) fn encode_certificate_number(
    suite: CipherSuite,
    number: &CertificateNumber<'_>,
    out: &mut [u8],
) -> Result<usize, Status> {
    let hash = suite.lengths().hash;
    if number.group_state_hash.len() != hash || number.certificate_hash.len() != hash {
        return Err(Status::Internal);
    }
    let record = CERTIFICATE_NUMBER_RECORD;
    encode_group_record(
        RecordKind::CertificateNumber,
        suite,
        &|sink| {
            sink.put(number.group_state_hash, place(record, "group_state_hash"))?;
            sink.put(&number.host_number.get().to_be_bytes(), place(record, "host_number"))?;
            sink.put(number.certificate_hash, place(record, "certificate_hash"))
        },
        out,
    )
}

/// The records of a group member's group as given back; `None` for one not given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GroupRecords<'a> {
    /// `CPB_RECORD_GROUP`.
    pub(crate) group: Option<&'a [u8]>,
    /// `CPB_RECORD_GROUP_STATE`.
    pub(crate) group_state: Option<&'a [u8]>,
    /// `CPB_RECORD_OWN_LINE`.
    pub(crate) own_line: Option<&'a [u8]>,
    /// `CPB_RECORD_HOST_LINE`.
    pub(crate) host_line: Option<&'a [u8]>,
    /// `CPB_RECORD_CERTIFICATE_NUMBER`.
    pub(crate) certificate_number: Option<&'a [u8]>,
}

impl GroupRecords<'_> {
    /// Whether no record of the group was given.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.group.is_none()
            && self.group_state.is_none()
            && self.own_line.is_none()
            && self.host_line.is_none()
            && self.certificate_number.is_none()
    }
}

/// The host number and the hash of the last group state certificate a group member accepted for
/// the group state it holds (format 6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AcceptedCertificate {
    /// `host_number`.
    pub(crate) host_number: Number,
    /// The hash, its first Nh bytes.
    pub(crate) hash: [u8; MAX_HASH_LENGTH],
}

/// The application data hash of a group state (`cpb_application_data_hash`; format 5), which the core
/// neither computes nor interprets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationDataHash {
    length: u8,
    bytes: [u8; MAX_HASH_LENGTH],
}

impl ApplicationDataHash {
    /// None: the core holds no group state.
    pub const NONE: Self = Self { length: 0, bytes: [0; MAX_HASH_LENGTH] };

    /// The hash `hash`, or `None` if it is longer than the interface carries.
    #[must_use]
    pub fn new(hash: &[u8]) -> Option<Self> {
        let mut held = Self::NONE;
        held.bytes.get_mut(..hash.len())?.copy_from_slice(hash);
        held.length = u8::try_from(hash.len()).ok()?;
        Some(held)
    }

    /// The hash; empty for none.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.length)).unwrap_or(&[])
    }

    /// `length` of the interface.
    #[must_use]
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// `bytes` of the interface, zeros after the hash.
    #[must_use]
    pub const fn padded_bytes(&self) -> &[u8; MAX_HASH_LENGTH] {
        &self.bytes
    }
}

/// The application data hash of `state`, as the core keeps it.
pub(super) fn held_data_hash(state: &GroupState<'_>) -> Result<ApplicationDataHash, Failure> {
    ApplicationDataHash::new(state.application_data_hash).ok_or_else(|| internal(here!()))
}

/// What the core keeps in its own structure of the group it holds; the records stay in their
/// areas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldGroup {
    /// The cipher suite of the group.
    pub(crate) suite: CipherSuite,
    /// The epoch of the Group held.
    pub(crate) epoch: u16,
    /// The epoch of the group state: that of the Group held, or the one before it after an owner
    /// key update taken on its own, until the group state of the new epoch comes (format 6.5).
    pub(crate) state_epoch: u16,
    /// `group_state_number`.
    pub(crate) group_state_number: Number,
    /// `host`: the line index of the host.
    pub(crate) host: LineIndex,
    /// `line_count`.
    pub(crate) line_count: u16,
    /// The device's own line index.
    pub(crate) own_index: Option<LineIndex>,
    /// `max_session_lifetime`, in seconds.
    pub(crate) max_session_lifetime: u32,
    /// `application_data_hash` of the group state.
    pub(crate) application_data_hash: ApplicationDataHash,
    /// `RefHash("CPB group state", to_be_signed)` of the group state, its first Nh bytes.
    pub(crate) group_state_hash: [u8; MAX_HASH_LENGTH],
    /// The last group state certificate accepted for this group state, if any.
    pub(crate) certificate: Option<AcceptedCertificate>,
    /// The generation of the records of this group state and its lines.
    pub(crate) generation: u32,
    /// Whether the core holds the group's display name (format 6.3).
    pub(crate) group_name: bool,
    /// Whether it holds its own.
    pub(crate) own_name: bool,
    /// Whether the device is the host of its group. The group state of the epoch before may name a
    /// device as host that is no longer (format 11.6).
    pub(crate) hosts: Option<HostPart>,
}

impl HeldGroup {
    /// Whether the core holds the group's display name and its own.
    #[must_use]
    pub(crate) const fn has_names(&self) -> bool {
        self.group_name && self.own_name
    }

    /// Whether the device is the host of its group.
    #[must_use]
    pub(crate) const fn is_host(&self) -> bool {
        self.hosts.is_some()
    }

    /// Whether the group state held names the device itself as host.
    #[must_use]
    pub(crate) fn names_itself_host(&self) -> bool {
        self.own_index == Some(self.host)
    }

    /// Whether `permissions` of the line of another device let it send to this one (format 6.2).
    #[must_use]
    pub(crate) fn is_receiver_in(&self, permissions: &LineSet<'_>) -> bool {
        self.own_index.is_some_and(|own_index| permissions.contains(own_index))
    }

    /// Whether the device moved into the next epoch by an owner key update alone and holds no group
    /// state of it yet (format 6.5, 9.6).
    #[must_use]
    pub(crate) const fn waits_for_state(&self) -> bool {
        self.state_epoch != self.epoch
    }
}

/// A refused set of records: `CPB_STATUS_INVALID_RECORD` with `rule`.
pub(super) const fn refused_set(rule: Rule, source_location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::InvalidRecord, SECTION_RECORDS, source_location).with_rule(rule)
}

/// A failure of the provider, which the core never gives with lengths it checked.
pub(super) const fn internal(source_location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_RECORDS, source_location)
}

/// Whether `line`, at the index of its proof, leads to `root` of a tree of `line_count` lines
/// (format 6.2).
pub(super) fn line_leads_to_root(
    crypto: &dyn SuiteCrypto,
    line: &ReadLine<'_>,
    state: &GroupState<'_>,
) -> Result<bool, Failure> {
    let leaf = leaf_hash(crypto, line.encoded).map_err(|_| internal(here!()))?;
    let proof = &line.line.proof;
    proves_inclusion(crypto, &leaf, u64::from(proof.line_index), u64::from(state.line_count), proof.path, state.root)
        .map_err(|_| internal(here!()))
}

/// Whether `line` leads at the index of its proof to the root of `state` (format 6.2). The line is
/// hashed as it is written, so that a line of any length needs no area of its own.
///
/// # Errors
///
/// The provider fails, a defect.
pub(crate) fn proven_line_leads_to_root(
    crypto: &dyn SuiteCrypto,
    line: &ProvenLine<'_>,
    state: &GroupState<'_>,
) -> Result<bool, Failure> {
    let suite = crypto.suite();
    let leaf = written_leaf_hash(crypto, &|sink| line.line.write(suite, sink)).map_err(|_| internal(here!()))?;
    let proof = &line.proof;
    proves_inclusion(crypto, &leaf, u64::from(proof.line_index), u64::from(state.line_count), proof.path, state.root)
        .map_err(|_| internal(here!()))
}

/// `RefHash(label, value)` with the hash of the suite of `crypto` into `out`, its first Nh bytes.
pub(super) fn reference(
    crypto: &dyn SuiteCrypto,
    label: Label,
    value: RefHashValue<'_>,
    out: &mut [u8; MAX_HASH_LENGTH],
) -> Result<(), Failure> {
    let hash = out.get_mut(..crypto.suite().lengths().hash).ok_or_else(|| internal(here!()))?;
    ref_hash(crypto, &RefHashInput { label, value }, hash).map_err(|_| internal(here!()))
}

/// Checks the records of a group member's group together and gives what the core keeps of it;
/// `None` if no record of a group was given (a new device, C.1).
///
/// The core holds the device key of `device_suite` whose public key is `device_public`.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD`, naming the rule broken, for a set that is not the group of a group
/// member: a record missing or of another suite, a group state of another Group or whose signature
/// does not verify, an own line without the device's key, of another display name or with
/// permissions it may not have, a host's line at another index or with a permission, a line that
/// does not lead to the signed root. `CPB_STATUS_INTERNAL` if the provider fails.
pub(crate) fn take_group(
    records: &GroupRecords<'_>,
    config: &Config,
    device_suite: CipherSuite,
    device_public: &[u8],
) -> Result<Option<HeldGroup>, Failure> {
    if records.is_empty() {
        return Ok(None);
    }
    // A group member holds its Group, its group state, its own line and the host's line (C.1).
    let (Some(group), Some(group_state), Some(own_line)) = (records.group, records.group_state, records.own_line)
    else {
        return Err(refused_set(Rule::None, here!()));
    };
    let refusal = |refusal: RecordRefusal| Failure::new(refusal.status, SECTION_RECORDS, here!());
    let (suite, group) = decode_group(group, config).map_err(refusal)?;
    let state_record = decode_group_state(group_state, config).map_err(refusal)?;
    let own_record = decode_own_line(own_line, config).map_err(refusal)?;
    if state_record.suite != suite || own_record.suite != suite || device_suite != suite {
        return Err(refused_set(Rule::CipherSuite, here!()));
    }
    // The three records of one group state carry one generation.
    if own_record.generation != state_record.generation {
        return Err(refused_set(Rule::None, here!()));
    }
    let (message, state, own) = (state_record.message, state_record.state, own_record.line);
    let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;

    // The group state, signed with the owner key of its Group (format 3.4, 6.1).
    check_follows_state(crypto, &state.group(), &group)?;
    let lengths = suite.lengths();
    let (to_be_signed, _) =
        split_signature(message, lengths.owner_signature).map_err(|_| refused_set(Rule::Length, here!()))?;
    verify_group_state(crypto, &state, message).map_err(|_| refused_set(Rule::Signature, here!()))?;

    // The own line: the device's key, its name, its permissions, its proof (format 5, 6.2).
    let own_index = own.line.proof.line_index;
    if own.line.line.member_key != device_public {
        return Err(refused_set(Rule::LineNotHeld, here!()));
    }
    own.line.check_permissions(Some(state.line_count)).map_err(|_| refused_set(Rule::Malformed, here!()))?;
    if !names_match(crypto, &state, &own, state_record.group_name.as_ref(), own_record.name.as_ref())? {
        return Err(refused_set(Rule::Malformed, here!()));
    }
    if !line_leads_to_root(crypto, &own, &state)? {
        return Err(refused_set(Rule::InclusionProof, here!()));
    }

    // The host's line (format 6.2). A host keeps the full group state it hosts (C.1): records of
    // a group member that name the device as host are a set the core takes only once it has left the
    // epoch of that group state, and with it the place of the host (format 11.6).
    let waits_for_state = state.group().epoch != group.epoch;
    let Some(host_line) = records.host_line.filter(|_| own_index != state.host || waits_for_state) else {
        return Err(refused_set(Rule::Host, here!()));
    };
    let host_record = decode_host_line(host_line, config).map_err(refusal)?;
    if host_record.suite != suite {
        return Err(refused_set(Rule::CipherSuite, here!()));
    }
    if host_record.generation != state_record.generation {
        return Err(refused_set(Rule::None, here!()));
    }
    let host = host_record.line;
    if host.line.proof.line_index != state.host {
        return Err(refused_set(Rule::Host, here!()));
    }
    host.line.line.check_host_line().map_err(|_| refused_set(Rule::Malformed, here!()))?;
    if !line_leads_to_root(crypto, &host, &state)? {
        return Err(refused_set(Rule::InclusionProof, here!()));
    }

    // The last group state certificate accepted, if it certifies this group state (format 6.7).
    let mut certificate = None;
    let mut group_state_hash = [0; MAX_HASH_LENGTH];
    reference(crypto, label::GROUP_STATE, RefHashValue::Bytes(to_be_signed), &mut group_state_hash)?;
    if let Some(bytes) = records.certificate_number {
        let (number_suite, number) = decode_certificate_number(bytes, config).map_err(refusal)?;
        if number_suite != suite {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        if group_state_hash.get(..lengths.hash) == Some(number.group_state_hash) {
            let mut hash = [0; MAX_HASH_LENGTH];
            hash.get_mut(..lengths.hash).ok_or_else(|| internal(here!()))?.copy_from_slice(number.certificate_hash);
            certificate = Some(AcceptedCertificate { host_number: number.host_number, hash });
        }
    }

    Ok(Some(HeldGroup {
        suite,
        epoch: group.epoch,
        state_epoch: state.group().epoch,
        group_state_number: state.group_state_number,
        host: state.host,
        line_count: state.line_count,
        own_index: Some(own_index),
        max_session_lifetime: state.max_session_lifetime,
        application_data_hash: held_data_hash(&state)?,
        group_state_hash,
        certificate,
        generation: state_record.generation,
        group_name: state_record.group_name.is_some(),
        own_name: own_record.name.is_some(),
        hosts: None,
    }))
}

/// Whether the names held hash to the hashes of `state` and of the own line `own`: the group's
/// name and the device's own, each if the core holds it (format 6.3).
///
/// # Errors
///
/// The provider fails, a defect.
pub(super) fn names_match(
    crypto: &dyn SuiteCrypto,
    state: &GroupState<'_>,
    own: &ReadLine<'_>,
    group_name: Option<&SaltedName<'_>>,
    own_name: Option<&SaltedName<'_>>,
) -> Result<bool, Failure> {
    let suite = crypto.suite();
    let hash = suite.lengths().hash;
    let mut name_hash = [0; MAX_HASH_LENGTH];
    if let Some(name) = group_name {
        reference(crypto, label::GROUP_NAME, RefHashValue::Written(&|sink| name.write(suite, sink)), &mut name_hash)?;
        if name_hash.get(..hash) != Some(state.group_name_hash) {
            return Ok(false);
        }
    }
    if let Some(name) = own_name {
        reference(crypto, label::DISPLAY_NAME, RefHashValue::Written(&|sink| name.write(suite, sink)), &mut name_hash)?;
        if name_hash.get(..hash) != Some(own.line.line.display_name_hash) {
            return Ok(false);
        }
    }
    Ok(true)
}
