// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group a group member holds: the records `CPB_RECORD_GROUP` (3), `CPB_RECORD_GROUP_STATE` (4),
//! `CPB_RECORD_OWN_LINE` (5), `CPB_RECORD_HOST_LINE` (6) and `CPB_RECORD_CERTIFICATE_NUMBER` (7),
//! their lengths, and the checks the core makes before it takes them (`api.md` 5.2, A.4; format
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
//! and [`TAIL_ALLOWANCE`] more (format 3.3).

use crate::codec::{
    CipherSuite, DecodeError, Element, EncodeError, Group, GroupState, GroupStateLine, InclusionProof, Label,
    MAX_DISPLAY_NAME_LENGTH, MAX_MEMBERS, MAX_PATH_HASHES, MESSAGE_HEADER_LENGTH, Place, ProvenLine, Reader,
    RefHashInput, RefHashValue, SALT_LENGTH, SaltedName, Sink, SliceWriter, bitmap_length, label, split_signature,
};
use crate::crypto::schedule::ref_hash;
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::signed::verify_signed;
use crate::status::Status;
use crate::tree::{leaf_hash, proves_inclusion, written_leaf_hash};

use super::config::Config;
use super::failure::{Failure, SECTION_RECORDS, here};
use super::log::MAX_HASH_LENGTH;
use super::names::{RecordKind, Rule};
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal, current_form};

/// The form of `CPB_RECORD_GROUP` that this library writes.
pub const GROUP_FORM: u16 = 1;
/// The form of `CPB_RECORD_GROUP_STATE` that this library writes.
pub const GROUP_STATE_FORM: u16 = 1;
/// The form of `CPB_RECORD_OWN_LINE` that this library writes.
pub const OWN_LINE_FORM: u16 = 1;
/// The form of `CPB_RECORD_HOST_LINE` that this library writes.
pub const HOST_LINE_FORM: u16 = 1;
/// The form of `CPB_RECORD_CERTIFICATE_NUMBER` that this library writes.
pub const CERTIFICATE_NUMBER_FORM: u16 = 1;

/// Bytes of the tail of a later minor version (format 3.3) that the core holds beyond the largest
/// message of a kind in this minor version, wherever it holds a message whole: the group state it
/// keeps, the buffer of a message being received, an owner key update. The text sets no limit to a
/// tail; a message that does not fit is not taken, and its log record names `CPB_CHECK_CAPACITY`.
pub const TAIL_ALLOWANCE: usize = 0;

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
pub const EMPTY_LINE_SET: usize = LINE_SET_LISTS * TWO_BYTE_LENGTH;

/// Bytes of the longest `SaltedName` (format 5).
pub const LONGEST_SALTED_NAME: usize = SALT_LENGTH + DISPLAY_NAME_LENGTH_FIELD + MAX_DISPLAY_NAME_LENGTH;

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
pub fn group_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.owner_key.saturating_add(EPOCH_FIELD).saturating_add(lengths.hash)
}

/// Bytes of a `GroupState` of `suite` in this minor version, without a tail (format 6.1, 13.4).
#[must_use]
pub fn group_state_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [
        SUITE_FIELD,
        group_length(suite),
        NUMBER_FIELD,
        LINE_INDEX_FIELD,
        NUMBER_FIELD,
        lengths.hash,
        LINE_INDEX_FIELD,
        lengths.hash,
        lengths.hash,
        lengths.owner_signature,
    ]
    .into_iter()
    .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest `LineSet`: the three lengths and the bitmap of `max_members` lines, which
/// no other form exceeds (format 5).
#[must_use]
pub fn longest_line_set() -> usize {
    LINE_SET_LISTS.saturating_mul(TWO_BYTE_LENGTH).saturating_add(bitmap_length(MAX_MEMBERS))
}

/// Bytes of the longest `GroupStateLine` of `suite` (format 6.2, 13.4).
#[must_use]
pub fn longest_line(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    lengths.device_key.saturating_add(longest_line_set()).saturating_add(lengths.hash)
}

/// Bytes of the longest `InclusionProof` of `suite`: `max_path_hashes` hashes (format 6.2, 13.4).
#[must_use]
pub fn longest_proof(suite: CipherSuite) -> usize {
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
pub fn group_record_length(suite: CipherSuite) -> usize {
    with_header(group_length(suite))
}

/// Bytes of the longest record of a group state of `suite`.
#[must_use]
pub fn longest_group_state_record(suite: CipherSuite) -> usize {
    with_header(group_state_length(suite).saturating_add(TAIL_ALLOWANCE))
}

/// Bytes of the longest record of the device's own line of `suite`.
#[must_use]
pub fn longest_own_line_record(suite: CipherSuite) -> usize {
    with_header(longest_line(suite).saturating_add(longest_proof(suite)).saturating_add(LONGEST_SALTED_NAME))
}

/// Bytes of the longest record of the host's line of `suite`.
#[must_use]
pub fn longest_host_line_record(suite: CipherSuite) -> usize {
    with_header(longest_line(suite).saturating_add(longest_proof(suite)))
}

/// Bytes of the record of the host number and the hash of a group state certificate of `suite`.
#[must_use]
pub fn certificate_number_record_length(suite: CipherSuite) -> usize {
    let hash = suite.lengths().hash;
    with_header(hash.saturating_add(NUMBER_FIELD).saturating_add(hash))
}

/// The longest record of a group member's group with `suite`.
#[must_use]
pub fn longest_group_record(suite: CipherSuite) -> usize {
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
pub struct CertificateNumber<'a> {
    /// `RefHash("CPB group state", to_be_signed)` of the group state certified.
    pub group_state_hash: &'a [u8],
    /// `host_number`.
    pub host_number: u32,
    /// `RefHash("CPB group state certificate", to_be_signed)` of the group state certificate.
    pub certificate_hash: &'a [u8],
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

/// Reads the record of the Group whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the fields.
pub fn decode_group<'a>(bytes: &'a [u8], config: &Config) -> Result<(CipherSuite, Group<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, GROUP_RECORD, config)?;
    let group = Group::read(&mut reader, suite).map_err(refused)?;
    close(&reader)?;
    Ok((suite, group))
}

/// Reads the record of a group state whose header is checked: the suite, the whole message as it
/// came, and the message read.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a group state that is malformed, longer than the core holds, or
/// followed by other bytes.
pub fn decode_group_state<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, &'a [u8], GroupState<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, GROUP_STATE_RECORD, config)?;
    let message = reader.take_rest();
    if message.len() > group_state_length(suite).saturating_add(TAIL_ALLOWANCE) {
        return Err(RecordRefusal::invalid("group_state"));
    }
    let mut fields = Reader::new(message);
    let state = GroupState::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok((suite, message, state))
}

/// A line read from a record, with the bytes it was read from: the leaf of the tree of lines is
/// hashed from them (format 6.2). The reader takes one encoding of each line, so these are the
/// bytes the group owner's tool hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadLine<'a> {
    /// The line with its proof.
    pub line: ProvenLine<'a>,
    /// The encoded `GroupStateLine`.
    pub encoded: &'a [u8],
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
/// display name.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a field out of its range or a length other than that of the
/// fields.
pub fn decode_own_line<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, ReadLine<'a>, SaltedName<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, OWN_LINE_RECORD, config)?;
    let line = read_line(&mut reader, suite)?;
    let name = SaltedName::read(&mut reader, suite).map_err(refused)?;
    close(&reader)?;
    Ok((suite, line, name))
}

/// Reads the record of the host's line whose header is checked.
///
/// # Errors
///
/// As [`decode_own_line`].
pub fn decode_host_line<'a>(bytes: &'a [u8], config: &Config) -> Result<(CipherSuite, ReadLine<'a>), RecordRefusal> {
    let (mut reader, suite) = open(bytes, HOST_LINE_RECORD, config)?;
    let line = read_line(&mut reader, suite)?;
    close(&reader)?;
    Ok((suite, line))
}

/// Reads the record of the host number and the hash of a group state certificate whose header is
/// checked.
///
/// # Errors
///
/// As [`decode_group`].
pub fn decode_certificate_number<'a>(
    bytes: &'a [u8],
    config: &Config,
) -> Result<(CipherSuite, CertificateNumber<'a>), RecordRefusal> {
    let record = CERTIFICATE_NUMBER_RECORD;
    let (mut reader, suite) = open(bytes, record, config)?;
    let hash = suite.lengths().hash;
    let number = CertificateNumber {
        group_state_hash: reader.bytes(hash, place(record, "group_state_hash")).map_err(refused)?,
        host_number: reader.u32(place(record, "host_number")).map_err(refused)?,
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
pub fn encode_group_record(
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

/// Writes the record of the host number and the hash of a group state certificate.
///
/// # Errors
///
/// As [`encode_group_record`].
pub fn encode_certificate_number(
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
            sink.put(&number.host_number.to_be_bytes(), place(record, "host_number"))?;
            sink.put(number.certificate_hash, place(record, "certificate_hash"))
        },
        out,
    )
}

/// The records of a group member's group as given back; `None` for one not given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupRecords<'a> {
    /// `CPB_RECORD_GROUP`.
    pub group: Option<&'a [u8]>,
    /// `CPB_RECORD_GROUP_STATE`.
    pub group_state: Option<&'a [u8]>,
    /// `CPB_RECORD_OWN_LINE`.
    pub own_line: Option<&'a [u8]>,
    /// `CPB_RECORD_HOST_LINE`.
    pub host_line: Option<&'a [u8]>,
    /// `CPB_RECORD_CERTIFICATE_NUMBER`.
    pub certificate_number: Option<&'a [u8]>,
}

impl GroupRecords<'_> {
    /// Whether no record of the group was given.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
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
pub struct AcceptedCertificate {
    /// `host_number`.
    pub host_number: u32,
    /// The hash, its first Nh bytes.
    pub hash: [u8; MAX_HASH_LENGTH],
}

/// What the core keeps in its own structure of the group it holds; the records stay in their
/// areas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldGroup {
    /// The cipher suite of the group.
    pub suite: CipherSuite,
    /// The epoch of the group state.
    pub epoch: u16,
    /// `group_state_number`.
    pub group_state_number: u32,
    /// `host`: the line index of the host.
    pub host: u16,
    /// `line_count`.
    pub line_count: u16,
    /// The device's own line index.
    pub own_index: u16,
    /// `max_session_lifetime`, in seconds.
    pub max_session_lifetime: u32,
    /// `RefHash("CPB group state", to_be_signed)` of the group state, its first Nh bytes.
    pub group_state_hash: [u8; MAX_HASH_LENGTH],
    /// The last group state certificate accepted for this group state, if any.
    pub certificate: Option<AcceptedCertificate>,
}

impl HeldGroup {
    /// Whether the device is the host of the group state it holds.
    #[must_use]
    pub const fn is_host(&self) -> bool {
        self.own_index == self.host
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
pub fn proven_line_leads_to_root(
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
pub fn take_group(
    records: &GroupRecords<'_>,
    config: &Config,
    device_suite: CipherSuite,
    device_public: &[u8],
) -> Result<Option<HeldGroup>, Failure> {
    if records.is_empty() {
        return Ok(None);
    }
    // A group member holds its Group, its group state and its own line (C.1); the host's line too
    // unless it is the host.
    let (Some(group), Some(group_state), Some(own_line)) = (records.group, records.group_state, records.own_line)
    else {
        return Err(refused_set(Rule::None, here!()));
    };
    let refusal = |refusal: RecordRefusal| Failure::new(refusal.status, SECTION_RECORDS, here!());
    let (suite, group) = decode_group(group, config).map_err(refusal)?;
    let (state_suite, message, state) = decode_group_state(group_state, config).map_err(refusal)?;
    let (line_suite, own, name) = decode_own_line(own_line, config).map_err(refusal)?;
    if state_suite != suite || line_suite != suite || device_suite != suite {
        return Err(refused_set(Rule::CipherSuite, here!()));
    }
    let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;

    // The group state: of the Group the device holds, signed with its owner key (format 3.4, 6.1).
    if state.group != group {
        return Err(refused_set(Rule::Epoch, here!()));
    }
    let lengths = suite.lengths();
    let (to_be_signed, signature) =
        split_signature(message, lengths.owner_signature).map_err(|_| refused_set(Rule::Length, here!()))?;
    verify_signed(crypto, Signer::Owner, group.owner_key, &group, to_be_signed, signature)
        .map_err(|_| refused_set(Rule::Signature, here!()))?;

    // The own line: the device's key, its name, its permissions, its proof (format 5, 6.2).
    let own_index = own.line.proof.line_index;
    if own.line.line.member_key != device_public {
        return Err(refused_set(Rule::LineNotHeld, here!()));
    }
    own.line.check_permissions(Some(state.line_count)).map_err(|_| refused_set(Rule::Malformed, here!()))?;
    let mut name_hash = [0; MAX_HASH_LENGTH];
    reference(crypto, label::DISPLAY_NAME, RefHashValue::Written(&|sink| name.write(suite, sink)), &mut name_hash)?;
    if name_hash.get(..lengths.hash) != Some(own.line.line.display_name_hash) {
        return Err(refused_set(Rule::Malformed, here!()));
    }
    if !line_leads_to_root(crypto, &own, &state)? {
        return Err(refused_set(Rule::InclusionProof, here!()));
    }

    // The host's line, unless the device is the host (format 6.2).
    match (own_index == state.host, records.host_line) {
        (true, None) => {}
        (false, Some(host_line)) => {
            let (host_suite, host) = decode_host_line(host_line, config).map_err(refusal)?;
            if host_suite != suite {
                return Err(refused_set(Rule::CipherSuite, here!()));
            }
            if host.line.proof.line_index != state.host {
                return Err(refused_set(Rule::Host, here!()));
            }
            host.line.line.check_host_line().map_err(|_| refused_set(Rule::Malformed, here!()))?;
            if !line_leads_to_root(crypto, &host, &state)? {
                return Err(refused_set(Rule::InclusionProof, here!()));
            }
        }
        (true, Some(_)) | (false, None) => return Err(refused_set(Rule::Host, here!())),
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
        group_state_number: state.group_state_number,
        host: state.host,
        line_count: state.line_count,
        own_index,
        max_session_lifetime: state.max_session_lifetime,
        group_state_hash,
        certificate,
    }))
}
