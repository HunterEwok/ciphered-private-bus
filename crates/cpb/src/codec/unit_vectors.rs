// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The message vectors of `vectors/`: every vector is read as the receiver reads it, taken or
//! discarded as the vector says, with the check it names; what is taken is compared with the
//! value of the vector field by field and written back to the same bytes.
//!
//! Hashes and encapsulations in the vectors are random bytes of the right length: the vectors check how
//! bytes are read, not the cryptography. Their signatures are those of the keys of the file, which the
//! tests of the core check. The labels of the structures the core
//! builds itself are random stand-ins too; where the core writes the label the text fixes, the
//! comparison puts the vector's label in its place.

use core::fmt::Write as _;
use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::frame::read_whole;
use super::unit_samples::{Samples, VecSink, add, keep, list_of};
use super::*;

pub(crate) const VECTOR_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/format");

/// Characters of one byte written in hexadecimal.
const HEX_DIGITS_PER_BYTE: usize = 2;
/// The base of hexadecimal.
const HEX_RADIX: u32 = 16;

/// The names of the cipher suites (format 16.3).
fn suite_name(suite: CipherSuite) -> &'static str {
    match suite {
        CipherSuite::P256ChaCha20Poly1305Sha256 => "cpb_p256_chacha20poly1305_sha256",
        CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256 => "cpb_mldsa65_mldsa87_xwing_chacha20poly1305_sha256",
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256 => {
            "cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256"
        }
        CipherSuite::MlDsa87MlKem1024Aes256GcmSha384 => "cpb_mldsa87_mlkem1024_aes256gcm_sha384",
        CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 => "cpb_gost256_gost512_kuznyechikmgm_streebog256",
        CipherSuite::Sm2Sm4GcmSm3 => "cpb_sm2_sm4gcm_sm3",
    }
}

/// `GroupStateCertificate` to `group_state_certificate`: the names of format A.1 and A.2.
fn snake(camel: &str) -> String {
    let mut name = String::new();
    for character in camel.chars() {
        if character.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(character.to_ascii_lowercase());
    }
    name
}

/// `Malformed` to `CPB_CHECK_MALFORMED` (`api.md` A.6).
fn check_name(check: Check) -> String {
    format!("CPB_CHECK_{}", snake(&format!("{check:?}")).to_ascii_uppercase())
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

pub(crate) fn unhex(text: &str) -> &'static [u8] {
    assert_eq!(text.len() % HEX_DIGITS_PER_BYTE, 0, "hexadecimal of whole bytes");
    let bytes = (0..text.len())
        .step_by(HEX_DIGITS_PER_BYTE)
        .map(|at| u8::from_str_radix(&text[at..add(at, HEX_DIGITS_PER_BYTE)], HEX_RADIX).unwrap())
        .collect::<Vec<u8>>();
    keep(bytes)
}

/// The bytes of a vector: `bytes`, then `count` copies of `byte` where `then_repeated` is given.
fn bytes_with_repeats(vector: &Value) -> &'static [u8] {
    let written = unhex(vector["bytes"].as_str().unwrap());
    let Some(repeated) = vector.get("then_repeated") else {
        return written;
    };
    let byte = *unhex(repeated["byte"].as_str().unwrap()).first().unwrap();
    let count = usize::try_from(repeated["count"].as_u64().unwrap()).unwrap();
    let mut bytes = written.to_vec();
    bytes.resize(add(written.len(), count), byte);
    keep(bytes)
}

fn object(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(name, value)| (name.to_string(), value)).collect::<Map<_, _>>())
}

/// What a vector field holds, as the vectors write it (the `value` of `schema.json`).
trait Json {
    fn json(&self, suite: CipherSuite) -> Value;
}

impl Json for &[u8] {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(hex(self))
    }
}

impl<const N: usize> Json for [u8; N] {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(hex(self))
    }
}

macro_rules! json_numbers {
    ($($number:ty),*) => {
        $(impl Json for $number {
            fn json(&self, _suite: CipherSuite) -> Value {
                Value::from(*self)
            }
        })*
    };
}

json_numbers!(u8, u16, u32, u64);

impl Json for Number {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(self.get())
    }
}

impl Json for LineIndex {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(self.get())
    }
}

/// A flag is written as its byte (`end_of_transfer`, format 9.5).
impl Json for bool {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(u8::from(*self))
    }
}

impl Json for CipherSuite {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(suite_name(*self))
    }
}

macro_rules! json_by_name {
    ($($kind:ty),*) => {
        $(impl Json for $kind {
            fn json(&self, _suite: CipherSuite) -> Value {
                Value::from(snake(&format!("{self:?}")))
            }
        })*
    };
}

json_by_name!(MessageKind, PacketKind, Exchange, NamedParty);

impl Json for DisplayName<'_> {
    fn json(&self, _suite: CipherSuite) -> Value {
        Value::from(hex(self.0))
    }
}

impl Json for LineSet<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        object(vec![
            ("list", Value::Array(self.written_list().map(LineIndex::get).map(Value::from).collect())),
            ("runs", Value::Array(self.written_runs().map(|run| run.json(suite)).collect())),
            ("bitmap", Value::from(hex(self.written_bitmap()))),
        ])
    }
}

impl Json for InclusionProof<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        object(vec![
            ("line_index", self.line_index.json(suite)),
            ("path", Value::Array(self.path_hashes(suite).map(|hash| Value::from(hex(hash))).collect())),
        ])
    }
}

impl<'a, T: Element<'a> + Json> Json for List<'a, T> {
    fn json(&self, suite: CipherSuite) -> Value {
        Value::Array(self.iter().map(|element| element.unwrap().json(suite)).collect())
    }
}

/// A field that holds a whole announcement is a byte string (format 7.3).
impl Json for Announcement<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        let mut sink = VecSink::default();
        self.write(suite, &mut sink).unwrap();
        Value::from(hex(&sink.0))
    }
}

/// A structure: its fields by name, in the order of the format.
macro_rules! json_structure {
    ($($structure:ident { $($field:ident),* })*) => {
        $(impl Json for $structure<'_> {
            fn json(&self, suite: CipherSuite) -> Value {
                object(vec![$((stringify!($field), self.$field.json(suite))),*])
            }
        })*
    };
}

json_structure! {
    Group { confirming_key, epoch, recovery_key_hash }
    RecoveryKey { cipher_suite, public_key }
    SaltedName { salt, name }
    GroupStateLine { member_key, permissions, display_name_hash }
    ProvenLine { line, proof }
    NamedLine { line, name }
    ProvenKey { key, proof }
    KeyAbsenceProof { neighbors }
    AnnouncedSession { group, announcement }
}

impl Json for LineRun {
    fn json(&self, suite: CipherSuite) -> Value {
        object(vec![("first", self.first.json(suite)), ("count", self.count.json(suite))])
    }
}

/// The header of a message as a vector writes it: its length is that of the fields after it.
fn message_header<'a, T: Element<'a>>(message: &T, suite: CipherSuite, kind: MessageKind, minor_version: u8) -> Value {
    let mut counter = Counter::new();
    message.write(suite, &mut counter).unwrap();
    object(vec![
        ("major_version", Value::from(OWN_MAJOR_VERSION)),
        ("minor_version", Value::from(minor_version)),
        ("kind", kind.json(suite)),
        ("length", Value::from(counter.total().checked_sub(MESSAGE_HEADER_LENGTH).unwrap())),
    ])
}

/// A message: its header, then its fields. A tail of a later minor version is not a field the
/// receiver reads (format 3.3): it is in the bytes written back, not in the value.
macro_rules! json_message {
    ($($message:ident { $($field:ident),* })*) => {
        $(impl Json for $message<'_> {
            fn json(&self, suite: CipherSuite) -> Value {
                let mut fields = vec![("header", message_header(self, suite, MessageKind::$message, self.minor_version))];
                $(fields.push((stringify!($field), self.$field.json(suite)));)*
                object(fields)
            }
        })*
    };
}

json_message! {
    OwnerKeyConfirmation { cipher_suite, group, owner_key, confirming_signature }
    GroupState {
        owner_key_confirmation, group_state_number, host, max_session_lifetime, group_name_hash,
        application_data_hash, line_count, root, key_root, owner_signature
    }
    DisplayNames { group_name, member_names }
    FullGroupState { group_state, lines, display_names }
    OwnerKeyUpdate { cipher_suite, group, confirming_key, recovery_key_hash, owner_signature }
    GroupClosure { cipher_suite, group, closing_key, owner_signature }
    GroupStateCertificate {
        cipher_suite, group, group_state_number, host, host_number, suspended, revoked, host_signature
    }
    SessionAnnouncement { epoch, device, session_key, boot_count, device_signature }
    AddressedSessionAnnouncement {
        epoch, device, session_key, boot_count, addressee, addressee_session, encapsulation, device_signature
    }
    CopiedKeyEvidence { cipher_suite, device_key, first, second }
    BootstrappingCode { code_secret, cipher_suite, group, host }
    BootstrappingCodeNamedDevice { code_secret, cipher_suite, group, host, new_device }
    BootstrappingCodeFromDevice { code_secret, new_device }
    NewDeviceAnnouncement { device_key, session_key, boot_count, code_number, binder, device_signature }
    BootstrapHostAnnouncement {
        cipher_suite, group, device_key, session_key, boot_count, code_number, addressee, addressee_session,
        encapsulation, device_signature
    }
    BootstrapDeviceAnnouncement {
        device, session_key, boot_count, code_number, addressee, addressee_session, encapsulation, device_signature
    }
    HostLine { owner_key_updates, group_state, host_line, own_line, own_absence }
    AnnouncementWithLine { group_state_epoch, group_state_number, line, announcement }
    ShortCodeAnnouncement { device_key, session_key, boot_count, pbkdf_salt, pbkdf_iterations, device_signature }
    ShortCodeHostAnnouncement {
        cipher_suite, group, device_key, session_key, boot_count, addressee, addressee_session, encapsulation,
        share_p, device_signature
    }
    ShortCodeDeviceAnnouncement {
        device, session_key, boot_count, addressee, addressee_session, encapsulation, share_v, confirm_v,
        device_signature
    }
    ShortCodeConfirmation { addressee, addressee_session, confirm_p }
    KeyNotInGroup { device, session }
    ShortCodeDeviceConfirmation { addressee, addressee_session, confirm_b, device_signature }
    GroupCopy { cipher_suite, owner_key_updates, full_group_state, recovery_key_proof }
    RecoveryKeyProof { cipher_suite, group, owner_signature }
}

/// `announcement` of an `AnnouncementWithState` is a byte string that holds a whole
/// `SessionAnnouncement` (format 7.6).
impl Json for AnnouncementWithState<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        let mut announcement = VecSink::default();
        self.announcement.write(suite, &mut announcement).unwrap();
        object(vec![
            ("header", message_header(self, suite, MessageKind::AnnouncementWithState, self.minor_version)),
            ("group_state", self.group_state.json(suite)),
            ("line", self.line.json(suite)),
            ("announcement", Value::from(hex(&announcement.0))),
        ])
    }
}

impl Json for Packet<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        let header = object(vec![
            ("major_version", Value::from(OWN_MAJOR_VERSION)),
            ("minor_version", self.header.minor_version.json(suite)),
            ("kind", MessageKind::Packet.json(suite)),
            ("key_pointer", self.header.key_pointer.json(suite)),
            ("sequence_number", self.header.sequence_number.json(suite)),
        ]);
        object(vec![("header", header), ("sealed", self.sealed.json(suite))])
    }
}

impl Json for AnyMessage<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        match self {
            Self::GroupState(message) => message.json(suite),
            Self::OwnerKeyConfirmation(message) => message.json(suite),
            Self::FullGroupState(message) => message.json(suite),
            Self::DisplayNames(message) => message.json(suite),
            Self::GroupClosure(message) => message.json(suite),
            Self::OwnerKeyUpdate(message) => message.json(suite),
            Self::GroupStateCertificate(message) => message.json(suite),
            Self::SessionAnnouncement(message) => message.json(suite),
            Self::AddressedSessionAnnouncement(message) => message.json(suite),
            Self::CopiedKeyEvidence(message) => message.json(suite),
            Self::BootstrappingCode(message) => message.json(suite),
            Self::BootstrappingCodeNamedDevice(message) => message.json(suite),
            Self::BootstrappingCodeFromDevice(message) => message.json(suite),
            Self::NewDeviceAnnouncement(message) => message.json(suite),
            Self::BootstrapHostAnnouncement(message) => message.json(suite),
            Self::BootstrapDeviceAnnouncement(message) => message.json(suite),
            Self::Packet(message) => message.json(suite),
            Self::HostLine(message) => message.json(suite),
            Self::AnnouncementWithLine(message) => message.json(suite),
            Self::ShortCodeAnnouncement(message) => message.json(suite),
            Self::ShortCodeHostAnnouncement(message) => message.json(suite),
            Self::ShortCodeDeviceAnnouncement(message) => message.json(suite),
            Self::ShortCodeConfirmation(message) => message.json(suite),
            Self::KeyNotInGroup(message) => message.json(suite),
            Self::AnnouncementWithState(message) => message.json(suite),
            Self::ShortCodeDeviceConfirmation(message) => message.json(suite),
            Self::GroupCopy(message) => message.json(suite),
            Self::RecoveryKeyProof(message) => message.json(suite),
        }
    }
}

/// A packet content: its packet kind, then its fields.
macro_rules! content_fields {
    ($content:expr, $suite:expr, $kind:expr; $($field:ident),*) => {
        object(vec![("packet_kind", $kind.json($suite)) $(, (stringify!($field), $content.$field.json($suite)))*])
    };
}

impl Json for PacketContent<'_> {
    fn json(&self, suite: CipherSuite) -> Value {
        let kind = self.kind();
        match self {
            Self::Setup(content) => content_fields!(content, suite, kind;
                group_state_number, transfer_number, max_transfer_length, application_protocol),
            Self::Data(content) => content_fields!(content, suite, kind;
                group_state_number, transfer_number, packet_number, end_of_transfer, payload),
            Self::Certificate(content) => content_fields!(content, suite, kind; group_state_certificate),
            Self::GroupStateUpdate(content) => content_fields!(content, suite, kind;
                group_state_number, owner_key_updates, group_state, group_name, host_line, own_line, own_absence,
                group_state_certificate),
            Self::Bootstrap(content) => content_fields!(content, suite, kind; group_state, host_line, host_line_proof),
            Self::BootstrapAck(content) => content_fields!(content, suite, kind; proposed_display_name),
            Self::UpdateUnavailable(_) => content_fields!((), suite, kind;),
            Self::StateRequest(content) => content_fields!(content, suite, kind; group_state_number),
            Self::Line(content) => content_fields!(content, suite, kind; group_state_number, line),
            Self::Evidence(content) => content_fields!(content, suite, kind; evidence),
            Self::DisplayName(content) => {
                content_fields!(content, suite, kind; group_state_number, named_party, name)
            }
        }
    }
}

/// One vector of a file.
struct Vector<'v> {
    id: &'v str,
    read_as: &'v str,
    structure: Option<&'v str>,
    bytes: &'static [u8],
    accept: bool,
    value: Option<&'v Value>,
    /// Whether the bytes end in repeated bytes: the vector then gives no value, and the reading
    /// is checked by the bytes written back.
    repeated: bool,
    check: Option<&'v str>,
}

impl<'v> Vector<'v> {
    fn new(vector: &'v Value) -> Self {
        let text = |name: &str| vector[name].as_str().unwrap();
        assert_eq!(vector["receiver_minor_version"].as_u64(), Some(u64::from(OWN_MINOR_VERSION)));
        Self {
            id: text("id"),
            read_as: text("read_as"),
            structure: vector["type"].as_str(),
            bytes: bytes_with_repeats(vector),
            repeated: vector.get("then_repeated").is_some(),
            accept: match text("outcome") {
                "accept" => true,
                "discard" => false,
                other => panic!("outcome {other}"),
            },
            value: vector.get("value"),
            check: vector["check"].as_str(),
        }
    }
}

/// What the codec did with the bytes of a vector: its reading and its bytes written back, or the
/// check it names.
type Reading = Result<(Value, Vec<u8>), Check>;

fn reading<T: Json>(result: Result<T, DecodeError>, suite: CipherSuite, write: impl Fn(&T, &mut VecSink)) -> Reading {
    let value = result.map_err(|error| error.check)?;
    let mut sink = VecSink::default();
    write(&value, &mut sink);
    Ok((value.json(suite), sink.0))
}

fn read_element<T: Element<'static> + Json>(bytes: &'static [u8], suite: CipherSuite) -> Reading {
    reading(read_whole::<T>(bytes, suite), suite, |value, sink| value.write(suite, sink).unwrap())
}

/// The checks of a message that the core makes with working memory of its own, after reading it
/// (format 6.2: no two lines of a `FullGroupState` with one key, alone or in a `GroupCopy`).
fn with_checks_of_the_core(
    message: &AnyMessage<'static>,
    suite: CipherSuite,
) -> Result<AnyMessage<'static>, DecodeError> {
    let full = match message {
        AnyMessage::FullGroupState(full) => full,
        AnyMessage::GroupCopy(copy) => &copy.full_group_state,
        _ => return Ok(*message),
    };
    let mut order = vec![0; full.lines.len()];
    full.check_distinct_member_keys(suite, &mut order).unwrap()?;
    Ok(*message)
}

/// Lines of a group state that hold one key.
const LINES_WITH_ONE_KEY: usize = 2;

#[test]
fn the_checks_of_the_core_refuse_a_key_held_by_two_lines_in_every_message_with_a_full_group_state() {
    let samples = Samples::new(CipherSuite::P256ChaCha20Poly1305Sha256);
    let suite = samples.suite;
    let full_group_state = FullGroupState {
        group_state: samples.group_state(u16::try_from(LINES_WITH_ONE_KEY).unwrap()),
        lines: list_of(suite, &[samples.line(); LINES_WITH_ONE_KEY], MAX_MEMBER_LIST_ELEMENTS),
        display_names: DisplayNames {
            member_names: list_of(suite, &[Samples::salted_name(1); LINES_WITH_ONE_KEY], MAX_MEMBER_LIST_ELEMENTS),
            ..samples.display_names(1)
        },
        ..samples.full_group_state()
    };
    let group_copy = GroupCopy { full_group_state, ..samples.group_copy(0) };
    for message in [AnyMessage::FullGroupState(full_group_state), AnyMessage::GroupCopy(group_copy)] {
        // The reading alone takes the message: the keys are compared with working memory of the core.
        let mut bytes = VecSink::default();
        message.encode(suite, &mut bytes).unwrap();
        assert_eq!(AnyMessage::decode(keep(bytes.0), suite), Ok(message));
        assert_eq!(with_checks_of_the_core(&message, suite).unwrap_err().check, Check::Malformed);
    }
}

/// Reads the bytes of a vector the way its `read_as` says.
fn read(vector: &Vector<'_>, suite: CipherSuite) -> Option<Reading> {
    let bytes = vector.bytes;
    Some(match (vector.read_as, vector.structure) {
        ("message", _) => reading(
            AnyMessage::decode(bytes, suite).and_then(|message| with_checks_of_the_core(&message, suite)),
            suite,
            |message, sink| message.encode(suite, sink).unwrap(),
        ),
        ("packet_content", _) => {
            reading(PacketContent::decode(bytes, suite), suite, |content, sink| content.encode(suite, sink).unwrap())
        }
        ("structure", Some("Group")) => read_element::<Group<'_>>(bytes, suite),
        ("structure", Some("LineRun")) => read_element::<LineRun>(bytes, suite),
        ("structure", Some("LineSet")) => {
            let mut reader = Reader::new(bytes);
            let result = LineSet::read(&mut reader).and_then(|set| {
                if reader.is_empty() { Ok(set) } else { Err(DecodeError::new(Check::Length, LINE_SET_END)) }
            });
            reading(result, suite, |set, sink| set.write(sink).unwrap())
        }
        ("structure", Some("SaltedName")) => read_element::<SaltedName<'_>>(bytes, suite),
        ("structure", Some("GroupStateLine")) => read_element::<GroupStateLine<'_>>(bytes, suite),
        ("structure", Some("InclusionProof")) => read_element::<InclusionProof<'_>>(bytes, suite),
        ("structure", Some("ProvenLine")) => read_element::<ProvenLine<'_>>(bytes, suite),
        ("structure", Some("RecoveryKey")) => read_element::<RecoveryKey<'_>>(bytes, suite),
        ("structure", Some("ProvenKey")) => read_element::<ProvenKey<'_>>(bytes, suite),
        ("structure", Some("KeyAbsenceProof")) => read_element::<KeyAbsenceProof<'_>>(bytes, suite),
        ("structure", Some("AnnouncedSession")) => read_element::<AnnouncedSession<'_>>(bytes, suite),
        ("structure", Some("NamedLine")) => read_element::<NamedLine<'_>>(bytes, suite),
        _ => return None,
    })
}

const LINE_SET_END: Place = Place::new("LineSet", "end", "5");

fn bytes_of(value: &Value) -> &'static [u8] {
    unhex(value.as_str().unwrap())
}

fn number<T: TryFrom<u64>>(value: &Value) -> T
where
    T::Error: core::fmt::Debug,
{
    T::try_from(value.as_u64().unwrap()).unwrap()
}

fn suite_of(value: &Value) -> CipherSuite {
    let name = value.as_str().unwrap();
    REGISTERED_SUITES.into_iter().find(|suite| suite_name(*suite) == name).unwrap()
}

fn kind_of(value: &Value) -> MessageKind {
    let name = value.as_str().unwrap();
    MessageKind::ALL.iter().copied().find(|kind| snake(&format!("{kind:?}")) == name).unwrap()
}

pub(crate) fn group_of(value: &Value) -> Group<'static> {
    Group {
        confirming_key: bytes_of(&value["confirming_key"]),
        epoch: number(&value["epoch"]),
        recovery_key_hash: bytes_of(&value["recovery_key_hash"]),
    }
}

/// `bytes` with the label the core writes, `fixed`, replaced by `label`: a one-byte length and
/// the label start each structure that carries one (format 10.1, 10.3, 10.4, 8.6). The
/// vectors give each structure a label of their own to check its form; the labels of the core
/// are checked against the text by `labels_are_those_of_the_text`.
fn with_label(bytes: &[u8], fixed: Label, label: &[u8]) -> Vec<u8> {
    let fixed = fixed.bytes();
    let mut written = vec![u8::try_from(fixed.len()).unwrap()];
    written.extend_from_slice(fixed);
    assert!(bytes.starts_with(&written), "the core writes its own label first");
    let mut replaced = vec![u8::try_from(label.len()).unwrap()];
    replaced.extend_from_slice(label);
    replaced.extend_from_slice(&bytes[written.len()..]);
    replaced
}

/// Builds a structure the core writes itself (`read_as` structure) from the value of the vector.
fn build(name: &str, value: &Value, suite: CipherSuite) -> Option<Vec<u8>> {
    let mut sink = VecSink::default();
    match name {
        "SignatureContent" => {
            SignatureContentPrefix { cipher_suite: suite_of(&value["cipher_suite"]), group: group_of(&value["group"]) }
                .write(&mut sink)
                .unwrap();
            sink.0.extend_from_slice(bytes_of(&value["to_be_signed"]));
        }
        "NewDeviceContentNamed" => {
            assert_eq!(value["no_suite"], "reserved");
            NewDeviceContentNamed {
                code_kind: kind_of(&value["code_kind"]),
                cipher_suite: suite_of(&value["cipher_suite"]),
                group: group_of(&value["group"]),
            }
            .write(&mut sink)
            .unwrap();
            sink.0.extend_from_slice(bytes_of(&value["to_be_signed"]));
        }
        "NewDeviceContentUnnamed" => {
            assert_eq!(value["no_suite"], "reserved");
            NewDeviceContentUnnamed { code_kind: kind_of(&value["code_kind"]) }.write(&mut sink).unwrap();
            sink.0.extend_from_slice(bytes_of(&value["to_be_signed"]));
        }
        "ShortCodeContext" => {
            let context =
                ShortCodeContext { cipher_suite: suite_of(&value["cipher_suite"]), group: group_of(&value["group"]) };
            // A suite without the short code has no such context: the codec refuses to write it,
            // and the empty bytes then differ from the vector's.
            if context.write(&mut sink).is_err() {
                return Some(Vec::new());
            }
            return Some(with_label(&sink.0, label::SHORT_CODE, bytes_of(&value["label"])));
        }
        "KDFLabel" => {
            KdfLabel {
                length: number(&value["length"]),
                label: label::PACKET_KEY,
                context: KdfContext::Bytes(bytes_of(&value["context"])),
            }
            .write(&mut sink)
            .unwrap();
            let length_field = sink.0.split_off(size_of::<u16>());
            let relabeled = with_label(&length_field, label::PACKET_KEY, bytes_of(&value["label"]));
            sink.0.extend_from_slice(&relabeled);
        }
        "KeyContext" => {
            let exchange = Exchange::ALL
                .iter()
                .copied()
                .find(|exchange| Some(snake(&format!("{exchange:?}")).as_str()) == value["exchange"].as_str())
                .unwrap();
            KeyContext {
                exchange,
                cipher_suite: suite_of(&value["cipher_suite"]),
                group: group_of(&value["group"]),
                sender: bytes_of(&value["sender"]),
                sender_session: bytes_of(&value["sender_session"]),
                sender_boot_count: Number::of(number(&value["sender_boot_count"])),
                sender_encapsulation: bytes_of(&value["sender_encapsulation"]),
                receiver: bytes_of(&value["receiver"]),
                receiver_session: bytes_of(&value["receiver_session"]),
                receiver_boot_count: Number::of(number(&value["receiver_boot_count"])),
                receiver_encapsulation: bytes_of(&value["receiver_encapsulation"]),
            }
            .write(&mut sink)
            .unwrap();
        }
        "BinderInput" => {
            BinderInput {
                device_key: bytes_of(&value["device_key"]),
                session_key: bytes_of(&value["session_key"]),
                boot_count: Number::of(number(&value["boot_count"])),
            }
            .write(suite, &mut sink)
            .unwrap();
            return Some(with_label(&sink.0, label::BINDER, bytes_of(&value["label"])));
        }
        "RefHashInput" => {
            RefHashInput { label: label::KEY_REFERENCE, value: RefHashValue::Bytes(bytes_of(&value["value"])) }
                .write(&mut sink)
                .unwrap();
            return Some(with_label(&sink.0, label::KEY_REFERENCE, bytes_of(&value["label"])));
        }
        _ => return None,
    }
    Some(sink.0)
}

/// What one file showed: the vectors that disagree with the codec, and for each discard without a
/// check named by the text, the check the codec named.
#[derive(Default)]
struct Outcome {
    disagreements: Vec<String>,
    named_where_the_text_names_none: BTreeMap<String, usize>,
    vectors: usize,
}

fn run_vector(vector: &Vector<'_>, suite: CipherSuite, outcome: &mut Outcome) -> Result<(), String> {
    if let Some(reading) = read(vector, suite) {
        return match (vector.accept, reading) {
            (true, Ok((value, written))) => {
                match vector.value {
                    Some(expected) if &value != expected => return Err(format!("read {value}\nexpected {expected}")),
                    Some(_) => {}
                    None if vector.repeated => {}
                    None => return Err("an accepted vector without a value".to_string()),
                }
                if written != vector.bytes {
                    return Err(format!("written back as {}", hex(&written)));
                }
                Ok(())
            }
            (true, Err(check)) => Err(format!("discarded with {}", check_name(check))),
            (false, Ok((value, _))) => Err(format!("taken as {value}")),
            (false, Err(check)) => match vector.check {
                Some(expected) if check_name(check) != expected => {
                    Err(format!("discarded with {}, the text names {expected}", check_name(check)))
                }
                Some(_) => Ok(()),
                None => {
                    let count = outcome.named_where_the_text_names_none.entry(check_name(check)).or_default();
                    *count = add(*count, 1);
                    Ok(())
                }
            },
        };
    }
    let name = vector.structure.ok_or("a structure without a name")?;
    let value = vector.value.ok_or("a built structure without a value")?;
    let built = build(name, value, suite).ok_or_else(|| format!("no structure {name} in the codec"))?;
    match (vector.accept, built == vector.bytes) {
        (true, true) => Ok(()),
        (true, false) => Err(format!("built as {}", hex(&built))),
        (false, _) => Err("a built structure the vector discards".to_string()),
    }
}

/// How much of a disagreement is shown.
const SHOWN_CHARACTERS: usize = 300;

fn run_file(name: &str) -> Outcome {
    let path = format!("{VECTOR_DIRECTORY}/{name}.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let suite_value =
        u16::from_str_radix(file["cipher_suite"].as_str().unwrap().trim_start_matches("0x"), HEX_RADIX).unwrap();
    let suite = CipherSuite::from_value(suite_value).unwrap();
    let mut outcome = Outcome::default();
    for raw in file["vectors"].as_array().unwrap() {
        let vector = Vector::new(raw);
        outcome.vectors = add(outcome.vectors, 1);
        if let Err(problem) = run_vector(&vector, suite, &mut outcome) {
            let shown: String = problem.chars().take(SHOWN_CHARACTERS).collect();
            outcome.disagreements.push(format!("{name} {}: {shown}", vector.id));
        }
    }
    outcome
}

fn check_file(name: &str) {
    let outcome = run_file(name);
    assert!(outcome.vectors > 0);
    println!(
        "{name}: {} vectors; checks named where the text names none: {:?}",
        outcome.vectors, outcome.named_where_the_text_names_none
    );
    assert!(
        outcome.disagreements.is_empty(),
        "{} of {} vectors disagree:\n{}",
        outcome.disagreements.len(),
        outcome.vectors,
        outcome.disagreements.join("\n")
    );
}

#[test]
fn vectors_of_suite_0x0001() {
    check_file("0x0001");
}

#[test]
fn vectors_of_suite_0x0002() {
    check_file("0x0002");
}

#[test]
fn vectors_of_suite_0x0003() {
    check_file("0x0003");
}

#[test]
fn vectors_of_suite_0x0004() {
    check_file("0x0004");
}

#[test]
fn vectors_of_suite_0x0005() {
    check_file("0x0005");
}

#[test]
fn vectors_of_suite_0x0006() {
    check_file("0x0006");
}
