// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every limit of the format that the codec checks, at its boundary: the last value allowed is
//! read and written, the next one is refused with the check the text names (format 2.2, 3, 5,
//! 6, 8, 9, 11, 13.1).

use super::frame::{Extent, write_message};
use super::unit_samples::{Samples, VecSink, add, encode, keep, list_of, mul, with_tail};
use super::writer::{put_u16, put_u32};
use super::*;

const CHACHA: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
const MGM: CipherSuite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
const SM: CipherSuite = CipherSuite::Sm2Sm4GcmSm3;
/// A suite whose owner signature is longer than a whole `GroupState` of suite 0x0001.
const ML_DSA_87: CipherSuite = CipherSuite::MlDsa87MlKem1024Aes256GcmSha384;
/// The bytes of the `length` field in the message header (format 3.1).
const LENGTH_FIELD: core::ops::Range<usize> = 3..MESSAGE_HEADER_LENGTH;
/// The bytes of the `cipher_suite` field of a group state: the first field of its owner key confirmation,
/// which is the first field of the group state (format 6.1, 6.10).
const FIRST_SUITE_FIELD: core::ops::Range<usize> = 2 * MESSAGE_HEADER_LENGTH..2 * MESSAGE_HEADER_LENGTH + 2;
/// Where the header of the owner key confirmation of a group state has its `major_version`, its
/// `kind` and its `length` (format 3.1, 6.1).
const NESTED_MAJOR_VERSION_AT: usize = MESSAGE_HEADER_LENGTH;
const NESTED_KIND_AT: usize = MESSAGE_HEADER_LENGTH + 2;
const NESTED_LENGTH_FIELD: core::ops::Range<usize> = MESSAGE_HEADER_LENGTH + 3..2 * MESSAGE_HEADER_LENGTH;
/// A `length` that leaves a message one byte after its header.
const ONE_BYTE_OF_CONTENT: u32 = 1;
/// The number of the pass that counts the bytes of the fields of a message.
const FIRST_PASS: u8 = 0;
/// Bitmaps of the lines a line may send to: none, the first line and the second (format 5: bit 0 is
/// the highest bit of the first byte).
const NO_LINE_BITS: &[u8] = &[];
const FIRST_LINE_BITS: &[u8] = &[0x80];
const SECOND_LINE_BITS: &[u8] = &[0x40];
/// A value of `cipher_suite` that no suite has.
const UNREGISTERED_SUITE: u16 = 0x0007;
/// Message kinds that format 3.1 reserves, and two that it does not assign: the first past the
/// last assigned one and the largest.
const RESERVED_MESSAGE_KINDS: [u8; 7] = [0x00, 0x06, 0x11, 0x13, 0x14, 0x15, 0x16];
const UNASSIGNED_MESSAGE_KINDS: [u8; 2] = [0x23, 0xFF];
/// The packet kind that format 9.4 reserves, and two that it does not assign.
const RESERVED_PACKET_KIND: u8 = 0x00;
const UNASSIGNED_PACKET_KINDS: [u8; 2] = [0x0B, 0xFF];
/// The tail of a later minor version: any bytes serve.
const TAIL_OF_A_LATER_VERSION: &[u8] = &[0xC0, 0xDE];
/// A `max_session_lifetime` that marks where the host and the line count end in the bytes.
const LIFETIME_MARKER: u32 = 0x0BAD_F00D;
/// Bytes of a two-byte and of a four-byte number.
const U16_BYTES: usize = size_of::<u16>();
const U32_BYTES: usize = size_of::<u32>();
/// Hashes that follow `line_count` in a `GroupState` before the owner signature (format 6.1).
const HASHES_AFTER_LINE_COUNT: usize = 2;
/// The bytes of a `group_name_hash`, then of two values of an `application_data_hash`.
const NAME_AND_DATA_HASH_BYTES: [u8; 3] = [0x4E, 0x00, 0xFF];
/// Line counts in which line 1 is in the middle, or the last (format 6.8).
const LINE_ONE_IN_THE_MIDDLE: u16 = 3;
const LINE_ONE_LAST: u16 = 2;
/// Indexes this far apart form no run longer than one line.
const APART_WITHOUT_RUNS: u16 = 2;
/// Runs of this many lines, each starting this far after the one before.
const RUN_LINES: u16 = 3;
const RUN_START_STEP: u16 = 4;
/// Bytes of a run in the bytes of a line set: its first index and its length (format 5).
const RUN_BYTES: usize = 2 * U16_BYTES;
/// Bytes of the bitmap of `MAX_MEMBERS` lines (format 5).
const LARGEST_BITMAP_BYTES: usize = 8192;
/// A byte of a bitmap: any value serves.
const BITMAP_FILLER: u8 = 0xAA;
/// A key pointer byte and a sequence number of a packet header: any values serve.
const KEY_POINTER_BYTE: u8 = 7;
const SEQUENCE_NUMBER: u64 = 9;
/// Offsets in the bytes of a setup and a data packet content (format 9.5, 9.6): the packet kind,
/// four-byte numbers (the group state number, the transfer number, then `max_transfer_length` or
/// `packet_number`), then `end_of_transfer` of a data packet.
const TRANSFER_NUMBER_AT: usize = 1 + U32_BYTES;
const THIRD_NUMBER_AT: usize = TRANSFER_NUMBER_AT + U32_BYTES;
const END_OF_TRANSFER_AT: usize = THIRD_NUMBER_AT + U32_BYTES;
/// The boot count of the receiver, other than that of the sender.
const RECEIVER_BOOT_COUNT: Number = Number::of(2);
/// A value written through a function: any bytes serve.
const WRITTEN_VALUE: [u8; 3] = [1, 2, 3];
/// The start of the header of a table of one label in the data of the format.
const LABEL_TABLE_HEADER: &str = "[labels.";
/// The start of any table header in the data of the format.
const TABLE_HEADER: char = '[';
/// The start of the line that gives the text of a label, up to its opening quote.
const LABEL_TEXT_LINE: &str = "text = \"";
/// The closing quote of the text of a label.
const LABEL_TEXT_END: char = '"';
/// Lines of the groups of the tests of format 6.2.
const TWO_LINES: usize = 2;
const THREE_LINES: usize = 3;
/// Key bytes of three lines: distinct, and with a repeated key.
const DISTINCT_KEY_BYTES: [u8; THREE_LINES] = [3, 1, 2];
const REPEATED_KEY_BYTES: [u8; THREE_LINES] = [2, 1, 2];

/// `line_count` of `lines` lines.
fn line_count(lines: usize) -> u16 {
    u16::try_from(lines).unwrap()
}

/// Replaces the one occurrence of `from` in `bytes` with `to`.
fn patch(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let positions: Vec<usize> =
        bytes.windows(from.len()).enumerate().filter(|(_, window)| *window == from).map(|(at, _)| at).collect();
    assert_eq!(positions.len(), 1, "the pattern occurs once");
    let at = positions[0];
    let mut patched = bytes[..at].to_vec();
    patched.extend_from_slice(to);
    patched.extend_from_slice(&bytes[add(at, from.len())..]);
    patched
}

fn message_bytes(suite: CipherSuite, message: &AnyMessage<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    message.encode(suite, &mut sink).unwrap();
    sink.0
}

fn refused(bytes: &[u8], suite: CipherSuite) -> DecodeError {
    AnyMessage::decode(bytes, suite).unwrap_err()
}

fn assert_refused(bytes: &[u8], suite: CipherSuite, check: Check, field: &str) {
    let error = refused(bytes, suite);
    assert_eq!((error.check, error.place.field), (check, field), "{error:?}");
}

fn content_bytes(suite: CipherSuite, content: &PacketContent<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    content.encode(suite, &mut sink).unwrap();
    sink.0
}

fn assert_content_refused(bytes: &[u8], suite: CipherSuite, check: Check, field: &str) {
    let error = PacketContent::decode(bytes, suite).unwrap_err();
    assert_eq!((error.check, error.place.field), (check, field), "{error:?}");
}

// Format 3.2, 3.5, 3.6: version, kind, length.

#[test]
fn another_major_version_is_refused_after_three_bytes() {
    assert_eq!(
        read_message_header(&[OWN_MAJOR_VERSION + 1, 0, MessageKind::GroupState.value()]).unwrap_err().check,
        Check::MajorVersion
    );
    assert_eq!(
        read_message_header(&[OWN_MAJOR_VERSION - 1, 0, MessageKind::Packet.value()]).unwrap_err().check,
        Check::MajorVersion
    );
    assert_eq!(read_message_header(&[OWN_MAJOR_VERSION, 0]).unwrap_err().check, Check::Length);
    let samples = Samples::new(CHACHA);
    let mut bytes = message_bytes(CHACHA, &AnyMessage::GroupState(samples.group_state(1)));
    bytes[0] = OWN_MAJOR_VERSION + 1;
    assert_refused(&bytes, CHACHA, Check::MajorVersion, "major_version");
}

#[test]
fn reserved_and_unknown_kinds_are_refused() {
    for kind in RESERVED_MESSAGE_KINDS.into_iter().chain(UNASSIGNED_MESSAGE_KINDS) {
        let header = [OWN_MAJOR_VERSION, 0, kind, 0, 0, 0, 0];
        assert_eq!(header.len(), MESSAGE_HEADER_LENGTH);
        assert_eq!(read_message_header(&header).unwrap_err().check, Check::UnknownKind);
    }
    for kind in [RESERVED_PACKET_KIND].into_iter().chain(UNASSIGNED_PACKET_KINDS) {
        assert_content_refused(&[kind], CHACHA, Check::UnknownKind, "packet_kind");
    }
}

#[test]
fn length_must_be_the_bytes_delivered() {
    let samples = Samples::new(CHACHA);
    let bytes = message_bytes(CHACHA, &AnyMessage::KeyNotInGroup(samples.key_not_in_group()));
    assert!(AnyMessage::decode(&bytes, CHACHA).is_ok());
    assert_refused(&bytes[..bytes.len() - 1], CHACHA, Check::Length, "length");
    let mut longer = bytes.clone();
    longer.push(0);
    assert_refused(&longer, CHACHA, Check::Length, "length");
    // The largest length the field holds, with the bytes of a small message.
    let mut largest = bytes;
    largest[LENGTH_FIELD].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_refused(&largest, CHACHA, Check::Length, "length");
}

#[test]
fn a_message_inside_another_may_not_run_past_its_field() {
    let samples = Samples::new(CHACHA);
    let evidence = encode(CHACHA, &samples.evidence(false));
    // The first announcement claims one byte more than it has; the bytes after it belong to the
    // second session's Group.
    let announcement = encode(CHACHA, &samples.session_announcement());
    let length = u32::try_from(announcement.len() - MESSAGE_HEADER_LENGTH).unwrap();
    let mut longer_header = announcement[..LENGTH_FIELD.start].to_vec();
    longer_header.extend_from_slice(&(length + 1).to_be_bytes());
    let mut original_header = announcement[..LENGTH_FIELD.start].to_vec();
    original_header.extend_from_slice(&length.to_be_bytes());
    let at = evidence.windows(MESSAGE_HEADER_LENGTH).position(|window| window == original_header).unwrap();
    let mut patched = evidence.clone();
    patched[at..at + MESSAGE_HEADER_LENGTH].copy_from_slice(&longer_header);
    // Within the enclosing message the borrowed byte is a tail of the first announcement, which
    // its minor version does not allow (format 3.3).
    assert_refused(&patched, CHACHA, Check::Malformed, "tail");
    // A length beyond every byte left in the enclosing message.
    let left = u32::try_from(evidence.len() - at - MESSAGE_HEADER_LENGTH).unwrap();
    let mut beyond = evidence;
    beyond[at + LENGTH_FIELD.start..at + LENGTH_FIELD.end].copy_from_slice(&(left + 1).to_be_bytes());
    assert_refused(&beyond, CHACHA, Check::Length, "length");
}

#[test]
fn the_cipher_suite_is_checked_before_the_length() {
    let samples = Samples::new(CHACHA);
    let bytes = message_bytes(CHACHA, &AnyMessage::GroupState(samples.group_state(1)));
    // Read in a suite whose signature is longer than the whole message: the cipher suite is
    // named, not the length of the signature.
    assert_refused(&bytes, ML_DSA_87, Check::CipherSuite, "cipher_suite");
    let mut reader = Reader::new(&bytes);
    assert_eq!(GroupState::read(&mut reader, ML_DSA_87).unwrap_err().check, Check::CipherSuite);
    // Another cipher suite and a length one above the bytes delivered.
    let mut both = bytes.clone();
    both[FIRST_SUITE_FIELD].copy_from_slice(&UNREGISTERED_SUITE.to_be_bytes());
    let length = u32::from_be_bytes(both[LENGTH_FIELD].try_into().unwrap());
    both[LENGTH_FIELD].copy_from_slice(&(length + 1).to_be_bytes());
    assert_refused(&both, CHACHA, Check::CipherSuite, "cipher_suite");
    // A message cut inside its cipher suite is refused for its length.
    assert_refused(&bytes[..=MESSAGE_HEADER_LENGTH], CHACHA, Check::Length, "length");
}

#[test]
fn the_cipher_suite_of_a_nested_message_is_read_only_within_its_length() {
    // A FullGroupState of 11 bytes whose GroupState says it has none after its length: its
    // cipher suite is not the first two bytes of what follows it.
    let header = |kind: MessageKind, length: u32| {
        let mut bytes = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value()];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes
    };
    let mut nested = header(MessageKind::GroupState, 0);
    nested.extend_from_slice(&[0; U32_BYTES]);
    let mut full = header(MessageKind::FullGroupState, u32::try_from(nested.len()).unwrap());
    full.extend_from_slice(&nested);
    let refused = AnyMessage::decode(&full, CHACHA).unwrap_err();
    assert_ne!(refused.check, Check::CipherSuite, "{refused:?}");
    // Nor does a GroupState name the suite of the bytes after it.
    let mut cut = header(MessageKind::GroupState, 0);
    cut.extend_from_slice(&CHACHA.value().to_be_bytes());
    assert_eq!(named_cipher_suite(&cut), None);
}

#[test]
fn the_cipher_suite_of_a_group_state_is_read_only_behind_the_header_of_its_confirmation() {
    let samples = Samples::new(CHACHA);
    let bytes = message_bytes(CHACHA, &AnyMessage::GroupState(samples.group_state(1)));
    let with = |at: usize, value: u8| {
        let mut changed = bytes.clone();
        changed[at] = value;
        changed
    };
    // The header of the owner key confirmation, which the bytes of the cipher suite follow, is
    // of another major version, of a kind no message has, and of the kind of another message.
    let other_major = with(NESTED_MAJOR_VERSION_AT, OWN_MAJOR_VERSION + 1);
    let unknown_kind = with(NESTED_KIND_AT, UNASSIGNED_MESSAGE_KINDS[0]);
    let other_kind = with(NESTED_KIND_AT, MessageKind::GroupClosure.value());
    // The confirmation ends before its cipher suite does: the second byte is not its own.
    let mut cut = bytes.clone();
    cut[NESTED_LENGTH_FIELD].copy_from_slice(&ONE_BYTE_OF_CONTENT.to_be_bytes());
    for changed in [&other_major, &unknown_kind, &other_kind, &cut] {
        assert_eq!(named_cipher_suite(changed), None);
    }
    // In the suite of the message and in one whose signature is longer than the message, the rule
    // is the one the header breaks, never the cipher suite those bytes would name.
    for suite in [CHACHA, ML_DSA_87] {
        assert_refused(&other_major, suite, Check::MajorVersion, "major_version");
        assert_refused(&unknown_kind, suite, Check::UnknownKind, "kind");
        assert_eq!(refused(&other_kind, suite).check, Check::Malformed);
        assert_eq!(refused(&cut, suite).check, Check::Malformed);
    }
    // A confirmation whose length runs past the group state still names its suite, checked
    // before that length.
    let mut beyond = bytes.clone();
    let length = u32::from_be_bytes(beyond[NESTED_LENGTH_FIELD].try_into().unwrap());
    let whole = u32::try_from(bytes.len()).unwrap();
    beyond[NESTED_LENGTH_FIELD].copy_from_slice(&(length + whole).to_be_bytes());
    assert_eq!(named_cipher_suite(&beyond), Some(CHACHA));
    assert_refused(&beyond, ML_DSA_87, Check::CipherSuite, "cipher_suite");
    assert_eq!(refused(&beyond, CHACHA).check, Check::Length);
}

// Format 3.3, 3.5: the tail of a later minor version.

#[test]
fn a_tail_is_read_only_in_a_later_minor_version() {
    let samples = Samples::new(CHACHA);
    let tail = TAIL_OF_A_LATER_VERSION;
    let later = SessionAnnouncement { minor_version: OWN_MINOR_VERSION + 1, tail, ..samples.session_announcement() };
    let bytes = message_bytes(CHACHA, &AnyMessage::SessionAnnouncement(later));
    let read = AnyMessage::decode(&bytes, CHACHA).unwrap();
    assert_eq!(read, AnyMessage::SessionAnnouncement(later));
    assert_eq!(message_bytes(CHACHA, &read), bytes);
    // The to-be-signed bytes cover the tail (format 3.4).
    let signature_length = CHACHA.lengths().device_signature;
    let (to_be_signed, signature) = split_signature(&bytes, signature_length).unwrap();
    assert!(to_be_signed.ends_with(tail));
    assert_eq!(signature.len(), signature_length);
    let mut written = VecSink::default();
    later.write_to_be_signed(CHACHA, &mut written).unwrap();
    assert_eq!(written.0, to_be_signed);

    // The same bytes in the core's own minor version are malformed.
    let mut own = bytes;
    own[1] = OWN_MINOR_VERSION;
    assert_refused(&own, CHACHA, Check::Malformed, "tail");
    // And such a message has no encoding.
    let own_with_tail = SessionAnnouncement { tail, ..samples.session_announcement() };
    assert!(encode_any(CHACHA, &AnyMessage::SessionAnnouncement(own_with_tail)).is_err());
}

#[test]
fn every_message_takes_a_tail_of_the_longest_length_and_none_longer() {
    let too_long = [0; MAX_TAIL_LENGTH + 1];
    let (_, longest) = too_long.split_last().unwrap();
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        let confirmation = AnyMessage::OwnerKeyConfirmation(samples.owner_key_confirmation());
        for message in samples.messages().into_iter().chain([confirmation]) {
            let (Some(tailed), Some(beyond)) = (with_tail(&message, longest), with_tail(&message, &too_long)) else {
                continue;
            };
            assert_eq!(AnyMessage::decode(&message_bytes(suite, &tailed), suite), Ok(tailed));
            assert_refused(&message_bytes(suite, &beyond), suite, Check::TailLength, "tail");
        }
    }
}

fn encode_any(suite: CipherSuite, message: &AnyMessage<'_>) -> Result<(), EncodeError> {
    message.encode(suite, &mut Counter::new())
}

#[test]
fn packets_have_no_tail_in_any_minor_version() {
    let mut bytes = content_bytes(
        CHACHA,
        &PacketContent::StateRequest(StateRequestPacketContent { group_state_number: Number::FIRST }),
    );
    bytes.push(0);
    assert_content_refused(&bytes, CHACHA, Check::Malformed, "end of the plaintext");
}

// Format 3.5, 4.1: one suite per group.

#[test]
fn another_suite_in_a_message_is_refused() {
    let samples = Samples::new(CHACHA);
    let bytes = message_bytes(CHACHA, &AnyMessage::GroupState(samples.group_state(1)));
    let mut other = bytes.clone();
    other[FIRST_SUITE_FIELD].copy_from_slice(&CipherSuite::Sm2Sm4GcmSm3.value().to_be_bytes());
    assert_refused(&other, CHACHA, Check::CipherSuite, "cipher_suite");
    let mut unknown = bytes;
    unknown[FIRST_SUITE_FIELD].copy_from_slice(&UNREGISTERED_SUITE.to_be_bytes());
    assert_refused(&unknown, CHACHA, Check::CipherSuite, "cipher_suite");
}

#[test]
fn short_code_messages_exist_only_in_suites_that_have_them() {
    let samples = Samples::new(CHACHA);
    let bytes = message_bytes(CHACHA, &AnyMessage::ShortCodeConfirmation(samples.short_code_confirmation()));
    assert_eq!(refused(&bytes, SM).check, Check::UnknownKind);
    let gost = Samples::new(MGM);
    let bytes = message_bytes(MGM, &AnyMessage::ShortCodeDeviceConfirmation(gost.short_code_device_confirmation()));
    assert_eq!(refused(&bytes, CHACHA).check, Check::UnknownKind);
}

// Format 5, 6.1, 6.7: values of the group state and its certificate.

#[test]
fn group_state_values_at_their_bounds() {
    let samples = Samples::new(CHACHA);
    let lifetime = 0x0BAD_F00D_u32;
    let number = 0x1357_2468_u32;
    let state =
        GroupState { max_session_lifetime: lifetime, group_state_number: Number::of(number), ..samples.group_state(1) };
    let bytes = message_bytes(CHACHA, &AnyMessage::GroupState(state));
    assert!(AnyMessage::decode(&bytes, CHACHA).is_ok());

    let shortest = patch(&bytes, &lifetime.to_be_bytes(), &MIN_SESSION_LIFETIME.to_be_bytes());
    assert!(AnyMessage::decode(&shortest, CHACHA).is_ok());
    let zero = patch(&bytes, &lifetime.to_be_bytes(), &0_u32.to_be_bytes());
    assert_refused(&zero, CHACHA, Check::Malformed, "max_session_lifetime");

    let last = patch(&bytes, &number.to_be_bytes(), &(CLOSURE_STATE_NUMBER - 1).to_be_bytes());
    assert!(AnyMessage::decode(&last, CHACHA).is_ok());
    let closure = patch(&bytes, &number.to_be_bytes(), &CLOSURE_STATE_NUMBER.to_be_bytes());
    assert_refused(&closure, CHACHA, Check::Malformed, "group_state_number");
    let closing = GroupState { group_state_number: Number::of(CLOSURE_STATE_NUMBER), ..samples.group_state(1) };
    assert!(encode_any(CHACHA, &AnyMessage::GroupState(closing)).is_err());
}

#[test]
fn line_count_and_host_at_their_bounds() {
    let samples = Samples::new(CHACHA);
    let lines = 0x7A7B_u16;
    let host = 0x7A7A_u16;
    let state = GroupState { line_count: lines, host: LineIndex::of(host), ..samples.group_state(1) };
    let bytes = message_bytes(CHACHA, &AnyMessage::GroupState(state));
    let mut host_and_lines = host.to_be_bytes().to_vec();
    host_and_lines.extend_from_slice(&LIFETIME_MARKER.to_be_bytes());
    let state = GroupState {
        line_count: lines,
        host: LineIndex::of(host),
        max_session_lifetime: LIFETIME_MARKER,
        ..samples.group_state(1)
    };
    let bytes_with_marker = message_bytes(CHACHA, &AnyMessage::GroupState(state));
    assert!(AnyMessage::decode(&bytes, CHACHA).is_ok());

    // The host is the last line, then one past it.
    let mut last_host = host_and_lines.clone();
    last_host[..U16_BYTES].copy_from_slice(&(lines - 1).to_be_bytes());
    assert!(AnyMessage::decode(&patch(&bytes_with_marker, &host_and_lines, &last_host), CHACHA).is_ok());
    let mut past_host = host_and_lines.clone();
    past_host[..U16_BYTES].copy_from_slice(&lines.to_be_bytes());
    assert_refused(&patch(&bytes_with_marker, &host_and_lines, &past_host), CHACHA, Check::Malformed, "host");

    // At least one line, at most max_members.
    let most = patch(&bytes, &lines.to_be_bytes(), &MAX_MEMBERS.to_be_bytes());
    assert!(AnyMessage::decode(&most, CHACHA).is_ok());
    let none = GroupState { line_count: 0, host: LineIndex::FIRST, ..samples.group_state(1) };
    assert!(encode_any(CHACHA, &AnyMessage::GroupState(none)).is_err());
    let one = GroupState { line_count: 1, host: LineIndex::FIRST, ..samples.group_state(1) };
    let one_bytes = message_bytes(CHACHA, &AnyMessage::GroupState(one));
    let line_count_at = one_bytes.len()
        - CHACHA.lengths().owner_signature
        - HASHES_AFTER_LINE_COUNT * CHACHA.lengths().hash
        - U16_BYTES;
    let mut zero = one_bytes;
    zero[line_count_at..line_count_at + U16_BYTES].copy_from_slice(&0_u16.to_be_bytes());
    assert_refused(&zero, CHACHA, Check::Malformed, "line_count");
}

#[test]
fn application_data_hash_is_any_nh_bytes_after_the_hash_of_the_group_name() {
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        let hash = suite.lengths().hash;
        let [name_hash, zeros, any] = NAME_AND_DATA_HASH_BYTES.map(|byte| keep(vec![byte; hash]));
        for application_data_hash in [zeros, any] {
            let state = GroupState { group_name_hash: name_hash, application_data_hash, ..samples.group_state(1) };
            let bytes = message_bytes(suite, &AnyMessage::GroupState(state));
            let line_count_at =
                bytes.len() - suite.lengths().owner_signature - HASHES_AFTER_LINE_COUNT * hash - U16_BYTES;
            let (before, after) = bytes[..line_count_at].split_at(line_count_at - hash);
            assert_eq!((after, before.ends_with(name_hash)), (application_data_hash, true));
            let AnyMessage::GroupState(read) = AnyMessage::decode(&bytes, suite).unwrap() else {
                panic!("not a group state")
            };
            assert_eq!(read, state);
        }
        // Of another length it has no encoding.
        for length in [hash - 1, hash + 1] {
            let application_data_hash = keep(vec![0; length]);
            let state = GroupState { application_data_hash, ..samples.group_state(1) };
            let refused = encode_any(suite, &AnyMessage::GroupState(state)).unwrap_err();
            assert_eq!(refused.place.field, "application_data_hash");
        }
    }
}

#[test]
fn certificate_may_not_suspend_or_revoke_its_host() {
    let samples = Samples::new(CHACHA);
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &[LineIndex::FIRST], 1).unwrap();
    let host_set = LineSet::read(&mut Reader::new(keep(sink.0))).unwrap();
    let other_host = 0x6B6C_u16;
    for (suspended, revoked) in [(host_set, LineSet::EMPTY), (LineSet::EMPTY, host_set)] {
        let field = if suspended.is_empty() { "revoked" } else { "suspended" };
        let certificate = GroupStateCertificate { suspended, revoked, ..samples.certificate() };
        assert!(encode_any(CHACHA, &AnyMessage::GroupStateCertificate(certificate)).is_err());
        // The same sets beside another host are allowed; naming line 0 as host is not.
        let allowed = GroupStateCertificate { host: LineIndex::of(other_host), ..certificate };
        let bytes = message_bytes(CHACHA, &AnyMessage::GroupStateCertificate(allowed));
        assert!(AnyMessage::decode(&bytes, CHACHA).is_ok());
        let patched = patch(&bytes, &other_host.to_be_bytes(), &0_u16.to_be_bytes());
        assert_refused(&patched, CHACHA, Check::Malformed, field);
    }
}

// Format 5, 13.1: lists and their maxima.

#[test]
fn display_name_is_one_to_255_bytes() {
    for suite in [CHACHA] {
        let at = |length: usize| {
            PacketContent::BootstrapAck(BootstrapAckPacketContent {
                proposed_display_name: DisplayName(Samples::bytes(length)),
            })
        };
        for length in [MIN_DISPLAY_NAME_LENGTH, MAX_DISPLAY_NAME_LENGTH] {
            let bytes = content_bytes(suite, &at(length));
            assert_eq!(PacketContent::decode(&bytes, suite).unwrap(), at(length));
        }
        for length in [0, MAX_DISPLAY_NAME_LENGTH + 1] {
            assert!(at(length).encode(suite, &mut Counter::new()).is_err());
        }
        assert_content_refused(&[PacketKind::BootstrapAck.value(), 0], suite, Check::Malformed, "DisplayName");
    }
}

#[test]
fn inclusion_proof_has_at_most_16_whole_hashes() {
    let hash = CHACHA.lengths().hash;
    let proof = |hashes| InclusionProof { line_index: LineIndex::FIRST, path: Samples::bytes(hash * hashes) };
    let bytes = encode(CHACHA, &proof(MAX_PATH_HASHES));
    assert_eq!(InclusionProof::read(&mut Reader::new(&bytes), CHACHA).unwrap(), proof(MAX_PATH_HASHES));
    assert!(proof(MAX_PATH_HASHES + 1).write(CHACHA, &mut Counter::new()).is_err());
    let mut longer = bytes[..U16_BYTES].to_vec();
    longer.extend_from_slice(&u16::try_from(hash * (MAX_PATH_HASHES + 1)).unwrap().to_be_bytes());
    longer.extend_from_slice(Samples::bytes(hash * (MAX_PATH_HASHES + 1)));
    assert_eq!(InclusionProof::read(&mut Reader::new(&longer), CHACHA).unwrap_err().check, Check::Malformed);
    let mut partial = bytes[..U16_BYTES].to_vec();
    partial.extend_from_slice(&u16::try_from(hash + 1).unwrap().to_be_bytes());
    partial.extend_from_slice(Samples::bytes(hash + 1));
    assert_eq!(InclusionProof::read(&mut Reader::new(&partial), CHACHA).unwrap_err().check, Check::Malformed);
}

#[test]
fn own_line_holds_at_most_one_line_and_absence_two_neighbors() {
    let samples = Samples::new(CHACHA);
    let line = samples.proven_line(0);
    let mut two_lines = encode(CHACHA, &line);
    two_lines.extend(encode(CHACHA, &line));
    assert_eq!(
        List::<ProvenLine<'_>>::from_encoded(&two_lines, CHACHA, MAX_OWN_LINE_ELEMENTS, Place::new("t", "t", "t"))
            .unwrap_err()
            .check,
        Check::Malformed
    );
    let key = ProvenKey { key: samples.hash(), proof: samples.proof(LineIndex::FIRST, 0) };
    let three: [ProvenKey<'_>; MAX_ABSENCE_NEIGHBORS + 1] =
        core::array::from_fn(|leaf| ProvenKey { proof: samples.proof(LineIndex::of(line_count(leaf)), 0), ..key });
    let mut sink = VecSink::default();
    assert!(
        write_elements(&mut sink, CHACHA, &three, LengthWidth::Two, MAX_ABSENCE_NEIGHBORS, Place::new("t", "t", "t"))
            .is_err()
    );
    let mut bytes = Vec::new();
    for neighbor in three {
        bytes.extend(encode(CHACHA, &neighbor));
    }
    let mut encoded = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    encoded.extend(bytes);
    assert_eq!(KeyAbsenceProof::read(&mut Reader::new(&encoded), CHACHA).unwrap_err().check, Check::Malformed);
}

#[test]
fn own_line_and_absence_combine_only_one_way() {
    let samples = Samples::new(CHACHA);
    // A line together with neighbors, and neither a line nor neighbors.
    let both = HostLine { own_absence: samples.two_neighbors(0), ..samples.host_line(0, 0, true) };
    assert!(encode_any(CHACHA, &AnyMessage::HostLine(both)).is_err());
    let neither = HostLine { own_absence: samples.no_absence(), ..samples.host_line(0, 0, false) };
    assert!(encode_any(CHACHA, &AnyMessage::HostLine(neither)).is_err());
    // A single neighbor stands only at the first or the last leaf (format 6.8).
    let key = ProvenKey { key: samples.hash(), proof: samples.proof(LineIndex::of(1), 0) };
    let middle = KeyAbsenceProof { neighbors: list_of(CHACHA, &[key], MAX_ABSENCE_NEIGHBORS) };
    assert_eq!(middle.check_absence_shape(LINE_ONE_IN_THE_MIDDLE).unwrap_err().check, Check::Malformed);
    assert!(middle.check_absence_shape(LINE_ONE_LAST).is_ok());
    let first = KeyAbsenceProof {
        neighbors: list_of(
            CHACHA,
            &[ProvenKey { proof: samples.proof(LineIndex::FIRST, 0), ..key }],
            MAX_ABSENCE_NEIGHBORS,
        ),
    };
    assert!(first.check_absence_shape(LINE_ONE_IN_THE_MIDDLE).is_ok());
}

/// A list of `count` copies of `element`, with its four-byte length.
fn repeated(element: &[u8], count: usize) -> Vec<u8> {
    let total = mul(element.len(), count);
    let mut bytes = u32::try_from(total).unwrap().to_be_bytes().to_vec();
    bytes.reserve(total);
    for _ in 0..count {
        bytes.extend_from_slice(element);
    }
    bytes
}

fn check_list_maximum<T: Element<'static> + core::fmt::Debug>(element: &[u8], maximum: usize) {
    let place = Place::new("test", "list", "13.1");
    let at_most = keep(repeated(element, maximum));
    let list = List::<T>::read(&mut Reader::new(at_most), CHACHA, LengthWidth::Four, maximum, place).unwrap();
    assert_eq!(list.len(), maximum);
    let beyond = keep(repeated(element, add(maximum, 1)));
    let error = List::<T>::read(&mut Reader::new(beyond), CHACHA, LengthWidth::Four, maximum, place).unwrap_err();
    assert_eq!(error.check, Check::Malformed);
}

#[test]
fn member_lists_hold_at_most_65535_elements() {
    let samples = Samples::new(CHACHA);
    assert_eq!(MAX_MEMBER_LIST_ELEMENTS, usize::from(MAX_MEMBERS));
    check_list_maximum::<GroupStateLine<'_>>(&encode(CHACHA, &samples.line()), MAX_MEMBER_LIST_ELEMENTS);
    check_list_maximum::<SaltedName<'_>>(&encode(CHACHA, &Samples::salted_name(1)), MAX_MEMBER_LIST_ELEMENTS);
    check_list_maximum::<OwnerKeyUpdate<'_>>(
        &encode(CHACHA, &samples.owner_key_update()),
        MAX_OWNER_KEY_UPDATE_ELEMENTS,
    );
}

#[test]
fn line_set_forms_at_their_maxima() {
    let line_count = MAX_MEMBERS;
    // `list`: 4096 indexes that form no run longer than one.
    let indexes: Vec<u16> =
        (0..u16::try_from(MAX_LINE_LIST_ENTRIES).unwrap()).map(|i| i * APART_WITHOUT_RUNS).collect();
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &LineIndex::each_of(&indexes), line_count).unwrap();
    let set = LineSet::read(&mut Reader::new(&sink.0)).unwrap();
    assert_eq!(set.shape(line_count).unwrap().form(line_count), LineSetForm::List);
    assert_eq!(set.indexes().count(), MAX_LINE_LIST_ENTRIES);
    // 4097 entries do not fit the list.
    let mut bytes = u16::try_from((MAX_LINE_LIST_ENTRIES + 1) * U16_BYTES).unwrap().to_be_bytes().to_vec();
    for index in 0..=u16::try_from(MAX_LINE_LIST_ENTRIES).unwrap() {
        bytes.extend_from_slice(&(index * APART_WITHOUT_RUNS).to_be_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(LineSet::read(&mut Reader::new(&bytes)).unwrap_err().check, Check::Malformed);

    // `runs`: 2047 runs of three lines.
    let runs: Vec<u16> = (0..u16::try_from(MAX_LINE_RUNS).unwrap())
        .flat_map(|run| (0..RUN_LINES).map(move |line| run * RUN_START_STEP + line))
        .collect();
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &LineIndex::each_of(&runs), line_count).unwrap();
    let set = LineSet::read(&mut Reader::new(&sink.0)).unwrap();
    assert_eq!(set.shape(line_count).unwrap().form(line_count), LineSetForm::Runs);
    // 2048 runs do not fit.
    let mut bytes = vec![0, 0];
    bytes.extend_from_slice(&u16::try_from((MAX_LINE_RUNS + 1) * RUN_BYTES).unwrap().to_be_bytes());
    for run in 0..=u16::try_from(MAX_LINE_RUNS).unwrap() {
        bytes.extend_from_slice(&(run * RUN_START_STEP).to_be_bytes());
        bytes.extend_from_slice(&RUN_LINES.to_be_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    assert_eq!(LineSet::read(&mut Reader::new(&bytes)).unwrap_err().check, Check::Malformed);

    // `bitmap`: 8192 bytes for 65 535 lines, one byte more is refused.
    let every_other: Vec<u16> = (0..line_count).filter(|index| index % APART_WITHOUT_RUNS == 0).collect();
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &LineIndex::each_of(&every_other), line_count).unwrap();
    let set = LineSet::read(&mut Reader::new(&sink.0)).unwrap();
    assert_eq!(set.shape(line_count).unwrap().form(line_count), LineSetForm::Bitmap);
    assert_eq!(bitmap_length(line_count), LARGEST_BITMAP_BYTES);
    let mut bytes = vec![0, 0, 0, 0];
    bytes.extend_from_slice(&u16::try_from(bitmap_length(line_count) + 1).unwrap().to_be_bytes());
    bytes.extend(core::iter::repeat_n(BITMAP_FILLER, bitmap_length(line_count) + 1));
    assert_eq!(LineSet::read(&mut Reader::new(&bytes)).unwrap_err().check, Check::Malformed);
}

// Format 8.6: the iteration count of a short bootstrapping code.

#[test]
fn pbkdf_iterations_at_their_bounds() {
    let samples = Samples::new(CHACHA);
    let at = |iterations| ShortCodeAnnouncement { pbkdf_iterations: iterations, ..samples.short_code_announcement() };
    for iterations in [MIN_PBKDF_ITERATIONS, MAX_PBKDF_ITERATIONS] {
        let bytes = message_bytes(CHACHA, &AnyMessage::ShortCodeAnnouncement(at(iterations)));
        assert!(AnyMessage::decode(&bytes, CHACHA).is_ok());
        for beyond in [MIN_PBKDF_ITERATIONS - 1, MAX_PBKDF_ITERATIONS + 1] {
            let patched = patch(&bytes, &iterations.to_be_bytes(), &beyond.to_be_bytes());
            assert_refused(&patched, CHACHA, Check::Malformed, "pbkdf_iterations");
            assert!(encode_any(CHACHA, &AnyMessage::ShortCodeAnnouncement(at(beyond))).is_err());
        }
    }
    let gost = Samples::new(MGM);
    let bytes = message_bytes(MGM, &AnyMessage::ShortCodeAnnouncement(gost.short_code_announcement()));
    assert!(AnyMessage::decode(&bytes, MGM).is_ok());
    for other in [SESPAKE_PBKDF_ITERATIONS - 1, SESPAKE_PBKDF_ITERATIONS + 1] {
        let patched = patch(&bytes, &SESPAKE_PBKDF_ITERATIONS.to_be_bytes(), &other.to_be_bytes());
        assert_refused(&patched, MGM, Check::Malformed, "pbkdf_iterations");
    }
    let salt_length = MGM.lengths().short_code_salt.unwrap();
    let zero_salt = ShortCodeAnnouncement { pbkdf_salt: keep(vec![0; salt_length]), ..gost.short_code_announcement() };
    assert!(encode_any(MGM, &AnyMessage::ShortCodeAnnouncement(zero_salt)).is_err());
}

// Format 9.1, 9.5: packets.

/// In suite 0x0005 a sequence number above 2^42 - 1 is not checked before opening. The packet is read, and goes on to `AEAD-Open` (format 9.2, 9.10).
#[test]
fn a_sequence_number_above_the_largest_of_mgm_is_read() {
    for sequence_number in [crate::limits::MGM_MAX_SEQUENCE_NUMBER + 1, u64::MAX] {
        let tag = MGM.lengths().aead_tag;
        let header =
            PacketHeader { minor_version: 0, key_pointer: [KEY_POINTER_BYTE; KEY_POINTER_LENGTH], sequence_number };
        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(Samples::bytes(tag + MIN_PACKET_PLAINTEXT_LENGTH));
        assert_eq!(Packet::decode(&bytes, MGM).unwrap().header.sequence_number, sequence_number);
    }
}

/// Bytes of plaintext in the shortest packet: its kind (format 9.1, 9.4).
const SHORTEST_PLAINTEXT: usize = 1;

#[test]
fn sealed_bytes_hold_more_than_the_tag() {
    for suite in REGISTERED_SUITES {
        let tag = suite.lengths().aead_tag;
        let mut bytes = PacketHeader {
            minor_version: 0,
            key_pointer: [KEY_POINTER_BYTE; KEY_POINTER_LENGTH],
            sequence_number: SEQUENCE_NUMBER,
        }
        .to_bytes()
        .to_vec();
        bytes.extend_from_slice(Samples::bytes(tag + SHORTEST_PLAINTEXT));
        let packet = Packet::decode(&bytes, suite).unwrap();
        assert_eq!(packet.header.sequence_number, SEQUENCE_NUMBER);
        assert_eq!(packet.sealed.len(), tag + SHORTEST_PLAINTEXT);
        // The tag alone, or less: no plaintext, malformed before the key is looked for.
        bytes.pop();
        assert_eq!(Packet::decode(&bytes, suite).unwrap_err().check, Check::Malformed);
        bytes.pop();
        assert_eq!(Packet::decode(&bytes, suite).unwrap_err().check, Check::Malformed);
        assert_eq!(Packet::decode(&bytes[..PACKET_HEADER_LENGTH], suite).unwrap_err().check, Check::Malformed);
        assert_eq!(Packet::decode(&bytes[..PACKET_HEADER_LENGTH - 1], suite).unwrap_err().check, Check::Length);
    }
}

#[test]
fn transfer_and_packet_numbers_at_their_bounds() {
    let suite = CHACHA;
    let setup = |transfer_number, max_transfer_length| {
        PacketContent::Setup(SetupPacketContent {
            group_state_number: Number::FIRST,
            transfer_number,
            max_transfer_length,
            application_protocol: u16::MAX,
        })
    };
    for content in [setup(Number::FIRST, 1), setup(Number::LAST, u32::MAX)] {
        assert_eq!(PacketContent::decode(&content_bytes(suite, &content), suite).unwrap(), content);
    }
    assert!(setup(Number::FIRST, 0).encode(suite, &mut Counter::new()).is_err());
    for field in ["transfer_number", "max_transfer_length"] {
        let valid = content_bytes(suite, &setup(Number::FIRST, 1));
        let mut bytes = valid.clone();
        let at = if field == "transfer_number" { TRANSFER_NUMBER_AT } else { THIRD_NUMBER_AT };
        bytes[at..at + U32_BYTES].copy_from_slice(&0_u32.to_be_bytes());
        assert_content_refused(&bytes, suite, Check::Malformed, field);
    }

    let data = |packet_number, end_of_transfer, payload: usize| {
        PacketContent::Data(DataPacketContent {
            group_state_number: Number::FIRST,
            transfer_number: Number::FIRST,
            packet_number,
            end_of_transfer,
            payload: Samples::bytes(payload),
        })
    };
    for content in [data(Number::FIRST, false, 0), data(Number::LAST, true, MAX_PAYLOAD_LENGTH)] {
        assert_eq!(PacketContent::decode(&content_bytes(suite, &content), suite).unwrap(), content);
    }
    assert!(data(Number::FIRST, false, MAX_PAYLOAD_LENGTH + 1).encode(suite, &mut Counter::new()).is_err());
    let valid = content_bytes(suite, &data(Number::FIRST, false, MAX_PAYLOAD_LENGTH));
    let mut longer = valid.clone();
    longer.push(0);
    assert_content_refused(&longer, suite, Check::Malformed, "payload");
    let mut zero = valid.clone();
    zero[THIRD_NUMBER_AT..END_OF_TRANSFER_AT].copy_from_slice(&0_u32.to_be_bytes());
    assert_content_refused(&zero, suite, Check::Malformed, "packet_number");
    let mut zero_transfer = valid.clone();
    zero_transfer[TRANSFER_NUMBER_AT..THIRD_NUMBER_AT].copy_from_slice(&0_u32.to_be_bytes());
    assert_content_refused(&zero_transfer, suite, Check::Malformed, "transfer_number");
    for end in [END_OF_TRANSFER + 1, u8::MAX] {
        let mut bytes = valid.clone();
        bytes[END_OF_TRANSFER_AT] = end;
        assert_content_refused(&bytes, suite, Check::Malformed, "end_of_transfer");
    }
}

// Format 10.1, 10.4: lengths of the derived inputs.

#[test]
fn labels_and_contexts_at_their_bounds() {
    const KEY_LENGTH: u16 = 32;
    let samples = Samples::new(CHACHA);
    // Every label fits its one-byte length and carries the prefix of the bus.
    for label in label::ALL {
        let length = label.bytes().len();
        assert!((MIN_LABEL_LENGTH..=ONE_BYTE_LIST_CEILING).contains(&length), "{label:?}");
        assert!(label.bytes().starts_with(b"CPB "), "{label:?}");
        let input = RefHashInput { label: *label, value: RefHashValue::Bytes(&[]) };
        assert!(input.write(&mut Counter::new()).is_ok());
    }
    // A context of 2^16 - 1 bytes is the longest the label holds.
    let longest_context: &'static [u8] = Samples::bytes(TWO_BYTE_LIST_CEILING);
    let too_long_context: &'static [u8] = Samples::bytes(TWO_BYTE_LIST_CEILING + 1);
    for (context, allowed) in [(longest_context, true), (too_long_context, false)] {
        let kdf = KdfLabel { length: KEY_LENGTH, label: label::PACKET_KEY, context: KdfContext::Bytes(context) };
        assert_eq!(kdf.write(&mut Counter::new()).is_ok(), allowed);
    }
    let context = KeyContext {
        exchange: Exchange::Pair,
        cipher_suite: CHACHA,
        group: samples.group(),
        sender: samples.hash(),
        sender_session: samples.hash(),
        sender_boot_count: Number::FIRST,
        sender_encapsulation: samples.hash(),
        receiver: samples.hash(),
        receiver_session: samples.hash(),
        receiver_boot_count: RECEIVER_BOOT_COUNT,
        receiver_encapsulation: samples.hash(),
    };
    let kdf = KdfLabel { length: KEY_LENGTH, label: label::PACKET_KEY, context: KdfContext::Key(context) };
    let mut sink = VecSink::default();
    kdf.write(&mut sink).unwrap();
    let mut context_bytes = VecSink::default();
    context.write(&mut context_bytes).unwrap();
    let mut expected = KEY_LENGTH.to_be_bytes().to_vec();
    expected.push(u8::try_from(label::PACKET_KEY.bytes().len()).unwrap());
    expected.extend_from_slice(label::PACKET_KEY.bytes());
    expected.extend_from_slice(&u16::try_from(context_bytes.0.len()).unwrap().to_be_bytes());
    expected.extend_from_slice(&context_bytes.0);
    assert_eq!(sink.0, expected);
    // A written value is counted, then written after its length.
    let write = |sink: &mut dyn Sink| sink.put(&WRITTEN_VALUE, Place::new("t", "t", "t"));
    let input = RefHashInput { label: label::GROUP_STATE, value: RefHashValue::Written(&write) };
    let mut sink = VecSink::default();
    input.write(&mut sink).unwrap();
    let mut expected = u32::try_from(WRITTEN_VALUE.len()).unwrap().to_be_bytes().to_vec();
    expected.extend_from_slice(&WRITTEN_VALUE);
    assert!(sink.0.ends_with(&expected));
    // A function that writes another number of bytes the second time is refused.
    let calls = core::cell::Cell::new(0_usize);
    let unsteady = |sink: &mut dyn Sink| {
        calls.set(calls.get() + 1);
        sink.put(&vec![0; calls.get()], Place::new("t", "t", "t"))
    };
    let input = RefHashInput { label: label::GROUP_STATE, value: RefHashValue::Written(&unsteady) };
    assert_eq!(input.write(&mut VecSink::default()).unwrap_err().problem, EncodeProblem::FieldLength);
}

/// The labels of format A.5: the `text` of each table of `labels` in the data of the format.
fn labels_of_the_text() -> Vec<Vec<u8>> {
    const FORMAT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/format.toml"));
    let mut labels = Vec::new();
    let mut in_a_label_table = false;
    for line in FORMAT.lines() {
        if line.starts_with(TABLE_HEADER) {
            in_a_label_table = line.starts_with(LABEL_TABLE_HEADER);
        } else if in_a_label_table && let Some(text) = line.strip_prefix(LABEL_TEXT_LINE) {
            labels.push(text.trim_end().trim_end_matches(LABEL_TEXT_END).as_bytes().to_vec());
        }
    }
    labels
}

#[test]
fn labels_are_those_of_the_text() {
    let text = labels_of_the_text();
    let core: Vec<Vec<u8>> = label::ALL.iter().map(|label| label.bytes().to_vec()).collect();
    for label in &text {
        assert!(core.contains(label), "{} is in the text but not in the core", String::from_utf8_lossy(label));
    }
    for label in &core {
        assert!(text.contains(label), "{} is in the core but not in the text", String::from_utf8_lossy(label));
    }
}

#[test]
fn key_context_of_a_short_code_only_in_a_suite_with_the_short_code() {
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        for exchange in [Exchange::Pair, Exchange::Bootstrapping, Exchange::ShortCode] {
            let context = KeyContext {
                exchange,
                cipher_suite: suite,
                group: samples.group(),
                sender: samples.hash(),
                sender_session: samples.hash(),
                sender_boot_count: Number::FIRST,
                sender_encapsulation: samples.hash(),
                receiver: samples.hash(),
                receiver_session: samples.hash(),
                receiver_boot_count: RECEIVER_BOOT_COUNT,
                receiver_encapsulation: samples.hash(),
            };
            let allowed = exchange != Exchange::ShortCode || suite.lengths().short_code_digits.is_some();
            assert_eq!(context.write(&mut Counter::new()).is_ok(), allowed, "{suite:?} {exchange:?}");
        }
    }
}

#[test]
fn short_code_context_only_in_a_suite_with_the_short_code() {
    for suite in REGISTERED_SUITES {
        let context = ShortCodeContext { cipher_suite: suite, group: Samples::new(suite).group() };
        let written = context.write(&mut Counter::new());
        assert_eq!(written.is_ok(), suite.lengths().short_code_digits.is_some(), "{suite:?}");
    }
}

// Format 6.2: the keys of the lines and the host's line.

/// A key of the suite whose bytes all equal `byte`.
fn key_of(samples: Samples, byte: u8) -> &'static [u8] {
    keep(vec![byte; samples.lengths.device_key])
}

#[test]
fn lines_of_a_full_group_state_have_distinct_keys() {
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        let with_keys = |keys: [u8; THREE_LINES]| {
            let lines = keys.map(|byte| GroupStateLine { member_key: key_of(samples, byte), ..samples.line() });
            let names = [Samples::salted_name(1); THREE_LINES];
            FullGroupState {
                group_state: samples.group_state(line_count(THREE_LINES)),
                lines: list_of(suite, &lines, MAX_MEMBER_LIST_ELEMENTS),
                display_names: DisplayNames {
                    member_names: list_of(suite, &names, MAX_MEMBER_LIST_ELEMENTS),
                    ..samples.display_names(1)
                },
                ..samples.full_group_state()
            }
        };
        let mut order = [0_u32; THREE_LINES];
        assert_eq!(with_keys(DISTINCT_KEY_BYTES).check_distinct_member_keys(suite, &mut order), Some(Ok(())));
        let repeated = with_keys(REPEATED_KEY_BYTES).check_distinct_member_keys(suite, &mut order);
        assert_eq!(repeated.map(|result| result.unwrap_err().check), Some(Check::Malformed));
        // Too little working memory: no answer, rather than a wrong one.
        assert_eq!(
            with_keys(DISTINCT_KEY_BYTES).check_distinct_member_keys(suite, &mut order[..THREE_LINES - 1]),
            None
        );
    }
}

#[test]
fn host_line_has_no_permission() {
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &[LineIndex::of(1)], line_count(TWO_LINES)).unwrap();
    let permitted = LineSet::read(&mut Reader::new(keep(sink.0))).unwrap();
    let with_permission = GroupStateLine { permissions: permitted, ..samples.line() };
    let refused_place = |result: Result<(), EncodeError>| result.unwrap_err().place;
    let host_rule = Place::new("GroupStateLine", "permissions", "6.2");
    // Two lines: the host's, line 0, may not send to line 1; a member's line may send to line 0.
    let other = GroupStateLine { member_key: key_of(samples, 1), ..samples.line() };
    let names = [Samples::salted_name(1); TWO_LINES];
    let full = |lines: [GroupStateLine<'static>; TWO_LINES]| FullGroupState {
        group_state: samples.group_state(line_count(TWO_LINES)),
        lines: list_of(suite, &lines, MAX_MEMBER_LIST_ELEMENTS),
        display_names: DisplayNames {
            member_names: list_of(suite, &names, MAX_MEMBER_LIST_ELEMENTS),
            ..samples.display_names(1)
        },
        ..samples.full_group_state()
    };
    let refused = full([with_permission, other]);
    assert_eq!(refused_place(refused.write(suite, &mut VecSink::default())), host_rule);
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &[LineIndex::FIRST], line_count(TWO_LINES)).unwrap();
    let permitted_to_host = LineSet::read(&mut Reader::new(keep(sink.0))).unwrap();
    let member_with_permission =
        GroupStateLine { member_key: key_of(samples, 1), permissions: permitted_to_host, ..samples.line() };
    let mut sink = VecSink::default();
    full([samples.line(), member_with_permission]).write(suite, &mut sink).unwrap();
    assert!(AnyMessage::decode(keep(sink.0), suite).is_ok());
    let mut host_line = samples.host_line(0, 0, true);
    host_line.host_line.line = with_permission;
    assert_eq!(refused_place(host_line.write(suite, &mut VecSink::default())), host_rule);
    let mut update = samples.group_state_update();
    update.host_line.line = with_permission;
    let encoded = PacketContent::GroupStateUpdate(update).encode(suite, &mut VecSink::default());
    assert_eq!(refused_place(encoded), host_rule);
    let bootstrap = BootstrapPacketContent {
        group_state: samples.group_state(line_count(TWO_LINES)),
        host_line: with_permission,
        host_line_proof: samples.proof(LineIndex::FIRST, 0),
    };
    let encoded = PacketContent::Bootstrap(bootstrap).encode(suite, &mut VecSink::default());
    assert_eq!(refused_place(encoded), host_rule);
    // Reading refuses the same: the vectors `host-line-has-permissions` of every suite.
}

#[test]
fn update_packet_lines_have_two_keys() {
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let mut update = samples.group_state_update();
    let content = |update: GroupStateUpdatePacketContent<'static>| {
        let mut sink = VecSink::default();
        PacketContent::GroupStateUpdate(update).encode(suite, &mut sink).map(|()| sink.0)
    };
    // The receiver's line has a key of its own.
    let bytes = content(update).unwrap();
    assert!(PacketContent::decode(keep(bytes.clone()), suite).is_ok());
    // The receiver's line with the host's key, at another index or at the host's: the writer
    // refuses both. The reader refuses the first with the check of format 6.2; the vector
    // `two-lines-same-key` of suite 0x0001 has the second.
    let host_key = update.host_line.line.member_key;
    for index in [1, 0] {
        let mut own = samples.receivers_line();
        own.line.proof = samples.proof(LineIndex::of(index), 0);
        own.line.line.member_key = host_key;
        update.own_line = list_of(suite, &[own], MAX_OWN_LINE_ELEMENTS);
        assert!(content(update).is_err());
    }
    let refused = patch(&bytes, samples.receivers_line().line.line.member_key, host_key);
    assert_eq!(PacketContent::decode(&refused, suite).unwrap_err().check, Check::Malformed);
}

// Format 5, 6.2: the permissions of a line beside its group state, and a line's own index.

/// A line set of `indexes`, written for `line_count` lines.
fn line_set(indexes: &[u16], line_count: u16) -> LineSet<'static> {
    let mut sink = VecSink::default();
    encode_line_set(&mut sink, &LineIndex::each_of(indexes), line_count).unwrap();
    LineSet::read(&mut Reader::new(keep(sink.0))).unwrap()
}

#[test]
fn a_message_whose_fields_change_between_the_count_and_the_writing_is_not_written() {
    // The fields are written twice: once to count the length the header says, once into the sink.
    // Fields that have another length the second time would leave a message with a wrong length.
    let passes = core::cell::Cell::new(FIRST_PASS);
    let fields = |sink: &mut dyn Sink| {
        let pass = passes.get();
        passes.set(pass + 1);
        let longer = pass != FIRST_PASS;
        sink.put(&WRITTEN_VALUE[..WRITTEN_VALUE.len() - usize::from(!longer)], Place::new("t", "t", "t"))
    };
    let mut sink = VecSink::default();
    let written = write_message(&mut sink, MessageKind::HostLine, OWN_MINOR_VERSION, &[], None, Extent::Whole, &fields);
    assert_eq!(written.unwrap_err().problem, EncodeProblem::FieldLength);
    // The same for a list that is written behind its length in bytes.
    passes.set(FIRST_PASS);
    let mut sink = VecSink::default();
    let written = writer::write_counted(&mut sink, Place::new("t", "t", "t"), &fields);
    assert_eq!(written.unwrap_err().problem, EncodeProblem::FieldLength);
}

#[test]
fn a_full_group_state_with_a_line_that_may_send_to_itself_or_a_host_that_may_send_is_not_written() {
    let samples = Samples::new(CHACHA);
    let state = samples.group_state(u16::try_from(TWO_LINES).unwrap());
    let name = Samples::salted_name(1);
    let keys = DISTINCT_KEY_BYTES.map(|byte| keep(vec![byte; CHACHA.lengths().device_key]));
    let hash = samples.hash();
    let name_hash = |_: &SaltedName<'_>, sink: &mut dyn Sink| sink.put(hash, Place::new("t", "t", "t"));
    let written = |permissions: [&'static [u8]; TWO_LINES]| {
        let line = |index: LineIndex| {
            let index = usize::from(index);
            Some(NewLine { member_key: keys.get(index)?, permissions: permissions.get(index)?, name })
        };
        let mut sink = VecSink::default();
        write_new_full_group_state(&mut sink, &state, &name, &line, &name_hash).map(|()| sink.0)
    };
    // The host, at the first line, sends to no line, and the other line may send to it.
    let bytes = written([NO_LINE_BITS, FIRST_LINE_BITS]).unwrap();
    assert!(matches!(AnyMessage::decode(&bytes, CHACHA), Ok(AnyMessage::FullGroupState(_))));
    // A line that names itself and a host with a permission have no encoding a reader takes (format 6.2).
    for permissions in [[NO_LINE_BITS, SECOND_LINE_BITS], [SECOND_LINE_BITS, NO_LINE_BITS]] {
        assert_eq!(written(permissions).unwrap_err().problem, EncodeProblem::ValueOutOfRange);
    }
}

/// The bytes of `message` as its fields stand, without the checks of its writer.
fn host_line_bytes(suite: CipherSuite, message: &HostLine<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    write_message(
        &mut sink,
        MessageKind::HostLine,
        message.minor_version,
        message.tail,
        None,
        Extent::Whole,
        &|sink| {
            message.owner_key_updates.write(
                sink,
                suite,
                LengthWidth::Four,
                MAX_OWNER_KEY_UPDATE_ELEMENTS,
                Place::new("t", "t", "t"),
            )?;
            message.group_state.write(suite, sink)?;
            message.host_line.write(suite, sink)?;
            message.own_line.write(sink, suite, LengthWidth::Two, MAX_OWN_LINE_ELEMENTS, Place::new("t", "t", "t"))?;
            message.own_absence.write(suite, sink)
        },
    )
    .unwrap();
    sink.0
}

/// The bytes of `message` as its fields stand, without the checks of its writer.
fn announcement_with_line_bytes(suite: CipherSuite, message: &AnnouncementWithLine<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    write_message(
        &mut sink,
        MessageKind::AnnouncementWithLine,
        message.minor_version,
        message.tail,
        None,
        Extent::Whole,
        &|sink| {
            put_u16(sink, message.group_state_epoch, Place::new("t", "t", "t"))?;
            put_u32(sink, message.group_state_number.get(), Place::new("t", "t", "t"))?;
            message.line.write(suite, sink)?;
            message.announcement.write(suite, sink)
        },
    )
    .unwrap();
    sink.0
}

#[test]
fn permissions_beside_a_group_state_are_a_line_set_of_it() {
    const LINES: u16 = 2;
    const MORE_LINES: u16 = 4;
    const OWN_INDEX: LineIndex = LineIndex::of(1);
    const OUTSIDE_INDEX: u16 = 3;
    let suite = CHACHA;
    let samples = Samples::new(suite);
    // The receiver's line is line 1 of a group state of two lines; it may send to line 3 only
    // in a group state of four.
    let past_the_state = line_set(&[OUTSIDE_INDEX], MORE_LINES);
    let own = ProvenLine {
        line: GroupStateLine { member_key: key_of(samples, 1), permissions: past_the_state, ..samples.line() },
        proof: samples.proof(OWN_INDEX, 0),
    };
    let mut host_line = samples.host_line(0, 0, true);
    host_line.group_state.line_count = LINES;
    host_line.own_line = list_of(suite, &[own], MAX_OWN_LINE_ELEMENTS);
    assert!(host_line.write(suite, &mut VecSink::default()).is_err());
    let bytes = host_line_bytes(suite, &host_line);
    assert_eq!(refused(&bytes, suite).check, Check::Malformed);
    // In a group state of four lines the same line is taken.
    host_line.group_state.line_count = MORE_LINES;
    host_line.own_absence = samples.no_absence();
    let bytes = message_bytes(suite, &AnyMessage::HostLine(host_line));
    assert!(AnyMessage::decode(&bytes, suite).is_ok());
    // AnnouncementWithState and the update packet check the same, on reading and on writing. The
    // bytes are those of a line that may send to line 0, with the bit of line 3 in its place.
    let to_host = ProvenLine { line: GroupStateLine { permissions: line_set(&[0], LINES), ..own.line }, ..own };
    let (allowed, outside) = (set_bytes(to_host.line.permissions), set_bytes(past_the_state));
    let mut with_state = samples.announcement_with_state(0);
    with_state.group_state.line_count = LINES;
    with_state.line = own;
    assert!(with_state.write(suite, &mut VecSink::default()).is_err());
    with_state.line = to_host;
    let bytes = message_bytes(suite, &AnyMessage::AnnouncementWithState(with_state));
    assert!(AnyMessage::decode(&bytes, suite).is_ok());
    assert_eq!(refused(&patch(&bytes, &allowed, &outside), suite).check, Check::Malformed);
    let mut update = samples.group_state_update();
    update.group_state.line_count = LINES;
    let named = |line| list_of(suite, &[NamedLine { line, name: Samples::salted_name(1) }], MAX_OWN_LINE_ELEMENTS);
    update.own_line = named(own);
    assert!(PacketContent::GroupStateUpdate(update).encode(suite, &mut VecSink::default()).is_err());
    update.own_line = named(to_host);
    let bytes = content_bytes(suite, &PacketContent::GroupStateUpdate(update));
    assert!(PacketContent::decode(&bytes, suite).is_ok());
    let error = PacketContent::decode(&patch(&bytes, &allowed, &outside), suite).unwrap_err();
    assert_eq!(error.check, Check::Malformed);
}

/// The bytes of a line set.
fn set_bytes(set: LineSet<'_>) -> Vec<u8> {
    let mut sink = VecSink::default();
    set.write(&mut sink).unwrap();
    sink.0
}

#[test]
fn a_line_may_not_send_to_itself() {
    const LINES: u16 = 3;
    const OWN_INDEX: LineIndex = LineIndex::of(1);
    const OTHER_INDEX: LineIndex = LineIndex::of(2);
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let rule = Place::new("GroupStateLine", "permissions", "6.2");
    let to_itself = ProvenLine {
        line: GroupStateLine { permissions: line_set(&[OWN_INDEX.get()], LINES), ..samples.line() },
        proof: samples.proof(OWN_INDEX, 0),
    };
    let to_another = ProvenLine {
        line: GroupStateLine { permissions: line_set(&[OTHER_INDEX.get()], LINES), ..samples.line() },
        ..to_itself
    };
    // AnnouncementWithLine carries no group state: only the own index is checked.
    let mut announcement = samples.announcement_with_line(0);
    announcement.line = to_itself;
    assert_eq!(announcement.write(suite, &mut VecSink::default()).unwrap_err().place, rule);
    let error = refused(&announcement_with_line_bytes(suite, &announcement), suite);
    assert_eq!((error.check, error.place), (Check::Malformed, rule));
    announcement.line = to_another;
    let bytes = message_bytes(suite, &AnyMessage::AnnouncementWithLine(announcement));
    assert!(AnyMessage::decode(&bytes, suite).is_ok());
    // The line packet checks the same.
    let line = LinePacketContent {
        group_state_number: Number::FIRST,
        named_line: NamedLine { line: to_itself, name: Samples::salted_name(1) },
    };
    assert_eq!(PacketContent::Line(line).encode(suite, &mut VecSink::default()).unwrap_err().place, rule);
    let to_another_packet = LinePacketContent { named_line: NamedLine { line: to_another, ..line.named_line }, ..line };
    let bytes = content_bytes(suite, &PacketContent::Line(to_another_packet));
    assert!(PacketContent::decode(&bytes, suite).is_ok());
    let to_itself_bytes =
        patch(&bytes, &set_bytes(to_another.line.permissions), &set_bytes(to_itself.line.permissions));
    assert_content_refused(&to_itself_bytes, suite, Check::Malformed, rule.field);
}

#[test]
fn an_announcement_stands_beside_no_group_state_of_a_later_epoch() {
    const EPOCH: u16 = 2;
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let rule = Place::new("AnnouncementWithLine", "group_state_epoch", "7.5");
    let session = Announcement::Session(SessionAnnouncement { epoch: EPOCH, ..samples.session_announcement() });
    let addressed =
        Announcement::Addressed(AddressedSessionAnnouncement { epoch: EPOCH, ..samples.addressed_announcement() });
    for announcement in [session, addressed] {
        let beside = |group_state_epoch| AnnouncementWithLine {
            group_state_epoch,
            announcement,
            ..samples.announcement_with_line(0)
        };
        for taken in [EPOCH - 1, EPOCH] {
            let message = AnyMessage::AnnouncementWithLine(beside(taken));
            assert_eq!(AnyMessage::decode(&message_bytes(suite, &message), suite).unwrap(), message);
        }
        let later = beside(EPOCH + 1);
        assert_eq!(later.write(suite, &mut VecSink::default()).unwrap_err().place, rule);
        let error = refused(&announcement_with_line_bytes(suite, &later), suite);
        assert_eq!((error.check, error.place), (Check::Malformed, rule));
    }
}

#[test]
fn display_names_name_at_least_one_member() {
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let rule = Place::new("DisplayNames", "member_names", "6.3");
    let empty = DisplayNames { member_names: List::empty(suite), ..samples.display_names(1) };
    assert_eq!(empty.write(suite, &mut VecSink::default()).unwrap_err().place, rule);
    // The bytes of the message as the writer of one name makes them, with the list emptied.
    let one = message_bytes(suite, &AnyMessage::DisplayNames(samples.display_names(1)));
    let name = encode(suite, &Samples::salted_name(1));
    let one_name_list = [u32::try_from(name.len()).unwrap().to_be_bytes().to_vec(), name].concat();
    let empty_bytes = patch(&one, &one_name_list, &0_u32.to_be_bytes());
    let mut empty_bytes = empty_bytes;
    let length = u32::from_be_bytes(empty_bytes[LENGTH_FIELD].try_into().unwrap());
    let shorter = length - u32::try_from(one_name_list.len() - size_of::<u32>()).unwrap();
    empty_bytes[LENGTH_FIELD].copy_from_slice(&shorter.to_be_bytes());
    let error = refused(&empty_bytes, suite);
    assert_eq!((error.check, error.place), (Check::Malformed, rule));
}

/// An element that reads no byte.
#[derive(Debug)]
struct ReadsNothing;

impl Element<'_> for ReadsNothing {
    fn read(_reader: &mut Reader<'_>, _suite: CipherSuite) -> Result<Self, DecodeError> {
        Ok(Self)
    }

    fn write(&self, _suite: CipherSuite, _sink: &mut dyn Sink) -> Result<(), EncodeError> {
        Ok(())
    }
}

#[test]
fn a_list_refuses_an_element_that_reads_no_byte() {
    const ANY_ELEMENTS: usize = usize::MAX;
    let place = Place::new("t", "t", "t");
    let error = List::<ReadsNothing>::from_encoded(&[0], CHACHA, ANY_ELEMENTS, place).unwrap_err();
    assert_eq!(error, DecodeError::malformed(place));
}

#[test]
fn a_list_of_one_suite_is_not_written_into_another() {
    let samples = Samples::new(CHACHA);
    let mut host_line = samples.host_line(1, 0, true);
    host_line.owner_key_updates = list_of(MGM, &[Samples::new(MGM).owner_key_update()], MAX_OWNER_KEY_UPDATE_ELEMENTS);
    assert!(host_line.write(CHACHA, &mut VecSink::default()).is_err());
    // A value whose cipher suite is not the one it is written for.
    let update = Samples::new(MGM).owner_key_update();
    assert_eq!(update.write(CHACHA, &mut VecSink::default()).unwrap_err().place.field, "cipher_suite");
    let code = samples.bootstrapping_code();
    assert_eq!(code.write(MGM, &mut VecSink::default()).unwrap_err().place.field, "cipher_suite");
}

#[test]
fn a_packet_is_not_written_with_sealed_bytes_no_longer_than_the_tag() {
    for suite in REGISTERED_SUITES {
        let tag = suite.lengths().aead_tag;
        let header =
            PacketHeader { minor_version: OWN_MINOR_VERSION, key_pointer: [0; KEY_POINTER_LENGTH], sequence_number: 0 };
        for short in [tag - 1, tag] {
            let short = Packet { header, sealed: Samples::bytes(short) };
            assert!(short.encode(suite, &mut VecSink::default()).is_err());
        }
        let shortest = Packet { header, sealed: Samples::bytes(tag + SHORTEST_PLAINTEXT) };
        let mut sink = VecSink::default();
        shortest.encode(suite, &mut sink).unwrap();
        assert_eq!(Packet::decode(&sink.0, suite).unwrap(), shortest);
    }
}

/// Bytes of associated data of a packet in blocks: the 19-byte header, rounded up (format 9.10).
const PACKET_HEADER_BLOCKS: usize = 2;

/// P of format 9.2, written here apart from the constant of the code, so that a change of that
/// constant fails this test: "P = 1 889 940", the blocks of associated data and plaintext of the
/// longest packet of suite 0x0005.
const LONGEST_MGM_PACKET_BLOCKS_OF_FORMAT: u64 = 1_889_940;

/// Suite 0x0005: a packet of exactly P blocks of associated data and plaintext is read and
/// written; one of P + 1 blocks is refused as malformed before its key is looked for, and is not
/// written. No other suite has this limit (format 9.2, 9.10).
#[test]
fn a_packet_longer_than_the_longest_of_suite_0x0005_is_malformed() {
    let tag = MGM.lengths().aead_tag;
    let longest_blocks = usize::try_from(LONGEST_MGM_PACKET_BLOCKS_OF_FORMAT).unwrap();
    let longest_plaintext = mul(longest_blocks - PACKET_HEADER_BLOCKS, PACKET_BLOCK_LENGTH);
    let header =
        PacketHeader { minor_version: OWN_MINOR_VERSION, key_pointer: [0; KEY_POINTER_LENGTH], sequence_number: 0 };
    let sealed = vec![0; add(add(longest_plaintext, 1), tag)];
    let (longest, longer) = (&sealed[..add(longest_plaintext, tag)], sealed.as_slice());
    assert_eq!(packet_blocks(longest.len(), tag), LONGEST_MGM_PACKET_BLOCKS_OF_FORMAT);
    assert_eq!(packet_blocks(longer.len(), tag), LONGEST_MGM_PACKET_BLOCKS_OF_FORMAT + 1);

    let mut sink = VecSink::default();
    Packet { header, sealed: longest }.encode(MGM, &mut sink).unwrap();
    assert_eq!(Packet::decode(&sink.0, MGM).unwrap().sealed.len(), longest.len());

    assert!(Packet { header, sealed: longer }.encode(MGM, &mut VecSink::default()).is_err());
    let mut bytes = header.to_bytes().to_vec();
    bytes.extend_from_slice(longer);
    let refused = Packet::decode(&bytes, MGM).unwrap_err();
    assert_eq!((refused.check, refused.place.structure, refused.place.field), (Check::Malformed, "Packet", "sealed"));
    for suite in REGISTERED_SUITES.into_iter().filter(|suite| *suite != MGM) {
        assert_eq!(suite.lengths().packet_blocks_limit, None, "{suite:?}");
        assert_eq!(Packet::decode(&bytes, suite).unwrap().sealed.len(), longer.len());
    }
}

#[test]
fn an_update_written_with_the_receivers_line_as_a_value_is_the_one_written_from_a_list() {
    let suite = CHACHA;
    let samples = Samples::new(suite);
    let from_list = |update: GroupStateUpdatePacketContent<'static>| {
        let mut sink = VecSink::default();
        PacketContent::GroupStateUpdate(update).encode(suite, &mut sink).map(|()| sink.0)
    };
    let from_value = |update: GroupStateUpdatePacketContent<'static>, own: Option<&NamedLine<'_>>| {
        let mut sink = VecSink::default();
        update.encode_with_own_line(own, suite, &mut sink).map(|()| sink.0)
    };
    let named = samples.group_state_update();
    let own = samples.receivers_line();
    let without_list = GroupStateUpdatePacketContent { own_line: List::empty(suite), ..named };
    assert_eq!(from_value(without_list, Some(&own)).unwrap(), from_list(named).unwrap());
    // Without the receiver's line, the proof of its absence.
    let absent = GroupStateUpdatePacketContent { own_absence: samples.two_neighbors(0), ..without_list };
    assert_eq!(from_value(absent, None).unwrap(), from_list(absent).unwrap());
    // A list beside the value, the value beside a proof of absence, and the host's key in the
    // receiver's line have no encoding.
    assert!(from_value(named, Some(&own)).is_err());
    assert!(from_value(absent, Some(&own)).is_err());
    let mut with_host_key = own;
    with_host_key.line.line.member_key = named.host_line.line.member_key;
    assert!(from_value(without_list, Some(&with_host_key)).is_err());
}

/// Bytes after the cipher suite in a message of a kind a suite does not define: any serve.
const UNDEFINED_KIND_BODY: usize = 64;
/// Bytes of a `cipher_suite` field.
const SUITE_FIELD_BYTES: usize = size_of::<u16>();
/// How far the length of a message runs past the bytes delivered.
const LENGTH_PAST_THE_BYTES: usize = 1;

#[test]
fn a_kind_the_suite_does_not_define_is_named_before_its_cipher_suite_and_length() {
    let short_code_kinds = [
        MessageKind::ShortCodeAnnouncement,
        MessageKind::ShortCodeHostAnnouncement,
        MessageKind::ShortCodeDeviceAnnouncement,
        MessageKind::ShortCodeConfirmation,
        MessageKind::ShortCodeDeviceConfirmation,
    ];
    let mut refused = 0_usize;
    for suite in REGISTERED_SUITES {
        let other = REGISTERED_SUITES.iter().find(|other| **other != suite).unwrap();
        let lengths = suite.lengths();
        for kind in short_code_kinds {
            let defined = match kind {
                MessageKind::ShortCodeAnnouncement => lengths.short_code_salt.is_some(),
                MessageKind::ShortCodeHostAnnouncement => lengths.short_code_element.is_some(),
                MessageKind::ShortCodeDeviceAnnouncement => {
                    lengths.short_code_device_announcement_confirmation.is_some()
                }
                MessageKind::ShortCodeConfirmation => lengths.short_code_host_confirmation.is_some(),
                _ => lengths.short_code_device_confirmation.is_some(),
            };
            if defined {
                continue;
            }
            // Another suite in the field where the host announcement names one, and a length
            // one above the bytes delivered: neither is named, the kind is.
            let mut bytes = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value()];
            let length = u32::try_from(SUITE_FIELD_BYTES + UNDEFINED_KIND_BODY + LENGTH_PAST_THE_BYTES).unwrap();
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(&other.value().to_be_bytes());
            bytes.extend_from_slice(Samples::bytes(UNDEFINED_KIND_BODY));
            assert_eq!(AnyMessage::decode(&bytes, suite).unwrap_err().check, Check::UnknownKind, "{suite:?} {kind:?}");
            refused = add(refused, 1);
        }
    }
    assert!(refused > 0, "some suite defines no short code message");
}

#[test]
fn no_message_that_names_a_group_state_carries_the_number_of_closure() {
    const LAST_STATE_NUMBER: Number = Number::of(CLOSURE_STATE_NUMBER - 1);
    let last = LAST_STATE_NUMBER.get().to_be_bytes();
    let closure = CLOSURE_STATE_NUMBER.to_be_bytes();
    for suite in REGISTERED_SUITES {
        let samples = Samples::new(suite);
        let setup = |group_state_number| {
            PacketContent::Setup(SetupPacketContent {
                group_state_number,
                transfer_number: Number::FIRST,
                max_transfer_length: 1,
                application_protocol: 1,
            })
        };
        let data = |group_state_number| {
            PacketContent::Data(DataPacketContent {
                group_state_number,
                transfer_number: Number::FIRST,
                packet_number: Number::FIRST,
                end_of_transfer: true,
                payload: Samples::bytes(1),
            })
        };
        let state_request =
            |group_state_number| PacketContent::StateRequest(StateRequestPacketContent { group_state_number });
        let line = |group_state_number| {
            PacketContent::Line(LinePacketContent { group_state_number, named_line: samples.receivers_line() })
        };
        let contents: [&dyn Fn(Number) -> PacketContent<'static>; 4] = [&setup, &data, &state_request, &line];
        for content in contents {
            let bytes = content_bytes(suite, &content(LAST_STATE_NUMBER));
            assert_content_refused(&patch(&bytes, &last, &closure), suite, Check::Malformed, "group_state_number");
            assert!(content(Number::of(CLOSURE_STATE_NUMBER)).encode(suite, &mut Counter::new()).is_err());
        }
        let certificate = |group_state_number| {
            AnyMessage::GroupStateCertificate(GroupStateCertificate { group_state_number, ..samples.certificate() })
        };
        let announcement = |group_state_number| {
            AnyMessage::AnnouncementWithLine(AnnouncementWithLine {
                group_state_number,
                ..samples.announcement_with_line(0)
            })
        };
        let messages: [&dyn Fn(Number) -> AnyMessage<'static>; 2] = [&certificate, &announcement];
        for message in messages {
            let bytes = message_bytes(suite, &message(LAST_STATE_NUMBER));
            assert_refused(&patch(&bytes, &last, &closure), suite, Check::Malformed, "group_state_number");
            assert!(encode_any(suite, &message(Number::of(CLOSURE_STATE_NUMBER))).is_err());
        }
    }
}

#[test]
fn a_certificate_written_from_bitmaps_names_only_lines_of_its_group_state() {
    const LINES: u16 = 4;
    /// One byte past what a group state of `max_members` lines holds: its first bit is index 65536.
    const PAST_THE_LAST_INDEX: usize = 8192;
    const FIRST_BIT: u8 = 0x80;
    /// The bit of index `LINES`, the first index that is no line, in the first byte.
    const BIT_OF_NO_LINE: u8 = FIRST_BIT >> LINES;
    let suite = CHACHA;
    let certificate = GroupStateCertificate { host: LineIndex::of(LINES - 1), ..Samples::new(suite).certificate() };
    let write = |certificate: &GroupStateCertificate<'_>, suspended: &[u8], revoked: &[u8], line_count| {
        certificate
            .write_to_be_signed_with_bitmaps(&mut VecSink::default(), suspended, revoked, line_count)
            .map_err(|error| error.place.field)
    };
    assert_eq!(write(&certificate, &[0], &[0], LINES), Ok(()));
    let outside = GroupStateCertificate { host: LineIndex::of(LINES), ..certificate };
    assert_eq!(write(&outside, &[0], &[0], LINES), Err("host"));
    let mut far = vec![0; PAST_THE_LAST_INDEX + 1];
    far[PAST_THE_LAST_INDEX] = FIRST_BIT;
    assert_eq!(write(&certificate, &far, &[0], MAX_MEMBERS), Err("suspended"));
    assert_eq!(write(&certificate, &[0], &far, MAX_MEMBERS), Err("revoked"));
    assert_eq!(write(&certificate, &[BIT_OF_NO_LINE], &[0], LINES), Err("suspended"));
    assert_eq!(write(&certificate, &[0], &[BIT_OF_NO_LINE], LINES), Err("revoked"));
}

/// An element that writes one byte more each time it is written.
struct Growing<'c> {
    writes: &'c core::cell::Cell<usize>,
}

impl<'a> Element<'a> for Growing<'_> {
    fn read(_reader: &mut Reader<'a>, _suite: CipherSuite) -> Result<Self, DecodeError> {
        Err(DecodeError::malformed(Place::new("Growing", "value", "2.2")))
    }

    fn write(&self, _suite: CipherSuite, sink: &mut dyn Sink) -> Result<(), EncodeError> {
        let writes = self.writes.replace(add(self.writes.get(), 1));
        sink.put(&vec![0; add(writes, 1)], Place::new("Growing", "value", "2.2"))
    }
}

#[test]
fn a_list_whose_elements_write_otherwise_the_second_time_is_refused() {
    const MOST_ELEMENTS: usize = 1;
    let writes = core::cell::Cell::new(0);
    let place = Place::new("test", "list", "2.2");
    let error = write_elements(
        &mut VecSink::default(),
        CHACHA,
        &[Growing { writes: &writes }],
        LengthWidth::Two,
        MOST_ELEMENTS,
        place,
    )
    .unwrap_err();
    assert_eq!((error.problem, error.place), (EncodeProblem::FieldLength, place));
}

#[test]
fn a_short_code_message_of_a_suite_without_it_is_read_in_the_order_of_the_header() {
    fn checks<T: Element<'static> + core::fmt::Debug>(kind: MessageKind, suite: CipherSuite) -> [Check; 3] {
        const NO_LENGTH: [u8; 4] = [0; 4];
        let header = |major: u8| -> &'static [u8] {
            let mut bytes = vec![major, 0, kind.value()];
            bytes.extend_from_slice(&NO_LENGTH);
            keep(bytes)
        };
        let check = |bytes: &'static [u8]| T::read(&mut Reader::new(bytes), suite).unwrap_err().check;
        [check(header(OWN_MAJOR_VERSION + 1)), check(&[]), check(header(OWN_MAJOR_VERSION))]
    }
    let expected = [Check::MajorVersion, Check::Length, Check::UnknownKind];
    assert_eq!(checks::<ShortCodeAnnouncement<'static>>(MessageKind::ShortCodeAnnouncement, SM), expected);
    assert_eq!(checks::<ShortCodeHostAnnouncement<'static>>(MessageKind::ShortCodeHostAnnouncement, SM), expected);
    assert_eq!(checks::<ShortCodeDeviceAnnouncement<'static>>(MessageKind::ShortCodeDeviceAnnouncement, SM), expected);
    assert_eq!(checks::<ShortCodeConfirmation<'static>>(MessageKind::ShortCodeConfirmation, SM), expected);
    assert_eq!(
        checks::<ShortCodeDeviceConfirmation<'static>>(MessageKind::ShortCodeDeviceConfirmation, CHACHA),
        expected
    );
}
