// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of packets: a test that plays the host's part this version of
//! the library does not make yet, the group state certificate, with the host core's own device key and
//! the keys of its pipes.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::log::KeyReference;
use super::names::RecordKind;
use super::packets::seal_written;
use super::peers::PipeKeys;
use super::unit_group_support::{Bytes, TEST_GROUP_STATE_NUMBER, TestGroup};
use super::unit_pipes_support::RANDOMNESS_BYTE;
use super::unit_support::first_suite;
use crate::codec::{
    Element, Group, GroupStateCertificate, LineIndex, LineSet, Number, OWN_MINOR_VERSION, PACKET_HEADER_LENGTH,
    PacketContent, PacketKind, Place, Reader, Sink, encode_line_set,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;

/// The packets in which the host gives a group member a certificate: that, and the names of the group and of the
/// member after it (format 9.15).
pub(super) const CERTIFICATE_PACKETS: usize = 3;
/// A minor version later than the library's own, whose messages may carry a tail (format 3.3).
pub(super) const LATER_MINOR_VERSION: u8 = OWN_MINOR_VERSION + 1;

/// What a group state certificate of the tests says.
#[derive(Clone, Debug)]
pub(super) struct CertificateFields {
    /// `group_state_number`.
    pub(super) group_state_number: Number,
    /// `host`.
    pub(super) host: LineIndex,
    /// `host_number`.
    pub(super) host_number: Number,
    /// The lines in `suspended`.
    pub(super) suspended: Vec<LineIndex>,
    /// The lines in `revoked`.
    pub(super) revoked: Vec<LineIndex>,
    /// The number of lines both sets are written for: that of the group state, unless a test
    /// writes them for another.
    pub(super) set_lines: u16,
    /// The `recovery_key_hash` of its group: that of the group of the tests, unless a test
    /// names another.
    pub(super) recovery_key_hash: Vec<u8>,
    /// Its tail; a certificate with a tail is of a later minor version (format 3.3).
    pub(super) tail: Vec<u8>,
}

impl CertificateFields {
    /// A certificate of the group state of the tests by its host, numbered `host_number`, that
    /// suspends and revokes nothing.
    pub(super) fn of(group: &TestGroup, host_number: Number) -> Self {
        Self {
            group_state_number: TEST_GROUP_STATE_NUMBER,
            host: group.host,
            host_number,
            suspended: Vec::new(),
            revoked: Vec::new(),
            set_lines: group.line_count(),
            recovery_key_hash: group.recovery_key_hash.clone(),
            tail: Vec::new(),
        }
    }
}

/// The encoded `LineSet` of `indexes` in a group state of `line_count` lines.
pub(super) fn line_set(indexes: &[LineIndex], line_count: u16) -> Vec<u8> {
    let mut bytes = Bytes::default();
    encode_line_set(&mut bytes, indexes, line_count).unwrap();
    bytes.0
}

/// The `GroupStateCertificate` of `fields` for `group`, signed with the device key `private`.
pub(super) fn certificate(group: &TestGroup, fields: &CertificateFields, private: &[u8]) -> Vec<u8> {
    let suite = group.suite;
    let crypto = suite_crypto(suite).unwrap();
    let suspended_bytes = line_set(&fields.suspended, fields.set_lines);
    let revoked_bytes = line_set(&fields.revoked, fields.set_lines);
    let placeholder = vec![0; suite.lengths().device_signature];
    let named_group = Group { recovery_key_hash: &fields.recovery_key_hash, ..group.group() };
    let mut message = GroupStateCertificate {
        minor_version: if fields.tail.is_empty() { OWN_MINOR_VERSION } else { LATER_MINOR_VERSION },
        cipher_suite: suite,
        group: named_group,
        group_state_number: fields.group_state_number,
        host: fields.host,
        host_number: fields.host_number,
        suspended: LineSet::read(&mut Reader::new(&suspended_bytes)).unwrap(),
        revoked: LineSet::read(&mut Reader::new(&revoked_bytes)).unwrap(),
        tail: &fields.tail,
        host_signature: &placeholder,
    };
    let mut to_be_signed = Bytes::default();
    message.write_to_be_signed(&mut to_be_signed).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let mut signature = vec![0; suite.lengths().device_signature];
    sign_signed(crypto, Signer::Device, private, &named_group, &to_be_signed.0, &randomness, &mut signature).unwrap();
    message.host_signature = &signature;
    let mut whole = Bytes::default();
    message.write(suite, &mut whole).unwrap();
    whole.0
}

/// A host number whose bytes stand nowhere else in a message of the tests.
pub(super) const MARKED_HOST_NUMBER: Number = Number::of(0x0BAD_F00D);

/// `message` with 0 in place of [`MARKED_HOST_NUMBER`]: the host number of no certificate (format 6.7).
pub(super) fn without_host_number(mut message: Vec<u8>) -> Vec<u8> {
    let marked = MARKED_HOST_NUMBER.get().to_be_bytes();
    let at = message.windows(marked.len()).position(|bytes| bytes == marked).unwrap();
    message[at..].iter_mut().zip(marked).for_each(|(byte, _)| *byte = 0);
    message
}

/// The private device key `core` holds in the library.
pub(super) fn device_private(core: &Core<'_>) -> Vec<u8> {
    let crypto = suite_crypto(first_suite()).unwrap();
    core.areas.device_private[..crypto.private_lengths().signature(Signer::Device).private_key].to_vec()
}

/// `content` sealed by `sender` under the key of its pipe to `to`, as the next packet of that
/// key.
pub(super) fn sealed_by(sender: &mut Core<'_>, to: &KeyReference, content: &PacketContent<'_>) -> Vec<u8> {
    let mut encoded = Bytes::default();
    content.encode(first_suite(), &mut encoded).unwrap();
    sealed_bytes_by(sender, to, &encoded.0)
}

/// As [`sealed_by`], with a content of the bytes `content`, whatever they are.
pub(super) fn sealed_bytes_by(sender: &mut Core<'_>, to: &KeyReference, content: &[u8]) -> Vec<u8> {
    let slot = sender.peer_slot(to.as_bytes()).unwrap();
    let keys = sender.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap();
    sealed_bytes(keys, content)
}

/// The packet with the bytes `content` that `keys` seals next.
pub(super) fn sealed_bytes(keys: &mut PipeKeys, content: &[u8]) -> Vec<u8> {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let place = Place::new("Packet", "sealed", "9.1");
    // As long as the packet, which may be longer than the areas of the core.
    let mut out = [&[0; PACKET_HEADER_LENGTH][..], content, &vec![0; suite.lengths().aead_tag]].concat();
    let length = seal_written(crypto, suite, keys, |writer| writer.put(content, place), &mut out).unwrap().unwrap();
    assert_eq!(length, out.len());
    out
}

/// A certificate packet with `certificate`, sealed by `host` for `to`.
pub(super) fn certificate_packet(host: &mut Core<'_>, to: &KeyReference, certificate: &[u8]) -> Vec<u8> {
    sealed_bytes_by(host, to, &[&[PacketKind::Certificate.value()], certificate].concat())
}

/// The record of a group state certificate of `fields`, signed with `private`.
pub(super) fn issued_record(group: &TestGroup, fields: &CertificateFields, private: &[u8]) -> Vec<u8> {
    group.record(RecordKind::GroupStateCertificate, &certificate(group, fields, private))
}
