// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What each signature covers (format 3.4, 8.2): for every signed structure of `vectors/`, the content the
//! core writes to be signed is that of the vector, and the core verifies the signature of the vector over it.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use std::collections::BTreeSet;

use serde_json::Value;

use super::bootstrap_checks::{check_new_device_signature, write_new_device_content};
use super::bootstrap_codes::CodeNames;
use super::session::write_signature_content;
use super::short_code_exchange::check_announcement_signature;
use super::unit_support::built_suites;
use crate::codec::{
    AnyMessage, CipherSuite, EncodeError, Group, MessageKind, NewDeviceContentUnnamed, Place, Sink, SliceWriter,
    VECTOR_DIRECTORY, group_of, split_signature, unhex,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::verify_signed;

/// The field `name` of `object`, bytes in hexadecimal.
fn bytes_of(object: &Value, name: &str) -> &'static [u8] {
    unhex(object[name].as_str().unwrap())
}

/// The code that the new device announcement of the vector `id` answers.
fn names_of(id: &str, group: Group<'static>, device: &'static [u8]) -> CodeNames<'static> {
    let named = match id {
        "NewDeviceAnnouncement/code-issued-by-the-host" => None,
        "NewDeviceAnnouncement/code-naming-the-device" => Some(device),
        _ => return CodeNames::ByDevice { new_device: device },
    };
    CodeNames::ByHost { group, host: device, new_device: named }
}

/// Writes the bytes of `message`, encoded as `bytes`, that its signature of `signature` bytes covers, with the
/// writer of the core if it has one for them.
fn write_to_be_signed(
    message: &AnyMessage<'_>,
    suite: CipherSuite,
    (bytes, signature): (&[u8], usize),
    sink: &mut dyn Sink,
) -> Result<(), EncodeError> {
    match message {
        AnyMessage::SessionAnnouncement(message) => message.write_to_be_signed(suite, sink),
        AnyMessage::AddressedSessionAnnouncement(message) => message.write_to_be_signed(suite, sink),
        AnyMessage::NewDeviceAnnouncement(message) => message.write_to_be_signed(suite, sink),
        AnyMessage::BootstrapHostAnnouncement(message) => message.write_to_be_signed(sink),
        AnyMessage::BootstrapDeviceAnnouncement(message) => message.write_to_be_signed(suite, sink),
        AnyMessage::ShortCodeAnnouncement(message) => message.write_to_be_signed(suite, sink),
        AnyMessage::ShortCodeHostAnnouncement(message) => message.write_to_be_signed(sink),
        AnyMessage::ShortCodeDeviceAnnouncement(message) => message.write_to_be_signed(suite, sink),
        _ => {
            sink.put(split_signature(bytes, signature).unwrap().0, Place::new("signed message", "to_be_signed", "3.4"))
        }
    }
}

/// Checks the signed structure `vector` of `suite`, whose signing keys are `keys`, in the Group `group`; the
/// kind of the message.
fn check_signed(vector: &Value, suite: CipherSuite, keys: &Value, group: Group<'static>) -> MessageKind {
    let id = vector["id"].as_str().unwrap();
    let bytes = bytes_of(vector, "bytes");
    let content = bytes_of(vector, "signature_content");
    let signer_name = vector["signer"].as_str().unwrap();
    let key = bytes_of(keys, signer_name);
    let lengths = suite.lengths();
    let (signer, signature_length) = match signer_name {
        "device" => (Signer::Device, lengths.device_signature),
        _ => (Signer::Owner, lengths.owner_signature),
    };
    let message = AnyMessage::decode(bytes, suite).unwrap();
    let write = |sink: &mut dyn Sink| write_to_be_signed(&message, suite, (bytes, signature_length), sink);
    let mut written = vec![0; content.len()];
    let crypto = suite_crypto(suite).unwrap();
    let (length, verified) = match &message {
        AnyMessage::NewDeviceAnnouncement(announcement) => {
            let names = names_of(id, group, bytes);
            let mut writer = SliceWriter::new(&mut written);
            write_new_device_content(suite, &names, &write, &mut writer).unwrap();
            (writer.written(), check_new_device_signature(crypto, &names, announcement, bytes).is_ok())
        }
        AnyMessage::ShortCodeAnnouncement(announcement) => {
            let mut writer = SliceWriter::new(&mut written);
            NewDeviceContentUnnamed { code_kind: MessageKind::ShortCodeAnnouncement }.write(&mut writer).unwrap();
            write(&mut writer).unwrap();
            (writer.written(), check_announcement_signature(crypto, announcement, bytes).is_ok())
        }
        _ => {
            let (to_be_signed, signature) = split_signature(bytes, signature_length).unwrap();
            let verified = verify_signed(crypto, signer, key, &group, to_be_signed, signature).is_ok();
            (write_signature_content(suite, &group, &write, &mut written).unwrap(), verified)
        }
    };
    assert_eq!(length, content.len(), "{suite:?} {id}");
    assert!(written == content, "the core signs other bytes: {suite:?} {id}");
    assert!(verified, "the signature does not verify: {suite:?} {id}");
    crate::codec::read_message_header(bytes).unwrap().kind
}

#[test]
fn the_core_signs_and_verifies_the_content_of_every_signed_structure_of_the_vectors() {
    for suite in built_suites() {
        let path = format!("{VECTOR_DIRECTORY}/{:#06x}.json", suite.value());
        let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let group = group_of(&file["group"]);
        let signed = file["vectors"].as_array().unwrap().iter().filter(|vector| vector.get("signer").is_some());
        let kinds = signed
            .map(|vector| check_signed(vector, suite, &file["signing_keys"], group).value())
            .collect::<BTreeSet<_>>();
        assert!(kinds.contains(&MessageKind::GroupState.value()), "{suite:?} {kinds:?}");
        assert!(kinds.contains(&MessageKind::NewDeviceAnnouncement.value()), "{suite:?} {kinds:?}");
    }
}
