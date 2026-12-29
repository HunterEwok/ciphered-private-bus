// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of a group of four devices of suite 0x0001 that the checks of the C interface give
//! back to their cores (`crates/cpb-ffi/testdata/group-of-four.bin`): the host and two group
//! members with their device keys in the library, and a group member whose key is held outside.
//! The test makes them as the core writes them and compares them with the file; with the
//! environment variable `CPB_WRITE_GROUP_OF_FOUR` set it writes the file instead.
//!
//! The file is a list of entries, each: the device (1 byte), what the entry is (1 byte: a record,
//! or the public key of the device held outside), the record kind (2 bytes), the record index
//! (4 bytes), the length of the bytes (4 bytes), then the bytes; numbers in network byte order.

#![cfg(feature = "suite-0x0001")]

use super::names::{KeyLocation, RecordKind};
use super::records::{DeviceKeyRecord, device_key_length, encode_device_key};
use super::unit_group_support::TestGroup;
use crate::codec::{CipherSuite, LineIndex};
use crate::crypto::{Signer, suite_crypto};

/// The file the checks of the C interface read.
const GROUP_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../cpb-ffi/testdata/group-of-four.bin");
/// The environment variable that has the test write the file.
const WRITE_VARIABLE: &str = "CPB_WRITE_GROUP_OF_FOUR";
/// The suite of the group.
const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;
/// The devices, by their line: the host, two group members with keys in the library, and a group
/// member whose key is held outside.
const HOST: u8 = 0;
const FIRST_MEMBER: u8 = 1;
const SECOND_MEMBER: u8 = 2;
const EXTERNAL_MEMBER: u8 = 3;
/// The first byte of the candidates of the key of each device, in the order of the devices.
const CANDIDATE_BYTES: [u8; 4] = [0x41, 0x42, 0x43, 0x44];
/// What an entry is.
const ENTRY_RECORD: u8 = 1;
const ENTRY_EXTERNAL_KEY: u8 = 2;

/// The first candidate of bytes `first` or above that is a device key, and its public key.
fn candidate_and_key(first: u8) -> (Vec<u8>, Vec<u8>) {
    let crypto = suite_crypto(SUITE).unwrap();
    let lengths = crypto.private_lengths().signature(Signer::Device);
    let (mut private, mut public) = (vec![0; lengths.private_key], vec![0; SUITE.lengths().device_key]);
    (first..=u8::MAX)
        .map(|byte| vec![byte; lengths.candidate])
        .find(|candidate| crypto.signature_key_pair(Signer::Device, candidate, &mut private, &mut public).is_ok())
        .map(|candidate| (candidate, public))
        .unwrap()
}

/// One entry of the file.
fn entry(out: &mut Vec<u8>, device: u8, what: u8, kind: u16, index: u32, bytes: &[u8]) {
    out.extend_from_slice(&[device, what]);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The bytes of the file.
fn group_of_four() -> Vec<u8> {
    let keys: Vec<(Vec<u8>, Vec<u8>)> = CANDIDATE_BYTES.iter().map(|first| candidate_and_key(*first)).collect();
    let members: Vec<Vec<u8>> = keys.iter().map(|(_, public)| public.clone()).collect();
    let group = TestGroup::new(SUITE, &members, LineIndex::of(u16::from(HOST)));
    let mut out = Vec::new();
    let kind_of = |kind: RecordKind| u16::try_from(kind.value()).unwrap();
    for device in [HOST, FIRST_MEMBER, SECOND_MEMBER, EXTERNAL_MEMBER] {
        let (candidate, public) = &keys[usize::from(device)];
        if device == EXTERNAL_MEMBER {
            entry(&mut out, device, ENTRY_EXTERNAL_KEY, 0, 0, public);
        } else {
            let record =
                DeviceKeyRecord { suite: SUITE, location: KeyLocation::InLibrary, candidate, public_key: public };
            let mut bytes = vec![0; device_key_length(SUITE, KeyLocation::InLibrary)];
            let length = encode_device_key(&record, &mut bytes).unwrap();
            entry(&mut out, device, ENTRY_RECORD, kind_of(RecordKind::DeviceKey), 0, &bytes[..length]);
        }
        let records =
            if device == HOST { group.host_records() } else { group.member_records(LineIndex::of(u16::from(device))) };
        for (kind, bytes) in records {
            let index = if kind == RecordKind::HostedGroup { u32::from(group.epoch) } else { 0 };
            entry(&mut out, device, ENTRY_RECORD, kind_of(kind), index, &bytes);
        }
    }
    out
}

#[test]
fn the_group_the_checks_of_the_c_interface_give_back_is_the_one_this_core_writes() {
    let bytes = group_of_four();
    if std::env::var_os(WRITE_VARIABLE).is_some() {
        std::fs::write(GROUP_FILE, &bytes).unwrap();
    }
    let written = std::fs::read(GROUP_FILE).unwrap_or_default();
    assert!(
        written == bytes,
        "{GROUP_FILE} is not the group this core writes: run this test with {WRITE_VARIABLE} set"
    );
}
