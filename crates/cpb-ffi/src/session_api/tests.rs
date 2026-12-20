// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `session_api`.

#![allow(unsafe_code, reason = "the library writes into a structure of the test through a pointer")]

use super::*;
use crate::fields::tests::written_whole;
use cpb::device::log::KeyReference;
use cpb::device::transmit::{DESTINATION_ALL_DEVICES, DESTINATION_DEVICE, DESTINATION_REPLY};

/// A key reference of the test.
const REFERENCE: [u8; 32] = [0x42; 32];
/// A transport address of the test.
const ADDRESS: &[u8] = b"udp 192.0.2.1:4000";
/// Bytes of a part of the test.
const PART: &[u8] = b"part";
/// The length of the whole message of the test.
const MESSAGE_LENGTH: u64 = 40;
/// The offset of the part of the test.
const OFFSET: u64 = 16;
/// The `struct_size` of the caller.
const STRUCT_SIZE: u32 = 1000;

/// A part of a message, as the library writes it.
fn transmit_fields(part: &TransmitPart<'_>, struct_size: u32) -> Transmit {
    // SAFETY: the check gives a structure of the test, aligned and of its whole size.
    written_whole(|out| unsafe { write_transmit(out, part, struct_size) }).0
}

#[test]
fn a_part_carries_its_destination_and_bytes_field_for_field() {
    let device = KeyReference::new(&REFERENCE).unwrap();
    let address = TransportAddress::new(ADDRESS).unwrap();
    let part = TransmitPart {
        destination: Destination::Device { device, address },
        message_length: MESSAGE_LENGTH,
        offset: OFFSET,
        part: PART,
    };
    let fields = transmit_fields(&part, STRUCT_SIZE);
    assert_eq!(fields.struct_size, STRUCT_SIZE);
    assert_eq!(fields.destination.kind, DESTINATION_DEVICE);
    assert_eq!(&fields.destination.device.bytes[..REFERENCE.len()], &REFERENCE);
    assert_eq!(usize::from(fields.destination.device.length), REFERENCE.len());
    let address_fields = fields.destination.transport_address;
    assert_eq!(&address_fields.bytes[..ADDRESS.len()], ADDRESS);
    assert_eq!(usize::from(address_fields.length), ADDRESS.len());
    assert_eq!((fields.message_length, fields.offset), (MESSAGE_LENGTH, OFFSET));
    assert_eq!((fields.part.bytes, fields.part.length), (PART.as_ptr(), PART.len()));

    let all = TransmitPart { destination: Destination::AllDevices, ..part };
    let fields = transmit_fields(&all, STRUCT_SIZE);
    assert_eq!(fields.destination.kind, DESTINATION_ALL_DEVICES);
    assert_eq!((fields.destination.device.length, fields.destination.transport_address.length), (0, 0));
    let reply = TransmitPart { destination: Destination::Reply { address }, ..part };
    let fields = transmit_fields(&reply, STRUCT_SIZE);
    assert_eq!(fields.destination.kind, DESTINATION_REPLY);
    assert_eq!(fields.destination.device.length, 0);
    assert_eq!(usize::from(fields.destination.transport_address.length), ADDRESS.len());
}

#[test]
fn an_address_longer_than_the_header_allows_is_not_one() {
    assert!(TransportAddress::new(&[0; cpb::device::transmit::MAX_TRANSPORT_ADDRESS_LENGTH + 1]).is_none());
}
