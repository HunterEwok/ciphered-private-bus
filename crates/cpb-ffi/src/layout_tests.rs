// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every structure of the interface against the header: the fields in the order the header names
//! them, and the offset of each, the size and the alignment as a C compiler lays the header's
//! structure out by the rules of the platform's C ABI.

use std::collections::BTreeMap;

use crate::SuiteLengths;
use crate::core_api::*;
use crate::manage_api::{AdmissionRequestFields, GroupStateFields, GroupStateLineFields, PermissionRunFields};
use crate::peer_api::PeerStateFields;
use crate::session_api::{DestinationFields, SignatureRequestFields, Transmit};

const HEADER: &str = include_str!("../../../include/cpb.h");

/// The count of a field that is not an array.
const ONE_VALUE: usize = 1;

/// What a structure of the library is, to compare with the header.
struct Rust {
    name: &'static str,
    size: usize,
    align: usize,
    fields: Vec<(&'static str, usize)>,
}

/// The size and the alignment of a type, and the offset of each field of a structure.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Layout {
    size: usize,
    align: usize,
    fields: Vec<(String, usize)>,
}

/// One field of a structure of the header.
struct HeaderField {
    type_name: String,
    pointer: bool,
    count: usize,
    name: String,
}

/// One `typedef struct` or `typedef union` of the header.
struct HeaderType {
    union: bool,
    fields: Vec<HeaderField>,
}

macro_rules! rust {
    ($name:literal, $rust:ty { $($field:ident),* $(,)? }) => {
        Rust {
            name: $name,
            size: size_of::<$rust>(),
            align: align_of::<$rust>(),
            fields: vec![$((stringify!($field), core::mem::offset_of!($rust, $field))),*],
        }
    };
}

/// The value of `#define NAME valueu`.
fn defined(name: &str) -> usize {
    let prefix = format!("#define {name} ");
    let line = HEADER.lines().find(|line| line.starts_with(&prefix)).unwrap();
    line[prefix.len()..].trim().trim_end_matches('u').parse().unwrap()
}

/// The structures and unions of the header, and its enumerations.
fn header_types() -> (BTreeMap<String, HeaderType>, Vec<String>) {
    let mut types = BTreeMap::new();
    let mut enumerations = Vec::new();
    let mut open: Option<HeaderType> = None;
    for line in HEADER.lines() {
        if let Some(rest) = line.strip_prefix("} ").filter(|_| line.ends_with(';')) {
            let name = rest.trim_end_matches(';').to_string();
            if let Some(found) = open.take() {
                types.insert(name, found);
            } else {
                enumerations.push(name);
            }
            continue;
        }
        if line.starts_with("typedef struct ") || line.starts_with("typedef union ") {
            open = Some(HeaderType { union: line.starts_with("typedef union "), fields: Vec::new() });
            continue;
        }
        let Some(open) = open.as_mut() else { continue };
        let field = line.trim();
        if field.starts_with('/') || field.starts_with('*') || field.is_empty() {
            continue;
        }
        let field = field.trim_start_matches("const ").trim_end_matches(';');
        let (type_name, name) = field.rsplit_once(' ').unwrap();
        let pointer = name.starts_with('*');
        let name = name.trim_start_matches('*');
        let (name, count) = match name.split_once('[') {
            Some((name, count)) => (name, defined(count.trim_end_matches(']'))),
            None => (name, ONE_VALUE),
        };
        open.fields.push(HeaderField { type_name: type_name.to_string(), pointer, count, name: name.to_string() });
    }
    (types, enumerations)
}

/// The size and the alignment of a type the header names, as a C compiler of this platform lays
/// it out: each field at the next multiple of its alignment, a union's fields all at zero, and the
/// whole rounded up to the largest alignment of its fields. An enumeration of the header is a
/// 32-bit value, as `include/cpb.h` requires of the compilers it serves.
fn laid_out(name: &str, types: &BTreeMap<String, HeaderType>, enumerations: &[String]) -> Layout {
    let scalar = |size: usize, align: usize| Layout { size, align, fields: Vec::new() };
    match name {
        "uint8_t" | "bool" | "char" => return scalar(size_of::<u8>(), align_of::<u8>()),
        "uint16_t" => return scalar(size_of::<u16>(), align_of::<u16>()),
        "uint32_t" | "int32_t" => return scalar(size_of::<u32>(), align_of::<u32>()),
        "uint64_t" => return scalar(size_of::<u64>(), align_of::<u64>()),
        "size_t" => return scalar(size_of::<usize>(), align_of::<usize>()),
        _ => {}
    }
    if enumerations.iter().any(|enumeration| enumeration == name) {
        return scalar(size_of::<u32>(), align_of::<u32>());
    }
    let header = &types[name];
    let mut offset = 0_usize;
    let mut size = 0_usize;
    let mut align = align_of::<u8>();
    let mut fields = Vec::new();
    for field in &header.fields {
        let inner = if field.pointer {
            scalar(size_of::<*const u8>(), align_of::<*const u8>())
        } else {
            laid_out(&field.type_name, types, enumerations)
        };
        let start = if header.union { 0 } else { offset.next_multiple_of(inner.align) };
        let end = start.checked_add(inner.size.checked_mul(field.count).unwrap()).unwrap();
        fields.push((field.name.clone(), start));
        offset = end;
        size = size.max(end);
        align = align.max(inner.align);
    }
    Layout { size: size.next_multiple_of(align), align, fields }
}

/// The structures of buffers, records, the log and the configuration.
fn buffer_structures() -> Vec<Rust> {
    vec![
        rust!("cpb_bytes", LentBytes { bytes, length }),
        rust!(
            "cpb_suite_lengths",
            SuiteLengths {
                struct_size,
                device_public_key,
                device_signature,
                owner_public_key,
                owner_signature,
                hash,
                short_code_digits,
                owner_key_seed,
            }
        ),
        rust!("cpb_key_reference", KeyReferenceFields { length, bytes }),
        rust!("cpb_application_data_hash", ApplicationDataHashFields { length, bytes }),
        rust!("cpb_transport_address", TransportAddressFields { length, bytes }),
        rust!("cpb_destination", DestinationFields { kind, device, transport_address }),
        rust!("cpb_transmit", Transmit { struct_size, destination, message_length, offset, part }),
        rust!(
            "cpb_store",
            Store {
                struct_size,
                store_id,
                operation,
                secret,
                record_version,
                record_kind,
                record_index,
                record_length,
                offset,
                part,
            }
        ),
        rust!(
            "cpb_log_record",
            LogRecordFields {
                struct_size,
                level,
                status,
                check,
                section,
                message_kind,
                packet_kind,
                device,
                transfer_number,
                packet_number,
                underlying_code,
                source_location,
                dropped_before,
                time,
                diagnostics,
            }
        ),
        rust!(
            "cpb_core_limits",
            CoreLimits {
                max_peers,
                max_open_transfers,
                max_queued_packets,
                receive_window,
                max_hosted_members,
                kept_owner_key_updates,
                max_hosted_epochs,
                max_admission_requests,
                max_bootstrapping_codes,
                max_copied_keys,
                max_message_part,
                max_queued_outputs,
                max_log_records,
                max_addresses_per_peer,
            }
        ),
        rust!(
            "cpb_core_config",
            CoreConfig {
                struct_size,
                cipher_suites,
                cipher_suite_count,
                limits,
                device_key_location,
                default_receive_limit,
            }
        ),
    ]
}

/// The structures of admission requests and of a group state that is read.
fn group_structures() -> Vec<Rust> {
    vec![
        rust!(
            "cpb_admission_request",
            AdmissionRequestFields { struct_size, device, device_key, proposed_display_name, code_number, code_note }
        ),
        rust!(
            "cpb_group_state",
            GroupStateFields {
                struct_size,
                epoch,
                group_state_number,
                application_data_hash,
                group_name,
                line_count,
                max_session_lifetime
            }
        ),
        rust!("cpb_permission_run", PermissionRunFields { struct_size, allowed, receiver_count }),
        rust!("cpb_group_state_line", GroupStateLineFields { struct_size, device, display_name, is_host }),
    ]
}

/// The structures of the state of a core and of its peers, and of transfer events.
fn state_structures() -> Vec<Rust> {
    vec![
        rust!(
            "cpb_core_state",
            CoreStateFields {
                struct_size,
                role,
                stop_reason,
                cipher_suite,
                epoch,
                group_state_number,
                host_number,
                boot_count,
                ready,
                suspended,
                waits_for_owner_key_updates,
                device,
                state_version,
                peer_count,
                application_data_hash,
            }
        ),
        rust!(
            "cpb_peer_state",
            PeerStateFields {
                struct_size,
                device,
                is_host,
                may_send_to,
                may_receive_from,
                suspended,
                key_revoked,
                key_copied,
                display_name,
                boot_count,
                last_received,
                address_count,
            }
        ),
        rust!("cpb_transfer", TransferFields { peer, direction, transfer_number }),
        rust!(
            "cpb_event_transfer_opened",
            EventTransferOpened { transfer, max_transfer_length, receive_limit, application_protocol }
        ),
        rust!("cpb_event_packet_accepted", EventPacketAccepted { transfer, packet_number, end_of_transfer, payload }),
        rust!("cpb_event_transfer_writable", EventTransferWritable { transfer, writable_packets, next_packet_number }),
        rust!("cpb_event_transfer_ended", EventTransferEnded { transfer, reason }),
    ]
}

/// The other structures of events and the signature request.
fn event_structures() -> Vec<Rust> {
    vec![
        rust!(
            "cpb_event_group_state",
            EventGroupState {
                epoch,
                group_state_number,
                role,
                own_display_name,
                group_display_name,
                application_data_hash,
            }
        ),
        rust!("cpb_event_device", EventDevice { device, display_name, suspended }),
        rust!("cpb_event_stopped", EventStopped { reason }),
        rust!(
            "cpb_event_bootstrapping",
            EventBootstrapping { device, code_number, proposed_display_name, code_id, close_reason }
        ),
        rust!("cpb_event_short_code", EventShortCode { failures, failures_in_a_row, close_reason }),
        rust!(
            "cpb_event_detail",
            EventDetail {
                transfer_opened,
                packet_accepted,
                transfer_writable,
                transfer_ended,
                group_state,
                device,
                stopped,
                bootstrapping,
                short_code,
            }
        ),
        rust!("cpb_event", EventFields { struct_size, kind, state_version, detail }),
        rust!(
            "cpb_signature_request",
            SignatureRequestFields {
                struct_size,
                request_id,
                cipher_suite,
                signing_key,
                public_key,
                message_kind,
                purpose,
                signed_content,
            }
        ),
    ]
}

#[test]
fn every_structure_is_laid_out_as_the_header_lays_it_out() {
    let (types, enumerations) = header_types();
    let structures: Vec<Rust> = [buffer_structures(), group_structures(), state_structures(), event_structures()]
        .into_iter()
        .flatten()
        .collect();
    let mut named: Vec<&str> = structures.iter().map(|structure| structure.name).collect();
    named.sort_unstable();
    assert_eq!(named, types.keys().map(String::as_str).collect::<Vec<_>>());
    for structure in structures {
        let header = laid_out(structure.name, &types, &enumerations);
        let library = Layout {
            size: structure.size,
            align: structure.align,
            fields: structure.fields.into_iter().map(|(name, offset)| (name.to_string(), offset)).collect(),
        };
        assert_eq!(library, header, "{}", structure.name);
    }
}

#[test]
fn the_layout_of_the_header_is_that_of_a_c_compiler() {
    let (types, enumerations) = header_types();
    // The bytes of a key reference end at an odd offset; the transmit that holds two of them
    // pads to the alignment of its 64-bit fields.
    let reference = laid_out("cpb_key_reference", &types, &enumerations);
    let bytes = defined("CPB_MAX_HASH_LENGTH");
    assert_eq!((reference.size, reference.align), (size_of::<u8>().checked_add(bytes).unwrap(), align_of::<u8>()));
    let transmit = laid_out("cpb_transmit", &types, &enumerations);
    assert!(transmit.size.is_multiple_of(align_of::<u64>()));
    // Every field of a union starts at its beginning.
    let detail = laid_out("cpb_event_detail", &types, &enumerations);
    assert!(detail.fields.iter().all(|(_, offset)| *offset == usize::MIN));
}
