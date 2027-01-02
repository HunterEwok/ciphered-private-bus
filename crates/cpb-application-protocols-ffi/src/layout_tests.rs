// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every structure of the interface against the header: the fields in the order the header names
//! them, and the offset of each, the size and the alignment as a C compiler lays the header's
//! structure out by the rules of the platform's C ABI.

use std::collections::BTreeMap;

use crate::structures::*;
use crate::tests::defined;

const HEADER: &str = include_str!("../../../include/cpb_application_protocols.h");
/// The header with the structures that those of the other hold.
const CORE_HEADER: &str = include_str!("../../../include/cpb.h");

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

/// The structures and unions of `header`, and its enumerations.
fn header_types(header: &str) -> (BTreeMap<String, HeaderType>, Vec<String>) {
    let mut types = BTreeMap::new();
    let mut enumerations = Vec::new();
    let mut open: Option<HeaderType> = None;
    for line in header.lines() {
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
            Some((name, count)) => (name, usize::try_from(defined(count.trim_end_matches(']'))).unwrap()),
            None => (name, ONE_VALUE),
        };
        open.fields.push(HeaderField { type_name: type_name.to_string(), pointer, count, name: name.to_string() });
    }
    (types, enumerations)
}

/// The types of both headers, the names of the structures of this one, and the enumerations of both.
fn all_types() -> (BTreeMap<String, HeaderType>, Vec<String>, Vec<String>) {
    let (mut types, mut enumerations) = header_types(CORE_HEADER);
    let (own, own_enumerations) = header_types(HEADER);
    let named = own.keys().cloned().collect();
    types.extend(own);
    enumerations.extend(own_enumerations);
    (types, named, enumerations)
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
    // A pointer to a function.
    if name == "cpb_mode_of_request" {
        return scalar(size_of::<ModeOfRequestFunction>(), align_of::<ModeOfRequestFunction>());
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

/// The structures of names, the configuration and the definitions.
fn setup_structures() -> Vec<Rust> {
    vec![
        rust!("cpb_exchange_id", ExchangeIdFields { boot_count, exchange_number }),
        rust!("cpb_transfer_name", TransferNameFields { boot_count, group_state_number, transfer_number }),
        rust!(
            "cpb_protocols_limits",
            LimitsFields {
                max_exchanges,
                longest_request_sent,
                max_outgoing_messages,
                longest_message_sent,
                max_incoming_messages,
                longest_message_taken,
                max_messages_per_sender,
                max_request_records,
                max_request_sources,
                max_remembered_transfers,
                max_protocols,
                max_exceptions,
                max_log_records
            }
        ),
        rust!("cpb_protocols_config", ConfigFields { struct_size, limits, max_open_transfers, receive_window }),
        rust!(
            "cpb_protocol_definition",
            DefinitionFields {
                struct_size,
                number,
                form,
                private_name,
                longest_request,
                longest_response,
                mode,
                mode_of_request,
                mode_context,
                notifications,
                longest_notification,
                longest_transfer
            }
        ),
        rust!("cpb_exchange_cause", CauseFields { kind, end_reason, core_status }),
        rust!("cpb_unknown_outcome", UnknownFields { struct_size, copies, cause }),
    ]
}

/// The structures of events and the log.
fn event_structures() -> Vec<Rust> {
    vec![
        rust!(
            "cpb_device_description",
            DescriptionFields {
                manufacturer,
                model,
                software_version,
                entries,
                entry_count,
                appearance,
                os_name,
                os_version
            }
        ),
        rust!("cpb_protocol_entry", EntryFields { struct_size, number, max_transfer_length, private_name }),
        rust!(
            "cpb_protocols_exchange_ended",
            ExchangeEndedFields {
                outcome,
                cause,
                response,
                round_trip_time_known,
                round_trip_time,
                description,
                receipt,
                error_code,
                execution,
                diagnostic
            }
        ),
        rust!("cpb_protocols_request", RequestFields { request, mode, max_response_length, body }),
        rust!("cpb_protocols_notification", NotificationFields { body }),
        rust!("cpb_protocols_event", ProtocolsEventFields { struct_size, kind, device, protocol, exchange, detail }),
        rust!(
            "cpb_protocols_log_record",
            ProtocolsLogRecordFields {
                struct_size,
                cause,
                device,
                protocol,
                exchange_known,
                exchange,
                error_code,
                core_status,
                time,
                dropped_before
            }
        ),
        rust!(
            "cpb_protocols_event_detail",
            ProtocolsEventDetail { exchange_ended, request, notification, description }
        ),
    ]
}

/// The structures of Object Transfer and application data.
fn object_structures() -> Vec<Rust> {
    vec![
        rust!("cpb_object_hash", ObjectHashFields { length, bytes }),
        rust!("cpb_object_offer", ObjectOfferFields { struct_size, object, object_length, name, media_type }),
        rust!(
            "cpb_object_request",
            ObjectRequestFields {
                struct_size,
                operation,
                object,
                object_length,
                name,
                media_type,
                offset,
                longest_data,
                result
            }
        ),
        rust!(
            "cpb_object_reading_state",
            ReadingStateFields { struct_size, object, object_length_known, object_length, offset }
        ),
        rust!(
            "cpb_object_reading_step",
            ReadingStepFields { struct_size, kind, offset, data, object_length, error_code }
        ),
        rust!("cpb_application_data", ApplicationDataFields { struct_size, salt, entries, entry_count }),
        rust!("cpb_application_data_entry", ApplicationDataEntryFields { struct_size, name, value }),
    ]
}

/// The structures of Membership Request.
fn membership_structures() -> Vec<Rust> {
    vec![
        rust!(
            "cpb_membership_host_config",
            MembershipHostConfigFields {
                struct_size,
                max_members,
                max_admission_requests,
                code_seconds,
                suspend_leaving_members
            }
        ),
        rust!("cpb_code_origin", CodeOriginFields { struct_size, member, means }),
        rust!("cpb_membership_notice", MembershipNoticeFields { struct_size, kind, member }),
    ]
}

#[test]
fn every_structure_is_laid_out_as_the_header_lays_it_out() {
    let (types, named, enumerations) = all_types();
    let structures: Vec<Rust> = [setup_structures(), event_structures(), object_structures(), membership_structures()]
        .into_iter()
        .flatten()
        .collect();
    let mut covered: Vec<&str> = structures.iter().map(|structure| structure.name).collect();
    covered.sort_unstable();
    assert_eq!(covered, named);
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
