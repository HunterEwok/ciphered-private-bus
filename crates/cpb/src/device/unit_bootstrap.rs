// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping by a bootstrapping code between two cores: a host and a new device (format 8.1 to 8.5,
//! 9.9; C.3, rows of the new device and of the host).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_exchange::{
    device_answer_length, host_answer_length, longest_bootstrap_ack, longest_bootstrap_packet,
    longest_bootstrapping_message, longest_exchange_signature_content, new_device_announcement_length, own_code_length,
};
use super::events::Event;
use super::names::{RecordKind, Rule, StoreOperation};
use super::transmit::{Destination, TransportAddress};
use super::unit_bootstrap_support::*;
use super::unit_group_support::{TestGroup, key_pair_from};
use super::unit_pipes_support::{Node, memories};
use super::unit_session_support::{START, external_core, join_as_host};
use super::unit_support::{Memory, first_suite};
use crate::codec::{MAX_DISPLAY_NAME_LENGTH, MAX_TAIL_LENGTH, MessageKind};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The packets in which a device gives another its line: that, and its name after it.
const PACKETS_OF_A_LINE: usize = 2;

#[test]
fn a_new_device_is_bootstrapped_with_a_code_of_the_host() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);

    // The new device announces itself to every device (format 8.2).
    let first = sent(&mut nodes);
    assert_eq!(
        first.iter().map(|message| kind_of(&message.bytes)).collect::<Vec<_>>(),
        [MessageKind::NewDeviceAnnouncement]
    );
    assert_eq!((first[0].from, first[0].destination), (NEW, Destination::AllDevices));
    assert_eq!(deliver_all(&mut nodes, &first), []);

    // The host answers the address of the announcement (format 8.3).
    let second = sent(&mut nodes);
    assert_eq!(second.len(), 1);
    assert_eq!(kind_of(&second[0].bytes), MessageKind::BootstrapHostAnnouncement);
    assert_eq!(second[0].destination, Destination::Reply { address: nodes[NEW].address });
    assert_eq!(deliver_all(&mut nodes, &second), []);

    // The new device answers it (format 8.4).
    let third = sent(&mut nodes);
    assert_eq!(third.len(), 1);
    assert_eq!(kind_of(&third[0].bytes), MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(third[0].destination, Destination::Reply { address: nodes[HOST].address });
    assert_eq!(deliver_all(&mut nodes, &third), []);

    // The bootstrap packet, which the new device writes before it says that it has the group (format 9.9).
    let fourth = sent(&mut nodes);
    assert_eq!(fourth.len(), 1);
    assert_eq!((fourth[0].from, kind_of(&fourth[0].bytes)), (HOST, MessageKind::Packet));
    assert_eq!(deliver_all(&mut nodes, &fourth), []);
    assert_eq!(nodes[NEW].core.state().role, super::names::Role::Outside);
    let records = store_all(&mut nodes[NEW]);
    assert_eq!(
        records.iter().map(|record| record.kind).collect::<Vec<_>>(),
        [RecordKind::ShownGroupState, RecordKind::HostLine, RecordKind::GroupState, RecordKind::Group,]
    );
    assert!(records.iter().all(|record| record.operation == StoreOperation::Write));
    let (host, new) = (nodes[HOST].device(), nodes[NEW].device());
    nodes[NEW].take_events();
    let Some(Event::Bootstrapped { device, code_number }) = nodes[NEW].events.last().copied() else {
        panic!("{:?}", nodes[NEW].events)
    };
    assert_eq!(device, host);
    assert_eq!(nodes[NEW].core.state().role, super::names::Role::NewDevice);

    // The acknowledgement, whose request the host writes before it tells of it (format 8.5).
    let fifth = sent(&mut nodes);
    assert!(fifth.iter().all(|message| message.from == NEW));
    assert_eq!(
        fifth.iter().map(|message| kind_of(&message.bytes)).collect::<Vec<_>>(),
        [MessageKind::Packet, MessageKind::AddressedSessionAnnouncement]
    );
    assert_eq!(deliver_all(&mut nodes, &fifth), []);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, []);
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    let records = store_all(&mut nodes[HOST]);
    assert_eq!(
        records.iter().map(|record| (record.kind, record.index)).collect::<Vec<_>>(),
        [(RecordKind::AdmissionRequest, 0)]
    );
    nodes[HOST].take_events();
    let [
        Event::AdmissionRequestHeld { device: held, code_number: held_number, .. },
        Event::BootstrappingCodeClosed { device: closed, code_number: closed_number, code_id: closed_id, reason },
        Event::PeerSessionStarted { device: started },
    ] = nodes[HOST].events[..]
    else {
        panic!("{:?}", nodes[HOST].events)
    };
    assert_eq!((held, closed, started), (new, new, new));
    assert_eq!((held_number, closed_number), (code_number, code_number));
    assert_eq!((closed_id, reason), (code_id, CodeCloseReason::Used));
    let request = nodes[HOST].core.admission_request(0).unwrap();
    assert_eq!((request.device, request.device_key), (new, &nodes[NEW].public[..]));
    assert_eq!((request.proposed_display_name, request.code_number), (PROPOSED_NAME, code_number.as_bytes()));
    assert_eq!(nodes[HOST].core.admission_request(1), Err(Status::Empty));

    // Both exchange session announcements addressed to each other, and the host then gives the device its
    // line and its name, and nothing else (format 7.2, 9.13, 9.15).
    let (mut kinds, discarded) = settle_all(&mut nodes);
    assert_eq!(discarded, []);
    let packets = kinds.split_off(kinds.len().checked_sub(PACKETS_OF_A_LINE).unwrap());
    assert_eq!(packets, [(HOST, MessageKind::Packet); PACKETS_OF_A_LINE]);
    let seen = nodes[NEW].core.peer(0).unwrap();
    assert_eq!((seen.device, seen.link.is_host), (host, true));
    assert!(!seen.display_name.is_empty(), "the name of the host came after its line");
    assert!(kinds.iter().all(|(_, kind)| *kind == MessageKind::AddressedSessionAnnouncement), "{kinds:?}");
    assert!(kinds.iter().any(|(from, _)| *from == HOST), "{kinds:?}");
    for (node, other) in [(HOST, new), (NEW, host)] {
        let slot = nodes[node].core.peer_slot(other.as_bytes()).unwrap();
        assert!(nodes[node].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
        assert!(nodes[node].core.exchange_slots().all(|slot| nodes[node].core.exchange(slot).is_none()));
    }
}

#[test]
fn a_new_device_is_bootstrapped_with_its_own_code() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let code = issue_own(&mut nodes[NEW]);
    let code_id = nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &code);
    start(&mut nodes[NEW], &code);
    let (_, discarded) = settle_all(&mut nodes);
    assert_eq!(discarded, []);
    assert!(nodes[NEW].events.iter().any(|event| matches!(event, Event::Bootstrapped { .. })));
    assert!(nodes[HOST].events.iter().any(|event| {
        matches!(event, Event::BootstrappingCodeClosed { code_id: closed, reason: CodeCloseReason::Used, .. }
            if Ok(*closed) == code_id)
    }));
}

#[test]
fn a_group_goes_on_beside_a_bootstrapping() {
    let mut memories = memories(&bootstrap_config(), PAIR + 1);
    let (mut nodes, _) = host_new_and_member(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let (_, discarded) = settle_all(&mut nodes);
    // The group member takes no part: it discards the announcement of the new device.
    assert_eq!(discarded, [(OTHER, Rule::None)]);
    assert!(nodes[NEW].events.iter().any(|event| matches!(event, Event::Bootstrapped { .. })));
    assert!(nodes[OTHER].event_kinds().is_empty());
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

#[test]
fn keys_held_outside_the_library_sign_the_bootstrapping() {
    let config = external_bootstrap_config();
    let mut memories = memories(&config, PAIR);
    let crypto = suite_crypto(first_suite()).unwrap();
    let keys = FIRST_KEY_BYTES.map(|first| key_pair_from(crypto, Signer::Device, first));
    let mut nodes: Vec<Node<'_>> = memories
        .iter_mut()
        .zip(&keys)
        .enumerate()
        .map(|(position, (memory, (_, public)))| Node {
            core: external_core(memory, config, public),
            public: public.clone(),
            address: TransportAddress::new(format!("device {position}").as_bytes()).unwrap(),
            events: Vec::new(),
            payloads: Vec::new(),
        })
        .collect();
    let group = TestGroup::new(first_suite(), &[nodes[HOST].public.clone()], HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let mut signed = [Vec::new(), Vec::new()];
    for _ in 0..MOST_ROUNDS {
        for (node, (private, _)) in keys.iter().enumerate() {
            store_all(&mut nodes[node]);
            signed[node].extend(sign_requests(&mut nodes[node], private));
        }
        let messages = sent(&mut nodes);
        deliver_all(&mut nodes, &messages);
    }
    assert_eq!(
        signed[NEW],
        [
            MessageKind::NewDeviceAnnouncement,
            MessageKind::BootstrapDeviceAnnouncement,
            MessageKind::AddressedSessionAnnouncement,
        ]
    );
    signed[HOST].retain(|kind| *kind != MessageKind::GroupStateCertificate);
    assert_eq!(
        signed[HOST],
        [
            MessageKind::SessionAnnouncement,
            MessageKind::BootstrapHostAnnouncement,
            MessageKind::AddressedSessionAnnouncement,
        ]
    );
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, nodes[NEW].device());
}

#[test]
fn the_host_asks_for_the_signature_of_its_answer_after_that_of_its_session() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut host_memory = Memory::new(&external_bootstrap_config(), 0);
    let mut nodes = bootstrap_nodes(&mut memories);
    let private = host_with_external_key(&mut nodes, &mut host_memory);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    // The announcement comes while a new session of the host is not signed yet.
    nodes[HOST].core.start_session(START).unwrap();
    store_all(&mut nodes[HOST]);
    let request = nodes[HOST].core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    let (request_id, content) = (request.request_id, request.signed_content.to_vec());
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
    let is_answer = |kind: &MessageKind| *kind == MessageKind::BootstrapHostAnnouncement;
    assert!(!sign_requests(&mut nodes[HOST], &private).iter().any(is_answer));
    let mut signature = vec![0; first_suite().lengths().device_signature];
    sign_with(&private, &content, &mut signature);
    nodes[HOST].core.supply_signature(request_id, &signature).unwrap();
    assert!(sign_requests(&mut nodes[HOST], &private).iter().any(is_answer));
}

#[test]
fn a_cancelled_signature_answers_that_session_no_more_and_the_code_stays_open() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut host_memory = Memory::new(&external_bootstrap_config(), 0);
    let mut nodes = bootstrap_nodes(&mut memories);
    let private = host_with_external_key(&mut nodes, &mut host_memory);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
    let request = nodes[HOST].core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::BootstrapHostAnnouncement);
    let request_id = request.request_id;
    let new = nodes[NEW].device();
    while nodes[HOST].core.poll_log().unwrap().is_some() {}
    nodes[HOST].core.cancel_signature_request(request_id).unwrap();
    let mut records = core::iter::from_fn(|| nodes[HOST].core.poll_log().unwrap());
    assert!(records.any(|record| record.status == Status::SignatureCancelled && record.device == new));
    assert_eq!(nodes[HOST].core.cancel_signature_request(request_id), Err(Status::InvalidArgument), "once");
    assert!(nodes[HOST].core.areas.signature_content.iter().all(|byte| *byte == 0));
    assert!(sent(&mut nodes).is_empty());
    assert_eq!(closed_codes(&mut nodes[HOST]), []);
    // The signature is not asked for again: the application refused it.
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Err(Rule::Once));
    assert!(nodes[HOST].core.poll_signature_request().unwrap().is_none());
    // Another session of the new device is another exchange.
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
    let request = nodes[HOST].core.poll_signature_request().unwrap().unwrap();
    assert_ne!(request.request_id, request_id);
    let request_id = request.request_id;
    let content = request.signed_content.to_vec();
    // The request stays open until a whole signature that verifies comes.
    let mut signature = vec![0; first_suite().lengths().device_signature];
    let supplied = |core: &mut Core<'_>, signature: &[u8]| core.supply_signature(request_id, signature);
    assert_eq!(supplied(&mut nodes[HOST].core, &signature[1..]), Err(Status::InvalidArgument));
    assert_eq!(supplied(&mut nodes[HOST].core, &signature), Err(Status::InvalidArgument));
    assert_eq!(nodes[HOST].core.last_error().unwrap().rule, Rule::Signature);
    sign_with(&private, &content, &mut signature);
    assert_eq!(supplied(&mut nodes[HOST].core, &signature), Ok(()));
    assert!(nodes[HOST].core.areas.signature_content.iter().all(|byte| *byte == 0));
    nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
}

#[test]
fn the_lengths_of_the_messages_are_those_the_memory_is_made_for() {
    let suite = first_suite();
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let device = nodes[NEW].device();
    let (code, _) = issue(&mut nodes[HOST], Some(&device));
    let longest_name = vec![b'n'; MAX_DISPLAY_NAME_LENGTH];
    assert_eq!(code.len() + MAX_TAIL_LENGTH + longest_name.len(), own_code_length(suite), "the longest code");
    nodes[NEW].core.start_bootstrapping(START, &code, &longest_name).unwrap();
    for (from, kind, length) in [
        (NEW, MessageKind::NewDeviceAnnouncement, new_device_announcement_length(suite)),
        (HOST, MessageKind::BootstrapHostAnnouncement, host_answer_length(suite)),
        (NEW, MessageKind::BootstrapDeviceAnnouncement, device_answer_length(suite)),
        (HOST, MessageKind::Packet, longest_bootstrap_packet(suite)),
        (NEW, MessageKind::Packet, longest_bootstrap_ack(suite)),
    ] {
        let message = message_of_bootstrapping(&mut nodes, from, kind);
        if from == HOST && kind == MessageKind::Packet {
            // A group of one device has the shortest proof.
            assert!(message.bytes.len() <= length);
        } else {
            assert_eq!(message.bytes.len(), length, "{kind:?}");
        }
        assert!(message.bytes.len() <= longest_bootstrapping_message(suite));
        // What a side signs holds its message and more; a packet is not signed.
        assert!(kind == MessageKind::Packet || length < longest_exchange_signature_content(suite), "{kind:?}");
        assert_eq!(deliver_all(&mut nodes, &[message]), []);
    }
    settle_all(&mut nodes);
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().proposed_display_name, longest_name);
}
