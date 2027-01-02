// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a host that keeps of a copied key only its key reference (format 6.7, 7.3, 9.14):
//! every certificate it issues revokes the line, it sends no evidence, and evidence that comes
//! later is stored and sent though the line is revoked already.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::RecordLength;
use super::events::Event;
use super::names::{RecordKind, Rule};
use super::unit_copied::{
    FIRST_LINE, FIRST_SLOT, assert_evidence_record, assert_reference_record, copied_host_config, events_of,
    evidence_of, reference_record, revoked_in, second_session, written,
};
use super::unit_group_support::TestGroup;
use super::unit_packets_support::{CERTIFICATE_PACKETS, sealed_by};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, join, join_as_host, poll_message};
use super::unit_state::{EARLIER, LATER, numbered};
use super::unit_support::*;
use crate::codec::{EvidencePacketContent, LineIndex, PacketContent};
use crate::status::Status;

/// Gives `node` the records of the host of `group` and `more`, each a kind and its record, and
/// starts its session.
fn starts_as_host(node: &mut Node<'_>, group: &TestGroup, more: &[(RecordKind, &[u8])]) {
    for (kind, bytes) in group.host_records() {
        load(&mut node.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    for (kind, bytes) in more {
        load(&mut node.core, *kind, bytes, SESSION_LOAD_PART).unwrap();
    }
    node.core.start_session(START).unwrap();
}

/// The records `node` writes until none waits, all confirmed.
fn all_written(node: &mut Node<'_>) -> Vec<Polled> {
    let mut records = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        written(node, &polled);
        records.push(polled);
    }
    records
}

/// The lines each group state certificate among `records` revokes.
fn revoked_lines(records: &[Polled]) -> Vec<Vec<LineIndex>> {
    records
        .iter()
        .filter(|polled| polled.kind == RecordKind::GroupStateCertificate)
        .map(|polled| revoked_in(&polled.bytes))
        .collect()
}

/// Two group members and their host, which keeps the key reference of the first from its records,
/// with the messages of their first round passed; the group, and the announcement of the first.
fn hosted_with_reference(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup, Vec<u8>) {
    let mut nodes = nodes_in(memories, copied_host_config());
    let group = group_of(&nodes, HOST_LINE);
    let reference = reference_record(&nodes[FIRST]);
    starts_as_host(&mut nodes[HOST], &group, &[(RecordKind::CopiedKeyReference, &reference)]);
    assert_eq!(revoked_lines(&all_written(&mut nodes[HOST])), [[FIRST_LINE]], "the first certificate, and only it");
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &group, LineIndex::at(member).unwrap());
    }
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if !reaches(&nodes, message, to) {
                continue;
            }
            let given = give_to(&mut nodes, to, message.from, &message.bytes);
            if (message.from, to) == (FIRST, HOST) {
                assert_eq!(given, Err(Status::Discarded));
                assert_eq!(discarded_by(&nodes[HOST].core), Rule::CopiedKey);
            } else {
                given.unwrap();
            }
        }
    }
    settle(&mut nodes);
    let announcement = from_node(&first_round, FIRST);
    (nodes, group, announcement)
}

#[test]
fn a_host_with_the_key_reference_alone_revokes_the_line_and_sends_the_evidence_once_it_has_it() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, earlier) = hosted_with_reference(&mut memories);
    let (first, second_address) = (nodes[FIRST].device(), nodes[SECOND].address);
    // The second member took the certificate, which revokes the first, and no evidence came.
    let slot = slot_of(&nodes[SECOND].core, &first);
    let marks = nodes[SECOND].core.peer_table[slot].peer.as_ref().unwrap().marks;
    assert!(marks.key_revoked && !marks.key_copied);
    assert!(all_written(&mut nodes[SECOND]).iter().all(|polled| polled.kind != RecordKind::CopiedKeyReference));
    // A certificate issued again still revokes the line, and still brings no evidence.
    nodes[HOST].core.certify_group_state(MESSAGE_TIME).unwrap();
    assert_eq!(revoked_lines(&all_written(&mut nodes[HOST])), [[FIRST_LINE]]);
    let sent = collect(&mut nodes);
    assert_eq!(sent.iter().filter(|message| message.from == HOST).count(), CERTIFICATE_PACKETS, "no evidence");
    for message in sent.iter().filter(|message| message.from == HOST) {
        give_to(&mut nodes, SECOND, message.from, &message.bytes).unwrap();
    }
    settle(&mut nodes);

    // The whole evidence comes: its record is written and no certificate more, since the one issued
    // revokes the line; the evidence goes to the member that took that certificate.
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    give(&mut nodes[HOST].core, &second_address, &evidence).unwrap();
    assert!(poll_message(&mut nodes[HOST].core).is_none(), "nothing is sent before it is stored");
    let record = poll_record(&mut nodes[HOST].core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &evidence);
    written(&mut nodes[HOST], &record);
    assert!(events_of(&mut nodes[HOST]).contains(&Event::CopiedKeyEvidence { device: first }));
    assert!(all_written(&mut nodes[HOST]).is_empty());
    let packet = poll_message(&mut nodes[HOST].core).unwrap();
    assert!(poll_message(&mut nodes[HOST].core).is_none(), "one packet: the evidence");
    give_to(&mut nodes, SECOND, HOST, &packet.bytes).unwrap();
    let records = all_written(&mut nodes[SECOND]);
    let reference = records.iter().find(|polled| polled.kind == RecordKind::CopiedKeyReference).unwrap();
    assert_reference_record(reference, FIRST_SLOT, &nodes[FIRST]);
}

#[test]
fn evidence_whose_record_fails_leaves_the_key_reference_kept_before() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, earlier) = hosted_with_reference(&mut memories);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    let second_address = nodes[SECOND].address;
    give(&mut nodes[HOST].core, &second_address, &evidence).unwrap();
    let record = poll_record(&mut nodes[HOST].core).unwrap();
    nodes[HOST].core.confirm_store(record.store_id, Status::StorageFailed.value(), 0).unwrap();
    // The key stays copied: nothing is taken from it, and its line stays revoked.
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::CopiedKey);
    nodes[HOST].core.certify_group_state(MESSAGE_TIME).unwrap();
    assert_eq!(revoked_lines(&all_written(&mut nodes[HOST])), [[FIRST_LINE]]);
    // The same evidence is taken when it comes again, into the same slot.
    give(&mut nodes[HOST].core, &second_address, &evidence).unwrap();
    assert_evidence_record(&poll_record(&mut nodes[HOST].core).unwrap(), FIRST_SLOT, &evidence);
}

#[test]
fn a_host_restarted_with_a_certificate_that_does_not_revoke_a_key_it_keeps_as_copied_issues_one_that_does() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, copied_host_config());
    let group = group_of(&nodes, HOST_LINE);
    starts_as_host(&mut nodes[HOST], &group, &[]);
    let records = all_written(&mut nodes[HOST]);
    assert_eq!(revoked_lines(&records), [vec![]]);
    let issued = records.into_iter().find(|polled| polled.kind == RecordKind::GroupStateCertificate).unwrap().bytes;
    let reference = reference_record(&nodes[FIRST]);
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut restarted = device_core(&mut memory, copied_host_config(), HOST);
    let given = [
        (RecordKind::GroupStateCertificate, issued.as_slice()),
        (RecordKind::CopiedKeyReference, reference.as_slice()),
    ];
    starts_as_host(&mut restarted, &group, &given);
    assert_eq!(revoked_lines(&all_written(&mut restarted)), [[FIRST_LINE]]);
    assert!(poll_message(&mut restarted.core).is_some(), "its announcement");
}

/// The group member `core` goes on as the host of `group`, whose full group state it is given, with
/// what it holds of copied keys as it is.
fn becomes_the_host_of(core: &mut super::Core<'_>, group: &TestGroup) {
    core.forget_peers();
    let hosted = group.hosted_group_record();
    let (length, place) = core.areas.hosted_groups.split_at_mut(size_of::<u32>());
    length.copy_from_slice(&u32::try_from(hosted.len()).unwrap().to_be_bytes());
    place[..hosted.len()].copy_from_slice(&hosted);
    let record = group.full_group_state_record();
    core.areas.full_group_state[..record.len()].copy_from_slice(&record);
    core.group_records.full_group_state = RecordLength::new(record.len());
    let key = core.device_key.unwrap();
    core.group = core.take_group_set(key).unwrap();
}

#[test]
fn a_key_reference_still_being_written_when_the_device_becomes_the_host_revokes_the_line() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, copied_host_config());
    let group = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &group, LineIndex::at(member).unwrap());
    }
    join_as_host(&mut nodes[HOST].core, &group);
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    settle(&mut nodes);
    all_written(&mut nodes[SECOND]);
    // The evidence comes from the host, so the second member writes the key reference alone.
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    let crate::codec::AnyMessage::CopiedKeyEvidence(content) =
        crate::codec::AnyMessage::decode(&evidence, first_suite()).unwrap()
    else {
        panic!("not evidence")
    };
    let second = nodes[SECOND].device();
    let packet = sealed_by(
        &mut nodes[HOST].core,
        &second,
        &PacketContent::Evidence(EvidencePacketContent { evidence: content }),
    );
    give_to(&mut nodes, SECOND, HOST, &packet).unwrap();
    let reference = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_reference_record(&reference, FIRST_SLOT, &nodes[FIRST]);
    // Before that record is confirmed, a later group state names the second member its host.
    let second_line = LineIndex::at(SECOND).unwrap();
    let hosting = numbered(group_of(&nodes, second_line), LATER);
    becomes_the_host_of(&mut nodes[SECOND].core, &hosting);
    nodes[SECOND].core.advance_and_log();
    let certificate = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_eq!(certificate.kind, RecordKind::GroupStateCertificate);
    assert_eq!(revoked_in(&certificate.bytes), [FIRST_LINE], "the first certificate");
    written(&mut nodes[SECOND], &reference);
    written(&mut nodes[SECOND], &certificate);
    assert!(events_of(&mut nodes[SECOND]).contains(&Event::CopiedKeyEvidence { device: nodes[FIRST].device() }));
    assert!(all_written(&mut nodes[SECOND]).is_empty());
    nodes[SECOND].core.certify_group_state(MESSAGE_TIME).unwrap();
    assert_eq!(revoked_lines(&all_written(&mut nodes[SECOND])), [[FIRST_LINE]]);
}
