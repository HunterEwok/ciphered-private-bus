// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a new host telling the group members of itself (format 7.4, 7.5, 11): a member
//! that holds a session of it and one that holds none come to its group state while the former
//! host is silent; nothing is told before its first certificate is written, to a device whose key
//! is revoked, or by a host that was the host before; and a session announced beside a line of an
//! earlier group state gets one `HostLine`, once the certificate is written, and later the same
//! addressed announcement again.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::EVENT_KIND_TRANSFER_OPENED;
use super::log::KeyReference;
use super::names::{RecordKind, Rule};
use super::peers::{GroupStateShown, answer_signature};
use super::transmit::Destination;
use super::unit_copied::{copied_host_config, reference_record, second_session};
use super::unit_group_support::{Bytes, TestGroup, key_pair_from};
use super::unit_kept::{BEFORE_HOSTING_MARK, oldest_record, update_record};
use super::unit_packets_support::{CertificateFields, device_private, issued_record};
use super::unit_pipes::pipe_key;
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, Sent, join, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, fields_of, host_joins, host_line_message, number_and_ready, numbered,
    state_config,
};
use super::unit_support::*;
use crate::codec::{
    AnnouncementWithLine, AnyMessage, Element, FIRST_HOST_NUMBER, HostLine, LineIndex, Number, ProvenLine, Reader,
};
use crate::crypto::{Signer, suite_crypto};
use crate::limits::next_epoch;
use crate::status::Status;

/// The new host: the second group member of the earlier group state.
const NEW_HOST: usize = SECOND;
/// Its line.
const NEW_HOST_LINE: LineIndex = LineIndex::of(1);
/// The line of the group member that stays one.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The nodes that exchange messages while the former host, the last node, is silent.
const WITHOUT_FORMER_HOST: usize = HOST;
/// The length of a transfer the tests open.
const TRANSFER_LENGTH: u32 = 16;
/// The application protocol of the transfers of the tests.
const PROTOCOL: u16 = 0x0D11;
/// A group state number between those of the tests and after them.
const LAST: Number = LATER.plus(1);
/// Rounds of messages and records within which a member comes to the group state of its host: the
/// records of the group state, those of its names, and a round to spare.
const ROUNDS: usize = 4;
/// The first byte of the candidates of the keys of group members that are no node of a test, low
/// enough that each is a key in every cipher suite: a private key of cipher suite 0x0005 is below
/// an order whose first byte is 0x40.
const OTHER_KEYS: u8 = 0x20;

/// The group of the keys of `nodes` on the group state [`EARLIER`] of the former host.
fn with_former_host(nodes: &[Node<'_>]) -> TestGroup {
    numbered(group_of(nodes, HOST_LINE), EARLIER).naming_recovery_key()
}

/// The same group in the next epoch, in which the second member is the host, on the group state
/// `number`.
fn with_new_host(nodes: &[Node<'_>], number: Number) -> TestGroup {
    group_of(nodes, NEW_HOST_LINE).in_next_epoch(number)
}

/// Gives `core` the records `records`, each kind once: a device that became the host gives back
/// those of a group member beside those of the host.
pub(super) fn load_all(core: &mut Core<'_>, records: &[(RecordKind, Vec<u8>)]) {
    let mut given = Vec::new();
    for (kind, bytes) in records {
        if !given.contains(kind) {
            load(core, *kind, bytes, SESSION_LOAD_PART).unwrap();
            given.push(*kind);
        }
    }
}

/// The records of the host of `group` that was a group member in the epoch of `earlier`, the one before,
/// and keeps the update between them.
fn host_from(earlier: &TestGroup, group: &TestGroup) -> Vec<(RecordKind, Vec<u8>)> {
    let update = update_record(earlier, BEFORE_HOSTING_MARK, &earlier.owner_key_update(group));
    let mut records = group.host_records();
    records.push((RecordKind::OwnerKeyUpdate, update));
    records.push((RecordKind::OldestKeptEpoch, oldest_record(earlier.epoch.into())));
    records
}

/// The records of the host of `later` with those of a group member at line `line` of `earlier`.
pub(super) fn records_of_both(earlier: &TestGroup, line: LineIndex, later: &TestGroup) -> Vec<(RecordKind, Vec<u8>)> {
    let mut records = host_from(earlier, later);
    records.extend(earlier.member_records(line));
    records
}

/// Confirms every record of `core` but that of its certificate, whose number it gives.
fn confirm_all_but_certificate(core: &mut Core<'_>) -> Option<u32> {
    let mut certificate = None;
    while let Some(polled) = poll_record(core) {
        if polled.kind == RecordKind::GroupStateCertificate {
            certificate = Some(polled.store_id);
        } else {
            core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        }
    }
    certificate
}

/// Starts the core of `node`, made anew from the entropy of the second member, as the host of
/// `later` that was a group member of `earlier` before; the record of its certificate waits, and
/// its number is given. The session begun is its second: one it had before the restart is earlier.
fn becomes_host(node: &mut Node<'_>, earlier: &TestGroup, later: &TestGroup) -> u32 {
    load_all(&mut node.core, &records_of_both(earlier, NEW_HOST_LINE, later));
    node.core.start_session(START).unwrap();
    let certificate = confirm_all_but_certificate(&mut node.core).unwrap();
    node.core.start_session(START).unwrap();
    assert_eq!(confirm_all_but_certificate(&mut node.core), None);
    certificate
}

/// The certificate of the new host is written.
fn certificate_written(node: &mut Node<'_>, store_id: u32) {
    node.core.confirm_store(store_id, Status::Ok.value(), 0).unwrap();
}

/// The core of the first member, `node`, moves from the epoch of `earlier` into that of `later` by the
/// owner key update alone.
fn joins_the_next_epoch(node: &mut Node<'_>, earlier: &TestGroup, later: &TestGroup) {
    join(&mut node.core, earlier, FIRST_LINE);
    node.take_events();
    give(&mut node.core, &anyone(), &earlier.owner_key_update(later)).unwrap();
    confirm_with(&mut node.core, Status::Ok);
    assert_eq!(node.core.state().epoch, later.epoch);
}

/// Every message `node` sends now.
fn sent_by(node: &mut Node<'_>) -> Vec<Sent> {
    core::iter::from_fn(|| poll_message(&mut node.core)).collect()
}

/// The `HostLine` in `bytes`, if it is one.
fn host_line_in(bytes: &[u8]) -> Option<HostLine<'_>> {
    match AnyMessage::decode(bytes, first_suite()).unwrap() {
        AnyMessage::HostLine(host_line) => Some(host_line),
        _ => None,
    }
}

/// The devices to which `sent` carries a `HostLine`, each checked to hold the line of its
/// receiver in `group`, in the order sent.
fn told(sent: &[Sent], group: &TestGroup) -> Vec<KeyReference> {
    let mut told = Vec::new();
    for message in sent {
        let Some(host_line) = host_line_in(&message.bytes) else { continue };
        let Destination::Device { device, .. } = message.destination else { panic!("not to a device") };
        assert_eq!(host_line.group_state.group_state_number, group.group_state_number);
        assert_eq!(host_line.host_line.proof.line_index, group.host);
        // The update from the epoch before for a member that is there, or whose epoch the host does not know.
        assert!(
            host_line.owner_key_updates.iter().all(|update| next_epoch(update.unwrap().group.epoch) == Ok(group.epoch))
        );
        assert!(host_line.own_absence.neighbors.is_empty());
        let own = host_line.own_line.iter().next().unwrap().unwrap();
        let key = &group.lines[usize::from(own.proof.line_index)].member_key;
        assert_eq!(own.line.member_key, &key[..]);
        assert_eq!(group.key_reference(key), device.as_bytes());
        told.push(device);
    }
    told
}

/// Passes messages among the first member and the new host and writes the records of the first,
/// until it is ready in the later group state with its names.
fn first_comes_to_the_new_host(nodes: &mut [Node<'_>]) {
    first_comes_to_the_host_of(nodes, LATER);
}

/// The same for the host of the group state `number`.
fn first_comes_to_the_host_of(nodes: &mut [Node<'_>], number: Number) {
    for _ in 0..ROUNDS {
        settle(&mut nodes[..WITHOUT_FORMER_HOST]);
        confirm_with(&mut nodes[FIRST].core, Status::Ok);
    }
    assert_eq!(settle(&mut nodes[..WITHOUT_FORMER_HOST]), []);
    assert_eq!(number_and_ready(nodes, FIRST), (Some(number), true));
    let (own, group_name) = nodes[FIRST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty(), "it asked the new host for the names");
}

/// Checks that the first member opens a transfer to the new host, which takes it, and that each
/// holds the name of the other.
fn assert_exchange_with_new_host(nodes: &mut [Node<'_>]) {
    let (first, host) = (nodes[FIRST].device(), nodes[NEW_HOST].device());
    assert!(!nodes[NEW_HOST].core.peer_display_name(&first).is_empty());
    assert!(!nodes[FIRST].core.peer_display_name(&host).is_empty());
    nodes[NEW_HOST].event_kinds();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    assert_eq!(settle(&mut nodes[..WITHOUT_FORMER_HOST]), []);
    assert!(nodes[NEW_HOST].event_kinds().contains(&EVENT_KIND_TRANSFER_OPENED));
}

#[test]
fn a_member_without_a_session_of_the_new_host_comes_to_it_while_the_former_host_is_silent() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    // Its announcement goes out before the new host starts.
    assert_eq!(collect(&mut nodes).len(), 1);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    // Nothing is told before the certificate is written.
    let host = nodes[NEW_HOST].device();
    let before = sent_by(&mut nodes[NEW_HOST]);
    assert_eq!(told(&before, &later), []);
    assert!(nodes[FIRST].core.peer_slot(host.as_bytes()).is_none());
    certificate_written(&mut nodes[NEW_HOST], certificate);
    first_comes_to_the_new_host(&mut nodes);
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn a_member_with_a_pipe_to_the_device_that_becomes_the_host_comes_to_it_too() {
    let mut memory = Memory::new(&state_config(), PIPE_FILL_BYTE);
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &earlier);
    settle(&mut nodes);
    let host = nodes[NEW_HOST].device();
    let slot = slot_of(&nodes[FIRST].core, &host);
    assert!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
    // The second member restarts as the host of the later group state.
    nodes[NEW_HOST] = device_core(&mut memory, state_config(), NEW_HOST);
    assert_eq!(nodes[NEW_HOST].device(), host);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    first_comes_to_the_new_host(&mut nodes);
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn a_new_host_tells_each_other_member_once_however_few_outputs_it_queues() {
    let config = host_config();
    let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
    let mut node = device_core(&mut memory, config, NEW_HOST);
    // More members than the outputs and the devices whose sessions the host has room for.
    let crypto = suite_crypto(first_suite()).unwrap();
    let count = u8::try_from(TEST_HOSTED_MEMBERS).unwrap();
    assert!(u32::from(count) - 1 > TEST_QUEUED_OUTPUTS.max(TEST_PEERS));
    let mut first_byte = OTHER_KEYS;
    let members: Vec<Vec<u8>> = (0..usize::from(count))
        .map(|line| {
            if line == NEW_HOST {
                return node.public.clone();
            }
            let public = key_pair_from(crypto, Signer::Device, first_byte).1;
            first_byte = first_byte.checked_add(1).unwrap();
            public
        })
        .collect();
    let earlier = numbered(TestGroup::new(first_suite(), &members, FIRST_LINE), EARLIER).naming_recovery_key();
    let later = TestGroup::new(first_suite(), &members, NEW_HOST_LINE).in_next_epoch(LATER);
    let certificate = becomes_host(&mut node, &earlier, &later);
    assert_eq!(told(&sent_by(&mut node), &later), []);
    certificate_written(&mut node, certificate);
    let others: Vec<Vec<u8>> = members
        .iter()
        .enumerate()
        .filter(|(line, _)| *line != NEW_HOST)
        .map(|(_, key)| later.key_reference(key))
        .collect();
    let told_now: Vec<Vec<u8>> =
        told(&sent_by(&mut node), &later).iter().map(|device| device.as_bytes().to_vec()).collect();
    assert_eq!(told_now, others, "each once, in the order of the lines");
    // A further certificate tells nobody again.
    node.core.certify_group_state(MESSAGE_TIME).unwrap();
    confirm_with(&mut node.core, Status::Ok);
    assert_eq!(told(&sent_by(&mut node), &later), []);
}

#[test]
fn a_device_whose_key_the_new_host_keeps_as_copied_is_told_nothing() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, copied_host_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let copied = reference_record(&nodes[FIRST]);
    load(&mut nodes[NEW_HOST].core, RecordKind::CopiedKeyReference, &copied, SESSION_LOAD_PART).unwrap();
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    let former = nodes[HOST].device();
    assert_eq!(told(&sent_by(&mut nodes[NEW_HOST]), &later), [former]);
    // Nor when it announces itself beside its line in the earlier group state.
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    settle(&mut nodes[..WITHOUT_FORMER_HOST]);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), false));
}

/// The members a core started from `records` tells of itself once its certificate, if it makes
/// one, is written.
fn told_from(position: usize, records: &[(RecordKind, Vec<u8>)], group: &TestGroup) -> usize {
    let config = state_config();
    let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
    let mut node = device_core(&mut memory, config, position);
    load_all(&mut node.core, records);
    node.core.start_session(START).unwrap();
    confirm_with(&mut node.core, Status::Ok);
    told(&sent_by(&mut node), group).len()
}

#[test]
fn only_a_device_that_was_not_the_host_before_tells_the_members() {
    let mut memories = memories(&state_config(), DEVICES);
    let nodes = nodes_in(&mut memories, state_config());
    let private = device_private(&nodes[NEW_HOST].core);
    let certificate_of = |group: &TestGroup| {
        let fields = CertificateFields { host_number: FIRST_HOST_NUMBER, ..fields_of(group) };
        (RecordKind::GroupStateCertificate, issued_record(group, &fields, &private))
    };
    let member_of = with_former_host(&nodes);
    let hosted = with_new_host(&nodes, LATER);
    let next_hosted = with_new_host(&nodes, LAST);
    let others = DEVICES - 1;
    // It was a group member of the group state before, and issued no certificate since.
    let mut records = records_of_both(&member_of, NEW_HOST_LINE, &hosted);
    assert_eq!(told_from(NEW_HOST, &records, &hosted), others);
    // Its certificate is written: a loss of power broke off what it told, and it tells no more.
    records.push(certificate_of(&hosted));
    assert_eq!(told_from(NEW_HOST, &records, &hosted), 0);
    // It stayed the host with a later group state: its update packets tell the members.
    let mut records = records_of_both(&member_of, NEW_HOST_LINE, &next_hosted);
    records.push(certificate_of(&hosted));
    assert_eq!(told_from(NEW_HOST, &records, &next_hosted), 0);
    assert_eq!(told_from(NEW_HOST, &next_hosted.host_records(), &next_hosted), 0);
    // It was the host, then a group member under another host, and now is the host again.
    let hosted_first = numbered(group_of(&nodes, NEW_HOST_LINE), EARLIER).naming_recovery_key();
    let member_between = group_of(&nodes, HOST_LINE).in_next_epoch(LATER);
    let hosted_again = with_new_host(&nodes, LATER).in_next_epoch(LATER);
    let mut records = records_of_both(&member_between, NEW_HOST_LINE, &hosted_again);
    records.push(certificate_of(&hosted_first));
    assert_eq!(told_from(NEW_HOST, &records, &hosted_again), others);
}

/// What `sent` carries to `device`: its addressed announcements and its `HostLine`s.
fn to_device(sent: &[Sent], device: KeyReference) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut announcements, mut host_lines) = (Vec::new(), Vec::new());
    for message in sent {
        if !matches!(message.destination, Destination::Device { device: to, .. } if to == device) {
            continue;
        }
        match AnyMessage::decode(&message.bytes, first_suite()).unwrap() {
            AnyMessage::AddressedSessionAnnouncement(_) => announcements.push(message.bytes.clone()),
            AnyMessage::HostLine(_) => host_lines.push(message.bytes.clone()),
            _ => {}
        }
    }
    (announcements, host_lines)
}

#[test]
fn a_session_announced_beside_an_earlier_line_gets_a_host_line_and_later_the_same_announcement_again() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    sent_by(&mut nodes[NEW_HOST]);
    // A member that took the update alone announces itself beside its line in the earlier group state.
    let first = nodes[FIRST].device();
    joins_the_next_epoch(&mut nodes[FIRST], &earlier, &later);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    let sent = sent_by(&mut nodes[NEW_HOST]);
    assert!(host_line_in(&sent[0].bytes).is_some(), "the HostLine goes before the answer");
    let (addressed, host_lines) = to_device(&sent, first);
    assert_eq!((addressed.len(), host_lines.len()), (1, 1));
    // The same announcement again gets the same answer again, and no second HostLine.
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    assert_eq!(to_device(&sent_by(&mut nodes[NEW_HOST]), first), (addressed.clone(), vec![]));
    // The member does not know its host yet, and takes the HostLine.
    assert_eq!(give_to(&mut nodes, FIRST, NEW_HOST, &addressed[0]), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::LineNotHeld);
    give_to(&mut nodes, FIRST, NEW_HOST, &host_lines[0]).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    assert_eq!(to_device(&sent_by(&mut nodes[NEW_HOST]), first), (addressed.clone(), vec![]), "the same bytes");
    // Sent again each time, and kept until a packet of the member opens.
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    assert_eq!(to_device(&sent_by(&mut nodes[NEW_HOST]), first), (addressed.clone(), vec![]));
    let slot = slot_of(&nodes[NEW_HOST].core, &first);
    let is_kept = |nodes: &mut [Node<'_>]| {
        let kept = answer_signature(nodes[NEW_HOST].core.areas.answer_signatures, first_suite(), slot).unwrap();
        kept.iter().any(|byte| *byte != 0)
    };
    assert!(is_kept(&mut nodes));
    give_to(&mut nodes, FIRST, NEW_HOST, &addressed[0]).unwrap();
    first_comes_to_the_new_host(&mut nodes);
    assert!(!is_kept(&mut nodes));
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn what_the_host_keeps_of_an_answer_is_erased_with_its_session() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    sent_by(&mut nodes[NEW_HOST]);
    let kept =
        |node: &Node<'_>| node.core.areas.answer_signatures.iter().any(|byte| *byte != PIPE_FILL_BYTE && *byte != 0);
    assert!(kept(&nodes[NEW_HOST]));
    nodes[NEW_HOST].core.start_session(START).unwrap();
    assert!(!kept(&nodes[NEW_HOST]));
}

#[test]
fn a_session_announced_before_the_certificate_is_written_is_told_with_the_other_members() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    let first = nodes[FIRST].device();
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    // It is answered, and told nothing yet.
    let (addressed, host_lines) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    assert_eq!((addressed.len(), host_lines.len()), (1, 0));
    certificate_written(&mut nodes[NEW_HOST], certificate);
    let sent = sent_by(&mut nodes[NEW_HOST]);
    let (again, host_lines) = to_device(&sent, first);
    assert_eq!((again.len(), host_lines.len()), (0, 1));
    // The HostLine goes to the address its announcement came from.
    let address = nodes[FIRST].address;
    assert!(sent.iter().any(|sent| sent.destination == Destination::Device { device: first, address }));
    give_to(&mut nodes, FIRST, NEW_HOST, &host_lines[0]).unwrap();
    first_comes_to_the_new_host(&mut nodes);
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn a_member_that_comes_to_the_new_host_before_it_is_answered_gets_one_answer() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    sent_by(&mut nodes[NEW_HOST]);
    let first = nodes[FIRST].device();
    joins_the_next_epoch(&mut nodes[FIRST], &earlier, &later);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    // The application polls the HostLine alone, and the member announces itself again meanwhile.
    let host_line = poll_message(&mut nodes[NEW_HOST].core).unwrap().bytes;
    assert!(host_line_in(&host_line).is_some());
    give_to(&mut nodes, FIRST, NEW_HOST, &host_line).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    let answer = to_device(&sent_by(&mut nodes[NEW_HOST]), first).0;
    assert_eq!(answer.len(), 1);
    // Each time the same announcement comes again, the same bytes go again.
    for _ in 0..ROUNDS {
        give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
        assert_eq!(to_device(&sent_by(&mut nodes[NEW_HOST]), first), (answer.clone(), vec![]));
    }
}

#[test]
fn a_member_found_copied_while_the_first_certificate_is_written_is_told_nothing() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, copied_host_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    // Another session under the same boot count: the record of the evidence is still to be written.
    let copy = second_session(&nodes[FIRST], &earlier, &announcement);
    give_to(&mut nodes, NEW_HOST, FIRST, &copy).unwrap();
    certificate_written(&mut nodes[NEW_HOST], certificate);
    let former = nodes[HOST].device();
    assert_eq!(told(&sent_by(&mut nodes[NEW_HOST]), &later), [former]);
}

#[test]
fn a_member_whose_key_the_certificate_issued_revokes_gets_no_host_line() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let later = with_new_host(&nodes, LATER);
    let private = device_private(&nodes[NEW_HOST].core);
    // The host gives back its certificate and no longer holds what the revocation came from.
    for revoked in [vec![], vec![FIRST_LINE]] {
        let mut memory = Memory::new(&state_config(), PIPE_FILL_BYTE);
        let mut host = device_core(&mut memory, state_config(), NEW_HOST);
        let fields =
            CertificateFields { host_number: FIRST_HOST_NUMBER, revoked: revoked.clone(), ..fields_of(&later) };
        let mut records = host_from(&earlier, &later);
        records.push((RecordKind::GroupStateCertificate, issued_record(&later, &fields, &private)));
        load_all(&mut host.core, &records);
        host.core.start_session(START).unwrap();
        confirm_with(&mut host.core, Status::Ok);
        if nodes[FIRST].core.state().boot_count.is_none() {
            join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
        } else {
            nodes[FIRST].core.start_session(START).unwrap();
            confirm_with(&mut nodes[FIRST].core, Status::Ok);
        }
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        let from = nodes[FIRST].address;
        give(&mut host.core, &from, &announcement).unwrap();
        assert_eq!(told(&sent_by(&mut host), &later).len(), usize::from(revoked.is_empty()));
    }
}

/// Starts the core of the second member as the host of the group state [`LAST`] that hosted the one
/// before too, for which it issued a certificate; the first member is on an earlier one, of the
/// former host if `behind_an_epoch`. The record of the certificate waits: its number, and the group
/// state hosted.
fn stays_host(nodes: &mut [Node<'_>], behind_an_epoch: bool) -> (Number, TestGroup) {
    let private = device_private(&nodes[NEW_HOST].core);
    let former = with_former_host(nodes);
    let earlier = if behind_an_epoch { former.clone() } else { with_new_host(nodes, EARLIER) };
    let hosted = with_new_host(nodes, LATER);
    let last = with_new_host(nodes, LAST);
    let fields = CertificateFields { host_number: FIRST_HOST_NUMBER, ..fields_of(&hosted) };
    let mut records = host_from(&former, &last);
    records.push((RecordKind::GroupStateCertificate, issued_record(&hosted, &fields, &private)));
    load_all(&mut nodes[NEW_HOST].core, &records);
    nodes[NEW_HOST].core.start_session(START).unwrap();
    let certificate = confirm_all_but_certificate(&mut nodes[NEW_HOST].core).unwrap();
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    (Number::of(certificate), last)
}

/// The session announcement in `message` beside the line of the first member in `group`.
fn beside_line_in(group: &TestGroup, message: &[u8]) -> Vec<u8> {
    beside_line_at(group, FIRST_LINE, message)
}

/// The session announcement in `message` beside the line at `line` of `group`.
fn beside_line_at(group: &TestGroup, line: LineIndex, message: &[u8]) -> Vec<u8> {
    let AnyMessage::AnnouncementWithLine(with_line) = AnyMessage::decode(message, group.suite).unwrap() else {
        panic!("not an announcement with a line")
    };
    let line = group.proven_line(line);
    let message = AnnouncementWithLine {
        group_state_epoch: group.epoch,
        group_state_number: group.group_state_number,
        line: ProvenLine::read(&mut Reader::new(&line), group.suite).unwrap(),
        ..with_line
    };
    let mut bytes = Bytes::default();
    message.write(group.suite, &mut bytes).unwrap();
    bytes.0
}

#[test]
fn a_host_that_stays_the_host_tells_a_member_behind_of_itself_once_its_certificate_is_written() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (certificate, _) = stays_host(&mut nodes, true);
    let first = nodes[FIRST].device();
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    // It is answered as ever, and told nothing yet; the member does not know its host.
    let (addressed, host_lines) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    assert_eq!((addressed.len(), host_lines.len()), (1, 0));
    assert_eq!(give_to(&mut nodes, FIRST, NEW_HOST, &addressed[0]), Err(Status::Discarded));
    certificate_written(&mut nodes[NEW_HOST], certificate.get());
    let (again, host_lines) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    assert_eq!((again.len(), host_lines.len()), (0, 1));
    give_to(&mut nodes, FIRST, NEW_HOST, &host_lines[0]).unwrap();
    first_comes_to_the_host_of(&mut nodes, LAST);
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn a_member_that_shows_its_line_in_the_group_state_of_the_host_is_owed_no_host_line_any_more() {
    // Whether the member announces itself beside a line of another group state once more after that:
    // the one before, and one of the same number.
    for (behind_again, same_number) in [(false, false), (true, false), (true, true)] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let (certificate, last) = stays_host(&mut nodes, false);
        let first = nodes[FIRST].device();
        let behind = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        let current = beside_line_in(&last, &behind);
        let mut other = last.clone();
        other.lines[usize::from(NEW_HOST_LINE)].name.clear();
        let behind = if same_number { beside_line_in(&other, &behind) } else { behind };
        give_to(&mut nodes, NEW_HOST, FIRST, &behind).unwrap();
        give_to(&mut nodes, NEW_HOST, FIRST, &current).unwrap();
        if behind_again {
            give_to(&mut nodes, NEW_HOST, FIRST, &behind).unwrap();
        }
        certificate_written(&mut nodes[NEW_HOST], certificate.get());
        let told_first = |nodes: &mut [Node<'_>]| to_device(&sent_by(&mut nodes[NEW_HOST]), first).1.len();
        assert_eq!(told_first(&mut nodes), 0);
        // Whatever it shows after that: it holds the group state of the host (format 7.4).
        give_to(&mut nodes, NEW_HOST, FIRST, &current).unwrap();
        give_to(&mut nodes, NEW_HOST, FIRST, &behind).unwrap();
        assert_eq!(told_first(&mut nodes), 0);
        // The host remembers that the member showed its line once.
        let core = &nodes[NEW_HOST].core;
        let peer = core.peer_table[slot_of(core, &first)].peer.as_ref().unwrap();
        assert_eq!(peer.shown, GroupStateShown::Hosted);
    }
}

#[test]
fn a_line_of_another_member_beside_the_announcement_shows_nothing_to_the_host() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (certificate, last) = stays_host(&mut nodes, false);
    let first = nodes[FIRST].device();
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    // Anyone can put the line of another member beside the announcement: no signature covers the two.
    let changed = beside_line_at(&last, NEW_HOST_LINE, &announcement);
    give_to(&mut nodes, NEW_HOST, FIRST, &changed).unwrap();
    certificate_written(&mut nodes[NEW_HOST], certificate.get());
    let (_, host_lines) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    assert_eq!(host_lines.len(), 1, "the member is behind and is told of the host");
}

#[test]
fn a_member_with_the_number_and_the_lines_of_the_host_in_the_epoch_before_gets_a_host_line() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let (mut earlier, mut hosted) = (with_former_host(&nodes), with_new_host(&nodes, EARLIER));
    // Neither of the two hosts has a permission in either, so that the lines are the same in both.
    let mut lines = hosted.lines.clone();
    lines[usize::from(HOST_LINE)].permissions.clear();
    for group in [&mut earlier, &mut hosted] {
        group.lines.clone_from(&lines);
        group.sign();
    }
    assert_eq!(earlier.group_state_number, hosted.group_state_number);
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &hosted);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    // What it tells the members unasked is lost.
    assert_eq!(told(&sent_by(&mut nodes[NEW_HOST]), &hosted).len(), DEVICES - 1);
    joins_the_next_epoch(&mut nodes[FIRST], &earlier, &hosted);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    let first = nodes[FIRST].device();
    let (addressed, host_lines) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    assert_eq!((addressed.len(), host_lines.len()), (1, 1));
    give_to(&mut nodes, FIRST, NEW_HOST, &host_lines[0]).unwrap();
    first_comes_to_the_host_of(&mut nodes, EARLIER);
    assert_exchange_with_new_host(&mut nodes);
}

#[test]
fn a_host_line_owed_ends_with_the_session_of_the_member_and_not_with_that_of_the_host() {
    for host_begins in [false, true] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let (certificate, last) = stays_host(&mut nodes, false);
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
        if host_begins {
            nodes[NEW_HOST].core.start_session(START).unwrap();
            assert_eq!(confirm_all_but_certificate(&mut nodes[NEW_HOST].core), None);
        } else {
            // The next session of the member is announced beside its line in the host's group state.
            nodes[FIRST].core.start_session(START).unwrap();
            confirm_with(&mut nodes[FIRST].core, Status::Ok);
            let next = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
            give_to(&mut nodes, NEW_HOST, FIRST, &beside_line_in(&last, &next)).unwrap();
        }
        certificate_written(&mut nodes[NEW_HOST], certificate.get());
        let told_now = told(&sent_by(&mut nodes[NEW_HOST]), &last);
        assert_eq!(told_now.len(), usize::from(host_begins));
    }
}

#[test]
fn a_member_with_a_session_is_told_of_a_new_host_once_whatever_group_state_it_showed() {
    for shows_current in [false, true] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let earlier = with_former_host(&nodes);
        let later = with_new_host(&nodes, LATER);
        let (first, former) = (nodes[FIRST].device(), nodes[HOST].device());
        let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &later);
        join(&mut nodes[FIRST].core, if shows_current { &later } else { &earlier }, FIRST_LINE);
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        // It announces itself before the host tells the others, though the certificate is written.
        certificate_written(&mut nodes[NEW_HOST], certificate);
        give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
        assert_eq!(told(&sent_by(&mut nodes[NEW_HOST]), &later), [first, former]);
    }
}

#[test]
fn a_member_told_of_its_new_host_a_group_state_late_comes_to_the_keys_of_the_pipe_with_it() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = with_former_host(&nodes);
    let told_of = with_new_host(&nodes, LATER);
    let hosted = with_new_host(&nodes, LATER.plus(1));
    let certificate = becomes_host(&mut nodes[NEW_HOST], &earlier, &hosted);
    certificate_written(&mut nodes[NEW_HOST], certificate);
    sent_by(&mut nodes[NEW_HOST]);
    let first = nodes[FIRST].device();
    joins_the_next_epoch(&mut nodes[FIRST], &earlier, &told_of);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    let (addressed, _) = to_device(&sent_by(&mut nodes[NEW_HOST]), first);
    // The member does not know its new host yet, and then takes the `HostLine` that the host made while it
    // held the group state before.
    assert_eq!(give_to(&mut nodes, FIRST, NEW_HOST, &addressed[0]), Err(Status::Discarded));
    give_to(&mut nodes, FIRST, NEW_HOST, &host_line_message(&told_of, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    // Its announcement beside that earlier line has the same answer sent again, which it takes now.
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, NEW_HOST, FIRST, &announcement).unwrap();
    assert_eq!(to_device(&sent_by(&mut nodes[NEW_HOST]), first).0, addressed);
    give_to(&mut nodes, FIRST, NEW_HOST, &addressed[0]).unwrap();
    settle(&mut nodes[..WITHOUT_FORMER_HOST]);
    let host = nodes[NEW_HOST].device();
    let sending = pipe_key(&nodes[FIRST].core, &host, true);
    assert!(sending.is_some());
    assert_eq!(sending, pipe_key(&nodes[NEW_HOST].core, &first, false));
}
