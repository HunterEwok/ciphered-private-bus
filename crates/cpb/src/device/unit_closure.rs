// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the host and the group closure (format 6.6, C.3; `api.md` 7.1; goal 10): it stores
//! the group closure before it acts on it, does not stop, and from then on, also after a restart,
//! only brings group members that fell behind to the last epoch and gives them the group closure.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits, MIN_QUEUED_OUTPUTS};
use super::events::{EVENT_KIND_GROUP_CLOSED, EVENT_KIND_SESSION_STARTED, EVENT_KIND_STOPPED, Event};
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::records::ONLY_INDEX;
use super::transmit::Destination;
use super::unit_behind::{KEPT, UNAVAILABLE_LENGTH, load_kept, sent_by};
use super::unit_certify::{group_with_host, sign};
use super::unit_chain::{epochs, host_line_with, links_of, write_records};
use super::unit_copied::{TEST_COPIED_KEYS, evidence_of, second_session, settle_first_round};
use super::unit_epoch::{NO_ROOM, NONE, ONE, ROOM_FOR_ONE};
use super::unit_group_support::{TestGroup, key_pair};
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, without_first};
use super::unit_session_support::external_core;
use super::unit_session_support::{SESSION_ENTROPY_BYTE, SESSION_LOAD_PART, START, Sent, join, poll_message};
use super::unit_state::{EARLIER, LATER, anyone, confirm_with, host_joins, host_line_message, numbered, state_limits};
use super::unit_support::*;
use crate::codec::{
    AnyMessage, LineIndex, MessageKind, Number, PacketContent, SessionAnnouncement, StateRequestPacketContent,
};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The owner key updates between the first epoch of the tests and the last.
const LINKS: usize = 3;
/// The length and application protocol of the transfers of the tests.
const TRANSFER_LENGTH: u32 = 64;
const PROTOCOL: u16 = 1;

/// The configuration of a host that keeps every update of the tests and copied keys.
fn closing_config() -> Config {
    let limits = Limits {
        kept_owner_key_updates: KEPT,
        max_hosted_epochs: KEPT,
        max_copied_keys: TEST_COPIED_KEYS,
        ..state_limits()
    };
    config_with(limits, KeyLocation::InLibrary)
}

/// Two members and the host, ready on the group state of `group`; the announcements of their first
/// sessions.
fn settled(memories: &mut [Memory], group: impl FnOnce(&[Node<'_>]) -> TestGroup) -> Settled<'_> {
    let mut nodes = nodes_in(memories, closing_config());
    let group = group(&nodes);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &group, LineIndex::at(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &group);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    for node in &mut nodes {
        confirm_with(&mut node.core, Status::Ok);
        node.event_kinds();
    }
    (nodes, group, first_round)
}

/// The nodes, their group and the announcements of [`settled`].
type Settled<'m> = (Vec<Node<'m>>, TestGroup, Vec<Passed>);

/// The group of the tests in its one epoch.
fn one_epoch(nodes: &[Node<'_>]) -> TestGroup {
    epochs(nodes, 0).remove(0)
}

/// The host takes the group closure of `group`, writes its records and is the host after it.
fn host_closes(node: &mut Node<'_>, group: &TestGroup) {
    give(&mut node.core, &anyone(), &group.group_closure()).unwrap();
    write_records(&mut node.core);
    node.take_events();
    assert_eq!(node.core.state().role, Role::HostAfterClosure);
}

/// The host starts with the records of the last of `groups`, those it keeps from the group `from`
/// on, and the group closure.
fn host_starts_closed(node: &mut Node<'_>, groups: &[TestGroup], from: usize) {
    let last = groups.last().unwrap();
    load_kept(node, groups, from);
    let closure = last.group_closure_record(&last.group_closure());
    load(&mut node.core, RecordKind::GroupClosure, &closure, SESSION_LOAD_PART).unwrap();
    host_joins(&mut node.core, last);
    assert_eq!(node.core.state().role, Role::HostAfterClosure);
}

/// Checks that what the host sent to a member is `answer` and then `messages`.
fn assert_sends(sent: &[Sent], answer: bool, messages: &[Vec<u8>]) {
    let (answers, clear) = sent.split_at(usize::from(answer));
    for sent in answers {
        let message = AnyMessage::decode(&sent.bytes, first_suite()).unwrap();
        assert!(matches!(message, AnyMessage::AddressedSessionAnnouncement(_)), "{message:?}");
    }
    let clear: Vec<&[u8]> = clear.iter().map(|sent| sent.bytes.as_slice()).collect();
    assert_eq!(clear, messages);
}

#[test]
fn the_host_stores_the_group_closure_goes_on_and_gives_it_to_the_sessions_it_holds() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    let closure = group.group_closure();
    let host = &mut nodes[HOST];
    let boot_count = host.core.state().boot_count;
    give(&mut host.core, &anyone(), &closure).unwrap();
    let polled = poll_record(&mut host.core).unwrap();
    assert_eq!((polled.kind, polled.index), (RecordKind::GroupClosure, ONLY_INDEX));
    assert_eq!(polled.bytes, group.group_closure_record(&closure));
    // Nothing is acted on before it is stored.
    assert!(poll_record(&mut host.core).is_none());
    assert_eq!((host.core.state().role, host.core.state().ready), (Role::Host, true));
    assert_eq!((host.event_kinds(), sent_by(host).len()), (vec![], 0));
    host.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.stop_reason), (Role::HostAfterClosure, false, StopReason::None));
    assert_eq!(host.event_kinds(), [EVENT_KIND_GROUP_CLOSED]);
    // It ended its session and begins another.
    assert_eq!(state.boot_count, boot_count.map(|number| number.plus(1)));
    assert_eq!(confirm_with(&mut host.core, Status::Ok), [(RecordKind::BootCountAndSeed, ONLY_INDEX)]);
    assert_eq!(host.event_kinds(), [EVENT_KIND_SESSION_STARTED]);
    // The group members take it and stop.
    settle(&mut nodes);
    for member in [FIRST, SECOND] {
        write_records(&mut nodes[member].core);
        let state = nodes[member].core.state();
        assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::GroupClosed));
    }
    assert!(!nodes[HOST].event_kinds().contains(&super::events::EVENT_KIND_READY));
    // No function sends a transfer or issues a certificate any more.
    let first = nodes[FIRST].device();
    let host = &mut nodes[HOST].core;
    assert_eq!(host.certify_group_state(MESSAGE_TIME), Err(Status::GroupClosed));
    assert_eq!(host.suspend_member(MESSAGE_TIME, first.as_bytes()), Err(Status::GroupClosed));
    assert_eq!(host.cancel_suspension(MESSAGE_TIME, first.as_bytes()), Err(Status::GroupClosed));
    let opened = host.open_transfer(MESSAGE_TIME, first.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::GroupClosed));
}

#[test]
fn a_member_behind_is_sent_the_updates_from_its_epoch_and_then_the_closure_once_in_its_session() {
    for (behind, restarted) in [(0, false), (2, false), (LINKS, false), (0, true)] {
        let mut memories = memories(&closing_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, closing_config());
        let groups = epochs(&nodes, LINKS);
        let last = &groups[LINKS];
        if restarted {
            host_starts_closed(&mut nodes[HOST], &groups, 0);
        } else {
            load_kept(&mut nodes[HOST], &groups, 0);
            host_joins(&mut nodes[HOST].core, last);
            host_closes(&mut nodes[HOST], last);
        }
        let own = sent_by(&mut nodes[HOST]);
        assert_eq!(own.len(), 1, "its session is announced, and nothing else sent");
        assert_eq!(own[0].destination, Destination::AllDevices);
        join(&mut nodes[FIRST].core, &groups[behind], LineIndex::FIRST);
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
        let mut expected = links_of(&groups[behind..]);
        expected.push(last.group_closure());
        let sent = sent_by(&mut nodes[HOST]);
        assert_sends(&sent, true, &expected);
        let first = nodes[FIRST].device();
        let address = nodes[FIRST].address;
        assert!(sent.iter().all(|sent| sent.destination == Destination::Device { device: first, address }));
        // The same announcement again has the answer alone sent again.
        give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
        assert_sends(&sent_by(&mut nodes[HOST]), true, &[]);
        join(&mut nodes[SECOND].core, last, LineIndex::of(1));
        // The member passes one epoch in each of its sessions, and then takes the closure.
        for message in &sent {
            let _ = give_to(&mut nodes, FIRST, HOST, &message.bytes);
        }
        let mut rounds = Rounds::default();
        while nodes[FIRST].core.state().role == Role::Member {
            rounds.begin();
            write_records(&mut nodes[FIRST].core);
            nodes[FIRST].take_events();
            settle(&mut nodes);
        }
        let state = nodes[FIRST].core.state();
        assert_eq!((state.stop_reason, state.epoch), (StopReason::GroupClosed, last.epoch));
    }
}

#[test]
fn a_member_of_an_epoch_whose_updates_are_dropped_is_told_so_once_and_not_the_closure() {
    let mut memories = memories(&closing_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, closing_config());
    let groups = epochs(&nodes, LINKS);
    host_starts_closed(&mut nodes[HOST], &groups, 1);
    sent_by(&mut nodes[HOST]);
    join(&mut nodes[FIRST].core, &groups[0], LineIndex::FIRST);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let answer = sent_by(&mut nodes[HOST]);
    assert_sends(&answer, true, &[]);
    give_to(&mut nodes, FIRST, HOST, &answer[0].bytes).unwrap();
    let theirs = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &theirs[0].bytes).unwrap();
    let packets = sent_by(&mut nodes[HOST]);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].bytes.len(), UNAVAILABLE_LENGTH);
    give_to(&mut nodes, FIRST, HOST, &packets[0].bytes).unwrap();
    assert!(nodes[FIRST].core.state().waits_for_owner_key_updates);
}

#[test]
fn a_member_of_the_last_epoch_that_makes_its_pipe_after_the_closure_is_sent_no_packet() {
    let mut memories = memories(&closing_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, closing_config());
    let groups = epochs(&nodes, LINKS);
    host_starts_closed(&mut nodes[HOST], &groups, 1);
    sent_by(&mut nodes[HOST]);
    join(&mut nodes[FIRST].core, &groups[LINKS], LineIndex::FIRST);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let answer = sent_by(&mut nodes[HOST]);
    assert_sends(&answer, true, &[groups[LINKS].group_closure()]);
    // The announcement of the host reaches the member before the closure does.
    give_to(&mut nodes, FIRST, HOST, &answer[0].bytes).unwrap();
    let theirs = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &theirs[0].bytes).unwrap();
    let host = &nodes[HOST].core;
    let slot = slot_of(host, &nodes[FIRST].device());
    assert!(host.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
    assert_sends(&sent_by(&mut nodes[HOST]), false, &[]);
}

/// A threshold of transfer numbers above every transfer of the tests.
const FORGOTTEN_TRANSFERS: u32 = 5;

#[test]
fn the_host_after_the_closure_raises_no_threshold_of_transfer_numbers() {
    let mut memories = memories(&closing_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, closing_config());
    let groups = epochs(&nodes, LINKS);
    host_starts_closed(&mut nodes[HOST], &groups, 1);
    join(&mut nodes[FIRST].core, &groups[LINKS], LineIndex::FIRST);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let answer = sent_by(&mut nodes[HOST]);
    give_to(&mut nodes, FIRST, HOST, &answer[0].bytes).unwrap();
    let theirs = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &theirs[0].bytes).unwrap();
    // It takes no transfer, so it has none to forget: the function changes nothing.
    let first = nodes[FIRST].device();
    let host = &mut nodes[HOST].core;
    let slot = slot_of(host, &first);
    assert_eq!(host.forget_transfers(first.as_bytes(), FORGOTTEN_TRANSFERS), Ok(()));
    assert_eq!(host.peer_table[slot].peer.as_ref().unwrap().pipe.transfer_threshold, 0);
    let unknown = Err(Status::UnknownTransfer);
    assert_eq!(host.forget_packets(first.as_bytes(), FORGOTTEN_TRANSFERS, FORGOTTEN_TRANSFERS), unknown);
}

/// Checks that the host after the closure discards `bytes` from the first member by `rule`, and sends
/// and writes nothing for it.
fn assert_discards(nodes: &mut [Node<'_>], bytes: &[u8], rule: Rule) {
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    assert_eq!(give_to(nodes, HOST, FIRST, bytes), Err(Status::Discarded));
    let host = &mut nodes[HOST];
    assert_eq!(discarded_by(&host.core), rule);
    assert!(sent_by(host).is_empty());
    assert!(poll_record(&mut host.core).is_none());
    assert!(host.event_kinds().is_empty());
}

#[test]
fn the_host_takes_nothing_but_announcements_of_group_members_after_the_closure() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, one_epoch);
    host_closes(&mut nodes[HOST], &group);
    settle(&mut nodes);
    let host_device = nodes[HOST].device();
    let second = from_node(&first_round, SECOND);
    let other = second_session(&nodes[SECOND], &group, &second);
    let next = group.in_next_epoch(LATER);
    let host_line = host_line_message(&numbered(group.clone(), LATER), LineIndex::FIRST);
    let long: Vec<u8> = {
        let more = [group.clone(), next.clone(), next.in_next_epoch(LATER), next.in_next_epoch(LATER)];
        host_line_with(&host_line, &links_of(&more))
    };
    let packet = sealed_by(
        &mut nodes[FIRST].core,
        &host_device,
        &PacketContent::StateRequest(StateRequestPacketContent { group_state_number: EARLIER }),
    );
    for message in [
        group.group_closure(),
        group.owner_key_update(&next),
        host_line,
        long,
        evidence_of(&group, &nodes[SECOND].public, &second, &other),
        packet,
    ] {
        assert_discards(&mut nodes, &message, Rule::GroupClosed);
    }
    // Two sessions of one boot count are no evidence it takes.
    assert_discards(&mut nodes, &other, Rule::GroupClosed);
    // A message not whole is named as such first.
    let closure = group.group_closure();
    assert_discards(&mut nodes, &closure[..closure.len() - 1], Rule::Length);
}

#[test]
fn a_device_the_last_group_state_does_not_name_gets_no_answer_after_the_closure() {
    let mut memories = memories(&closing_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, closing_config());
    let groups = epochs(&nodes, 0);
    let mut removing = without_first(&nodes, REMOVING);
    removing.recovery_key_hash.clone_from(&groups[0].recovery_key_hash);
    removing.sign();
    host_starts_closed(&mut nodes[HOST], &[removing], 0);
    sent_by(&mut nodes[HOST]);
    join(&mut nodes[FIRST].core, &groups[0], LineIndex::FIRST);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_discards(&mut nodes, &announcement, Rule::LineNotHeld);
}

#[test]
fn evidence_that_its_own_key_is_copied_stops_the_host_after_the_closure() {
    for by_announcement in [false, true] {
        let mut memories = memories(&closing_config(), DEVICES);
        let (mut nodes, group, first_round) = settled(&mut memories, one_epoch);
        host_closes(&mut nodes[HOST], &group);
        sent_by(&mut nodes[HOST]);
        let own = from_node(&first_round, HOST);
        let boot_count = nodes[HOST].core.state().boot_count.map(|number| number.plus(1));
        let second = from_node(&first_round, SECOND);
        let session = session_in(&own);
        // Its key under another session: one of a later boot count, or a second of an earlier one.
        let copy = if by_announcement {
            SessionAnnouncement { boot_count: boot_count.unwrap(), ..session }
        } else {
            SessionAnnouncement { session_key: session_in(&second).session_key, ..session }
        };
        let copy = signed_again(&nodes[HOST], &group, &copy);
        let message = if by_announcement { copy } else { evidence_of(&group, &nodes[HOST].public, &own, &copy) };
        give_to(&mut nodes, HOST, FIRST, &message).unwrap();
        let mut rounds = Rounds::default();
        while nodes[HOST].core.state().role != Role::Stopped {
            rounds.begin();
            write_records(&mut nodes[HOST].core);
            nodes[HOST].take_events();
            sent_by(&mut nodes[HOST]);
        }
        assert_eq!(nodes[HOST].core.state().stop_reason, StopReason::OwnKeyCopied);
    }
}

#[test]
fn a_group_closure_whose_record_fails_leaves_the_host_as_it_was_until_it_is_written() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    assert_eq!(confirm_with(&mut host.core, Status::StorageFailed), [(RecordKind::GroupClosure, ONLY_INDEX)]);
    assert_eq!((host.core.state().role, host.core.state().ready), (Role::Host, true));
    assert!(host.event_kinds().is_empty());
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    write_records(&mut host.core);
    // It is asked for again as time passes, or when the closure comes again.
    host.core.handle_timeout(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_with(&mut host.core, Status::StorageFailed), [(RecordKind::GroupClosure, ONLY_INDEX)]);
    assert_eq!(host.core.state().role, Role::Host);
    host_closes(host, &group);
}

#[test]
fn a_group_closure_whose_record_failed_ends_the_group_once_time_passes_and_it_is_written() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    let failed = poll_record(&mut host.core).unwrap();
    host.core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(&mut host.core).is_none());
    host.core.handle_timeout(MESSAGE_TIME).unwrap();
    let again = poll_record(&mut host.core).unwrap();
    assert_eq!((again.kind, &again.bytes), (RecordKind::GroupClosure, &failed.bytes));
    host.core.confirm_store(again.store_id, Status::Ok.value(), 0).unwrap();
    write_records(&mut host.core);
    assert_eq!(host.core.state().role, Role::HostAfterClosure);
}

/// The events the host reports of the group closure, after those that waited, in the session with the
/// largest boot count if `last`: `waiting` events are in its smallest table of events as the record is
/// confirmed, and `polled` of them are taken.
fn events_of_the_closure(last: bool, waiting: usize, polled: usize) -> Vec<u32> {
    let limits = Limits { max_queued_outputs: MIN_QUEUED_OUTPUTS, ..*closing_config().limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let group = one_epoch(&nodes);
    let host = &mut nodes[HOST];
    for (kind, bytes) in group.host_records() {
        load(&mut host.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    host.core.start_session(START).unwrap();
    while !write_records(&mut host.core).is_empty() {
        host.event_kinds();
    }
    host.event_kinds();
    if last {
        host.core.boot_count = Some(Number::LAST);
    }
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    for _ in 0..waiting {
        host.core.report(Event::Ready).unwrap();
    }
    assert_eq!(confirm_with(&mut host.core, Status::Ok)[0], (RecordKind::GroupClosure, ONLY_INDEX));
    for _ in 0..polled {
        assert_eq!(host.core.state().role, Role::Host, "the end of the session waits for room");
        host.core.poll_event().unwrap().unwrap();
    }
    let kinds = host.event_kinds().split_off(waiting.checked_sub(polled).unwrap());
    let role = if last { Role::Stopped } else { Role::HostAfterClosure };
    assert_eq!(host.core.state().role, role);
    kinds
}

#[test]
fn the_closure_waits_for_room_for_what_it_reports() {
    assert_eq!(events_of_the_closure(false, NO_ROOM, ONE)[..ONE], [EVENT_KIND_GROUP_CLOSED]);
    // The session with the largest boot count ends with the stop too, whose event finds its room by itself.
    assert_eq!(events_of_the_closure(true, NONE, NONE), [EVENT_KIND_GROUP_CLOSED, EVENT_KIND_STOPPED]);
    assert_eq!(events_of_the_closure(true, ROOM_FOR_ONE, NONE), [EVENT_KIND_GROUP_CLOSED, EVENT_KIND_STOPPED]);
    assert_eq!(events_of_the_closure(true, NO_ROOM, ONE), [EVENT_KIND_GROUP_CLOSED, EVENT_KIND_STOPPED]);
}

#[test]
fn a_certificate_being_made_as_the_closure_comes_is_not_issued() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    let host = &mut nodes[HOST];
    give(&mut host.core, &anyone(), &group.group_closure()).unwrap();
    let closure = poll_record(&mut host.core).unwrap();
    // The record of the next certificate waits behind that of the group closure.
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    let host_number = host.core.state().host_number;
    host.core.confirm_store(closure.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(confirm_with(&mut host.core, Status::Ok), [(RecordKind::BootCountAndSeed, ONLY_INDEX)]);
    assert_eq!(host.core.state().host_number, host_number);
}

#[test]
fn a_certificate_being_written_as_the_closure_comes_is_not_issued() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    let host = &mut nodes[HOST];
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    let certificate = poll_record(&mut host.core).unwrap();
    assert_eq!(certificate.kind, RecordKind::GroupStateCertificate);
    let host_number = host.core.state().host_number;
    host_closes(host, &group);
    host.core.confirm_store(certificate.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(host.core.state().host_number, host_number);
}

#[test]
fn a_signature_asked_for_before_the_closure_issues_no_certificate() {
    let config = config_with(*closing_config().limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, 0);
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(&mut memory, config, &public);
    let group = group_with_host(&public).naming_recovery_key();
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    write_records(&mut core);
    let mut asked = None;
    while let Some(request) = core.poll_signature_request().unwrap() {
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        let signature = sign(group.suite, &private, &content);
        if request.message_kind == MessageKind::GroupStateCertificate {
            asked = Some((id, signature));
        } else {
            core.supply_signature(id, &signature).unwrap();
        }
    }
    let (id, signature) = asked.unwrap();
    give(&mut core, &anyone(), &group.group_closure()).unwrap();
    write_records(&mut core);
    assert_eq!(core.state().role, Role::HostAfterClosure);
    assert_eq!(core.supply_signature(id, &signature), Err(Status::InvalidArgument));
    assert!(poll_record(&mut core).is_none());
}

#[test]
fn a_host_that_starts_after_the_closure_before_its_first_certificate_asks_for_no_certificate() {
    let config = config_with(*closing_config().limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, 0);
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(&mut memory, config, &public);
    let group = group_with_host(&public).naming_recovery_key();
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    let closure = group.group_closure_record(&group.group_closure());
    load(&mut core, RecordKind::GroupClosure, &closure, SESSION_LOAD_PART).unwrap();
    core.start_session(START).unwrap();
    write_records(&mut core);
    assert_eq!(core.state().role, Role::HostAfterClosure);
    // It signs the announcement of its session and nothing else: no certificate is issued after the
    // group closure (format 6.6).
    let mut asked = Vec::new();
    while let Some(request) = core.poll_signature_request().unwrap() {
        asked.push(request.message_kind);
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    }
    assert_eq!(asked, [MessageKind::SessionAnnouncement]);
    assert!(poll_record(&mut core).is_none());
    assert_eq!(core.state().role, Role::HostAfterClosure);
}

#[test]
fn a_host_whose_first_session_did_not_begin_asks_for_no_certificate() {
    let config = config_with(*closing_config().limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, 0);
    let (_, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    core.set_external_device_key(u32::from(first_suite().value()), &public).unwrap();
    take_records_again(&mut core);
    let group = group_with_host(&public).naming_recovery_key();
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    // The record of the device key is not confirmed: no session begins (`api.md` 5.2).
    assert_eq!(core.start_session(START), Err(Status::WrongState));
    assert!(core.poll_signature_request().unwrap().is_none());
}

#[test]
fn a_session_of_a_copied_key_is_sent_no_closure() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, first_round) = settled(&mut memories, one_epoch);
    let first = from_node(&first_round, FIRST);
    let copy = second_session(&nodes[FIRST], &group, &first);
    give_to(&mut nodes, HOST, FIRST, &copy).unwrap();
    write_records(&mut nodes[HOST].core);
    sent_by(&mut nodes[HOST]);
    host_closes(&mut nodes[HOST], &group);
    let second = nodes[SECOND].device();
    let sent = sent_by(&mut nodes[HOST]);
    let closures: Vec<_> = sent.iter().filter(|sent| sent.bytes == group.group_closure()).collect();
    assert_eq!(closures.len(), 1);
    assert!(matches!(closures[0].destination, Destination::Device { device, .. } if device == second));
}

#[test]
fn a_wipe_leaves_no_host_after_the_closure() {
    let mut memories = memories(&closing_config(), DEVICES);
    let (mut nodes, group, _) = settled(&mut memories, one_epoch);
    host_closes(&mut nodes[HOST], &group);
    nodes[HOST].core.wipe().unwrap();
    assert_eq!(nodes[HOST].core.state().role, Role::Outside);
}
