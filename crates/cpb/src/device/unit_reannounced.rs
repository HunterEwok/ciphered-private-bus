// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of what a group member sends after it takes a new group state (format 7.5, 9.13): its
//! session announcement again, the same bytes, beside its line in the new group state, and its line
//! packet, which gives its display name, only to a device whose line in that group state it took; and when
//! it sends its answer to the session of another device again (format 7.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::Rule;
use super::peers::{KeptAnswer, Peer, PeerPart, peer_part};
use super::transmit::Destination;
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_new_state::{assert_second_forgotten, first_takes, on_earlier, second_beside_line};
use super::unit_pipes::pipe_key;
use super::unit_pipes_support::*;
use super::unit_session_support::{join, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, fields_of, host_joins, host_line_message, members_behind, number_and_ready,
    numbered, settle_apart, state_config, update_with,
};
use super::unit_support::*;
use crate::codec::{Announcement, AnyMessage, Element, MessageKind, read_message_header};
use crate::status::Status;

/// The line of the first group member in every group state of these tests.
const FIRST_LINE: u16 = 0;
/// The line of the second group member while the group state names it.
const SECOND_LINE: u16 = 1;
/// The line of the host in the group state that no longer names the second member.
const HOST_LINE_WITHOUT_SECOND: u16 = 1;
/// The line of the host in a group state that names the second member as host instead.
const FORMER_HOST_LINE: u16 = 2;
/// The records of a new group state confirmed while the last is still being written.
const RECORDS_BEFORE_LAST: usize = 2;

/// The group state [`LATER`] of the first member and the host alone.
fn without_second(nodes: &[Node<'_>]) -> TestGroup {
    let members = [nodes[FIRST].public.clone(), nodes[HOST].public.clone()];
    numbered(TestGroup::new(first_suite(), &members, HOST_LINE_WITHOUT_SECOND), LATER)
}

/// The epoch and the number of a group state.
type StateShown = (u16, u32);

/// The epoch and the number of the group state beside the session announcement in `message`, and that
/// announcement as it was signed.
fn announced(message: &[u8]) -> (StateShown, Vec<u8>) {
    let AnyMessage::AnnouncementWithLine(with_line) = AnyMessage::decode(message, first_suite()).unwrap() else {
        panic!("not an announcement with a line");
    };
    let Announcement::Session(session) = with_line.announcement else { panic!("an addressed announcement") };
    let mut bytes = super::unit_group_support::Bytes::default();
    session.write(first_suite(), &mut bytes).unwrap();
    ((with_line.group_state_epoch, with_line.group_state_number), bytes.0)
}

/// The announcements node `node` sends to every device among `passed`.
fn announcements_of(passed: &[Passed], node: usize) -> Vec<(StateShown, Vec<u8>)> {
    passed
        .iter()
        .filter(|message| message.from == node && message.destination == Destination::AllDevices)
        .map(|message| announced(&message.bytes))
        .collect()
}

/// What node `node` holds of node `other`.
fn held_of<'n>(nodes: &'n [Node<'_>], node: usize, other: usize) -> &'n Peer {
    let slot = slot_of(&nodes[node].core, &nodes[other].device());
    nodes[node].core.peer_table[slot].peer.as_ref().unwrap()
}

#[test]
fn a_device_the_new_group_state_removed_gets_no_sealed_packet_from_a_member() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let second = nodes[SECOND].device();
    assert!(held_of(&nodes, FIRST, SECOND).pipe.keys.is_some(), "the pipe is open");
    let later = without_second(&nodes);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    assert_eq!(number_and_ready(&nodes, FIRST), (LATER, true));
    let sent: Vec<_> = core::iter::from_fn(|| poll_message(&mut nodes[FIRST].core)).collect();
    // Its line packet goes to the host, and its announcement to all; the second member gets nothing.
    let host = nodes[HOST].device();
    assert!(sent.iter().any(|sent| matches!(sent.destination, Destination::Device { device, .. } if device == host)));
    assert!(sent.iter().all(|sent| match sent.destination {
        Destination::Device { device, .. } => device != second,
        Destination::AllDevices => announced(&sent.bytes).0 == (TEST_EPOCH, LATER),
        Destination::Reply { .. } | Destination::Application => false,
    }));
    // Nor later: the second member still shows its line in the earlier group state.
    assert_eq!(held_of(&nodes, FIRST, SECOND).lines_sent, 0);
}

#[test]
fn a_member_announces_its_session_once_more_beside_its_line_in_the_new_group_state() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    // Its announcement, as the host keeps it.
    let slot = slot_of(&nodes[HOST].core, &nodes[FIRST].device());
    let length = held_of(&nodes, HOST, FIRST).announcement_length;
    let area = &*nodes[HOST].core.areas.peer_bytes;
    let earlier = peer_part(area, first_suite(), slot, PeerPart::Announcement { length }).unwrap().to_vec();
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    // Nothing is announced before the last record is confirmed: after a loss of power the member
    // starts from the group state it held.
    for _ in 0..RECORDS_BEFORE_LAST {
        store_next(&mut nodes[FIRST].core);
        assert_eq!(announcements_of(&collect(&mut nodes), FIRST), []);
    }
    store_next(&mut nodes[FIRST].core);
    assert_eq!(number_and_ready(&nodes, FIRST).0, LATER);
    let sent = poll_message(&mut nodes[FIRST].core).unwrap();
    assert_eq!(sent.destination, Destination::AllDevices, "the announcement goes first");
    assert_eq!(announced(&sent.bytes), ((TEST_EPOCH, LATER), earlier), "the same announcement, byte for byte");
    assert_eq!(announcements_of(&collect(&mut nodes), FIRST), [], "once");
}

/// Node `node` takes the group state of `group` in a `HostLine` and writes its records.
fn takes_from_host_line(nodes: &mut [Node<'_>], node: usize, group: &TestGroup, line: u16) {
    give(&mut nodes[node].core, &anyone(), &host_line_message(group, line)).unwrap();
    confirm_with(&mut nodes[node].core, Status::Ok);
    assert_eq!(number_and_ready(nodes, node).0, LATER);
}

#[test]
fn a_former_host_announces_its_new_session_beside_its_line_and_once_more_in_the_first_state_of_the_epoch() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let hosted = numbered(group_of(&nodes, HOST_LINE), EARLIER).naming_recovery_key();
    let later = group_of(&nodes, SECOND_LINE).in_next_epoch(LATER);
    join(&mut nodes[FIRST].core, &hosted, FIRST_LINE);
    join(&mut nodes[SECOND].core, &hosted, SECOND_LINE);
    host_joins(&mut nodes[HOST].core, &hosted);
    settle(&mut nodes);
    // Both take the owner key update alone: the host was not given it to make.
    for node in [FIRST, HOST] {
        give(&mut nodes[node].core, &anyone(), &hosted.owner_key_update(&later)).unwrap();
        confirm_with(&mut nodes[node].core, Status::Ok);
        nodes[node].take_events();
    }
    let sent = poll_message(&mut nodes[HOST].core).unwrap();
    assert_eq!(sent.destination, Destination::AllDevices);
    let (shown, session) = announced(&sent.bytes);
    assert_eq!(shown, (hosted.epoch, EARLIER), "its line in the group state it hosted");
    // Another member of that group state takes it as any other group member's.
    give_to(&mut nodes, FIRST, HOST, &sent.bytes).unwrap();
    assert_eq!((held_of(&nodes, FIRST, HOST).line_index, nodes[FIRST].core.state().epoch), (HOST_LINE, later.epoch));
    settle(&mut nodes);
    // The first group state of the epoch names the new host; the session goes on.
    takes_from_host_line(&mut nodes, HOST, &later, FORMER_HOST_LINE);
    let sent = poll_message(&mut nodes[HOST].core).unwrap();
    assert_eq!(sent.destination, Destination::AllDevices, "the announcement goes first");
    assert_eq!(
        announced(&sent.bytes),
        ((later.epoch, LATER), session),
        "the same announcement, now beside its later line"
    );
    assert_eq!(announcements_of(&collect(&mut nodes), HOST), [], "once");
    // A group member of the same group state learns its line from it, and the pipe goes on.
    takes_from_host_line(&mut nodes, FIRST, &later, FIRST_LINE);
    assert!(held_of(&nodes, FIRST, HOST).place_unknown);
    give_to(&mut nodes, FIRST, HOST, &sent.bytes).unwrap();
    let held = held_of(&nodes, FIRST, HOST);
    assert!(!held.place_unknown && held.pipe.keys.is_some());
    assert_eq!((held.line_index, held.link.is_host), (FORMER_HOST_LINE, false));
}

#[test]
fn the_names_of_the_group_state_held_bring_no_further_announcement() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (LATER, true));
    // The host sends the group state held, with its names, once more.
    let host_private = super::unit_packets_support::device_private(&nodes[HOST].core);
    nodes[FIRST].core.group.as_mut().unwrap().names = false;
    let update = update_with(&host_private, &later, FIRST, |parts| parts.number = LATER);
    let packet = super::unit_state::sealed_between(&mut nodes, HOST, FIRST, &update);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    assert!(nodes[FIRST].core.pending_state.unwrap().names_only);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert!(nodes[FIRST].core.group.unwrap().names);
    assert_eq!(announcements_of(&collect(&mut nodes), FIRST), []);
}

/// Passes messages until none is left, whatever is discarded, and confirms the records `node`
/// has waiting after it.
fn settle_and_confirm(nodes: &mut [Node<'_>], node: usize) {
    settle(nodes);
    confirm_with(&mut nodes[node].core, Status::Ok);
}

#[test]
fn two_members_exchange_their_names_in_whatever_order_they_take_the_new_group_state() {
    for order in [&[FIRST, SECOND][..], &[SECOND, FIRST]] {
        let mut memories = memories(&host_config(), DEVICES);
        let (mut nodes, _) = members_behind(&mut memories);
        settle(&mut nodes);
        for node in order {
            // The announcement of the one before reached this one on the earlier group state.
            settle_and_confirm(&mut nodes, *node);
        }
        for _ in 0..DEVICES {
            for node in order {
                settle_and_confirm(&mut nodes, *node);
            }
        }
        assert_eq!(settle(&mut nodes), []);
        assert_names_exchanged(&nodes);
    }
}

/// Checks that each of the two members holds the line and the display name of the other in the
/// group state [`LATER`], and sent it at most two line packets of it.
fn assert_names_exchanged(nodes: &[Node<'_>]) {
    for (node, other) in [(FIRST, SECOND), (SECOND, FIRST)] {
        assert_eq!(number_and_ready(nodes, node), (LATER, true));
        let held = held_of(nodes, node, other);
        assert!(held.line_held && held.display_name.is_some());
        assert!(held.pipe.keys.is_some());
        assert!((1..=super::packets::MOST_LINE_PACKETS).contains(&held.lines_sent));
    }
}

#[test]
fn an_announcement_taken_on_the_earlier_group_state_is_made_up_for_by_the_line_packet() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    // The first member takes the later group state; its announcement reaches the second before
    // that one does.
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let sent = poll_message(&mut nodes[FIRST].core).unwrap();
    assert_eq!(announced(&sent.bytes).0, (TEST_EPOCH, LATER));
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &sent.bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::GroupStateNumber);
    let boot_count = held_of(&nodes, SECOND, FIRST).boot_count;
    // Then the second takes it and announces its line, which the first answers with its own.
    confirm_with(&mut nodes[SECOND].core, Status::Ok);
    assert!(held_of(&nodes, SECOND, FIRST).place_unknown);
    settle(&mut nodes);
    assert_names_exchanged(&nodes);
    assert_eq!(held_of(&nodes, SECOND, FIRST).boot_count, boot_count, "the session and its pipe go on");
}

#[test]
fn an_announcement_beside_a_line_that_permits_the_two_nothing_ends_the_session_held() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let mut later = group_of(&nodes, HOST_LINE);
    later.lines[FIRST].permissions = vec![HOST_LINE];
    later.lines[SECOND].permissions = vec![HOST_LINE];
    let later = numbered(later, LATER);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    assert!(held_of(&nodes, FIRST, SECOND).pipe.keys.is_some());
    let message = second_beside_line(&nodes, &later, SECOND_LINE);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Permission);
    assert_second_forgotten(&mut nodes);
    // No further pipe is made with it.
    let second = nodes[SECOND].device();
    let to_second = |sent: &super::unit_session_support::Sent| matches!(sent.destination, Destination::Device { device, .. } if device == second);
    let sent: Vec<_> = core::iter::from_fn(|| poll_message(&mut nodes[FIRST].core)).collect();
    assert!(!sent.iter().any(to_second));
}

/// The two members, each with the announcement of the other taken on the group state [`EARLIER`] and its
/// answer not sent yet; and the group state [`LATER`] of the same lines.
fn members_to_answer(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, host_config());
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for (member, line) in [(FIRST, FIRST_LINE), (SECOND, SECOND_LINE)] {
        join(&mut nodes[member].core, &earlier, line);
    }
    for message in announcements(&mut nodes) {
        let to = if message.from == FIRST { SECOND } else { FIRST };
        give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
    }
    (nodes, numbered(earlier, LATER))
}

/// The epoch and the number of the group state beside the addressed session announcement in `message`, and
/// that announcement as it was signed; `None` for another message.
fn answered(message: &[u8]) -> Option<(StateShown, Vec<u8>)> {
    let AnyMessage::AnnouncementWithLine(with_line) = AnyMessage::decode(message, first_suite()).unwrap() else {
        return None;
    };
    let Announcement::Addressed(answer) = with_line.announcement else { return None };
    let mut bytes = super::unit_group_support::Bytes::default();
    answer.write(first_suite(), &mut bytes).unwrap();
    Some(((with_line.group_state_epoch, with_line.group_state_number), bytes.0))
}

/// The answers node `node` sends now.
fn answers_of(nodes: &mut [Node<'_>], node: usize) -> Vec<(StateShown, Vec<u8>)> {
    collect(&mut nodes[node..=node]).iter().filter_map(|message| answered(&message.bytes)).collect()
}

/// Whether each of the two members holds the keys of the pipe with the other.
fn hold_keys(nodes: &[Node<'_>]) -> (bool, bool) {
    let holds = |node, other| held_of(nodes, node, other).pipe.keys.is_some();
    (holds(FIRST, SECOND), holds(SECOND, FIRST))
}

#[test]
fn an_answer_discarded_for_its_earlier_line_comes_again_beside_the_later_one() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_to_answer(&mut memories);
    // No message is lost. The answer of the second member comes at once; that of the first comes
    // after the later group state.
    let answers = collect(&mut nodes);
    give_to(&mut nodes, FIRST, SECOND, &from_node(&answers, SECOND)).unwrap();
    takes_from_host_line(&mut nodes, SECOND, &later, SECOND_LINE);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &from_node(&answers, FIRST)), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::GroupStateNumber);
    let (_, first_answer) = answered(&from_node(&answers, FIRST)).unwrap();
    takes_from_host_line(&mut nodes, FIRST, &later, FIRST_LINE);
    let again = collect(&mut nodes[FIRST..=FIRST]);
    let sent: Vec<_> = again.iter().filter_map(|message| answered(&message.bytes)).collect();
    assert_eq!(sent, [((TEST_EPOCH, LATER), first_answer)], "the same announcement beside the later line, once");
    for message in &again {
        give_to(&mut nodes, SECOND, FIRST, &message.bytes).unwrap();
    }
    assert_eq!(hold_keys(&nodes), (true, true));
}

#[test]
fn an_answer_beside_a_later_line_comes_again_once_the_other_holds_that_group_state() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_to_answer(&mut memories);
    // The first takes the later group state before its answer leaves; the second is still on the earlier.
    takes_from_host_line(&mut nodes, FIRST, &later, FIRST_LINE);
    let answers = answers_of(&mut nodes, FIRST);
    assert_eq!(answers.len(), 1, "an answer not sent before the change goes once");
    assert_eq!(answers[0].0, (TEST_EPOCH, LATER));
    let from_second = collect(&mut nodes[SECOND..=SECOND]);
    for message in &from_second {
        assert_eq!(give_to(&mut nodes, FIRST, SECOND, &message.bytes), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::GroupStateNumber);
    }
    takes_from_host_line(&mut nodes, SECOND, &later, SECOND_LINE);
    let from_second = collect(&mut nodes[SECOND..=SECOND]);
    // The announcement of its session again and its answer again; the second has the answer of the first
    // sent again once, however often it comes.
    for expected in [&answers[..], &[]] {
        for message in &from_second {
            give_to(&mut nodes, FIRST, SECOND, &message.bytes).unwrap();
        }
        assert_eq!(answers_of(&mut nodes, FIRST), expected);
    }
}

#[test]
fn an_addressed_announcement_again_has_no_answer_sent_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_to_answer(&mut memories);
    assert_eq!(answers_of(&mut nodes, FIRST).len(), 1);
    let answer = from_node(&collect(&mut nodes[SECOND..=SECOND]), 0);
    for _ in 0..DEVICES {
        give_to(&mut nodes, FIRST, SECOND, &answer).unwrap();
        assert_eq!(answers_of(&mut nodes, FIRST), []);
    }
}

#[test]
fn an_answer_taken_again_changes_nothing_at_its_receiver() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_to_answer(&mut memories);
    for member in [FIRST, SECOND] {
        takes_from_host_line(&mut nodes, member, &later, u16::try_from(member).unwrap());
    }
    settle(&mut nodes[..HOST]);
    assert_eq!(hold_keys(&nodes), (true, true));
    // No packet opened yet: without a certificate the members send none, and each keeps its answer.
    let again = second_beside_line(&nodes, &later, SECOND_LINE);
    give_to(&mut nodes, FIRST, SECOND, &again).unwrap();
    let answers = collect(&mut nodes[FIRST..=FIRST]);
    nodes[SECOND].event_kinds();
    let first = nodes[FIRST].device();
    let shown = |nodes: &[Node<'_>]| {
        let held = held_of(nodes, SECOND, FIRST);
        let keys = pipe_key(&nodes[SECOND].core, &first, true);
        (keys, pipe_key(&nodes[SECOND].core, &first, false), held.boot_count, held.session, held.pipe.answer)
    };
    let before = (shown(&nodes), nodes[SECOND].core.state());
    for message in &answers {
        assert!(answered(&message.bytes).is_some());
        for _ in 0..DEVICES {
            give_to(&mut nodes, SECOND, FIRST, &message.bytes).unwrap();
        }
    }
    assert_eq!((shown(&nodes), nodes[SECOND].core.state()), before);
    assert_eq!(nodes[SECOND].event_kinds(), Vec::<u32>::new());
    assert!(collect(&mut nodes[SECOND..=SECOND]).is_empty());
}

#[test]
fn an_answer_is_kept_until_a_packet_opens_and_neither_side_of_the_host_repeats_it_in_a_new_group_state() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    for node in 0..DEVICES {
        for other in (0..DEVICES).filter(|other| *other != node) {
            assert_eq!(held_of(&nodes, node, other).pipe.kept_answer, KeptAnswer::Nothing, "a packet opened");
        }
    }
    // As if no packet had opened: only the answer to the other member goes again.
    let (host, second) = (nodes[HOST].device(), nodes[SECOND].device());
    for other in [host, second] {
        let slot = slot_of(&nodes[FIRST].core, &other);
        nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().pipe.kept_answer = KeptAnswer::Kept;
    }
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    let answers: Vec<_> = collect(&mut nodes[FIRST..=FIRST])
        .into_iter()
        .filter(|message| {
            read_message_header(&message.bytes).unwrap().kind == MessageKind::AnnouncementWithLine
                && answered(&message.bytes).is_some()
        })
        .map(|message| message.destination)
        .collect();
    assert!(matches!(answers[..], [Destination::Device { device, .. }] if device == second), "{answers:?}");
}

#[test]
fn an_answer_to_a_device_whose_key_is_revoked_waits_until_the_revocation_ends() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_to_answer(&mut memories);
    assert_eq!(answers_of(&mut nodes, FIRST).len(), 1);
    let revoke = |nodes: &mut [Node<'_>], revoked: bool| {
        let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
        nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().marks.key_revoked = revoked;
    };
    takes_from_host_line(&mut nodes, FIRST, &later, FIRST_LINE);
    revoke(&mut nodes, true);
    assert_eq!(answers_of(&mut nodes, FIRST), []);
    revoke(&mut nodes, false);
    assert_eq!(answers_of(&mut nodes, FIRST).len(), 1);
}
