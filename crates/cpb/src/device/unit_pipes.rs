// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the announcements a core takes and of its pipes (format 7.2, 7.5, 10.2;
//! `api.md` 2.6, 4.1, 5.3, 5.4), with cores of real devices passing their messages to each other.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::Limits;
use core::fmt::Write as _;

use super::events::EVENT_KIND_PEER_SESSION_STARTED;
use super::log::KeyReference;
use super::names::{KeyLocation, Rule};
use super::pipes::PURPOSE_ADDRESSED_ANNOUNCEMENT;
use super::transmit::{Destination, TransportAddress};
use super::unit_group_support::{EPOCH_STEP, key_pair};
use super::unit_pipes_support::*;
use super::unit_session_support::{START, confirm_records, external_core, poll_message};
use super::unit_support::*;
use super::{Core, Phase};
use crate::codec::{
    AddressedSessionAnnouncement, Announcement, AnnouncementWithLine, AnyMessage, Element, MESSAGE_HEADER_LENGTH,
    MessageKind, Number, OWN_MAJOR_VERSION, OWN_MINOR_VERSION, SliceWriter, read_message_header,
};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The key, IV and key pointer of the direction `send` (else receive) of the pipe of `core` with
/// `device`; `None` before the keys are derived.
pub(super) fn pipe_key(core: &Core<'_>, device: &KeyReference, send: bool) -> Option<Vec<u8>> {
    let slot = core.peer_slot(device.as_bytes())?;
    let keys = core.peer_table[slot].peer.as_ref()?.pipe.keys.as_ref()?;
    let direction = if send { &keys.send } else { &keys.receive.as_ref()?.keys };
    let mut all = direction.key().unwrap().to_vec();
    all.extend_from_slice(direction.iv().unwrap());
    all.extend_from_slice(direction.key_pointer());
    Some(all)
}

/// Whether the pipes of every two nodes hold matching keys.
fn assert_pipes_match(nodes: &[Node<'_>]) {
    for (one, first) in nodes.iter().enumerate() {
        for (other, second) in nodes.iter().enumerate().filter(|(other, _)| *other != one) {
            let sending = pipe_key(&first.core, &second.device(), true).unwrap();
            let receiving = pipe_key(&second.core, &first.device(), false).unwrap();
            assert_eq!(sending, receiving, "the keys from {one} to {other}");
            assert_ne!(sending, pipe_key(&first.core, &second.device(), false).unwrap(), "two directions");
        }
    }
}

/// Writes `message` again.
fn encode(message: &AnyMessage<'_>) -> Vec<u8> {
    let mut out = vec![0; super::messages::longest_message_taken(first_suite())];
    let mut writer = SliceWriter::new(&mut out);
    message.encode(first_suite(), &mut writer).unwrap();
    let length = writer.written();
    out.truncate(length);
    out
}

#[test]
fn three_devices_make_a_pipe_with_each_other() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    let discards = settle(&mut nodes);
    assert!(discards.is_empty(), "{discards:?}");
    for (index, node) in nodes.iter_mut().enumerate() {
        assert_eq!(node.core.state().peer_count, 2, "node {index}");
        let kinds = node.event_kinds();
        assert_eq!(kinds.iter().filter(|kind| **kind == EVENT_KIND_PEER_SESSION_STARTED).count(), 2);
    }
    assert_pipes_match(&nodes);
    // What each device knows of the others (`api.md` 5.3), in the test group where each member may
    // send to every other line.
    let host_device = nodes[HOST].device();
    let first_device = nodes[FIRST].device();
    let seen_by_first = nodes[FIRST].core.peer(0).unwrap();
    let host_seen =
        if seen_by_first.device == host_device { seen_by_first } else { nodes[FIRST].core.peer(1).unwrap() };
    assert!(host_seen.link.is_host && host_seen.link.may_send_to && host_seen.link.may_receive_from);
    assert_eq!(host_seen.boot_count, nodes[HOST].core.state().boot_count);
    assert_eq!(host_seen.last_received, MESSAGE_TIME);
    assert_eq!(host_seen.address_count, 1);
    // The host sends its own line packet in each pipe once it issued its certificate (format 9.13).
    assert_eq!(host_seen.display_name, group.lines[usize::from(HOST_LINE)].name.as_slice());
    let (address, when) = nodes[FIRST].core.peer_address(host_device.as_bytes(), 0).unwrap();
    assert_eq!((address, when), (nodes[HOST].address, MESSAGE_TIME));
    assert_eq!(nodes[FIRST].core.peer_address(host_device.as_bytes(), 1), Err(Status::InvalidArgument));
    assert_eq!(nodes[FIRST].core.peer_address(first_device.as_bytes(), 0), Err(Status::InvalidArgument));
    assert_eq!(nodes[FIRST].core.peer(2).unwrap_err(), Status::InvalidArgument);
    let first_seen_by_host = (0..2)
        .map(|position| nodes[HOST].core.peer(position).unwrap())
        .find(|peer| peer.device == first_device)
        .unwrap();
    let link = first_seen_by_host.link;
    assert!(!link.is_host && link.may_send_to && link.may_receive_from);
    // Both secrets are erased once the keys are derived.
    for node in &mut nodes {
        let suite = first_suite();
        for slot in 0..2 {
            let pipe = &node.core.peer_table[slot].peer.as_ref().unwrap().pipe;
            assert!(!pipe.own_secret && !pipe.their_secret);
            for part in [
                super::peers::PeerPart::OwnSecret,
                super::peers::PeerPart::TheirSecret,
                super::peers::PeerPart::OwnEncapsulation,
            ] {
                let bytes = super::peers::peer_part(node.core.areas.peer_bytes, suite, slot, part).unwrap();
                assert!(bytes.iter().all(|byte| *byte == 0));
            }
            // A packet of each pipe opened: the answer is not kept any longer.
            let signature = super::peers::answer_signature(node.core.areas.answer_signatures, suite, slot).unwrap();
            assert!(signature.iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn a_host_gives_its_line_only_with_the_certificate_of_its_group_state() {
    let mut memories = memories(&test_config(), DEVICES);
    // Its host issued no certificate: the record of it failed.
    let (mut nodes, _) = started_group(&mut memories, test_config());
    assert_eq!(settle(&mut nodes), []);
    let (host, first) = (nodes[HOST].device(), nodes[FIRST].device());
    let lines_sent = |nodes: &[Node<'_>]| {
        let slot = slot_of(&nodes[HOST].core, &first);
        nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap().lines_sent
    };
    let name_at_first = |nodes: &[Node<'_>]| {
        let peers = (0..2).map(|position| nodes[FIRST].core.peer(position).unwrap());
        peers.filter(|peer| peer.device == host).map(|peer| peer.display_name.to_vec()).next().unwrap()
    };
    assert_eq!((lines_sent(&nodes), name_at_first(&nodes)), (0, Vec::new()));
    nodes[HOST].core.certify_group_state(START).unwrap();
    confirm_records(&mut nodes[HOST].core);
    assert_eq!(settle(&mut nodes), []);
    assert!(lines_sent(&nodes) > 0 && !name_at_first(&nodes).is_empty());
}

#[test]
fn each_answer_goes_to_its_device_and_is_made_once_for_each_pipe() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let first_round = announcements(&mut nodes);
    let mut answers = Vec::new();
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    // Each device answers each of the two others once, to that device at the address it came from.
    let second_round = collect(&mut nodes);
    assert_eq!(second_round.len(), DEVICES * 2);
    for message in &second_round {
        let Destination::Device { device, address } = message.destination else { panic!("an answer to one device") };
        let to = (0..DEVICES).find(|to| nodes[*to].device() == device).unwrap();
        assert_eq!(address, nodes[to].address);
        let kind = AnyMessage::decode(&message.bytes, first_suite()).unwrap();
        match (message.from, kind) {
            (HOST, AnyMessage::AddressedSessionAnnouncement(answer)) => assert_eq!(answer.addressee, device.as_bytes()),
            (HOST, _) => panic!("the host answers alone"),
            (_, AnyMessage::AnnouncementWithLine(with_line)) => {
                assert!(matches!(with_line.announcement, Announcement::Addressed(_)));
            }
            _ => panic!("a member answers with its line"),
        }
        answers.push(message.clone());
    }
    for message in &answers {
        let to = (0..DEVICES).find(|to| reaches(&nodes, message, *to)).unwrap();
        give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
    }
    // What follows is packets of the pipes, no second answer.
    for message in collect(&mut nodes) {
        assert_eq!(read_message_header(&message.bytes).unwrap().kind, MessageKind::Packet, "no second answer");
    }
    assert_pipes_match(&nodes);
    // The same announcements again change nothing. No packet reached its device yet: each time every
    // answer is sent again, the same bytes.
    let keys = pipe_key(&nodes[FIRST].core, &nodes[SECOND].device(), true);
    let bytes_of = |passed: &[Passed]| -> std::collections::BTreeSet<Vec<u8>> {
        passed.iter().map(|message| message.bytes.clone()).collect()
    };
    for _ in 0..DEVICES {
        for message in first_round.iter().chain(&answers) {
            for to in 0..DEVICES {
                if reaches(&nodes, message, to) {
                    give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
                }
            }
        }
        assert_eq!(bytes_of(&collect(&mut nodes)), bytes_of(&answers));
    }
    assert_eq!(pipe_key(&nodes[FIRST].core, &nodes[SECOND].device(), true), keys);
    for node in &nodes {
        for slot in 0..2 {
            let pipe = &node.core.peer_table[slot].peer.as_ref().unwrap().pipe;
            assert!(!pipe.own_secret && !pipe.their_secret, "an answer taken again leaves no secret");
        }
    }
}

#[test]
fn a_later_session_replaces_the_one_held_and_an_earlier_is_answered_with_it() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    assert!(settle(&mut nodes).is_empty());
    let second = nodes[SECOND].device();
    let old_keys = pipe_key(&nodes[FIRST].core, &second, true).unwrap();
    let old_boot = nodes[SECOND].core.state().boot_count;
    for node in &mut nodes {
        node.event_kinds();
    }
    // The second member begins a new session: the others take it and make new pipes.
    nodes[SECOND].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[SECOND].core);
    assert!(settle(&mut nodes).is_empty());
    let slot = slot_of(&nodes[FIRST].core, &second);
    let held = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().boot_count;
    assert_eq!(held, old_boot.unwrap().plus(1));
    let new_keys = pipe_key(&nodes[FIRST].core, &second, true).unwrap();
    assert_ne!(new_keys, old_keys);
    assert_pipes_match(&nodes);
    assert!(nodes[FIRST].event_kinds().contains(&EVENT_KIND_PEER_SESSION_STARTED));
    assert_eq!(nodes[FIRST].core.state().peer_count, 2);
    // The announcement of the earlier session is not taken and changes nothing (format 7.5); the
    // one held goes back to the device as it is (format 7.3).
    let earlier = from_node(&first_round, SECOND);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    assert_eq!(nodes[FIRST].core.last_error().unwrap().device, second);
    assert_eq!(
        nodes[FIRST].core.last_error().unwrap().message_kind,
        u32::from(MessageKind::AnnouncementWithLine.value())
    );
    // One answer waits at a time; another earlier announcement meanwhile gets none.
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_sent_back(&mut nodes, FIRST, SECOND, old_boot.unwrap().plus(1));
    assert_eq!(pipe_key(&nodes[FIRST].core, &second, true).unwrap(), new_keys);
    // Its line may be of another group state: the session held outlives the line (format 7.3).
    let Ok(AnyMessage::AnnouncementWithLine(message)) = AnyMessage::decode(&earlier, first_suite()) else {
        panic!("not an announcement with a line")
    };
    let other_state = AnnouncementWithLine { group_state_number: message.group_state_number.plus(1), ..message };
    let mut other_bytes = super::unit_group_support::Bytes::default();
    other_state.write(first_suite(), &mut other_bytes).unwrap();
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &other_bytes.0), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    assert_sent_back(&mut nodes, FIRST, SECOND, old_boot.unwrap().plus(1));
    assert_eq!(nodes[FIRST].core.state().peer_count, 2);
}

#[test]
fn the_own_session_that_ends_ends_its_pipes() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    assert!(settle(&mut nodes).is_empty());
    let host = nodes[HOST].device();
    let old_keys = pipe_key(&nodes[FIRST].core, &host, true).unwrap();
    for node in &mut nodes {
        node.event_kinds();
    }
    nodes[FIRST].core.start_session(START + 1).unwrap();
    // The keys are erased at once; the sessions of the others stay held.
    assert!(pipe_key(&nodes[FIRST].core, &host, true).is_none());
    assert_eq!(nodes[FIRST].core.state().peer_count, 2);
    confirm_records(&mut nodes[FIRST].core);
    assert!(settle(&mut nodes).is_empty());
    assert_ne!(pipe_key(&nodes[FIRST].core, &host, true).unwrap(), old_keys);
    assert_pipes_match(&nodes);
}

/// The announcement with line of the second member, changed by `change`, given to the first; the
/// check that discards it.
fn discard_of_changed(change: impl Fn(&mut AnnouncementWithLine<'_>, &[u8])) -> (Rule, bool) {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let passed = announcements(&mut nodes);
    let bytes = from_node(&passed, SECOND);
    let other_line = from_node(&passed, FIRST);
    let AnyMessage::AnnouncementWithLine(mut message) = AnyMessage::decode(&bytes, first_suite()).unwrap() else {
        panic!("a member announces with its line")
    };
    change(&mut message, &other_line);
    let changed = encode(&AnyMessage::AnnouncementWithLine(message));
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &changed), Err(Status::Discarded));
    assert_eq!(nodes[FIRST].core.state().peer_count, 0, "nothing is held of a discarded message");
    let record = nodes[FIRST].core.last_error().unwrap();
    assert_eq!(record.device, nodes[SECOND].device());
    (record.rule, nodes[FIRST].core.state_request_owed)
}

#[test]
fn an_announcement_of_a_later_group_state_is_discarded_and_the_state_asked_for() {
    assert_eq!(
        discard_of_changed(|message, _| message.group_state_number = message.group_state_number.plus(1)),
        (Rule::GroupStateNumber, true)
    );
}

#[test]
fn an_announcement_of_an_earlier_group_state_is_discarded() {
    assert_eq!(
        discard_of_changed(|message, _| message.group_state_number = message.group_state_number.minus(1)),
        (Rule::GroupStateNumber, false)
    );
    let rule = discard_of_changed(|message, _| {
        message.group_state_epoch = message.group_state_epoch.checked_sub(EPOCH_STEP).unwrap();
        message.group_state_number = message.group_state_number.plus(1);
    });
    assert_eq!(rule, (Rule::GroupStateNumber, false), "one of an earlier epoch is earlier whatever its number");
}

#[test]
fn a_line_that_is_not_the_senders_is_discarded() {
    let rule = discard_of_changed(|message, other| {
        let AnyMessage::AnnouncementWithLine(first) = AnyMessage::decode(other, first_suite()).unwrap() else {
            panic!("a line")
        };
        let leaked: &'static [u8] = Box::leak(first.line.line.member_key.to_vec().into_boxed_slice());
        message.line.line.member_key = leaked;
    });
    assert_eq!(rule, (Rule::LineNotHeld, false));
}

#[test]
fn a_line_whose_proof_does_not_lead_to_the_root_is_discarded() {
    let rule = discard_of_changed(|message, _| {
        let mut path = message.line.proof.path.to_vec();
        path[0] ^= 1;
        message.line.proof.path = Box::leak(path.into_boxed_slice());
    });
    assert_eq!(rule, (Rule::InclusionProof, false));
}

/// Moves the announcement in `message` by one epoch; its line is of no group state of a later one.
fn with_epoch_moved(message: &mut AnnouncementWithLine<'_>, later: bool) {
    if let Announcement::Session(session) = &mut message.announcement {
        let moved = if later { session.epoch.checked_add(EPOCH_STEP) } else { session.epoch.checked_sub(EPOCH_STEP) };
        session.epoch = moved.expect("the test epoch has epochs on both sides");
        message.group_state_epoch = message.group_state_epoch.min(session.epoch);
    }
}

#[test]
fn an_announcement_of_a_later_epoch_is_discarded_and_only_a_later_state_asked_for() {
    assert_eq!(discard_of_changed(|message, _| with_epoch_moved(message, true)), (Rule::Epoch, false));
    let rule = discard_of_changed(|message, _| {
        with_epoch_moved(message, true);
        message.group_state_number = message.group_state_number.minus(1);
    });
    assert_eq!(rule, (Rule::Epoch, false), "an earlier group state is not asked for");
    let rule = discard_of_changed(|message, _| {
        with_epoch_moved(message, true);
        message.group_state_number = message.group_state_number.plus(1);
    });
    assert_eq!(rule, (Rule::GroupStateNumber, true), "a later number of the same epoch");
    let rule = discard_of_changed(|message, _| {
        with_epoch_moved(message, true);
        message.group_state_epoch += EPOCH_STEP;
        message.group_state_number = message.group_state_number.minus(1);
    });
    assert_eq!(rule, (Rule::GroupStateNumber, true), "a group state of a later epoch, whatever its number");
}

#[test]
fn an_announcement_of_an_earlier_epoch_is_discarded() {
    assert_eq!(discard_of_changed(|message, _| with_epoch_moved(message, false)), (Rule::Epoch, false));
    let rule = discard_of_changed(|message, _| {
        with_epoch_moved(message, false);
        message.group_state_number = message.group_state_number.plus(1);
    });
    assert_eq!(rule, (Rule::Epoch, false), "an earlier epoch is not asked for whatever its number");
}

#[test]
fn an_announcement_whose_signature_does_not_verify_is_discarded() {
    let rule = discard_of_changed(|message, _| {
        if let Announcement::Session(session) = &mut message.announcement {
            session.boot_count = session.boot_count.plus(1);
        }
    });
    assert_eq!(rule, (Rule::Signature, false));
}

#[test]
fn devices_no_permission_links_make_no_pipe_but_each_makes_one_with_the_host() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let mut group = group_of(&nodes, HOST_LINE);
    for line in [FIRST, SECOND] {
        group.lines[line].permissions = vec![HOST_LINE];
    }
    group.sign();
    join_all(&mut nodes, &group);
    let discarded = settle(&mut nodes);
    assert_eq!(discarded, vec![(SECOND, Rule::Permission), (FIRST, Rule::Permission)]);
    for member in [FIRST, SECOND] {
        assert_eq!(nodes[member].core.state().peer_count, 1);
    }
    assert_eq!(nodes[HOST].core.state().peer_count, 2);
    assert_pipes_match(&[nodes.remove(HOST), nodes.remove(FIRST)]);
}

#[test]
fn a_permission_in_one_line_links_the_two_one_way() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let mut group = group_of(&nodes, HOST_LINE);
    group.lines[SECOND].permissions = vec![HOST_LINE];
    group.sign();
    join_all(&mut nodes, &group);
    assert!(settle(&mut nodes).is_empty());
    let second = nodes[SECOND].device();
    let seen =
        (0..2).map(|position| nodes[FIRST].core.peer(position).unwrap()).find(|peer| peer.device == second).unwrap();
    assert!(seen.link.may_send_to && !seen.link.may_receive_from);
    let first = nodes[FIRST].device();
    let seen =
        (0..2).map(|position| nodes[SECOND].core.peer(position).unwrap()).find(|peer| peer.device == first).unwrap();
    assert!(!seen.link.may_send_to && seen.link.may_receive_from);
}

/// The bit flipped to make another value of a field.
const FLIPPED_BIT: u8 = 1;
/// A byte of the key reference of a device the group does not hold.
const STRANGER_BYTE: u8 = 0x5C;

#[test]
fn an_answer_to_another_session_is_discarded() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    let answers = collect(&mut nodes);
    let to_first = answers
        .iter()
        .find(|message| {
            message.from == SECOND
                && matches!(message.destination, Destination::Device { device, .. } if device == nodes[FIRST].device())
        })
        .unwrap()
        .clone();
    // To the host, which is not its addressee.
    assert_eq!(give_to(&mut nodes, HOST, SECOND, &to_first.bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Addressee);
    // Of a key the group state does not name: still no answer of any kind. Under the host's own key it
    // would be evidence that the key is copied, if the signature were of that key (format 7.3).
    let (AnyMessage::AddressedSessionAnnouncement(addressed)
    | AnyMessage::AnnouncementWithLine(AnnouncementWithLine {
        announcement: Announcement::Addressed(addressed),
        ..
    })) = AnyMessage::decode(&to_first.bytes, first_suite()).unwrap()
    else {
        panic!("not an addressed announcement")
    };
    let stranger = vec![STRANGER_BYTE; addressed.device.len()];
    let host_device = nodes[HOST].device();
    for (device, rule) in [(stranger.as_slice(), Rule::Addressee), (host_device.as_bytes(), Rule::Signature)] {
        let mut bytes = super::unit_group_support::Bytes::default();
        AddressedSessionAnnouncement { device, ..addressed }.write(first_suite(), &mut bytes).unwrap();
        assert_eq!(give_to(&mut nodes, HOST, SECOND, &bytes.0), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[HOST].core), rule);
        assert!(poll_message(&mut nodes[HOST].core).is_none(), "nothing answers it");
    }
    // To the session of the first member, but to another device.
    let mut other_device = addressed.addressee.to_vec();
    *other_device.last_mut().unwrap() ^= FLIPPED_BIT;
    let mut bytes = super::unit_group_support::Bytes::default();
    AddressedSessionAnnouncement { addressee: &other_device, ..addressed }.write(first_suite(), &mut bytes).unwrap();
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &bytes.0), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Addressee);
    // To the first member after it began another session.
    nodes[FIRST].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &to_first.bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Addressee);
    // Of an earlier session of the second member than the one held: the one held is not sent back.
    // The answer of a member comes beside its line.
    assert!(matches!(AnyMessage::decode(&to_first.bytes, first_suite()).unwrap(), AnyMessage::AnnouncementWithLine(_)));
    nodes[SECOND].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[SECOND].core);
    for message in collect(&mut nodes) {
        if message.from == SECOND && reaches(&nodes, &message, FIRST) {
            let _ = give_to(&mut nodes, FIRST, SECOND, &message.bytes);
        }
    }
    let _ = collect(&mut nodes);
    let second = nodes[SECOND].device();
    let held = nodes[FIRST].core.peer(u32::try_from(slot_of(&nodes[FIRST].core, &second)).unwrap()).unwrap();
    assert!(held.boot_count > Some(addressed.boot_count), "a later session of it is held");
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &to_first.bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Addressee);
    assert!(poll_message(&mut nodes[FIRST].core).is_none(), "nothing is sent back");
}

#[test]
fn an_addressed_announcement_held_is_sent_back_as_it_came() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let earlier = from_node(&announcements(&mut nodes), SECOND);
    // The second member begins a session whose own announcement is lost: the first knows it by the
    // answer to its own alone.
    nodes[SECOND].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[SECOND].core);
    collect(&mut nodes);
    nodes[FIRST].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    let own = from_node(&announcements(&mut nodes), FIRST);
    give_to(&mut nodes, SECOND, FIRST, &own).unwrap();
    let answer = from_node(&collect(&mut nodes), SECOND);
    give_to(&mut nodes, FIRST, SECOND, &answer).unwrap();
    collect(&mut nodes);
    nodes[FIRST].event_kinds();
    let Ok(AnyMessage::AnnouncementWithLine(with_line)) = AnyMessage::decode(&answer, first_suite()) else {
        panic!("a member answers with its line")
    };
    let Announcement::Addressed(addressed) = with_line.announcement else { panic!("not addressed") };
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    let length = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().announcement_length;
    let part = super::peers::PeerPart::Announcement { length };
    let held = super::peers::peer_part(nodes[FIRST].core.areas.peer_bytes, first_suite(), slot, part).unwrap();
    assert_eq!(held, encode(&AnyMessage::AddressedSessionAnnouncement(addressed)));
    assert_sent_back(&mut nodes, FIRST, SECOND, addressed.boot_count);
}

#[test]
fn a_member_takes_alone_only_the_hosts_announcement() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let passed = announcements(&mut nodes);
    let second_bytes = from_node(&passed, SECOND);
    let AnyMessage::AnnouncementWithLine(message) = AnyMessage::decode(&second_bytes, first_suite()).unwrap() else {
        panic!("a member announces with its line")
    };
    let Announcement::Session(alone) = message.announcement else { panic!("a session announcement") };
    let alone = encode(&AnyMessage::SessionAnnouncement(alone));
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &alone), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::LineNotHeld);
    // The host holds every line and checks the announcement with the one it holds.
    assert_eq!(give_to(&mut nodes, HOST, SECOND, &alone), Ok(()));
    let host = from_node(&passed, HOST);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &host), Ok(()));
    assert_eq!(nodes[FIRST].core.state().peer_count, 1);
}

#[test]
fn a_full_table_of_peers_discards_the_next_device() {
    let limits = Limits { max_peers: 1, ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let discarded = settle(&mut nodes);
    assert!(discarded.contains(&(FIRST, Rule::Capacity)));
    assert!(discarded.iter().all(|(_, rule)| *rule == Rule::Capacity));
    assert!(nodes.iter().all(|node| node.core.state().peer_count == 1));
}

/// The time of a part the core refuses, before [`MESSAGE_TIME`].
const REFUSED_PART_TIME: u64 = MESSAGE_TIME - 1;

#[test]
fn a_message_comes_in_parts_in_order() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let passed = announcements(&mut nodes);
    let bytes = from_node(&passed, SECOND);
    let from = nodes[SECOND].address;
    let other = nodes[HOST].address;
    let length = u64::try_from(bytes.len()).unwrap();
    let core = &mut nodes[FIRST].core;
    let parts: Vec<&[u8]> = bytes.chunks(RECEIVE_PART).collect();
    // A part out of order, or past the length, changes nothing but the time, which its record holds.
    assert_eq!(
        core.receive(REFUSED_PART_TIME, &from, length, u64::try_from(RECEIVE_PART).unwrap(), parts[1]),
        Err(Status::InvalidArgument)
    );
    assert_eq!(core.last_error().map(|record| record.time), Some(REFUSED_PART_TIME));
    assert_eq!(core.receive(MESSAGE_TIME, &from, length, length, parts[0]), Err(Status::InvalidArgument));
    let mut offset = 0_u64;
    for (index, part) in parts.iter().enumerate() {
        if index == 1 {
            // Another address in the middle is out of order.
            assert_eq!(core.receive(MESSAGE_TIME, &other, length, offset, part), Err(Status::InvalidArgument));
            assert_eq!(core.receive(MESSAGE_TIME, &from, length, offset + 1, part), Err(Status::InvalidArgument));
        }
        core.receive(MESSAGE_TIME, &from, length, offset, part).unwrap();
        offset += u64::try_from(part.len()).unwrap();
    }
    assert_eq!(core.state().peer_count, 1);
    // A part at offset 0 begins a new message and drops one not whole.
    core.receive(MESSAGE_TIME, &from, length, 0, parts[0]).unwrap();
    assert_eq!(give(core, &from, &from_node(&passed, HOST)), Ok(()));
    assert_eq!(core.state().peer_count, 2);
}

/// The place of the major version in a message (format 3.1).
const MAJOR_VERSION_PLACE: usize = 0;
/// The place of the kind in a message (format 3.1).
const KIND_PLACE: usize = 2;
/// A kind no version of the format names (format 3.1).
const UNKNOWN_KIND: u8 = 0xFF;

/// A message of `kind` and `length` bytes in all whose header gives its length, the rest zeros.
fn message_of(kind: MessageKind, length: usize) -> Vec<u8> {
    let mut bytes = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value()];
    bytes.extend_from_slice(&u32::try_from(length.checked_sub(MESSAGE_HEADER_LENGTH).unwrap()).unwrap().to_be_bytes());
    bytes.resize(length, 0);
    bytes
}

/// The check that discards `bytes`, given whole and in two parts.
fn discarded_whole_and_in_parts(core: &mut Core<'_>, bytes: &[u8]) -> Rule {
    let from = TransportAddress::new(b"far").unwrap();
    assert_eq!(give(core, &from, bytes), Err(Status::Discarded));
    let whole = discarded_by(core);
    let length = u64::try_from(bytes.len()).unwrap();
    let half = bytes.len() / 2;
    assert_eq!(core.receive(MESSAGE_TIME, &from, length, 0, &bytes[..half]), Ok(()));
    assert_eq!(
        core.receive(MESSAGE_TIME, &from, length, u64::try_from(half).unwrap(), &bytes[half..]),
        Err(Status::Discarded)
    );
    assert_eq!(discarded_by(core), whole);
    whole
}

#[test]
fn a_message_is_read_by_its_header_before_the_state_of_the_core() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    // Room for the `cipher_suite` field an owner key update begins with, and one byte more.
    let length = MESSAGE_HEADER_LENGTH + size_of::<u16>() + 1;
    let mut other_major = message_of(MessageKind::OwnerKeyUpdate, length);
    other_major[MAJOR_VERSION_PLACE] = OWN_MAJOR_VERSION + 1;
    let mut unknown_kind = message_of(MessageKind::OwnerKeyUpdate, length);
    unknown_kind[KIND_PLACE] = UNKNOWN_KIND;
    let mut wrong_length = message_of(MessageKind::OwnerKeyUpdate, length);
    wrong_length.push(0);
    let cases = [(&other_major, Rule::MajorVersion), (&unknown_kind, Rule::UnknownKind), (&wrong_length, Rule::Length)];
    // A device outside any group: the rules that need no suite, then the form in the suites of its
    // configuration, none of which the message names.
    let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
    let (mut outside, _) = super::unit_session_support::keyed_core(&mut memory, config);
    outside.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut outside);
    for (bytes, rule) in &cases {
        assert_eq!(discarded_whole_and_in_parts(&mut outside, bytes), *rule);
    }
    let unnamed = message_of(MessageKind::OwnerKeyUpdate, length);
    assert_eq!(discarded_whole_and_in_parts(&mut outside, &unnamed), Rule::CipherSuite);
    // A stopped core: the same rules, and the form in the suite of its group, then its state.
    let core = &mut nodes[FIRST].core;
    core.stop(super::StopReason::BootCountExhausted).unwrap();
    for (bytes, rule) in &cases {
        assert_eq!(discarded_whole_and_in_parts(core, bytes), *rule);
    }
    assert_eq!(discarded_whole_and_in_parts(core, &unnamed), Rule::CipherSuite);
    let packet = from_node(&announcements(&mut nodes[..]), HOST);
    let core = &mut nodes[FIRST].core;
    assert_eq!(discarded_whole_and_in_parts(core, &packet), Rule::Stopped);
}

#[test]
fn a_cipher_suite_the_library_does_not_hold_is_named_before_the_state_at_member_and_host() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    // An owner key update whose `cipher_suite` names no suite the format assigns, and one that names
    // a suite this library holds but the group does not use.
    let length = MESSAGE_HEADER_LENGTH + size_of::<u16>() + 1;
    let unassigned = message_of(MessageKind::OwnerKeyUpdate, length);
    let held = nodes[HOST].core.group.unwrap().suite;
    let other_suite = crate::codec::REGISTERED_SUITES
        .iter()
        .copied()
        .find(|suite| *suite != held && nodes[HOST].core.config.supports(*suite));
    for index in [HOST, FIRST] {
        let core = &mut nodes[index].core;
        assert_eq!(discarded_whole_and_in_parts(core, &unassigned), Rule::CipherSuite, "node {index}");
        if let Some(other_suite) = other_suite {
            let mut other = unassigned.clone();
            other[MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH + size_of::<u16>()]
                .copy_from_slice(&other_suite.value().to_be_bytes());
            assert_eq!(discarded_whole_and_in_parts(core, &other), Rule::CipherSuite, "node {index}");
        }
    }
}

/// Bytes in a row of a secret that the form of a core for a log must not show.
const SHOWN_IN_A_ROW: usize = 4;

#[test]
fn the_debug_form_of_a_core_shows_no_byte_of_its_memory() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    settle(&mut nodes);
    let to = nodes[FIRST].device();
    let core = &nodes[HOST].core;
    let shown = format!("{core:?}");
    let mut secrets = vec![pipe_key(core, &to, true).unwrap(), pipe_key(core, &to, false).unwrap()];
    secrets.extend([&*core.areas.device_private, &*core.areas.session_private].map(<[u8]>::to_vec));
    for secret in &secrets {
        let row = &secret[..SHOWN_IN_A_ROW];
        assert!(row.iter().any(|byte| *byte != 0));
        let listed = format!("{row:?}");
        assert!(!shown.contains(listed.trim_matches(['[', ']'])));
        let mut in_hexadecimal = String::new();
        for byte in row {
            write!(in_hexadecimal, "{byte:02x}").unwrap();
        }
        assert!(!shown.contains(&in_hexadecimal));
    }
    // Neither the areas are listed nor the memory given to a new core.
    assert!(shown.contains("Areas { .. }"));
    assert_eq!(format!("{:?}", Memory::new(&host_config(), 0).tables()), "Tables { .. }");
}

#[test]
fn a_stopped_core_is_wiped_and_refuses_every_later_call() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let core = &mut nodes[FIRST].core;
    core.stop(super::StopReason::BootCountExhausted).unwrap();
    assert_eq!(core.start_session(MESSAGE_TIME), Err(Status::Stopped));
    assert_eq!(core.wipe(), Ok(()));
    assert!(matches!(core.phase, Phase::Wiped));
    assert_eq!(core.start_session(MESSAGE_TIME), Err(Status::WrongState));
    assert_eq!(core.wipe(), Err(Status::WrongState));
}

#[test]
fn a_message_longer_than_the_core_holds_is_discarded() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let core = &mut nodes[FIRST].core;
    let longest = core.areas.message_in.len();
    let from = TransportAddress::new(b"far").unwrap();
    let too_long = message_of(MessageKind::GroupState, longest + 1);
    assert_eq!(give(core, &from, &too_long), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
    // Its record names the kind its header gives.
    let record = core.last_error().unwrap();
    assert_eq!((record.message_kind, record.packet_kind), (u32::from(MessageKind::GroupState.value()), 0));
    // Its header is read first, though the core holds no more of it.
    let mut other_major = too_long.clone();
    other_major[MAJOR_VERSION_PLACE] = OWN_MAJOR_VERSION + 1;
    assert_eq!(discarded_whole_and_in_parts(core, &other_major), Rule::MajorVersion);
    let mut wrong_length = too_long.clone();
    wrong_length.push(0);
    assert_eq!(discarded_whole_and_in_parts(core, &wrong_length), Rule::Length);
    let mut header_alone = too_long.clone();
    header_alone[KIND_PLACE] = UNKNOWN_KIND;
    let length = u64::try_from(header_alone.len()).unwrap();
    for (offset, part) in header_alone.chunks(1).enumerate().take(MESSAGE_HEADER_LENGTH) {
        assert_eq!(core.receive(MESSAGE_TIME, &from, length, u64::try_from(offset).unwrap(), part), Ok(()));
    }
    let rest = u64::try_from(MESSAGE_HEADER_LENGTH).unwrap();
    assert_eq!(
        core.receive(MESSAGE_TIME, &from, length, rest, &header_alone[MESSAGE_HEADER_LENGTH..]),
        Err(Status::Discarded)
    );
    assert_eq!(discarded_by(core), Rule::UnknownKind);
    // In parts, it is discarded when the last part comes.
    let length = u64::try_from(too_long.len()).unwrap();
    assert_eq!(core.receive(MESSAGE_TIME, &from, length, 0, &too_long[..longest]), Ok(()));
    assert_eq!(
        core.receive(MESSAGE_TIME, &from, length, u64::try_from(longest).unwrap(), &too_long[longest..]),
        Err(Status::Discarded)
    );
    assert_eq!(discarded_by(core), Rule::Capacity);
    assert!(core.areas.message_in.iter().all(|byte| *byte == 0), "nothing of it is kept");
}

#[test]
fn a_device_remembers_the_addresses_of_a_peer_most_recent_first() {
    let limits = Limits { max_addresses_per_peer: 2, ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let passed = announcements(&mut nodes);
    let host = from_node(&passed, HOST);
    let device = nodes[HOST].device();
    let addresses: Vec<TransportAddress> =
        [b"one".as_slice(), b"two", b"three"].iter().map(|bytes| TransportAddress::new(bytes).unwrap()).collect();
    let core = &mut nodes[FIRST].core;
    for (when, address) in addresses.iter().enumerate() {
        let length = u64::try_from(host.len()).unwrap();
        core.receive(MESSAGE_TIME + u64::try_from(when).unwrap(), address, length, 0, &host).unwrap();
    }
    assert_eq!(core.peer(0).unwrap().address_count, 2);
    assert_eq!(core.peer_address(device.as_bytes(), 0).unwrap(), (addresses[2], MESSAGE_TIME + 2));
    assert_eq!(core.peer_address(device.as_bytes(), 1).unwrap(), (addresses[1], MESSAGE_TIME + 1));
    // An address it remembers moves to the front.
    let length = u64::try_from(host.len()).unwrap();
    core.receive(MESSAGE_TIME + 3, &addresses[1], length, 0, &host).unwrap();
    assert_eq!(core.peer_address(device.as_bytes(), 0).unwrap(), (addresses[1], MESSAGE_TIME + 3));
    assert_eq!(core.peer_address(device.as_bytes(), 1).unwrap(), (addresses[2], MESSAGE_TIME + 2));
    assert_eq!(core.peer(0).unwrap().last_received, MESSAGE_TIME + 3);
    // A message from no address leaves the addresses as they are.
    core.receive(MESSAGE_TIME + 4, &TransportAddress::EMPTY, length, 0, &host).unwrap();
    assert_eq!(core.peer(0).unwrap().address_count, 2);
    assert_eq!(core.peer_address(device.as_bytes(), 0).unwrap(), (addresses[1], MESSAGE_TIME + 3));
    assert_eq!(core.peer_address(device.as_bytes(), 1).unwrap(), (addresses[2], MESSAGE_TIME + 2));
    assert_eq!(core.peer(0).unwrap().last_received, MESSAGE_TIME + 4);
}

/// Signs `content` with the device key `private` held outside the core.
fn sign_outside(private: &[u8], content: &[u8]) -> Vec<u8> {
    let crypto = suite_crypto(first_suite()).unwrap();
    let lengths = crypto.private_lengths().signature(Signer::Device);
    let mut signature = vec![0; first_suite().lengths().device_signature];
    crypto
        .sign(Signer::Device, private, &[content], &vec![RANDOMNESS_BYTE; lengths.randomness], &mut signature)
        .unwrap();
    signature
}

#[test]
fn an_external_key_is_asked_for_each_answer_and_a_cancelled_one_makes_no_pipe() {
    let config = test_config();
    let external = config_with(test_limits(), KeyLocation::External);
    let mut memories = memories(&config, DEVICES);
    let mut external_memory = Memory::new(&external, PIPE_FILL_BYTE);
    let crypto = suite_crypto(first_suite()).unwrap();
    let (private, public) = key_pair(crypto, Signer::Device);
    let mut nodes = nodes_in(&mut memories[..2], config);
    let core = external_core(&mut external_memory, external, &public);
    nodes.push(Node {
        core,
        public: public.clone(),
        address: TransportAddress::new(b"outside").unwrap(),
        events: Vec::new(),
        payloads: Vec::new(),
    });
    // The device with the key outside is the first member; the others are the second member and
    // the host.
    nodes.swap(FIRST, HOST);
    let group = group_of(&nodes, HOST_LINE);
    join_all(&mut nodes, &group);
    let own = nodes[FIRST].core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (own.request_id, own.signed_content.to_vec());
    nodes[FIRST].core.supply_signature(id, &sign_outside(&private, &content)).unwrap();
    // Every announcement goes out; then one request for each answer, one at a time.
    let mut answered = Vec::new();
    let mut cancelled = None;
    for _round in 0..DEVICES * 2 {
        settle(&mut nodes);
        let Some(request) = nodes[FIRST].core.poll_signature_request().unwrap() else { continue };
        assert_eq!(request.message_kind, MessageKind::AddressedSessionAnnouncement);
        assert_eq!(request.purpose, PURPOSE_ADDRESSED_ANNOUNCEMENT);
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        assert!(nodes[FIRST].core.poll_signature_request().unwrap().is_none(), "one request is open at a time");
        let signature = sign_outside(&private, &content);
        if cancelled.is_none() {
            // A signature over other content is refused, and the request stays open.
            let mut wrong = signature.clone();
            wrong[0] ^= 1;
            assert_eq!(nodes[FIRST].core.supply_signature(id, &wrong), Err(Status::InvalidArgument));
            assert_eq!(nodes[FIRST].core.last_error().unwrap().rule, Rule::Signature);
            nodes[FIRST].core.cancel_signature_request(id).unwrap();
            assert_eq!(nodes[FIRST].core.cancel_signature_request(id), Err(Status::InvalidArgument));
            cancelled = Some(id);
        } else {
            nodes[FIRST].core.supply_signature(id, &signature).unwrap();
            answered.push(id);
        }
    }
    settle(&mut nodes);
    assert_eq!(answered.len(), 1);
    assert_eq!(nodes[FIRST].core.state().peer_count, 2);
    let with_keys = [SECOND, HOST]
        .iter()
        .filter(|other| pipe_key(&nodes[FIRST].core, &nodes[**other].device(), true).is_some())
        .count();
    assert_eq!(with_keys, 1, "the pipe whose answer was cancelled has no keys");
}

#[test]
fn a_wiped_core_takes_no_message_and_holds_no_peer() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    assert!(settle(&mut nodes).is_empty());
    let core = &mut nodes[FIRST].core;
    core.wipe().unwrap();
    let from = TransportAddress::new(b"any").unwrap();
    assert_eq!(give(core, &from, &[0]), Err(Status::WrongState));
    assert_eq!(core.peer(0).unwrap_err(), Status::WrongState);
    assert_eq!(core.state().peer_count, 0);
    assert!(core.peer_table.iter().all(|slot| slot.peer.is_none()));
    assert!(matches!(core.phase, Phase::Wiped));
    assert!(core.areas.peer_bytes.iter().all(|byte| *byte == 0));
}

#[test]
fn the_announcement_of_the_host_beside_any_line_is_taken_as_the_hosts() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, group) = started_group(&mut memories, config);
    let first_round = announcements(&mut nodes);
    let alone = from_node(&first_round, HOST);
    let Ok(AnyMessage::SessionAnnouncement(session)) = AnyMessage::decode(&alone, first_suite()) else {
        panic!("the host announces alone")
    };
    let host_line_bytes = group.proven_line(HOST_LINE);
    let beside_line = AnnouncementWithLine {
        minor_version: OWN_MINOR_VERSION,
        group_state_epoch: group.epoch,
        group_state_number: group.group_state_number,
        line: crate::codec::ProvenLine::read(&mut crate::codec::Reader::new(&host_line_bytes), first_suite()).unwrap(),
        announcement: Announcement::Session(session),
        tail: &[],
    };
    let mut bytes = super::unit_group_support::Bytes::default();
    beside_line.write(first_suite(), &mut bytes).unwrap();
    // The member's line permits sending to the host, whose line permits nothing: taken as the
    // host's all the same, checked with the host's line the member holds.
    give_to(&mut nodes, FIRST, HOST, &bytes.0).unwrap();
    let host = nodes[HOST].device();
    let slot = slot_of(&nodes[FIRST].core, &host);
    let link = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().link;
    assert!(link.is_host && link.may_receive_from);
    // The host's announcement alone, after it, changes nothing.
    give_to(&mut nodes, FIRST, HOST, &alone).unwrap();
    assert_eq!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().link, link);
}

/// A byte that makes a session public key no suite's Encap takes: no point encoding begins with
/// it, and as a polynomial coefficient of ML-KEM it is out of range.
const REFUSED_KEY_BYTE: u8 = 0xFF;

#[test]
fn a_session_key_encap_refuses_is_discarded_and_the_session_held_stays() {
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, group) = started_group(&mut memories, config);
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    assert!(settle(&mut nodes).is_empty());
    let second = nodes[SECOND].device();
    let slot = slot_of(&nodes[FIRST].core, &second);
    let held_boot = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().boot_count;
    let keys = pipe_key(&nodes[FIRST].core, &second, true).unwrap();
    // A later session of the second member, signed with its key, whose session public key is refused.
    let earlier = from_node(&first_round, SECOND);
    let Ok(AnyMessage::AnnouncementWithLine(with_line)) = AnyMessage::decode(&earlier, first_suite()) else {
        panic!("not an announcement with a line")
    };
    let refused_key = vec![REFUSED_KEY_BYTE; first_suite().lengths().session_key];
    let session = session_in(&earlier);
    let later =
        crate::codec::SessionAnnouncement { boot_count: held_boot.plus(1), session_key: &refused_key, ..session };
    let signed = signed_again(&nodes[SECOND], &group, &later);
    let message = AnnouncementWithLine { announcement: Announcement::Session(session_in(&signed)), ..with_line };
    let mut bytes = super::unit_group_support::Bytes::default();
    message.write(first_suite(), &mut bytes).unwrap();
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &bytes.0), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Malformed);
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    let peer = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap();
    assert_eq!(peer.boot_count, held_boot);
    assert_eq!(pipe_key(&nodes[FIRST].core, &second, true).unwrap(), keys);
}

/// The most sealed bytes that a packet of `suite` holds, one with a limit, found by halving.
#[cfg(feature = "suite-0x0005")]
pub(super) fn most_sealed_bytes(suite: crate::codec::CipherSuite) -> usize {
    let (mut held, mut past) = (suite.lengths().aead_tag, usize::MAX / 2);
    while past.saturating_sub(held) > 1 {
        let middle = held.midpoint(past);
        if crate::codec::longer_than_any_packet(middle, suite) { past = middle } else { held = middle }
    }
    held
}

#[cfg(feature = "suite-0x0005")]
#[test]
fn a_packet_heavier_than_any_of_its_suite_is_malformed_however_long_the_area_for_messages() {
    use crate::codec::{CipherSuite, PACKET_HEADER_LENGTH};
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    let core = &mut nodes[FIRST].core;
    // Only the suite of the group sets a weight packets may not pass; nothing else of the group
    // is read before the packet is discarded.
    let suite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
    core.group = core.group.map(|held| super::group::HeldGroup { suite, ..held });
    let held = most_sealed_bytes(suite);
    let past = held + 1;
    let area = core.areas.message_in.len();
    assert!(PACKET_HEADER_LENGTH + held > area, "both packets are longer than the area");
    let from = TransportAddress::new(b"far").unwrap();
    let mut header = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, MessageKind::Packet.value()];
    header.resize(PACKET_HEADER_LENGTH, 0);
    // The pointer of the first names no key, which is looked for before its content comes.
    for (sealed, rule) in [(held, Rule::PacketKey), (past, Rule::Malformed)] {
        let length = u64::try_from(PACKET_HEADER_LENGTH + sealed).unwrap();
        core.receive(MESSAGE_TIME, &from, length, 0, &header).unwrap();
        let rest = vec![0; sealed];
        let offset = u64::try_from(PACKET_HEADER_LENGTH).unwrap();
        assert_eq!(core.receive(MESSAGE_TIME, &from, length, offset, &rest), Err(Status::Discarded));
        assert_eq!(discarded_by(core), rule, "{sealed} sealed bytes");
    }
    // A message other than a packet as long is only longer than the area.
    let other = message_of(MessageKind::GroupState, PACKET_HEADER_LENGTH + past);
    assert_eq!(give(core, &from, &other), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
}

#[test]
fn a_pipe_that_ends_leaves_nothing_the_host_owed_in_it() {
    /// A group state number a member named in a state request.
    const REQUESTED: u32 = 1;
    let config = test_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = started_group(&mut memories, config);
    settle(&mut nodes);
    let member = nodes[FIRST].device();
    let core = &mut nodes[HOST].core;
    let slot = slot_of(core, &member);
    let owing = |core: &mut Core<'_>| {
        let peer = core.peer_table[slot].peer.as_mut().unwrap();
        peer.update_owed = Some(Number::of(REQUESTED));
        peer.evidence_from = Some(0);
    };
    owing(core);
    core.end_pipe(slot);
    let peer = core.peer_table[slot].peer.as_ref().unwrap();
    assert_eq!((peer.update_owed, peer.evidence_from), (None, None));
    // The same when the host's own session ends.
    owing(core);
    core.start_session(MESSAGE_TIME).unwrap();
    let peer = core.peer_table[slot].peer.as_ref().unwrap();
    assert_eq!((peer.update_owed, peer.evidence_from), (None, None));
}
