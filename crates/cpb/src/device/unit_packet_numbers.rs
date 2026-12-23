// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the sequence numbers of packets (format 9.2): no two packets under one key have the
//! same number, whichever messages come twice, a number is spent before a byte of its packet leaves
//! the core, and a pipe made again has keys of its own.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use std::collections::BTreeMap;

use super::names::Rule;
use super::peers::PipeKeys;
use super::unit_bootstrap_support as bootstrapping;
use super::unit_chain::ready_nodes_with;
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_session_support::poll_message;
use super::unit_state::state_config;
use super::unit_support::*;
use crate::codec::{
    KEY_POINTER_LENGTH, MAX_PAYLOAD_LENGTH, MIN_PACKET_NUMBER, MessageKind, PACKET_HEADER_LENGTH, PacketContent,
    PacketHeader, StateRequestPacketContent,
};
use crate::status::Status;

/// A host and a new device.
const PAIR: usize = 2;
/// The application protocol of the transfers.
const PROTOCOL: u16 = 0x0C0A;
/// The data packets of each transfer.
const DATA_PACKETS: u32 = 2;
/// A byte of a payload.
const PAYLOAD_BYTE: u8 = 0x3C;

/// The packets nodes sent: for each sender and key pointer, the sequence numbers in order.
#[derive(Debug, Default)]
struct Numbers(BTreeMap<(usize, [u8; KEY_POINTER_LENGTH]), Vec<u64>>);

impl Numbers {
    /// Notes `messages`, of which those that are packets have a number.
    fn note(&mut self, messages: &[Passed]) {
        for message in messages.iter().filter(|message| bootstrapping::kind_of(&message.bytes) == MessageKind::Packet) {
            let header = PacketHeader::decode(&message.bytes).unwrap();
            self.0.entry((message.from, header.key_pointer)).or_default().push(header.sequence_number);
        }
    }

    /// Checks that the number of each packet of a key is one above that of the packet before, and that
    /// some key sealed more than one.
    fn assert_each_once(&self) {
        for (key, numbers) in &self.0 {
            assert!((numbers[0]..).zip(numbers).all(|(expected, number)| expected == *number), "{key:?}: {numbers:?}");
        }
        assert!(self.0.values().any(|numbers| numbers.len() > 1), "no key sealed two packets");
    }
}

/// Passes messages among `nodes` until they are quiet, with every record written, and notes the packets.
/// Each message comes a second time after what the first brought about was sent.
fn settle_noting(nodes: &mut [Node<'_>], numbers: &mut Numbers) {
    let (mut rounds, mut before) = (Rounds::default(), Vec::new());
    loop {
        rounds.begin();
        let messages = bootstrapping::sent(nodes);
        if messages.is_empty() && before.is_empty() {
            return;
        }
        numbers.note(&messages);
        for node in nodes.iter_mut() {
            node.take_events();
        }
        // What comes a second time is discarded or answered again.
        let _ = bootstrapping::deliver_all(nodes, &before);
        let _ = bootstrapping::deliver_all(nodes, &messages);
        before = messages;
    }
}

#[test]
fn a_bootstrapping_whose_messages_come_twice_repeats_no_number() {
    let mut memories = memories(&bootstrapping::bootstrap_config(), PAIR);
    let (mut nodes, _) = bootstrapping::host_and_new(&mut memories);
    let (code, _) = bootstrapping::issue(&mut nodes[bootstrapping::HOST], None);
    bootstrapping::start(&mut nodes[bootstrapping::NEW], &code);
    let mut numbers = Numbers::default();
    settle_noting(&mut nodes, &mut numbers);
    assert!(nodes[bootstrapping::NEW].core.is_bootstrapped());
    numbers.assert_each_once();
}

#[test]
fn packets_of_a_group_that_come_twice_are_answered_under_new_numbers() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes_with(&mut memories, state_config(), 0);
    let mut numbers = Numbers::default();
    let first = nodes[FIRST].device();
    nodes[HOST].core.suspend_member(MESSAGE_TIME, first.as_bytes()).unwrap();
    settle_noting(&mut nodes, &mut numbers);
    nodes[HOST].core.cancel_suspension(MESSAGE_TIME, first.as_bytes()).unwrap();
    settle_noting(&mut nodes, &mut numbers);
    let second = nodes[SECOND].device();
    let sender = &mut nodes[FIRST].core;
    let transfer = sender.open_transfer(MESSAGE_TIME, second.as_bytes(), DATA_PACKETS, PROTOCOL).unwrap();
    for packet in (MIN_PACKET_NUMBER..).take(usize::try_from(DATA_PACKETS).unwrap()) {
        sender.send_data(MESSAGE_TIME, second.as_bytes(), transfer, packet, false, &[PAYLOAD_BYTE]).unwrap();
    }
    settle_noting(&mut nodes, &mut numbers);
    numbers.assert_each_once();
}

/// The keys of the pipe of node `node` with node `other`.
fn pipe_keys<'n>(nodes: &'n [Node<'_>], node: usize, other: usize) -> &'n PipeKeys {
    let slot = slot_of(&nodes[node].core, &nodes[other].device());
    nodes[node].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.as_ref().unwrap()
}

#[test]
fn a_number_is_spent_before_the_first_part_of_its_packet_is_lent() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes_with(&mut memories, state_config(), 0);
    let second = nodes[SECOND].device();
    let sender = &mut nodes[FIRST].core;
    let transfer = sender.open_transfer(MESSAGE_TIME, second.as_bytes(), DATA_PACKETS, PROTOCOL).unwrap();
    let payload = [PAYLOAD_BYTE; MAX_PAYLOAD_LENGTH];
    for packet in (MIN_PACKET_NUMBER..).take(usize::try_from(DATA_PACKETS).unwrap()) {
        sender.send_data(MESSAGE_TIME, second.as_bytes(), transfer, packet, false, &payload).unwrap();
    }
    // The setup packet, then the first data packet, longer than one part.
    let mut spent = pipe_keys(&nodes, FIRST, SECOND).sealed.next_for_tests().unwrap();
    assert!(poll_message(&mut nodes[FIRST].core).is_some());
    spent = spent.checked_add(1).unwrap();
    assert_eq!(pipe_keys(&nodes, FIRST, SECOND).sealed.next_for_tests(), Some(spent));
    let part = nodes[FIRST].core.poll_transmit().unwrap().unwrap();
    assert_eq!(part.offset, 0);
    assert!(u64::try_from(part.part.len()).unwrap() < part.message_length, "the packet goes out in parts");
    let mut packet = part.part.to_vec();
    let next = spent.checked_add(1).unwrap();
    assert_eq!(pipe_keys(&nodes, FIRST, SECOND).sealed.next_for_tests(), Some(next));
    for _ in 0..PACKET_HEADER_LENGTH {
        if packet.len() < PACKET_HEADER_LENGTH {
            packet.extend_from_slice(nodes[FIRST].core.poll_transmit().unwrap().unwrap().part);
        }
    }
    assert_eq!(PacketHeader::decode(&packet).unwrap().sequence_number, spent);
    // A packet of which only a part went out leaves with the keys of its pipe: no other takes its number.
    let slot = slot_of(&nodes[FIRST].core, &second);
    nodes[FIRST].core.end_pipe(slot);
    assert!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_none());
}

#[test]
fn a_pipe_made_again_between_the_same_two_sessions_has_new_keys() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = started_group(&mut memories, test_config());
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    assert_eq!(settle(&mut nodes), []);
    let ends = [(FIRST, SECOND), (SECOND, FIRST)];
    let keys = |nodes: &[Node<'_>]| {
        ends.map(|(node, other)| {
            let keys = pipe_keys(nodes, node, other);
            (*keys.send.key_pointer(), keys.send.key().unwrap().to_vec())
        })
    };
    let before = keys(&nodes);
    let content = PacketContent::StateRequest(StateRequestPacketContent { group_state_number: 1 });
    let earlier = {
        let second = nodes[SECOND].device();
        sealed_by(&mut nodes[FIRST].core, &second, &content)
    };
    for (node, other) in ends {
        let slot = slot_of(&nodes[node].core, &nodes[other].device());
        nodes[node].core.forget_peer(slot);
    }
    for (node, other) in ends {
        give_to(&mut nodes, node, other, &from_node(&first_round, other)).unwrap();
    }
    assert_eq!(settle(&mut nodes), []);
    let after = keys(&nodes);
    for ((pointer, key), (new_pointer, new_key)) in before.iter().zip(&after) {
        assert_ne!((pointer, key), (new_pointer, new_key));
        assert_ne!(key, new_key);
    }
    // A packet of the earlier pipe opens under neither.
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::PacketKey);
}
