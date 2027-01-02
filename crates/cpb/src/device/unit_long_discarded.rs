// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a message longer than the area for messages received that is discarded: it leaves the
//! core as it was, whatever the core waits for (format 9.10). A new device being bootstrapped keeps the
//! Group its host showed it, and a group member and a host go on.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::names::Role;
use super::unit_bootstrap_support::{
    HOST, MOST_ROUNDS, NEW, bootstrap_config, deliver_all, host_and_new, issue, sent, start,
};
use super::unit_chain::{FIRST_LINE, assert_moved, host_line_with, links_of, ready_nodes_with, write_records};
use super::unit_pipes_support::{DEVICES, FIRST, MESSAGE_TIME, Node, Passed, give, memories};
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
use super::unit_short_code_support::{messages_now, short_code_suites, typed_pair};
use super::unit_state::{anyone, host_line_message, state_config};
use crate::codec::{MESSAGE_HEADER_LENGTH, MessageKind, OWN_MAJOR_VERSION, OWN_MINOR_VERSION};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// Epochs a group member follows at once.
const LATER_EPOCHS: usize = 2;
/// The kinds of message given, each longer than the area: the two that are read as their parts come and
/// one that is read by its header only.
const LONG_KINDS: [MessageKind; 3] = [MessageKind::Packet, MessageKind::HostLine, MessageKind::GroupStateCertificate];

/// A message of `kind`, one byte longer than the area for messages of `core`, with nothing in it.
fn empty_long(core: &Core<'_>, kind: MessageKind) -> Vec<u8> {
    let content = core.areas.message_in.len().checked_sub(MESSAGE_HEADER_LENGTH).unwrap().checked_add(1).unwrap();
    let length = u32::try_from(content).unwrap().to_be_bytes();
    [&[OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value()][..], &length, &vec![0; content]].concat()
}

/// Gives `core` long messages from anyone: one of each kind whole, and the first half of one more. Each is
/// discarded, and the Group beside the one held stays.
fn give_long(core: &mut Core<'_>) {
    let candidate =
        |core: &Core<'_>| core.group_records.next_group.map(|length| core.areas.next_group[..length.get()].to_vec());
    let (before, state) = (candidate(core), core.state());
    for kind in LONG_KINDS {
        let message = empty_long(core, kind);
        let length = u64::try_from(message.len()).unwrap();
        assert_eq!(core.receive(MESSAGE_TIME, &anyone(), length, 0, &message), Err(Status::Discarded), "{kind:?}");
        assert_eq!((candidate(core), core.state()), (before.clone(), state), "{kind:?}");
        let half = &message[..message.len() / 2];
        core.receive(MESSAGE_TIME, &anyone(), length, 0, half).unwrap();
    }
}

/// Gives long messages that are discarded to both sides of `nodes` before each round of messages that
/// `round` collects, and passes those; the new device takes the group, and the host its request.
fn bootstrap_beside_long<'m>(nodes: &mut [Node<'m>], mut round: impl FnMut(&mut [Node<'m>]) -> Vec<Passed>) {
    let mut shown = false;
    for _ in 0..MOST_ROUNDS {
        let messages = round(nodes);
        for node in nodes.iter_mut() {
            give_long(&mut node.core);
        }
        shown |= nodes[NEW].core.group_records.next_group.is_some();
        if nodes[HOST].core.admission_request(0).is_ok() {
            break;
        }
        assert_eq!(deliver_all(nodes, &messages), []);
    }
    assert!(shown, "a long message came while the new device held the Group shown to it");
    assert!(nodes[HOST].core.admission_request(0).is_ok());
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn long_messages_discarded_during_a_bootstrapping_change_nothing() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    bootstrap_beside_long(&mut nodes, sent);
}

#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
#[test]
fn long_messages_discarded_during_a_bootstrapping_by_a_short_code_change_nothing() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        bootstrap_beside_long(&mut nodes, |nodes| messages_now(nodes, &mut disk));
    }
}

#[test]
fn a_group_member_takes_a_group_state_after_long_messages_discarded() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes_with(&mut memories, state_config(), LATER_EPOCHS);
    give_long(&mut nodes[FIRST].core);
    let message = host_line_with(&host_line_message(groups.last().unwrap(), FIRST_LINE), &links_of(&groups));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    write_records(&mut nodes[FIRST].core);
    assert_moved(&mut nodes[FIRST], groups.last().unwrap());
}
