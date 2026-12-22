// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host and new devices in one test: cores that bootstrap one another through the messages they send.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::CodeCloseReason;
use super::config::{Config, Limits};
use super::events::Event;
use super::log::KeyReference;
use super::names::{KeyLocation, Rule};
use super::transmit::Destination;
use super::unit_group_support::TestGroup;
use super::unit_pipes_support::{Node, Passed, collect, device_core, discarded_by};
use super::unit_session_support::{START, join, join_as_host};
use super::unit_support::{Memory, Polled, config_with, first_suite, poll_record, test_limits};
use crate::codec::{MessageKind, read_message_header};
use crate::status::Status;

/// The host.
pub(super) const HOST: usize = 0;
/// The new device.
pub(super) const NEW: usize = 1;
/// A second new device, or a group member.
pub(super) const OTHER: usize = 2;
/// The line of the host.
pub(super) const HOST_LINE: u16 = 0;
/// The line of a group member beside the host.
pub(super) const MEMBER_LINE: u16 = 1;
/// How long the codes of the tests are open, in seconds.
pub(super) const VALID_SECONDS: u32 = 600;
/// The name the new device proposes.
pub(super) const PROPOSED_NAME: &[u8] = b"kitchen lamp";
/// Codes a host of the tests keeps open at once.
pub(super) const TEST_CODES: u32 = 2;
/// Admission requests a host of the tests holds.
pub(super) const TEST_REQUESTS: u32 = 2;
/// Copied keys a core of the tests keeps.
const TEST_COPIED_KEYS: u32 = 1;
/// Records of one device the tests expect between two messages, at most.
const MOST_RECORDS: usize = 32;
/// Rounds of messages of a bootstrapping, at most.
pub(super) const MOST_ROUNDS: usize = 32;

/// The configuration of a core that bootstraps, on either side.
pub(super) fn bootstrap_config() -> Config {
    bootstrap_config_for(KeyLocation::InLibrary)
}

/// The same with the device key held outside the library.
pub(super) fn external_bootstrap_config() -> Config {
    bootstrap_config_for(KeyLocation::External)
}

fn bootstrap_config_for(location: KeyLocation) -> Config {
    config_with(
        Limits {
            max_bootstrapping_codes: TEST_CODES,
            max_admission_requests: TEST_REQUESTS,
            max_copied_keys: TEST_COPIED_KEYS,
            ..test_limits()
        },
        location,
    )
}

/// The cores of a test in `memories`, at the start of their sessions: a host whose group holds it alone,
/// and new devices.
pub(super) fn host_and_new(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = bootstrap_nodes(memories);
    let group = TestGroup::new(first_suite(), &[nodes[HOST].public.clone()], HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    settle_all(&mut nodes);
    nodes[HOST].event_kinds();
    (nodes, group)
}

/// A host, a new device and, in the place of the second new device, a group member with its session.
pub(super) fn host_new_and_member(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = bootstrap_nodes(memories);
    let members = [nodes[HOST].public.clone(), nodes[OTHER].public.clone()];
    let group = TestGroup::new(first_suite(), &members, HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    join(&mut nodes[OTHER].core, &group, MEMBER_LINE);
    settle_all(&mut nodes);
    for node in &mut nodes {
        node.event_kinds();
    }
    (nodes, group)
}

/// Cores with a device key and no session.
pub(super) fn bootstrap_nodes(memories: &mut [Memory]) -> Vec<Node<'_>> {
    memories
        .iter_mut()
        .enumerate()
        .map(|(position, memory)| device_core(memory, bootstrap_config(), position))
        .collect()
}

/// A code the host issues for any device, with its number.
pub(super) fn issue(node: &mut Node<'_>, new_device: Option<&KeyReference>) -> (Vec<u8>, u32) {
    let length = node.core.issued_code_length(new_device.is_some()).unwrap();
    let mut code = vec![0; length];
    let device = new_device.map(KeyReference::as_bytes);
    let (written, code_id) = node.core.issue_bootstrapping_code(START, VALID_SECONDS, device, &mut code).unwrap();
    assert_eq!(written, length);
    (code, code_id)
}

/// A code the new device `node` issues.
pub(super) fn issue_own(node: &mut Node<'_>) -> Vec<u8> {
    let length = node.core.device_code_length().unwrap();
    let mut code = vec![0; length];
    assert_eq!(node.core.issue_device_bootstrapping_code(&mut code), Ok(length));
    code
}

/// Begins the bootstrapping of `node` with `code`.
pub(super) fn start(node: &mut Node<'_>, code: &[u8]) {
    node.core.start_bootstrapping(START, code, PROPOSED_NAME).unwrap();
}

/// Confirms every record waiting in `node` as written and gives them.
pub(super) fn store_all(node: &mut Node<'_>) -> Vec<Polled> {
    let mut records = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        records.push(polled);
        assert!(records.len() <= MOST_RECORDS, "records without end");
    }
    records
}

/// Whether `message` comes to node `to`, one with a session: a reply goes to the device of its address.
pub(super) fn comes_to(nodes: &[Node<'_>], message: &Passed, to: usize) -> bool {
    to != message.from
        && nodes[to].core.session.is_some()
        && match message.destination {
            Destination::AllDevices => true,
            Destination::Device { device, .. } => device == nodes[to].device(),
            Destination::Reply { address } => address == nodes[to].address,
        }
}

/// Every message the nodes send now, each record written before.
pub(super) fn sent(nodes: &mut [Node<'_>]) -> Vec<Passed> {
    for node in nodes.iter_mut() {
        store_all(node);
    }
    collect(nodes)
}

/// Gives `bytes` to node `to` as from node `from`; the check, if it was discarded.
pub(super) fn deliver(nodes: &mut [Node<'_>], to: usize, from: usize, bytes: &[u8]) -> Result<(), Rule> {
    let address = nodes[from].address;
    let length = u64::try_from(bytes.len()).unwrap();
    match nodes[to].core.receive(START, &address, length, 0, bytes) {
        Ok(()) => Ok(()),
        Err(Status::Discarded) => Err(discarded_by(&nodes[to].core)),
        Err(status) => panic!("node {to} refused a message: {status:?} {:?}", nodes[to].core.last_error()),
    }
}

/// Gives each of `messages` to the nodes it comes to; the checks of those discarded.
pub(super) fn deliver_all(nodes: &mut [Node<'_>], messages: &[Passed]) -> Vec<(usize, Rule)> {
    let mut discarded = Vec::new();
    for message in messages {
        for to in 0..nodes.len() {
            if comes_to(nodes, message, to)
                && let Err(rule) = deliver(nodes, to, message.from, &message.bytes)
            {
                discarded.push((to, rule));
            }
        }
    }
    discarded
}

/// Messages by the node that sent them and their kind.
pub(super) type SentKinds = Vec<(usize, MessageKind)>;
/// Messages discarded by the node that discarded them and the check.
pub(super) type Discards = Vec<(usize, Rule)>;

/// Passes messages and writes records until every node is quiet; the kinds of the messages in order, and
/// the checks of those discarded.
pub(super) fn settle_all(nodes: &mut [Node<'_>]) -> (SentKinds, Discards) {
    let (mut kinds, mut discarded) = (Vec::new(), Vec::new());
    for _ in 0..MOST_ROUNDS {
        let messages = sent(nodes);
        for node in nodes.iter_mut() {
            node.take_events();
        }
        if messages.is_empty() {
            return (kinds, discarded);
        }
        kinds.extend(messages.iter().map(|message| (message.from, kind_of(&message.bytes))));
        discarded.extend(deliver_all(nodes, &messages));
    }
    panic!("messages without end: {kinds:?}");
}

/// The kind of the message `bytes`.
pub(super) fn kind_of(bytes: &[u8]) -> MessageKind {
    read_message_header(bytes).unwrap().kind
}

/// Bootstraps node `new` with a code of the host, until every node is quiet; the code number the host
/// gave.
pub(super) fn bootstrap(nodes: &mut [Node<'_>], new: usize) -> u32 {
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[new], &code);
    // Other new devices discard the announcement.
    assert!(settle_all(nodes).1.iter().all(|(node, _)| ![HOST, new].contains(node)));
    code_id
}

/// Passes the messages of a bootstrapping that is begun until the one of `kind` from `from` waits: that
/// message, not delivered, and those sent beside it.
pub(super) fn round_with(nodes: &mut [Node<'_>], from: usize, kind: MessageKind) -> (Passed, Vec<Passed>) {
    for _ in 0..MOST_ROUNDS {
        let mut messages = sent(nodes);
        let wanted = |message: &Passed| message.from == from && kind_of(&message.bytes) == kind;
        if let Some(position) = messages.iter().position(wanted) {
            return (messages.remove(position), messages);
        }
        assert!(!messages.is_empty(), "no message {kind:?}");
        assert_eq!(deliver_all(nodes, &messages), []);
    }
    panic!("messages without end");
}

/// The message [`round_with`] gives, where it is sent alone or the others are lost.
pub(super) fn message_of_bootstrapping(nodes: &mut [Node<'_>], from: usize, kind: MessageKind) -> Passed {
    round_with(nodes, from, kind).0
}

/// The codes the core of `node` reported as closed since its events were last taken.
pub(super) fn closed_codes(node: &mut Node<'_>) -> Vec<(u32, CodeCloseReason)> {
    node.take_events();
    node.events
        .drain(..)
        .filter_map(|event| match event {
            Event::BootstrappingCodeClosed { code_id, reason, .. } => Some((code_id, reason)),
            _ => None,
        })
        .collect()
}
