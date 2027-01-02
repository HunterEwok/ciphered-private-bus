// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of pipes: cores of real devices that pass their messages to each
//! other, as a transport would.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::Config;
use super::events::Event;
use super::log::KeyReference;
use super::names::Rule;
use super::store::StoreQueue;
use super::transmit::{Destination, TransportAddress};
use super::unit_group_support::{Bytes, TestGroup};
use super::unit_packets_support::device_private;
use super::unit_session_support::{START, join, join_as_host, join_as_uncertified_host, poll_message};
use super::unit_support::{
    Memory, Rounds, entropy, first_suite, host_config, in_a_row, store_next, take_records_again,
};
use crate::codec::{
    Announcement, AnyMessage, CipherSuite, Element, LineIndex, Number, RefHashInput, RefHashValue, SessionAnnouncement,
    label,
};
use crate::crypto::schedule::ref_hash;
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::status::Status;

/// A byte of the memory of each core before it is made.
pub(super) const PIPE_FILL_BYTE: u8 = 0xC3;
/// The first byte of the entropy of the devices; each adds its position.
const FIRST_ENTROPY_BYTE: u8 = 0x31;
/// The time of the messages the tests pass, after [`START`].
pub(super) const MESSAGE_TIME: u64 = START + 5;

/// A device of a test: its core, the key of its device and its transport address.
pub(super) struct Node<'m> {
    pub(super) core: Core<'m>,
    pub(super) public: Vec<u8>,
    pub(super) address: TransportAddress,
    /// The events polled from the core while messages passed, oldest first.
    pub(super) events: Vec<Event>,
    /// The payload of each accepted data packet among them, read as it was polled.
    pub(super) payloads: Vec<Vec<u8>>,
}

impl Node<'_> {
    /// The kinds of the events the node reported since this was last asked, oldest first.
    pub(super) fn event_kinds(&mut self) -> Vec<u32> {
        self.take_events();
        self.events.drain(..).map(|event| event.kind()).collect()
    }

    /// Moves the events of the core into [`Node::events`], as an application polls them.
    pub(super) fn take_events(&mut self) {
        while let Some((event, _)) = in_a_row(self.core.poll_event().unwrap()) {
            if let Event::PacketAccepted { payload, .. } = event {
                self.payloads.push(self.core.event_bytes(payload).to_vec());
            }
            self.events.push(event);
        }
    }

    /// Its key reference.
    pub(super) fn device(&self) -> KeyReference {
        let suite = self.core.device_key.map_or_else(first_suite, |key| key.suite);
        reference_in(suite, label::KEY_REFERENCE, &self.public)
    }
}

/// `RefHash(label, value)` in the first suite.
pub(super) fn reference(label: crate::codec::Label, value: &[u8]) -> KeyReference {
    reference_in(first_suite(), label, value)
}

/// `RefHash(label, value)` in `suite`.
fn reference_in(suite: CipherSuite, label: crate::codec::Label, value: &[u8]) -> KeyReference {
    let mut hash = vec![0; suite.lengths().hash];
    ref_hash(suite_crypto(suite).unwrap(), &RefHashInput { label, value: RefHashValue::Bytes(value) }, &mut hash)
        .unwrap();
    KeyReference::new(&hash).unwrap()
}

/// A core with a device key of its own, made from entropy that depends on `position`.
pub(super) fn device_core(memory: &mut Memory, config: Config, position: usize) -> Node<'_> {
    device_core_of(first_suite(), memory, config, position)
}

/// As [`device_core`], with a device key of `suite`.
pub(super) fn device_core_of(suite: CipherSuite, memory: &mut Memory, config: Config, position: usize) -> Node<'_> {
    let (core, _) = core_with_key(suite, memory, config, position);
    let public = core.device_public_key().unwrap().to_vec();
    let address = TransportAddress::new(format!("device {position}").as_bytes()).unwrap();
    Node { core, public, address, events: Vec::new(), payloads: Vec::new() }
}

/// A core at `position` that made its device key of `suite`, and the record of that key.
fn core_with_key(suite: CipherSuite, memory: &mut Memory, config: Config, position: usize) -> (Core<'_>, Vec<u8>) {
    let mut core = memory.core(config);
    let byte = FIRST_ENTROPY_BYTE.wrapping_add(u8::try_from(position).unwrap());
    core.add_entropy(&entropy(byte)).unwrap();
    assert!(core.generate_device_key(u32::from(suite.value())).is_err(), "the seed is stored first");
    store_next(&mut core);
    core.generate_device_key(u32::from(suite.value())).unwrap();
    let key = store_next(&mut core).bytes;
    take_records_again(&mut core);
    (core, key)
}

/// The record of the device key of the core [`device_core`] makes with `config` at `position`.
pub(super) fn device_key_record(config: Config, position: usize) -> Vec<u8> {
    core_with_key(first_suite(), &mut Memory::new(&config, PIPE_FILL_BYTE), config, position).1
}

/// The group of the keys of `nodes`, in order, with the host at `host`.
pub(super) fn group_of(nodes: &[Node<'_>], host: LineIndex) -> TestGroup {
    let members: Vec<Vec<u8>> = nodes.iter().map(|node| node.public.clone()).collect();
    TestGroup::new(first_suite(), &members, host)
}

/// Gives each node its records of `group` and starts its session: the host's are those of the
/// full group state, and it issues no certificate.
pub(super) fn join_all(nodes: &mut [Node<'_>], group: &TestGroup) {
    for (index, node) in nodes.iter_mut().enumerate() {
        let line = LineIndex::at(index).unwrap();
        if line == group.host {
            join_as_uncertified_host(&mut node.core, group);
        } else {
            join(&mut node.core, group, line);
        }
    }
}

/// A message one node sent.
#[derive(Clone, Debug)]
pub(super) struct Passed {
    pub(super) from: usize,
    pub(super) destination: Destination,
    pub(super) bytes: Vec<u8>,
}

/// Every message the nodes send now, in order of the nodes.
pub(super) fn collect(nodes: &mut [Node<'_>]) -> Vec<Passed> {
    let mut passed = Vec::new();
    for (from, node) in nodes.iter_mut().enumerate() {
        while let Some(sent) = poll_message(&mut node.core) {
            passed.push(Passed { from, destination: sent.destination, bytes: sent.bytes });
        }
    }
    passed
}

/// Whether node `to` is a receiver of `message`.
pub(super) fn reaches(nodes: &[Node<'_>], message: &Passed, to: usize) -> bool {
    to != message.from
        && match message.destination {
            Destination::AllDevices => true,
            Destination::Device { device, .. } => device == nodes[to].device(),
            Destination::Reply { address } => address == nodes[to].address,
            Destination::Application => false,
        }
}

/// Writes the record of the number of the group state certificate `core` took last, if that is its next
/// record: what the certificate says is then applied.
pub(super) fn write_certificate_number(core: &mut Core<'_>) {
    let next = StoreQueue::next_queued(core.store_table, |_, _| false).map(|(_, content)| content);
    if core.certificate.taken.is_some() && next == Some(super::store::StoreContent::CertificateNumber) {
        store_next(core);
    }
}

/// Gives `bytes` to `core` whole, as from `from`.
pub(super) fn give(core: &mut Core<'_>, from: &TransportAddress, bytes: &[u8]) -> Result<(), Status> {
    let length = u64::try_from(bytes.len()).unwrap();
    core.receive(MESSAGE_TIME, from, length, 0, bytes)
}

/// Passes messages among the nodes until none sends; gives the node and the check of each message
/// discarded.
pub(super) fn settle(nodes: &mut [Node<'_>]) -> Vec<(usize, Rule)> {
    pass_until_quiet(nodes, true)
}

/// As [`settle`], with the events left in the cores, as an application that polls them later.
pub(super) fn settle_unpolled(nodes: &mut [Node<'_>]) -> Vec<(usize, Rule)> {
    pass_until_quiet(nodes, false)
}

/// Passes messages until none is left, taking the events of each core between rounds if `poll`.
fn pass_until_quiet(nodes: &mut [Node<'_>], poll: bool) -> Vec<(usize, Rule)> {
    let (mut discarded, mut rounds) = (Vec::new(), Rounds::default());
    loop {
        rounds.begin();
        if poll {
            for node in nodes.iter_mut() {
                node.take_events();
            }
        }
        let passed = collect(nodes);
        if passed.is_empty() {
            return discarded;
        }
        for message in &passed {
            for to in 0..nodes.len() {
                if reaches(nodes, message, to) {
                    let from = nodes[message.from].address;
                    match give(&mut nodes[to].core, &from, &message.bytes) {
                        Ok(()) => write_certificate_number(&mut nodes[to].core),
                        Err(Status::Discarded) => discarded.push((to, discarded_by(&nodes[to].core))),
                        Err(status) => panic!("node {to} refused a message: {status:?}"),
                    }
                }
            }
        }
    }
}

/// Fills the table of events of `core`.
pub(super) fn fill_events(core: &mut Core<'_>) {
    while core.events.has_room(core.event_table) {
        core.report(Event::Ready).unwrap();
    }
}

/// Fills the table of records of `core` with records waiting to be written.
pub(super) fn fill_records(core: &mut Core<'_>) {
    while StoreQueue::has_room(core.store_table, 1) {
        core.store.queue(core.store_table, super::store::StoreContent::DeviceKey).unwrap();
    }
}

/// Whether `core` has no session: the keys of the one that ended are erased, and it has nothing to send.
pub(super) fn is_without_session(core: &mut Core<'_>) -> bool {
    poll_message(core).is_none()
        && core.session.is_none()
        && core.areas.session_private.iter().all(|byte| *byte == 0)
        && core.peer_table.iter().filter_map(|entry| entry.peer.as_ref()).all(|peer| peer.pipe.keys.is_none())
}

/// Spends the key `node` seals with for `other`: it seals no further packet.
pub(super) fn spend_key(nodes: &mut [Node<'_>], node: usize, other: usize) {
    let device = nodes[other].device();
    let slot = slot_of(&nodes[node].core, &device);
    nodes[node].core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap().sealed =
        crate::limits::SealCounter::at(first_suite(), None, 0);
}

/// The check of the last error of `core`, which must be a discard.
pub(super) fn discarded_by(core: &Core<'_>) -> Rule {
    let record = core.last_error().unwrap();
    assert_eq!(record.status, Status::Discarded);
    // The record of a discarded message names the document and section of its rule (`api.md` 9.2).
    assert!(!record.section.is_empty(), "no section for {:?}", record.rule);
    record.rule
}

/// The devices of most tests: two group members and the host.
pub(super) const DEVICES: usize = 3;
/// The first group member.
pub(super) const FIRST: usize = 0;
/// The second group member.
pub(super) const SECOND: usize = 1;
/// The host.
pub(super) const HOST: usize = 2;
/// The line of the host.
pub(super) const HOST_LINE: LineIndex = LineIndex::of(2);
/// The part length of the test that gives a message in parts.
pub(super) const RECEIVE_PART: usize = 7;
/// A byte of the random input of the signatures the tests make.
pub(super) const RANDOMNESS_BYTE: u8 = 0x29;

/// The memories of `count` cores of `config`.
pub(super) fn memories(config: &Config, count: usize) -> Vec<Memory> {
    (0..count).map(|_| Memory::new(config, PIPE_FILL_BYTE)).collect()
}

/// Cores in `memories`, one device each.
pub(super) fn nodes_in(memories: &mut [Memory], config: Config) -> Vec<Node<'_>> {
    memories.iter_mut().enumerate().map(|(position, memory)| device_core(memory, config, position)).collect()
}

/// The slot of `device` in `core`.
pub(super) fn slot_of(core: &Core<'_>, device: &KeyReference) -> usize {
    core.peer_slot(device.as_bytes()).unwrap()
}

/// Three devices of one group: two members and the host, their sessions started.
pub(super) fn started_group(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, config);
    let group = group_of(&nodes, HOST_LINE);
    join_all(&mut nodes, &group);
    (nodes, group)
}

/// Two group members and the host, which holds the full group state; their sessions started.
pub(super) fn hosted_nodes(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, host_config());
    let group = group_of(&nodes, HOST_LINE);
    for (index, node) in nodes.iter_mut().enumerate() {
        if index == HOST {
            join_as_host(&mut node.core, &group);
        } else {
            join(&mut node.core, &group, LineIndex::at(index).unwrap());
        }
    }
    (nodes, group)
}

/// The messages of the first round: each device's own announcement.
pub(super) fn announcements(nodes: &mut [Node<'_>]) -> Vec<Passed> {
    let passed = collect(nodes);
    assert!(passed.iter().all(|message| message.destination == Destination::AllDevices));
    passed
}

/// The message of `from` in `passed`.
pub(super) fn from_node(passed: &[Passed], from: usize) -> Vec<u8> {
    passed.iter().find(|message| message.from == from).unwrap().bytes.clone()
}

/// Gives `bytes` to node `to` as from node `from`; the status.
pub(super) fn give_to(nodes: &mut [Node<'_>], to: usize, from: usize, bytes: &[u8]) -> Result<(), Status> {
    let address = nodes[from].address;
    give(&mut nodes[to].core, &address, bytes)
}

/// Checks that node `from` sends one message now: the announcement it holds of the session of
/// node `to` with `boot_count`, byte for byte as it came, to that node at its address, with no
/// record and no event (format 7.3).
pub(super) fn assert_sent_back(nodes: &mut [Node<'_>], from: usize, to: usize, boot_count: Number) {
    let sent = poll_message(&mut nodes[from].core).unwrap();
    assert!(poll_message(&mut nodes[from].core).is_none());
    assert_eq!(nodes[from].core.poll_event().unwrap(), None);
    assert!(super::unit_support::poll_record(&mut nodes[from].core).is_none());
    let slot = slot_of(&nodes[from].core, &nodes[to].device());
    let length = nodes[from].core.peer_table[slot].peer.as_ref().unwrap().announcement_length;
    let held = super::peers::peer_part(
        nodes[from].core.areas.peer_bytes,
        first_suite(),
        slot,
        super::peers::PeerPart::Announcement { length },
    );
    assert_eq!(held, Some(sent.bytes.as_slice()));
    assert_eq!(sent.destination, Destination::Device { device: nodes[to].device(), address: nodes[to].address });
    let announcement = match AnyMessage::decode(&sent.bytes, first_suite()).unwrap() {
        AnyMessage::SessionAnnouncement(message) => Announcement::Session(message),
        AnyMessage::AddressedSessionAnnouncement(message) => Announcement::Addressed(message),
        other => panic!("not an announcement: {other:?}"),
    };
    assert_eq!(announcement.device(), nodes[to].device().as_bytes());
    assert_eq!(announcement.boot_count(), boot_count);
}

/// The session announcement in `message`, alone or in an `AnnouncementWithLine`.
pub(super) fn session_in(message: &[u8]) -> SessionAnnouncement<'_> {
    let announcement = match AnyMessage::decode(message, first_suite()).unwrap() {
        AnyMessage::SessionAnnouncement(session) => Announcement::Session(session),
        AnyMessage::AnnouncementWithLine(with_line) => with_line.announcement,
        other => panic!("not an announcement: {other:?}"),
    };
    let Announcement::Session(session) = announcement else { panic!("an addressed announcement") };
    session
}

/// `session` signed again by the device of `node` over the Group of `group`.
pub(super) fn signed_again(node: &Node<'_>, group: &TestGroup, session: &SessionAnnouncement<'_>) -> Vec<u8> {
    signed_with(&device_private(&node.core), group, session)
}

/// `session` signed with the device key `private` over the Group of `group`.
pub(super) fn signed_with(private: &[u8], group: &TestGroup, session: &SessionAnnouncement<'_>) -> Vec<u8> {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let mut to_be_signed = Bytes::default();
    session.write_to_be_signed(suite, &mut to_be_signed).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let mut signature = vec![0; suite.lengths().device_signature];
    sign_signed(crypto, Signer::Device, private, &group.group(), &to_be_signed.0, &randomness, &mut signature).unwrap();
    let mut whole = Bytes::default();
    SessionAnnouncement { device_signature: &signature, ..*session }.write(suite, &mut whole).unwrap();
    whole.0
}
