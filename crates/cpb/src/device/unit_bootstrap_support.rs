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

use super::Core;
use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_requests::{AdmissionRequest, encode_admission_request, longest_admission_request_record};
use super::config::{Config, Limits};
use super::events::Event;
use super::log::KeyReference;
use super::names::{KeyLocation, RecordKind, Role, Rule, StoreOperation};
use super::transmit::{Destination, TransportAddress};
use super::unit_group_support::{TestGroup, key_pair_from};
use super::unit_pipes_support::{Node, Passed, collect, device_core, device_core_of, discarded_by};
use super::unit_session_support::{SESSION_LOAD_PART, START, external_core, join, join_as_host};
use super::unit_state::numbered;
use super::unit_support::{
    Memory, Polled, config_with, entropy, first_suite, in_a_row, index_of, load, load_at, poll_between_records,
    poll_record, store_next, take_records_again, test_limits,
};
use crate::codec::{CipherSuite, DisplayName, LineIndex, MessageKind, Number, read_message_header};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The host.
pub(super) const HOST: usize = 0;
/// The new device.
pub(super) const NEW: usize = 1;
/// A second new device, or a group member.
pub(super) const OTHER: usize = 2;
/// The line of the host.
pub(super) const HOST_LINE: LineIndex = LineIndex::FIRST;
/// The line of a group member beside the host.
pub(super) const MEMBER_LINE: LineIndex = LineIndex::of(1);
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
/// The first byte of the entropy of the devices; each adds its position.
const FIRST_ENTROPY_BYTE: u8 = 0x41;
/// A byte of the entropy of a device after a restart.
const RESTART_ENTROPY_BYTE: u8 = 0x6D;
/// Records of one device the tests expect between two messages, at most.
const MOST_RECORDS: usize = 32;
/// Rounds of messages of a bootstrapping, at most.
pub(super) const MOST_ROUNDS: usize = 32;

/// The first byte of the candidates for the device keys held outside the library, one for each side.
pub(super) const FIRST_KEY_BYTES: [u8; 2] = [0x20, 0x21];
/// The first byte of the candidates for the keys of the devices whose admission requests a test gives
/// back, by the order of the requests. In suite 0x0005 a candidate of equal bytes is a key only up to
/// 0x3F: the order of its curve is just above 2^254 (RFC 7836, Appendix A.2).
const FIRST_REQUEST_KEY_BYTES: [u8; 2] = [0x21, 0x31];
/// A byte of the random input of the signatures made outside the library.
const RANDOMNESS_BYTE: u8 = 0x5C;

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

/// The cores of a test in `memories`, with device keys of `suite`: a host whose group holds it alone, and
/// new devices.
pub(super) fn host_and_new_of(suite: CipherSuite, memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    host_and_new_with(suite, memories, |group| group)
}

/// As [`host_and_new_of`], with the group of the host as `change` makes it.
pub(super) fn host_and_new_with(
    suite: CipherSuite,
    memories: &mut [Memory],
    change: fn(TestGroup) -> TestGroup,
) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes: Vec<Node<'_>> = memories
        .iter_mut()
        .enumerate()
        .map(|(position, memory)| device_core_of(suite, memory, bootstrap_config(), position))
        .collect();
    let group = change(TestGroup::new(suite, &[nodes[HOST].public.clone()], HOST_LINE));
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

/// Has the host `core` hold `group` in place of the one it started with, whose records are as long: one it
/// would refuse at a start.
pub(super) fn put_in_place(core: &mut Core<'_>, group: &TestGroup) {
    let areas = &mut core.areas;
    let (group, full_group_state) = (group.group_record(), group.full_group_state_record());
    areas.group[..group.len()].copy_from_slice(&group);
    areas.full_group_state[..full_group_state.len()].copy_from_slice(&full_group_state);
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
            Destination::Application => false,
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

/// The nonvolatile memory of a device: the records its core had written, by kind and index.
#[derive(Clone, Debug, Default)]
pub(super) struct Disk {
    pub(super) records: Vec<(RecordKind, u32, Vec<u8>)>,
}

impl Disk {
    /// Does what `polled` asks for.
    pub(super) fn apply(&mut self, polled: Polled) {
        self.records.retain(|(kind, index, _)| (*kind, *index) != (polled.kind, polled.index));
        if polled.operation == StoreOperation::Write {
            self.records.push((polled.kind, polled.index, polled.bytes));
        }
    }

    /// Whether a record of `kind` is there.
    pub(super) fn holds(&self, kind: RecordKind) -> bool {
        self.records.iter().any(|(held, _, _)| *held == kind)
    }

    /// The bytes of the first record of `kind`, to change.
    pub(super) fn bytes_mut(&mut self, kind: RecordKind) -> &mut Vec<u8> {
        &mut self.records.iter_mut().find(|(held, _, _)| *held == kind).unwrap().2
    }

    /// Adds `records`, each at index 0, and removes the others of their kinds.
    pub(super) fn put(&mut self, records: Vec<(RecordKind, Vec<u8>)>, config: &Config) {
        for (kind, bytes) in records {
            self.records.retain(|(held, _, _)| *held != kind);
            let index = index_of(kind, &bytes, config);
            self.records.push((kind, index, bytes));
        }
    }

    /// Removes the records that only a host has.
    pub(super) fn forget_host(&mut self) {
        let of_host = [RecordKind::FullGroupState, RecordKind::HostedGroup, RecordKind::GroupStateCertificate];
        self.records.retain(|(kind, _, _)| !of_host.contains(kind));
    }

    /// The core of a device after a restart: it is given back every record.
    pub(super) fn restart<'m>(&self, memory: &'m mut Memory, before: &Node<'_>) -> Node<'m> {
        self.try_restart(memory, before).unwrap()
    }

    /// As [`Self::restart`]; the status of the first record refused.
    pub(super) fn try_restart<'m>(&self, memory: &'m mut Memory, before: &Node<'_>) -> Result<Node<'m>, Status> {
        let mut core = memory.core(bootstrap_config());
        for (kind, index, bytes) in &self.records {
            load_at(&mut core, *kind, *index, bytes, SESSION_LOAD_PART)?;
            poll_between_records(&mut core);
        }
        core.add_entropy(&entropy(RESTART_ENTROPY_BYTE)).unwrap();
        Ok(Node {
            core,
            public: before.public.clone(),
            address: before.address,
            events: Vec::new(),
            payloads: Vec::new(),
        })
    }
}

/// Starts the session of `node` and writes the records of it.
pub(super) fn start_on(node: &mut Node<'_>, disk: &mut Disk) -> Result<(), Status> {
    let started = node.core.start_session(START);
    if node.core.serves() {
        store_on(node, disk);
    }
    started
}

/// Writes every record waiting in `node` to `disk`; their kinds.
pub(super) fn store_on(node: &mut Node<'_>, disk: &mut Disk) -> Vec<RecordKind> {
    let records = store_all(node);
    let kinds = records.iter().map(|polled| polled.kind).collect();
    for polled in records {
        disk.apply(polled);
    }
    kinds
}

/// A core with a device key of its own whose records are on `disk`.
fn device_on<'m>(memory: &'m mut Memory, position: usize, disk: &mut Disk) -> Node<'m> {
    let mut core = memory.core(bootstrap_config());
    core.add_entropy(&entropy(FIRST_ENTROPY_BYTE.checked_add(u8::try_from(position).unwrap()).unwrap())).unwrap();
    let suite = u32::from(first_suite().value());
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    disk.apply(store_next(&mut core));
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    disk.apply(store_next(&mut core));
    let public = core.device_public_key().unwrap().to_vec();
    let address = TransportAddress::new(format!("device {position}").as_bytes()).unwrap();
    Node { core, public, address, events: Vec::new(), payloads: Vec::new() }
}

/// As [`settle_all`], with the records of each node on its disk.
pub(super) fn settle_on(nodes: &mut [Node<'_>], disks: &mut [Disk]) -> (SentKinds, Discards) {
    let (mut kinds, mut discarded) = (Vec::new(), Vec::new());
    for _ in 0..MOST_ROUNDS {
        for (node, disk) in nodes.iter_mut().zip(disks.iter_mut()) {
            store_on(node, disk);
        }
        let messages = collect(nodes);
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

/// A host whose group of the group state `number` holds it alone, and a new device, each with its disk.
pub(super) fn pair_on_disks(memories: &mut [Memory], number: Number) -> (Vec<Node<'_>>, Vec<Disk>, TestGroup) {
    let mut disks = vec![Disk::default(); memories.len()];
    let mut nodes: Vec<Node<'_>> = memories
        .iter_mut()
        .zip(disks.iter_mut())
        .enumerate()
        .map(|(position, (memory, disk))| device_on(memory, position, disk))
        .collect();
    let group = TestGroup::new(first_suite(), &[nodes[HOST].public.clone()], HOST_LINE).naming_recovery_key();
    let group = numbered(group, number);
    disks[HOST].put(group.host_records(), &bootstrap_config());
    for (kind, bytes) in group.host_records() {
        load(&mut nodes[HOST].core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    settle_on(&mut nodes, &mut disks);
    nodes[HOST].event_kinds();
    (nodes, disks, group)
}

/// `CPB_RECORD_ADMISSION_REQUEST` of a device in a group of `suite`, the request `order` of its host.
pub(super) fn request_record(suite: CipherSuite, order: usize) -> Vec<u8> {
    let first = FIRST_REQUEST_KEY_BYTES[order];
    let request = AdmissionRequest {
        suite,
        order: u32::try_from(order).unwrap(),
        code_number: &vec![first; suite.lengths().hash],
        device_key: &key_pair_from(suite_crypto(suite).unwrap(), Signer::Device, first).1,
        proposed_display_name: DisplayName(PROPOSED_NAME),
        code_note: &[],
    };
    let mut record = vec![0; longest_admission_request_record(suite)];
    let length = encode_admission_request(&request, &mut record).unwrap();
    record.truncate(length);
    record
}

/// Bootstraps the new device of such a pair.
pub(super) fn bootstrap_on(nodes: &mut [Node<'_>], disks: &mut [Disk]) {
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    assert_eq!(settle_on(nodes, disks).1, []);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

/// The group of the host of `nodes` and the new device in the group state `number`, which names both.
pub(super) fn naming_new_device(nodes: &[Node<'_>], number: Number) -> TestGroup {
    let members = [nodes[HOST].public.clone(), nodes[NEW].public.clone()];
    numbered(TestGroup::new(first_suite(), &members, HOST_LINE).naming_recovery_key(), number)
}

/// Signs `content` with the device key `private`, as the application does outside the library.
pub(super) fn sign_with(private: &[u8], content: &[u8], signature: &mut [u8]) {
    sign_in(first_suite(), private, content, signature);
}

/// The same with a device key of `suite`.
pub(super) fn sign_in(suite: CipherSuite, private: &[u8], content: &[u8], signature: &mut [u8]) {
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    crypto.sign(Signer::Device, private, &[content], &randomness, signature).unwrap();
}

/// Signs what the core of `node` asks for with the device key `private`; what each signature is for.
pub(super) fn sign_requests(node: &mut Node<'_>, private: &[u8]) -> Vec<MessageKind> {
    let mut kinds = Vec::new();
    while let Some(request) = in_a_row(node.core.poll_signature_request().unwrap()) {
        let mut signature = vec![0; request.cipher_suite.lengths().device_signature];
        sign_in(request.cipher_suite, private, request.signed_content, &mut signature);
        kinds.push(request.message_kind);
        let request_id = request.request_id;
        node.core.supply_signature(request_id, &signature).unwrap();
    }
    kinds
}

/// Gives the host of `nodes`, new devices till now, a core in `memory` whose device key is outside the
/// library, and has it begin its session; the private key.
pub(super) fn host_with_external_key<'m>(nodes: &mut [Node<'m>], memory: &'m mut Memory) -> Vec<u8> {
    let crypto = suite_crypto(first_suite()).unwrap();
    let (private, public) = key_pair_from(crypto, Signer::Device, FIRST_KEY_BYTES[HOST]);
    let group = TestGroup::new(first_suite(), core::slice::from_ref(&public), HOST_LINE);
    nodes[HOST].core = external_core(memory, external_bootstrap_config(), &public);
    nodes[HOST].public = public;
    join_as_host(&mut nodes[HOST].core, &group);
    sign_requests(&mut nodes[HOST], &private);
    store_all(&mut nodes[HOST]);
    settle_all(nodes);
    private
}

/// Has the new device, whose events are polled, take its next timeout; the messages it sends then.
pub(super) fn repeated(nodes: &mut [Node<'_>]) -> Vec<Passed> {
    nodes[NEW].take_events();
    let at = nodes[NEW].core.poll_deadline().unwrap().unwrap();
    nodes[NEW].core.handle_timeout(at).unwrap();
    sent(nodes)
}
