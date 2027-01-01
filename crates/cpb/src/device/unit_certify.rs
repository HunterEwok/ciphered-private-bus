// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the group state certificates the host issues (format 6.7, 9.6, 13.2; `api.md`
//! 7.1; C.3, the host functions): the first one at once, written before it is sent, sent to each
//! session whose pipe has its keys, the host functions, their refusals, and the signature asked of
//! the application.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits, MIN_QUEUED_OUTPUTS};
use super::events::{
    EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_READY, EVENT_KIND_SESSION_STARTED, EVENT_KIND_TRANSFER_OPENED, Event,
};
use super::host;
use super::log::KeyReference;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::session::MILLISECONDS_PER_SECOND;
use super::store::StoreQueue;
use super::unit_group_support::*;
use super::unit_packets_support::{CERTIFICATE_PACKETS, CertificateFields, device_private, issued_record, sealed_by};
use super::unit_pipes_support::*;
use super::unit_session_support::{
    SESSION_ENTROPY_BYTE, SESSION_LOAD_PART, START, confirm_records, external_core, join, keyed_core, poll_message,
};
use super::unit_support::*;
use crate::codec::{
    CipherSuite, DataPacketContent, FIRST_HOST_NUMBER, GroupStateCertificate, LineIndex, LineSet, MAX_MEMBERS,
    MIN_PACKET_NUMBER, MessageKind, Number, OWN_MINOR_VERSION, PacketContent, Reader, SetupPacketContent,
    StateRequestPacketContent, bitmap_length, encode_line_set, label, split_signature,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::verify_signed;
use crate::status::Status;

/// The host number after the first certificate and one more.
const SECOND_HOST_NUMBER: Number = FIRST_HOST_NUMBER.plus(1);
/// The host number after two more certificates.
const THIRD_HOST_NUMBER: Number = SECOND_HOST_NUMBER.plus(1);
/// A time after the start of the sessions.
const LATER: u64 = MESSAGE_TIME + 1;
/// The line of the first group member in the groups of these tests.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second group member.
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The length of a transfer a test opens.
const TRANSFER_LENGTH: u32 = 4;
/// Its application protocol.
const PROTOCOL: u16 = 0x0D12;
/// The transfers a host that takes one holds, and the data packets it queues.
const OPEN_TRANSFERS: u32 = 1;
/// The packet numbers it remembers of a transfer.
const RECEIVE_WINDOW: u32 = 8;
/// The payload of the only packet of a transfer.
const PAYLOAD: &[u8] = b"whole";

/// The certificate of a record of a certificate issued: its host number, its sets, and whether
/// it verifies with `public` over the group of `group`.
fn read_issued(group: &TestGroup, record: &[u8], public: &[u8]) -> (Number, Vec<LineIndex>, Vec<LineIndex>, bool) {
    let config = host_config();
    let (suite, message, certificate) = host::decode_issued_certificate(record, &config).unwrap();
    assert_eq!(suite, group.suite);
    assert_eq!(certificate.group_state_number, group.group_state_number);
    assert_eq!(certificate.host, group.host);
    let (to_be_signed, signature) = split_signature(message, suite.lengths().device_signature).unwrap();
    let crypto = suite_crypto(suite).unwrap();
    let verifies = verify_signed(crypto, Signer::Device, public, &group.group(), to_be_signed, signature).is_ok();
    (
        certificate.host_number,
        certificate.suspended.indexes().collect(),
        certificate.revoked.indexes().collect(),
        verifies,
    )
}

/// The records waiting in `core`, polled, and confirmed with `result`.
fn records_with(core: &mut Core<'_>, result: Status) -> Vec<Polled> {
    core::iter::from_fn(|| {
        let polled = poll_record(core)?;
        core.confirm_store(polled.store_id, result.value(), 0).unwrap();
        Some(polled)
    })
    .collect()
}

/// The host of `group` starts from its records; the record of its boot count is confirmed, any
/// other left waiting.
fn host_starts(core: &mut Core<'_>, group: &TestGroup) {
    for (kind, bytes) in group.host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    let boot = poll_record(core).unwrap();
    assert_eq!(boot.kind, RecordKind::BootCountAndSeed);
    core.confirm_store(boot.store_id, Status::Ok.value(), 0).unwrap();
}

/// Two group members and the host, whose record of its first certificate waits; the members'
/// sessions started.
fn host_with_record_waiting(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    host_with_record_waiting_of(memories, host_config())
}

/// [`host_with_record_waiting`] with cores of `config`.
fn host_with_record_waiting_of(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, config);
    let group = group_of(&nodes, HOST_LINE);
    for (index, node) in nodes.iter_mut().enumerate() {
        if index == HOST {
            host_starts(&mut node.core, &group);
        } else {
            join(&mut node.core, &group, LineIndex::at(index).unwrap());
        }
    }
    (nodes, group)
}

/// Whether each member is ready, with the certificate of `host_number`.
fn members_ready(nodes: &[Node<'_>], host_number: Number) -> bool {
    [FIRST, SECOND].iter().all(|member| {
        let state = nodes[*member].core.state();
        state.ready && state.host_number == Some(host_number)
    })
}

#[test]
fn a_host_that_stops_writes_no_certificate_and_is_not_ready() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = host_with_record_waiting(&mut memories);
    let host = &mut nodes[HOST];
    records_with(&mut host.core, Status::Ok);
    assert!(host.core.state().ready);
    host.take_events();
    host.events.clear();
    // A certificate being made, and the record of one issued, when the host stops.
    host.core.certify_group_state(MESSAGE_TIME).unwrap();
    host.core.stop(StopReason::OwnKeyCopied).unwrap();
    assert!(poll_record(&mut host.core).is_none());
    let state = host.core.state();
    assert_eq!((state.role, state.ready), (Role::Stopped, false));
    assert_eq!(host.event_kinds(), [super::events::EVENT_KIND_STOPPED]);
}

#[test]
fn the_host_issues_its_first_certificate_at_once_and_sends_it_once_written() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = host_with_record_waiting(&mut memories);
    let host_public = nodes[HOST].public.clone();
    // The host is ready once the record of the certificate it issued is confirmed, and sends no
    // certificate before.
    let state = nodes[HOST].core.state();
    assert_eq!((state.role, state.ready, state.host_number), (Role::Host, false, None));
    let issued = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(issued.kind, RecordKind::GroupStateCertificate);
    assert_eq!(issued.version, host::ISSUED_CERTIFICATE_FORM);
    assert!(!issued.secret);
    assert_eq!(read_issued(&group, &issued.bytes, &host_public), (FIRST_HOST_NUMBER, vec![], vec![], true));
    assert_eq!(settle(&mut nodes), []);
    assert!(!members_ready(&nodes, FIRST_HOST_NUMBER), "nothing is sent before the record is written");

    assert!(!nodes[HOST].event_kinds().contains(&EVENT_KIND_READY));
    nodes[HOST].core.confirm_store(issued.store_id, Status::Ok.value(), 0).unwrap();
    let state = nodes[HOST].core.state();
    assert_eq!((state.ready, state.host_number), (true, Some(FIRST_HOST_NUMBER)));
    assert_eq!(settle(&mut nodes), []);
    assert!(nodes[HOST].event_kinds().contains(&EVENT_KIND_READY));
    assert!(members_ready(&nodes, FIRST_HOST_NUMBER));
    for member in [FIRST, SECOND] {
        assert!(nodes[member].event_kinds().contains(&EVENT_KIND_READY));
    }
}

#[test]
fn a_certificate_whose_record_is_not_written_is_not_sent_and_the_next_one_is() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = host_with_record_waiting(&mut memories);
    let failed = records_with(&mut nodes[HOST].core, Status::StorageFailed);
    assert_eq!(failed.len(), 1);
    assert_eq!(settle(&mut nodes), []);
    assert!(!members_ready(&nodes, FIRST_HOST_NUMBER));

    nodes[HOST].core.certify_group_state(LATER).unwrap();
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(written.len(), 1);
    let host_public = nodes[HOST].public.clone();
    assert_eq!(read_issued(&group, &written[0].bytes, &host_public).0, SECOND_HOST_NUMBER);
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, SECOND_HOST_NUMBER));
}

#[test]
fn the_host_suspends_a_member_and_lifts_the_suspension_in_new_certificates() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, FIRST_HOST_NUMBER));
    for node in &mut nodes {
        node.event_kinds();
    }
    let first = nodes[FIRST].device();
    let host_public = nodes[HOST].public.clone();

    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    // Nothing is in force before the certificate is issued: signed, and its record confirmed.
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, []);
    assert!(!host_holds_suspended(&nodes, &first));
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, [Event::SuspensionChanged { device: first, suspended: true }]);
    assert!(host_holds_suspended(&nodes, &first));
    assert_eq!(
        read_issued(&group, &written[0].bytes, &host_public),
        (SECOND_HOST_NUMBER, vec![FIRST_LINE], vec![], true)
    );
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, SECOND_HOST_NUMBER));
    assert!(nodes[FIRST].core.state().suspended);
    let second = nodes[SECOND].device();
    assert_eq!(
        nodes[FIRST].core.open_transfer(LATER, second.as_bytes(), TEST_TRANSFER_LENGTH, TEST_PROTOCOL),
        Err(Status::Suspended)
    );
    for node in [SECOND, HOST] {
        let slot = slot_of(&nodes[node].core, &first);
        assert!(nodes[node].core.peer_table[slot].peer.as_ref().unwrap().marks.suspended, "node {node}");
    }

    nodes[HOST].core.cancel_suspension(LATER, first.as_bytes()).unwrap();
    nodes[HOST].events.clear();
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, []);
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, [Event::SuspensionChanged { device: first, suspended: false }]);
    assert_eq!(read_issued(&group, &written[0].bytes, &host_public), (THIRD_HOST_NUMBER, vec![], vec![], true));
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, THIRD_HOST_NUMBER));
    assert!(!nodes[FIRST].core.state().suspended);
}

#[test]
fn a_member_suspended_in_an_earlier_session_sends_nothing_until_a_later_certificate_and_the_host_takes_nothing() {
    let limits = Limits {
        max_open_transfers: OPEN_TRANSFERS,
        max_queued_packets: OPEN_TRANSFERS,
        receive_window: RECEIVE_WINDOW,
        ..*host_config().limits()
    };
    let config = Config::new(&built_suites(), limits, KeyLocation::InLibrary, TRANSFER_LENGTH).unwrap();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = host_with_record_waiting_of(&mut memories, config);
    records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(settle(&mut nodes), []);
    let (first, host) = (nodes[FIRST].device(), nodes[HOST].device());
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(settle(&mut nodes), []);
    assert!(nodes[FIRST].core.state().suspended);

    // The member begins a new session and takes that of the host, and no group state certificate in it yet.
    nodes[FIRST].core.start_session(LATER).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    for announced in collect(&mut nodes) {
        if announced.from == FIRST && reaches(&nodes, &announced, HOST) {
            give_to(&mut nodes, HOST, FIRST, &announced.bytes).unwrap();
        }
    }
    let answers = collect(&mut nodes);
    let announcement = answers.first().unwrap();
    assert!(announcement.from == HOST && reaches(&nodes, announcement, FIRST));
    assert_eq!(MessageKind::of_message(&announcement.bytes), Some(MessageKind::AddressedSessionAnnouncement));
    give_to(&mut nodes, FIRST, HOST, &announcement.bytes).unwrap();
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.suspended), (false, true));

    // The host takes no setup or data packet of the member it suspended, whatever the member holds: the
    // suspensions in force are its own.
    assert!(host_holds_suspended(&nodes, &first));
    let setup = PacketContent::Setup(SetupPacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        transfer_number: MIN_PACKET_NUMBER,
        max_transfer_length: TRANSFER_LENGTH,
        application_protocol: PROTOCOL,
    });
    let data = PacketContent::Data(DataPacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        transfer_number: MIN_PACKET_NUMBER,
        packet_number: MIN_PACKET_NUMBER,
        end_of_transfer: true,
        payload: PAYLOAD,
    });
    for content in [setup, data] {
        let packet = sealed_by(&mut nodes[FIRST].core, &host, &content);
        assert_eq!(give_to(&mut nodes, HOST, FIRST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[HOST].core), Rule::Suspension);
    }
    // Nor does the member send one: the certificate it holds, taken in the session before, names its line.
    let member = &mut nodes[FIRST].core;
    assert_eq!(member.open_transfer(LATER, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL), Err(Status::Suspended));
    let sent = member.send_data(LATER, host.as_bytes(), MIN_PACKET_NUMBER, MIN_PACKET_NUMBER, true, PAYLOAD);
    assert_eq!(sent, Err(Status::Suspended));

    // The same certificate, which the host gave again with its announcement, changes nothing once the member
    // takes it in the new session; a later one ends it.
    for answer in answers.iter().skip(1).filter(|answer| answer.from == HOST) {
        nodes[FIRST].take_events();
        confirm_records(&mut nodes[FIRST].core);
        give_to(&mut nodes, FIRST, HOST, &answer.bytes).unwrap();
    }
    nodes[HOST].event_kinds();
    assert_eq!(settle(&mut nodes), []);
    assert!(!nodes[HOST].event_kinds().contains(&EVENT_KIND_TRANSFER_OPENED), "the host opens no transfer of it");
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.suspended), (true, true));
    let member = &mut nodes[FIRST].core;
    assert_eq!(member.open_transfer(LATER, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL), Err(Status::Suspended));
    nodes[HOST].core.cancel_suspension(LATER, first.as_bytes()).unwrap();
    records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(settle(&mut nodes), []);
    let member = &mut nodes[FIRST].core;
    let number = member.open_transfer(LATER, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    member.send_data(LATER, host.as_bytes(), number, MIN_PACKET_NUMBER, true, PAYLOAD).unwrap();
    nodes[HOST].event_kinds();
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(nodes[HOST].event_kinds(), [EVENT_KIND_TRANSFER_OPENED, EVENT_KIND_PACKET_ACCEPTED]);
}

/// Whether the host holds the session of `device` as suspended.
fn host_holds_suspended(nodes: &[Node<'_>], device: &KeyReference) -> bool {
    let slot = slot_of(&nodes[HOST].core, device);
    nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap().marks.suspended
}

#[test]
fn a_suspension_whose_certificate_is_not_written_is_not_in_force_nor_certified_after() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    let first = nodes[FIRST].device();
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    let failed = records_with(&mut nodes[HOST].core, Status::StorageFailed);
    assert_eq!(failed.len(), 1);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, []);
    assert!(!host_holds_suspended(&nodes, &first));
    assert_eq!(nodes[HOST].core.state().host_number, Some(FIRST_HOST_NUMBER));
    // The next certificate has the sets in force, under a number not used before.
    nodes[HOST].core.certify_group_state(LATER).unwrap();
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    let host_public = nodes[HOST].public.clone();
    assert_eq!(read_issued(&group, &written[0].bytes, &host_public), (THIRD_HOST_NUMBER, vec![], vec![], true));
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, THIRD_HOST_NUMBER));
    assert!(!nodes[FIRST].core.state().suspended);
}

#[test]
fn a_spent_key_of_the_host_ends_its_session_also_without_room_for_the_record_of_the_next_one() {
    for update in [false, true] {
        let mut memories = memories(&host_config(), DEVICES);
        let (mut nodes, _) = hosted_nodes(&mut memories);
        assert_eq!(settle(&mut nodes), []);
        let first = nodes[FIRST].device();
        let slot = slot_of(&nodes[HOST].core, &first);
        let peer = nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap();
        if update {
            peer.update_owed = Some(TEST_GROUP_STATE_NUMBER);
        } else {
            peer.certificate_owed = true;
        }
        spend_key(&mut nodes, HOST, FIRST);
        let boot_count = nodes[HOST].core.state().boot_count.unwrap();
        fill_records(&mut nodes[HOST].core);
        assert!(is_without_session(&mut nodes[HOST].core));
        // The new session begins once the records are written, and the member is ready in it.
        confirm_records(&mut nodes[HOST].core);
        settle(&mut nodes);
        assert_eq!(nodes[HOST].core.state().boot_count, Some(boot_count.plus(1)));
        assert!(members_ready(&nodes, FIRST_HOST_NUMBER));
    }
}

#[test]
fn while_the_record_of_a_new_certificate_is_written_the_host_sends_the_one_issued_before() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, FIRST_HOST_NUMBER));
    let first = nodes[FIRST].device();
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    let lent = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(lent.kind, RecordKind::GroupStateCertificate);
    // A session owed a certificate gets the one issued before, not the one whose record is
    // being written.
    let slot = slot_of(&nodes[HOST].core, &first);
    nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap().certificate_owed = true;
    let passed = collect(&mut nodes);
    assert_eq!(passed.iter().map(|message| message.from).collect::<Vec<_>>(), [HOST; CERTIFICATE_PACKETS]);
    let host = nodes[HOST].address;
    // The member holds that one already: not a later certificate.
    assert_eq!(give(&mut nodes[FIRST].core, &host, &passed[0].bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::GroupStateNumber);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.host_number, state.suspended), (true, Some(FIRST_HOST_NUMBER), false));
    // Once its record is written, the new one goes to every session.
    nodes[HOST].core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.host_number, state.suspended), (true, Some(SECOND_HOST_NUMBER), true));
}

#[test]
fn a_suspension_whose_signature_is_cancelled_is_not_in_force_nor_certified_after() {
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host(&mut memory);
    records_with(&mut core, Status::Ok);
    while core.poll_event().unwrap().is_some() {}
    let member = reference(label::KEY_REFERENCE, &group.lines[usize::from(FIRST_LINE)].member_key);
    core.suspend_member(LATER, member.as_bytes()).unwrap();
    let cancelled = core.poll_signature_request().unwrap().unwrap().request_id;
    core.cancel_signature_request(cancelled).unwrap();
    assert_eq!(core.poll_event().unwrap(), None);
    assert!(!core.hosted_marks_of(FIRST_LINE).0);
    core.certify_group_state(LATER).unwrap();
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let written = records_with(&mut core, Status::Ok);
    assert_eq!(read_issued(&group, &written[0].bytes, &public), (THIRD_HOST_NUMBER, vec![], vec![], true));
    assert_eq!(core.poll_event().unwrap(), None);
    // A lifted suspension whose signature is cancelled: the member stays suspended, in force and
    // in the certificate after.
    let sign_next = |core: &mut Core<'_>| {
        let request = core.poll_signature_request().unwrap().unwrap();
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
        records_with(core, Status::Ok)
    };
    core.suspend_member(LATER, member.as_bytes()).unwrap();
    sign_next(&mut core);
    while core.poll_event().unwrap().is_some() {}
    assert!(core.hosted_marks_of(FIRST_LINE).0);
    core.cancel_suspension(LATER, member.as_bytes()).unwrap();
    let cancelled = core.poll_signature_request().unwrap().unwrap().request_id;
    core.cancel_signature_request(cancelled).unwrap();
    assert_eq!(core.poll_event().unwrap(), None);
    assert!(core.hosted_marks_of(FIRST_LINE).0);
    core.certify_group_state(LATER).unwrap();
    let written = sign_next(&mut core);
    let (_, suspended, revoked, _) = read_issued(&group, &written[0].bytes, &public);
    assert_eq!((suspended, revoked), (vec![FIRST_LINE], vec![]));
}

#[test]
fn a_cancelled_signature_leaves_a_key_revoked_since_the_last_certificate_signed_revoked() {
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host(&mut memory);
    // The second certificate is signed and its record waits when a key is found copied.
    records_with(&mut core, Status::Ok);
    core.certify_group_state(LATER).unwrap();
    sign_next(&mut core, &private, &group);
    core.revoke_copied_line(FIRST_LINE).unwrap();
    assert!(core.poll_signature_request().unwrap().is_none(), "the next is signed after the record of this one");
    assert_eq!(read_issued(&group, &records_with(&mut core, Status::Ok)[0].bytes, &public).0, SECOND_HOST_NUMBER);
    let cancelled = core.poll_signature_request().unwrap().unwrap().request_id;
    core.cancel_signature_request(cancelled).unwrap();
    core.certify_group_state(LATER).unwrap();
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let written = records_with(&mut core, Status::Ok);
    let certified = read_issued(&group, &written[0].bytes, &public);
    assert_eq!(certified, (THIRD_HOST_NUMBER.plus(1), vec![], vec![FIRST_LINE], true));
}

/// How far the first certificate of a group state is when a host function is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstCertificate {
    /// Its signature is not asked for yet.
    Drafted,
    /// The request for its signature is open.
    Requested,
    /// Signed; its record waits to be written.
    Signed,
    /// Its record is lent to the application.
    Lent,
}

#[test]
fn what_is_asked_before_the_first_certificate_is_issued_goes_into_the_next() {
    for stage in
        [FirstCertificate::Drafted, FirstCertificate::Requested, FirstCertificate::Signed, FirstCertificate::Lent]
    {
        let mut memory = Memory::new(&external_host_config(), 0);
        let (mut core, private, public, group) = external_host_unsigned(&mut memory);
        while core.poll_event().unwrap().is_some() {}
        let mut open = None;
        let mut lent = None;
        if stage != FirstCertificate::Drafted {
            let request = core.poll_signature_request().unwrap().unwrap();
            open = Some((request.request_id, request.signed_content.to_vec()));
        }
        if matches!(stage, FirstCertificate::Signed | FirstCertificate::Lent) {
            let (id, content) = open.take().unwrap();
            core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
        }
        if stage == FirstCertificate::Lent {
            lent = poll_record(&mut core);
        }
        let [first, second] = [FIRST_LINE, SECOND_LINE].map(|line| member_of(&group, line));
        core.suspend_member(LATER, first.as_bytes()).unwrap();
        core.suspend_member(LATER, second.as_bytes()).unwrap();
        core.cancel_suspension(LATER, first.as_bytes()).unwrap();
        core.certify_group_state(LATER).unwrap();
        assert_eq!(core.poll_event().unwrap(), None);
        assert!(!core.hosted_marks_of(SECOND_LINE).0, "{stage:?}: in force once issued");
        // The request open before is the one of the first certificate still.
        if let Some((id, content)) = open {
            core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
        }
        if let Some(lent) = lent {
            assert_eq!(read_issued(&group, &lent.bytes, &public), (FIRST_HOST_NUMBER, vec![], vec![], true));
            assert!(core.poll_signature_request().unwrap().is_none(), "the next waits for the first");
            core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
        } else {
            if stage == FirstCertificate::Drafted {
                sign_next(&mut core, &private, &group);
            }
            assert!(core.poll_signature_request().unwrap().is_none(), "the next waits for the first");
            let written = records_with(&mut core, Status::Ok);
            assert_eq!(written.len(), 1);
            let certificate = read_issued(&group, &written[0].bytes, &public);
            assert_eq!(certificate, (FIRST_HOST_NUMBER, vec![], vec![], true), "{stage:?}");
        }
        assert_eq!(core.poll_event().unwrap().unwrap().0, Event::Ready);
        assert_eq!(core.poll_event().unwrap(), None, "{stage:?}: the first suspends nobody");
        let next = issued_now(&mut core, &private, &public, &group);
        assert_eq!(next, [(SECOND_HOST_NUMBER, vec![SECOND_LINE], vec![])], "{stage:?}: all of it in one");
        let suspended = Event::SuspensionChanged { device: second, suspended: true };
        assert_eq!(core.poll_event().unwrap().unwrap().0, suspended);
    }
}

/// How the first certificate of a group state comes to nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstLost {
    /// The application cancels its signature.
    Cancelled,
    /// Its record is not written.
    NotStored,
}

/// The first certificate of `core`, still to be signed, comes to nothing as `lost` says, after
/// `meanwhile`.
fn lose_first<'m>(
    core: &mut Core<'m>,
    private: &[u8],
    group: &TestGroup,
    lost: FirstLost,
    meanwhile: impl Fn(&mut Core<'m>),
) {
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    if lost == FirstLost::Cancelled {
        meanwhile(core);
        core.cancel_signature_request(id).unwrap();
    } else {
        core.supply_signature(id, &sign(group.suite, private, &content)).unwrap();
        meanwhile(core);
        assert_eq!(records_with(core, Status::StorageFailed).len(), 1);
    }
}

#[test]
fn suspensions_that_waited_for_a_first_certificate_not_issued_go_with_it() {
    for lost in [FirstLost::Cancelled, FirstLost::NotStored] {
        for suspends_after in [true, false] {
            let mut memory = Memory::new(&external_host_config(), 0);
            let (mut core, private, public, group) = external_host_unsigned(&mut memory);
            let [first, second] = [FIRST_LINE, SECOND_LINE].map(|line| member_of(&group, line));
            lose_first(&mut core, &private, &group, lost, |core| {
                core.suspend_member(LATER, first.as_bytes()).unwrap();
            });
            assert!(core.poll_signature_request().unwrap().is_none(), "{lost:?}: nothing goes on by itself");
            assert!(!core.state().ready);
            // The next function begins with a first certificate again, which suspends nobody.
            let mut expected = vec![(SECOND_HOST_NUMBER, vec![], vec![])];
            if suspends_after {
                core.suspend_member(LATER, second.as_bytes()).unwrap();
                expected.push((THIRD_HOST_NUMBER, vec![SECOND_LINE], vec![]));
            } else {
                core.certify_group_state(LATER).unwrap();
            }
            assert_eq!(issued_now(&mut core, &private, &public, &group), expected, "{lost:?}");
        }
    }
}

#[test]
fn a_key_found_copied_before_the_first_certificate_is_issued_is_revoked_in_it_or_in_the_next() {
    // Before the signature: the first certificate revokes it and suspends nobody.
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host_unsigned(&mut memory);
    let second = member_of(&group, SECOND_LINE);
    core.poll_signature_request().unwrap().unwrap();
    core.suspend_member(LATER, second.as_bytes()).unwrap();
    core.revoke_copied_line(FIRST_LINE).unwrap();
    assert_eq!(
        issued_now(&mut core, &private, &public, &group),
        [(SECOND_HOST_NUMBER, vec![], vec![FIRST_LINE]), (THIRD_HOST_NUMBER, vec![SECOND_LINE], vec![FIRST_LINE])]
    );
    // While its record is written: the next one does.
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host(&mut memory);
    core.revoke_copied_line(FIRST_LINE).unwrap();
    assert!(core.poll_signature_request().unwrap().is_none(), "the next waits for the first");
    assert_eq!(
        issued_now(&mut core, &private, &public, &group),
        [(FIRST_HOST_NUMBER, vec![], vec![]), (SECOND_HOST_NUMBER, vec![], vec![FIRST_LINE])]
    );
    assert!(core.hosted_marks_of(FIRST_LINE).1);
    // If that record is not written, a first certificate with the revocation follows by itself, and
    // then the suspension that waited.
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host_unsigned(&mut memory);
    lose_first(&mut core, &private, &group, FirstLost::NotStored, |core| {
        core.suspend_member(LATER, second.as_bytes()).unwrap();
        core.revoke_copied_line(FIRST_LINE).unwrap();
    });
    assert_eq!(
        issued_now(&mut core, &private, &public, &group),
        [(SECOND_HOST_NUMBER, vec![], vec![FIRST_LINE]), (THIRD_HOST_NUMBER, vec![SECOND_LINE], vec![FIRST_LINE])]
    );
    // A first certificate whose signature is cancelled leaves nothing owed after it either.
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host_unsigned(&mut memory);
    lose_first(&mut core, &private, &group, FirstLost::Cancelled, |core| {
        core.suspend_member(LATER, second.as_bytes()).unwrap();
    });
    core.revoke_copied_line(FIRST_LINE).unwrap();
    assert_eq!(issued_now(&mut core, &private, &public, &group), [(SECOND_HOST_NUMBER, vec![], vec![FIRST_LINE])]);
}

#[test]
fn a_revocation_is_certified_when_the_record_before_it_is_not_written() {
    let mut memory = Memory::new(&external_host_config(), 0);
    let (mut core, private, public, group) = external_host(&mut memory);
    records_with(&mut core, Status::Ok);
    core.certify_group_state(LATER).unwrap();
    sign_next(&mut core, &private, &group);
    core.revoke_copied_line(FIRST_LINE).unwrap();
    assert_eq!(records_with(&mut core, Status::StorageFailed).len(), 1);
    // While its signature is asked for, the record that failed is not asked for again.
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    core.handle_timeout(LATER).unwrap();
    assert!(poll_record(&mut core).is_none());
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let issued = issued_now(&mut core, &private, &public, &group);
    assert_eq!(issued, [(THIRD_HOST_NUMBER, vec![], vec![FIRST_LINE])]);
}

#[test]
fn a_host_without_a_certificate_or_a_session_is_ready_only_with_both() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = host_with_record_waiting(&mut memories);
    let first = nodes[FIRST].device();
    let host = &mut nodes[HOST];
    while poll_message(&mut host.core).is_some() {}
    host.event_kinds();
    let boot_count = host.core.state().boot_count.unwrap();
    let deadline = host.core.session.unwrap().began + u64::from(TEST_SESSION_LIFETIME) * MILLISECONDS_PER_SECOND;
    fill_records(&mut host.core);
    assert_eq!(host.core.handle_timeout(deadline), Ok(()));
    assert!(is_without_session(&mut host.core));
    let state = host.core.state();
    assert_eq!((state.role, state.ready, state.boot_count), (Role::Host, false, Some(boot_count)));
    assert!(host.event_kinds().is_empty());
    let opened = host.core.open_transfer(deadline, first.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::NotReady));
    // The record of the certificate is written, and its place is that of the next session.
    records_with(&mut host.core, Status::Ok);
    let state = host.core.state();
    assert_eq!((state.ready, state.boot_count), (true, Some(boot_count.plus(1))));
    assert_eq!(host.event_kinds().iter().filter(|kind| **kind == EVENT_KIND_READY).count(), 1);
}

/// Confirms the records that wait in `host` with `written` for that of the boot count, and checks after each that
/// the host is not ready and says nothing of it, until its session starts.
fn confirm_until_started(host: &mut Node<'_>, other: KeyReference, written: Status) -> Vec<u32> {
    let mut kinds = Vec::new();
    loop {
        kinds.extend(host.event_kinds());
        if !kinds.contains(&EVENT_KIND_SESSION_STARTED) {
            assert!(!host.core.state().ready && !kinds.contains(&EVENT_KIND_READY), "{kinds:?}");
            let opened = host.core.open_transfer(LATER, other.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
            assert_eq!(opened, Err(Status::NotReady));
            let sent =
                host.core.send_data(LATER, other.as_bytes(), MIN_PACKET_NUMBER, MIN_PACKET_NUMBER, true, PAYLOAD);
            assert_eq!(sent, Err(Status::NotReady));
        }
        let Some(polled) = poll_record(&mut host.core) else { return kinds };
        let status = if polled.kind == RecordKind::BootCountAndSeed { written } else { Status::Ok };
        host.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
    }
}

#[test]
fn a_host_is_ready_once_in_a_session_and_not_before_the_session_starts() {
    for issued in [false, true] {
        let mut memories = memories(&host_config(), DEVICES);
        let (mut nodes, _) = host_with_record_waiting(&mut memories);
        let first = nodes[FIRST].device();
        let host = &mut nodes[HOST];
        if issued {
            records_with(&mut host.core, Status::Ok);
        }
        host.event_kinds();
        host.core.start_session(LATER).unwrap();
        assert!(confirm_until_started(host, first, Status::StorageFailed).is_empty(), "issued before: {issued}");
        host.core.start_session(LATER).unwrap();
        let kinds = confirm_until_started(host, first, Status::Ok);
        assert_eq!(kinds, [EVENT_KIND_SESSION_STARTED, EVENT_KIND_READY], "issued before: {issued}");
        assert!(host.core.state().ready);
    }
}

#[test]
fn a_host_with_a_key_outside_is_ready_once_the_announcement_of_its_session_is_signed() {
    for cancelled in [false, true] {
        let mut memory = Memory::new(&external_host_config(), 0);
        let (mut core, private, _, group) = external_host(&mut memory);
        records_with(&mut core, Status::Ok);
        assert!(core.state().ready);
        event_kinds_of(&mut core);
        core.start_session(LATER).unwrap();
        confirm_records(&mut core);
        let request = core.poll_signature_request().unwrap().unwrap();
        assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        assert!(!core.state().ready && event_kinds_of(&mut core).is_empty());
        if cancelled {
            core.cancel_signature_request(id).unwrap();
            assert!(!core.state().ready && event_kinds_of(&mut core).is_empty());
        } else {
            core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
            assert!(core.state().ready);
            assert_eq!(event_kinds_of(&mut core), [EVENT_KIND_SESSION_STARTED, EVENT_KIND_READY]);
        }
    }
}

#[test]
fn a_host_opens_no_transfer_before_it_issues_a_certificate() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = host_with_record_waiting(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    let first = nodes[FIRST].device();
    let open = |core: &mut Core<'_>| core.open_transfer(LATER, first.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(open(&mut nodes[HOST].core), Err(Status::NotReady));
    records_with(&mut nodes[HOST].core, Status::Ok);
    // Then it lacks only the room: the cores of these tests hold no transfer.
    assert_eq!(open(&mut nodes[HOST].core), Err(Status::Capacity));
}

#[test]
fn a_host_takes_a_transfer_and_answers_no_state_request_before_it_issues_a_certificate() {
    let limits = Limits {
        max_open_transfers: OPEN_TRANSFERS,
        max_queued_packets: OPEN_TRANSFERS,
        receive_window: RECEIVE_WINDOW,
        ..*host_config().limits()
    };
    let config = Config::new(&built_suites(), limits, KeyLocation::InLibrary, TRANSFER_LENGTH).unwrap();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = host_with_record_waiting_of(&mut memories, config);
    assert_eq!(settle(&mut nodes), []);
    nodes[HOST].event_kinds();
    let host = nodes[HOST].device();
    let first = &mut nodes[FIRST].core;
    let number = first.open_transfer(LATER, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    first.send_data(LATER, host.as_bytes(), number, MIN_PACKET_NUMBER, true, PAYLOAD).unwrap();
    assert_eq!(settle(&mut nodes), []);
    let events = nodes[HOST].event_kinds();
    assert!(!nodes[HOST].core.state().ready);
    assert_eq!(events, [EVENT_KIND_TRANSFER_OPENED, EVENT_KIND_PACKET_ACCEPTED]);
    // It has no certificate to put in a group state update packet (C.3).
    let request =
        PacketContent::StateRequest(StateRequestPacketContent { group_state_number: TEST_GROUP_STATE_NUMBER });
    let request = sealed_by(&mut nodes[FIRST].core, &host, &request);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &request), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::None);
    assert!(poll_message(&mut nodes[HOST].core).is_none());
}

#[test]
fn a_host_reports_ready_once_in_each_session_it_begins() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    let host = &mut nodes[HOST].core;
    let mut version = host.state().state_version;
    while host.poll_event().unwrap().is_some() {}
    for _ in 0..DEVICES {
        host.start_session(LATER).unwrap();
        assert!(!host.state().ready);
        records_with(host, Status::Ok);
        assert!(host.state().ready);
        let mut ready = 0;
        while let Some((event, state_version)) = host.poll_event().unwrap() {
            assert!((version..=version + 1).contains(&state_version));
            version = state_version;
            ready += u32::from(event == Event::Ready);
        }
        assert_eq!(ready, 1);
        assert_eq!(host.state().state_version, version);
    }
}

#[test]
fn a_suspended_member_that_stops_is_neither_ready_nor_suspended() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    let first = nodes[FIRST].device();
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(settle(&mut nodes), []);
    let state = nodes[FIRST].core.state();
    assert!(state.ready && state.suspended);
    nodes[FIRST].core.stop(StopReason::OwnKeyCopied).unwrap();
    let state = nodes[FIRST].core.state();
    assert_eq!((state.role, state.ready, state.suspended), (Role::Stopped, false, false));
}

#[test]
fn a_suspension_that_changes_nothing_still_certifies_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    let first = nodes[FIRST].device();
    nodes[HOST].event_kinds();
    nodes[HOST].core.cancel_suspension(LATER, first.as_bytes()).unwrap();
    assert!(nodes[HOST].event_kinds().is_empty(), "no suspension changed");
    let host_public = nodes[HOST].public.clone();
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(read_issued(&group, &written[0].bytes, &host_public), (SECOND_HOST_NUMBER, vec![], vec![], true));
}

#[test]
fn one_record_waiting_holds_the_latest_certificate_and_its_confirmation_sends_that_one() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    let first = nodes[FIRST].device();
    let host_public = nodes[HOST].public.clone();
    // Two certificates before the record is polled: one record, of the later.
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    nodes[HOST].core.cancel_suspension(LATER, first.as_bytes()).unwrap();
    let lent = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(read_issued(&group, &lent.bytes, &host_public), (THIRD_HOST_NUMBER, vec![], vec![], true));
    assert!(poll_record(&mut nodes[HOST].core).is_none());
    // One asked for while that record waits for its confirmation is written after it: each record
    // confirmed sends the certificate it holds.
    nodes[HOST].core.certify_group_state(LATER).unwrap();
    nodes[HOST].core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, THIRD_HOST_NUMBER));
    let fourth = THIRD_HOST_NUMBER.plus(1);
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(read_issued(&group, &written[0].bytes, &host_public).0, fourth);
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, fourth));
}

#[test]
fn a_certificate_signed_while_the_table_of_records_is_full_is_written_once_it_has_room() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    let core = &mut nodes[HOST].core;
    // New sessions fill the table with records of their boot counts.
    let mut rounds = Rounds::default();
    while StoreQueue::has_room(core.store_table, 1) {
        rounds.begin();
        core.start_session(LATER).unwrap();
    }
    core.certify_group_state(LATER).unwrap();
    let written = records_with(core, Status::Ok);
    let issued: Vec<&Polled> =
        written.iter().filter(|polled| polled.kind == RecordKind::GroupStateCertificate).collect();
    assert_eq!(issued.len(), 1);
    let host_public = nodes[HOST].public.clone();
    assert_eq!(read_issued(&group, &issued[0].bytes, &host_public).0, SECOND_HOST_NUMBER);
}

#[test]
fn host_functions_refuse_what_is_not_theirs() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    let host = nodes[HOST].device();
    let stranger = KeyReference::new(&vec![u8::MAX; first_suite().lengths().hash]).unwrap();
    let short = &host.as_bytes()[1..];
    nodes[HOST].event_kinds();
    for member in [host.as_bytes(), stranger.as_bytes(), short] {
        assert_eq!(nodes[HOST].core.suspend_member(LATER, member), Err(Status::InvalidArgument));
        assert_eq!(nodes[HOST].core.cancel_suspension(LATER, member), Err(Status::InvalidArgument));
    }
    assert!(nodes[HOST].event_kinds().is_empty());
    // A group member is not the host.
    let first = nodes[FIRST].device();
    assert_eq!(nodes[SECOND].core.suspend_member(LATER, first.as_bytes()), Err(Status::NotHost));
    assert_eq!(nodes[SECOND].core.cancel_suspension(LATER, first.as_bytes()), Err(Status::NotHost));
    assert_eq!(nodes[SECOND].core.certify_group_state(LATER), Err(Status::NotHost));

    // Before its first session, a core takes no host function; after wiping, none.
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, _) = keyed_core(&mut memory, host_config());
    assert_eq!(core.certify_group_state(LATER), Err(Status::WrongState));
    core.wipe().unwrap();
    assert_eq!(core.certify_group_state(LATER), Err(Status::WrongState));
}

#[test]
fn the_largest_host_number_certifies_nothing_more() {
    let mut memory = Memory::new(&host_config(), 0);
    let (mut core, public) = keyed_core(&mut memory, host_config());
    let group = group_with_host(&public);
    let mut records = group.host_records();
    let private = device_private(&core);
    records.push((
        RecordKind::GroupStateCertificate,
        issued_record(&group, &CertificateFields::of(&group, Number::LAST), &private),
    ));
    for (kind, bytes) in records {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    assert_eq!(core.state().host_number, Some(Number::LAST));
    event_kinds_of(&mut core);
    assert_eq!(core.certify_group_state(LATER), Err(Status::NumberExhausted));
    let member = group.key_reference(&group.lines[usize::from(FIRST_LINE)].member_key);
    assert_eq!(core.suspend_member(LATER, &member), Err(Status::NumberExhausted));
    assert!(event_kinds_of(&mut core).is_empty());
    assert!(poll_record(&mut core).is_none());
    assert_eq!(core.state().host_number, Some(Number::LAST));
}

#[test]
fn after_a_restart_the_host_certifies_above_the_number_it_wrote() {
    let config = host_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    assert!(core.generate_device_key(suite).is_err(), "the seed of the startup is stored first");
    store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    let key = store_next(&mut core);
    let public = core.device_public_key().unwrap().to_vec();
    let group = group_with_host(&public);
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    let written = records_with(&mut core, Status::Ok);
    let of_kind = |kind| written.iter().find(|polled: &&Polled| polled.kind == kind).unwrap().bytes.clone();
    let (seed, issued) = (of_kind(RecordKind::BootCountAndSeed), of_kind(RecordKind::GroupStateCertificate));
    let member = reference(label::KEY_REFERENCE, &group.lines[usize::from(FIRST_LINE)].member_key);
    core.suspend_member(LATER, member.as_bytes()).unwrap();
    let second = records_with(&mut core, Status::Ok);
    assert_eq!(read_issued(&group, &second[0].bytes, &public), (SECOND_HOST_NUMBER, vec![FIRST_LINE], vec![], true));

    // A restart that finds the record of the first certificate, as if the second was lost on the
    // way: the next one is above the first, and never the second again with other sets.
    let config = host_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::BootCountAndSeed, &seed, SESSION_LOAD_PART).unwrap();
    load(&mut core, RecordKind::DeviceKey, &key.bytes, SESSION_LOAD_PART).unwrap();
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load(&mut core, RecordKind::GroupStateCertificate, &issued, SESSION_LOAD_PART).unwrap();
    core.start_session(START).unwrap();
    assert_eq!(core.state().host_number, Some(FIRST_HOST_NUMBER));
    confirm_records(&mut core);
    core.certify_group_state(LATER).unwrap();
    let after = records_with(&mut core, Status::Ok);
    assert_eq!(read_issued(&group, &after[0].bytes, &public), (SECOND_HOST_NUMBER, vec![], vec![], true));

    // A restart that finds the record of the second: the next one certifies its sets again.
    let config = host_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::BootCountAndSeed, &seed, SESSION_LOAD_PART).unwrap();
    load(&mut core, RecordKind::DeviceKey, &key.bytes, SESSION_LOAD_PART).unwrap();
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load(&mut core, RecordKind::GroupStateCertificate, &second[0].bytes, SESSION_LOAD_PART).unwrap();
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    core.certify_group_state(LATER).unwrap();
    let after = records_with(&mut core, Status::Ok);
    assert_eq!(read_issued(&group, &after[0].bytes, &public), (THIRD_HOST_NUMBER, vec![FIRST_LINE], vec![], true));
}

#[test]
fn the_first_certificate_is_issued_without_room_for_the_event_of_the_readiness() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = host_with_record_waiting(&mut memories);
    nodes[HOST].take_events();
    fill_events(&mut nodes[HOST].core);
    records_with(&mut nodes[HOST].core, Status::Ok);
    let state = nodes[HOST].core.state();
    assert_eq!((state.ready, state.host_number), (true, Some(FIRST_HOST_NUMBER)));
    let filled = nodes[HOST].core.event_table.len();
    nodes[HOST].events.clear();
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events.split_off(filled), [Event::Ready]);
}

#[test]
fn ready_in_a_new_session_waits_for_room_in_the_table_of_events_and_nothing_fails() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    nodes[HOST].take_events();
    let core = &mut nodes[HOST].core;
    while core.events.has_room(core.event_table) {
        core.report(Event::HostLost).unwrap();
    }
    while core.poll_log().unwrap().is_some() {}
    core.start_session(LATER).unwrap();
    records_with(core, Status::Ok);
    while let Some(record) = core.poll_log().unwrap() {
        assert_eq!(record.status, Status::Ok);
    }
    let mut ready = 0;
    while let Some((event, _)) = core.poll_event().unwrap() {
        ready += u32::from(event == Event::Ready);
    }
    assert_eq!((ready, core.state().ready), (1, true));
}

#[test]
fn a_certificate_is_issued_at_once_and_reported_when_the_table_of_events_has_room() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    nodes[HOST].take_events();
    nodes[HOST].events.clear();
    let first = nodes[FIRST].device();
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    fill_events(&mut nodes[HOST].core);
    records_with(&mut nodes[HOST].core, Status::Ok);
    assert!(host_holds_suspended(&nodes, &first));
    assert_eq!(nodes[HOST].core.state().host_number, Some(SECOND_HOST_NUMBER));
    // As the application takes the events, the table has room for its own.
    nodes[HOST].take_events();
    assert!(nodes[HOST].events.contains(&Event::SuspensionChanged { device: first, suspended: true }));
}

#[test]
fn a_certificate_that_is_not_written_undoes_nothing_of_the_one_written_before_it() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    assert_eq!(settle(&mut nodes), []);
    let (first, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    // The later one is asked for while the record of the earlier is being written.
    nodes[HOST].core.suspend_member(LATER, first.as_bytes()).unwrap();
    let lent = poll_record(&mut nodes[HOST].core).unwrap();
    nodes[HOST].core.suspend_member(LATER, second.as_bytes()).unwrap();
    nodes[HOST].core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    let failed = records_with(&mut nodes[HOST].core, Status::StorageFailed);
    assert_eq!(failed.len(), 1);
    let public = nodes[HOST].public.clone();
    let later = read_issued(&group, &failed[0].bytes, &public);
    assert_eq!(later, (THIRD_HOST_NUMBER, vec![FIRST_LINE, SECOND_LINE], vec![], true));
    // The host acts on what is written, and sent it.
    let suspended = |nodes: &[Node<'_>]| {
        [FIRST_LINE, SECOND_LINE]
            .map(|line| (nodes[HOST].core.hosted_marks_of(line).0, nodes[usize::from(line)].core.state().suspended))
    };
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(suspended(&nodes), [(true, true), (false, false)]);
    assert!(members_ready(&nodes, SECOND_HOST_NUMBER));
    // The record that failed is asked for again, the same.
    nodes[HOST].core.handle_timeout(LATER).unwrap();
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].bytes, failed[0].bytes);
    assert_eq!(settle(&mut nodes), []);
    assert_eq!(suspended(&nodes), [(true, true), (true, true)]);
    assert!(members_ready(&nodes, THIRD_HOST_NUMBER));
}

/// The bytes of the records of certificates of the host among `polled`.
fn certificates_in(polled: &[Polled]) -> Vec<Vec<u8>> {
    polled
        .iter()
        .filter(|polled| polled.kind == RecordKind::GroupStateCertificate)
        .map(|polled| polled.bytes.clone())
        .collect()
}

/// Checks that a host has a certificate whose record failed written again once it goes through `occasion`:
/// the first one, and one that revokes a key, which no function asked for.
fn certificates_not_written_are_written_at(occasion: fn(&mut Core<'_>)) {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = host_with_record_waiting(&mut memories);
    let failed = records_with(&mut nodes[HOST].core, Status::StorageFailed);
    assert!(!nodes[HOST].core.state().ready);
    occasion(&mut nodes[HOST].core);
    let written = records_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(certificates_in(&written), certificates_in(&failed));
    assert_eq!(settle(&mut nodes), []);
    assert!(members_ready(&nodes, FIRST_HOST_NUMBER));

    nodes[HOST].core.revoke_copied_line(FIRST_LINE).unwrap();
    nodes[HOST].core.advance_and_log();
    assert_eq!(records_with(&mut nodes[HOST].core, Status::StorageFailed).len(), 1);
    occasion(&mut nodes[HOST].core);
    let written = certificates_in(&records_with(&mut nodes[HOST].core, Status::Ok));
    let public = nodes[HOST].public.clone();
    let revoking = (SECOND_HOST_NUMBER, vec![], vec![FIRST_LINE], true);
    assert_eq!(written.iter().map(|record| read_issued(&group, record, &public)).collect::<Vec<_>>(), [revoking]);
    assert_eq!(nodes[HOST].core.state().host_number, Some(SECOND_HOST_NUMBER));
}

#[test]
fn a_certificate_whose_record_fails_is_written_at_a_later_time() {
    certificates_not_written_are_written_at(|core| core.handle_timeout(LATER).unwrap());
}

#[test]
fn a_certificate_whose_record_fails_is_written_in_a_new_session() {
    certificates_not_written_are_written_at(|core| core.start_session(LATER).unwrap());
}

/// Devices of a group whose host reports more events than the smallest table holds when it suspends
/// every group member at once.
const DEVICES_OF_A_LARGER_GROUP: usize = 5;

#[test]
fn a_certificate_that_changes_more_than_the_table_of_events_holds_is_in_force_whole() {
    let limits = Limits { max_queued_outputs: MIN_QUEUED_OUTPUTS, ..*host_config().limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES_OF_A_LARGER_GROUP);
    let mut nodes = nodes_in(&mut memories, config);
    let group = group_of(&nodes, HOST_LINE);
    host_starts(&mut nodes[HOST].core, &group);
    records_with(&mut nodes[HOST].core, Status::Ok);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].core.state().host_number, Some(FIRST_HOST_NUMBER));
    nodes[HOST].events.clear();
    // One certificate suspends every group member; each asked for takes the next host number.
    let lines: Vec<LineIndex> = LineIndex::all_of(group.line_count()).filter(|line| *line != HOST_LINE).collect();
    let members: Vec<KeyReference> = lines.iter().map(|line| member_of(&group, *line)).collect();
    assert!(members.len() > usize::try_from(MIN_QUEUED_OUTPUTS).unwrap());
    fill_events(&mut nodes[HOST].core);
    let waiting = nodes[HOST].core.event_table.len();
    for member in &members {
        nodes[HOST].core.suspend_member(LATER, member.as_bytes()).unwrap();
    }
    records_with(&mut nodes[HOST].core, Status::Ok);
    let last_asked = FIRST_HOST_NUMBER.plus(u32::try_from(members.len()).unwrap());
    assert_eq!(nodes[HOST].core.state().host_number, Some(last_asked));
    for line in &lines {
        assert_eq!(nodes[HOST].core.hosted_marks_of(*line), (true, false));
    }
    // A later certificate that is not written changes nothing of that, and the events go on.
    nodes[HOST].core.cancel_suspension(LATER, members[0].as_bytes()).unwrap();
    records_with(&mut nodes[HOST].core, Status::StorageFailed);
    nodes[HOST].take_events();
    let suspended: Vec<Event> =
        members.iter().map(|device| Event::SuspensionChanged { device: *device, suspended: true }).collect();
    assert_eq!(nodes[HOST].events.split_off(waiting), suspended);
    assert_eq!(nodes[HOST].core.state().host_number, Some(last_asked));
    // Written after all, it takes the place of the one before, and only the difference is reported.
    nodes[HOST].core.handle_timeout(LATER).unwrap();
    records_with(&mut nodes[HOST].core, Status::Ok);
    nodes[HOST].events.clear();
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, [Event::SuspensionChanged { device: members[0], suspended: false }]);
}

#[test]
fn an_external_device_key_is_asked_to_sign_the_certificate() {
    let config =
        config_with(Limits { max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() }, KeyLocation::External);
    let mut memory = Memory::new(&config, 0);
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(&mut memory, config, &public);
    let group = group_with_host(&public);
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    // The own announcement is asked first, then the certificate.
    let announcement = core.poll_signature_request().unwrap().unwrap();
    assert_eq!(announcement.message_kind, MessageKind::SessionAnnouncement);
    let (id, content) = (announcement.request_id, announcement.signed_content.to_vec());
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let request = core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::GroupStateCertificate);
    assert_eq!(request.purpose, super::certify::PURPOSE_CERTIFICATE);
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    assert!(poll_record(&mut core).is_none(), "nothing is written before it is signed");
    let other = sign(group.suite, &private, b"other content");
    assert_eq!(core.supply_signature(id, &other), Err(Status::InvalidArgument));
    assert_eq!(core.last_error().unwrap().rule, Rule::Signature);
    assert_eq!(core.cancel_signature_request(id.wrapping_add(1)), Err(Status::InvalidArgument));
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let written = records_with(&mut core, Status::Ok);
    assert_eq!(read_issued(&group, &written[0].bytes, &public), (FIRST_HOST_NUMBER, vec![], vec![], true));

    // A request superseded by another certificate is closed; a cancelled one issues nothing.
    core.certify_group_state(LATER).unwrap();
    let first_request = core.poll_signature_request().unwrap().unwrap().request_id;
    core.certify_group_state(LATER).unwrap();
    let second_request = core.poll_signature_request().unwrap().unwrap();
    let (second_id, second_content) = (second_request.request_id, second_request.signed_content.to_vec());
    assert_ne!(first_request, second_id);
    let signature = sign(group.suite, &private, &second_content);
    assert_eq!(core.supply_signature(first_request, &signature), Err(Status::InvalidArgument));
    assert_eq!(core.cancel_signature_request(second_id), Ok(()));
    assert!(poll_record(&mut core).is_none());
    assert_eq!(core.state().host_number, Some(FIRST_HOST_NUMBER), "the certificate issued before stays");
    assert_eq!(core.supply_signature(second_id, &signature), Err(Status::InvalidArgument));
}

#[test]
fn a_host_with_its_key_in_the_library_asks_nobody_to_sign_its_first_certificate() {
    let config = host_config();
    let mut memory = Memory::new(&config, 0);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    assert!(core.generate_device_key(u32::from(first_suite().value())).is_err());
    let seed = store_next(&mut core);
    core.generate_device_key(u32::from(first_suite().value())).unwrap();
    take_records_again(&mut core);
    let key = store_next(&mut core);
    let public = core.device_public_key().unwrap().to_vec();
    let group = group_with_host(&public);
    // Started again with its group state, but without a certificate of its own.
    let mut memory = Memory::new(&config, 0);
    let mut started = memory.core(config);
    let core = &mut started;
    load(core, RecordKind::BootCountAndSeed, &seed.bytes, SESSION_LOAD_PART).unwrap();
    load(core, RecordKind::DeviceKey, &key.bytes, SESSION_LOAD_PART).unwrap();
    for (kind, bytes) in group.host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    // The application asks for signature requests before it writes the record of the startup.
    assert!(core.poll_signature_request().unwrap().is_none());
    let boot = poll_record(core).unwrap();
    assert_eq!(boot.kind, RecordKind::BootCountAndSeed);
    assert!(core.poll_signature_request().unwrap().is_none());
    core.confirm_store(boot.store_id, Status::Ok.value(), 0).unwrap();
    // The core signs the certificate itself, and asks at once to write it.
    let issued = poll_record(core).unwrap();
    assert_eq!(issued.kind, RecordKind::GroupStateCertificate);
    assert_eq!(read_issued(&group, &issued.bytes, &public), (FIRST_HOST_NUMBER, vec![], vec![], true));
}

#[test]
fn a_host_that_stops_signs_no_certificate_it_asked_to_be_signed() {
    let config =
        config_with(Limits { max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() }, KeyLocation::External);
    let mut memory = Memory::new(&config, 0);
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(&mut memory, config, &public);
    let group = group_with_host(&public);
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    let announcement = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (announcement.request_id, announcement.signed_content.to_vec());
    core.supply_signature(id, &sign(group.suite, &private, &content)).unwrap();
    let request = core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.message_kind, MessageKind::GroupStateCertificate);
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    core.stop(StopReason::OwnKeyCopied).unwrap();
    assert!(!matches!(core.poll_signature_request(), Ok(Some(_))), "nothing is asked to be signed");
    assert!(core.supply_signature(id, &sign(group.suite, &private, &content)).is_err());
    assert!(poll_record(&mut core).is_none(), "no certificate is written");
}

#[test]
fn a_certificate_written_from_bitmaps_is_the_one_written_from_its_sets() {
    let line_count = MAX_MEMBERS;
    let bitmap_bytes = bitmap_length(line_count);
    let host = LineIndex::LAST;
    // Sets that take each form: a few lines apart, one run, every other line.
    let few: Vec<u16> = vec![FIRST_LINE.get(), LINES_APART, LINES_APART.checked_mul(LINES_APART).unwrap()];
    let run: Vec<u16> = (LINES_APART..LINES_APART.checked_mul(LINES_APART).unwrap()).collect();
    let every_other: Vec<u16> = (0..host.get()).step_by(usize::from(LINES_APART)).collect();
    let group = TestGroup::new(first_suite(), &[vec![0; first_suite().lengths().device_key]], LineIndex::FIRST);
    for (suspended, revoked) in [(&few, &run), (&run, &every_other), (&every_other, &few)] {
        let bitmap = |indexes: &[u16]| {
            let mut bitmap = vec![0; bitmap_bytes];
            for index in indexes {
                host::set_bit(&mut bitmap, LineIndex::of(*index), true).unwrap();
            }
            bitmap
        };
        let (suspended_set, revoked_set) = (line_set_bytes(suspended, line_count), line_set_bytes(revoked, line_count));
        let certificate = GroupStateCertificate {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: group.suite,
            group: group.group(),
            group_state_number: group.group_state_number,
            host,
            host_number: FIRST_HOST_NUMBER,
            suspended: LineSet::read(&mut Reader::new(&suspended_set)).unwrap(),
            revoked: LineSet::read(&mut Reader::new(&revoked_set)).unwrap(),
            tail: &[],
            host_signature: &[],
        };
        let mut expected = Bytes::default();
        certificate.write_to_be_signed(&mut expected).unwrap();
        let mut written = Bytes::default();
        certificate
            .write_to_be_signed_with_bitmaps(&mut written, &bitmap(suspended), &bitmap(revoked), line_count)
            .unwrap();
        assert_eq!(written.0, expected.0);
        // The host is in neither set.
        let mut with_host = bitmap(suspended);
        host::set_bit(&mut with_host, host, true).unwrap();
        assert!(
            certificate
                .write_to_be_signed_with_bitmaps(&mut Bytes::default(), &with_host, &bitmap(revoked), line_count)
                .is_err()
        );
        assert!(
            certificate
                .write_to_be_signed_with_bitmaps(&mut Bytes::default(), &bitmap(suspended), &with_host, line_count)
                .is_err()
        );
    }
}

/// The bytes of the line set of `indexes` in a group state of `line_count` lines.
fn line_set_bytes(indexes: &[u16], line_count: u16) -> Vec<u8> {
    let mut bytes = Bytes::default();
    encode_line_set(&mut bytes, &LineIndex::each_of(indexes), line_count).unwrap();
    bytes.0
}

/// Lines apart enough that a list of them forms no run.
const LINES_APART: u16 = 3;

// ---------------------------------------------------------------------------------------------
// Helpers.

/// A transfer length and protocol of these tests.
const TEST_TRANSFER_LENGTH: u32 = 4;
const TEST_PROTOCOL: u16 = 1;

/// The test group of three lines with `public` on the host's line.
pub(super) fn group_with_host(public: &[u8]) -> TestGroup {
    let suite = first_suite();
    let members: Vec<Vec<u8>> = (0..DEVICES)
        .map(|line| {
            if line == usize::from(HOST_LINE) {
                public.to_vec()
            } else {
                vec![u8::try_from(line).unwrap().wrapping_add(1); suite.lengths().device_key]
            }
        })
        .collect();
    TestGroup::new(suite, &members, HOST_LINE)
}

/// The configuration of a host whose device key is held outside the library.
fn external_host_config() -> Config {
    config_with(Limits { max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() }, KeyLocation::External)
}

/// A host whose device key is held outside the library, with its announcement and its first
/// certificate signed and the record of that certificate waiting; its device key and its group.
fn external_host(memory: &mut Memory) -> (Core<'_>, Vec<u8>, Vec<u8>, TestGroup) {
    let (mut core, private, public, group) = external_host_unsigned(memory);
    sign_next(&mut core, &private, &group);
    (core, private, public, group)
}

/// As [`external_host`], with its first certificate still to be signed: its signature not asked for
/// yet.
fn external_host_unsigned(memory: &mut Memory) -> (Core<'_>, Vec<u8>, Vec<u8>, TestGroup) {
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(memory, external_host_config(), &public);
    let group = group_with_host(&public);
    for (kind, bytes) in group.host_records() {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    sign_next(&mut core, &private, &group);
    (core, private, public, group)
}

/// Opens the next signature request of `core` and gives the signature it asks for.
fn sign_next(core: &mut Core<'_>, private: &[u8], group: &TestGroup) {
    let request = core.poll_signature_request().unwrap().unwrap();
    let (id, content) = (request.request_id, request.signed_content.to_vec());
    core.supply_signature(id, &sign(group.suite, private, &content)).unwrap();
}

/// The certificates `core` signs and writes until it asks for no signature more: number, suspended
/// and revoked lines of each.
fn issued_now(
    core: &mut Core<'_>,
    private: &[u8],
    public: &[u8],
    group: &TestGroup,
) -> Vec<(Number, Vec<LineIndex>, Vec<LineIndex>)> {
    let (mut issued, mut rounds) = (Vec::new(), Rounds::default());
    loop {
        rounds.begin();
        for polled in records_with(core, Status::Ok) {
            let (number, suspended, revoked, verifies) = read_issued(group, &polled.bytes, public);
            assert!(verifies);
            issued.push((number, suspended, revoked));
        }
        let Some(request) = core.poll_signature_request().unwrap() else { return issued };
        let (id, content) = (request.request_id, request.signed_content.to_vec());
        core.supply_signature(id, &sign(group.suite, private, &content)).unwrap();
    }
}

/// The key reference of line `line` of `group`.
fn member_of(group: &TestGroup, line: LineIndex) -> KeyReference {
    reference(label::KEY_REFERENCE, &group.lines[usize::from(line)].member_key)
}

/// Signs `content` with the device key `private`.
pub(super) fn sign(suite: CipherSuite, private: &[u8], content: &[u8]) -> Vec<u8> {
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let mut signature = vec![0; suite.lengths().device_signature];
    crypto.sign(Signer::Device, private, &[content], &randomness, &mut signature).unwrap();
    signature
}

/// The kinds of the events `core` reported.
fn event_kinds_of(core: &mut Core<'_>) -> Vec<u32> {
    super::unit_session_support::event_kinds(core)
}
