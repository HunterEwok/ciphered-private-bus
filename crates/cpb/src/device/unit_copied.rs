// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of copied keys (format 7.3, 9.8, 9.14; `api.md` 5.2 and Appendix A.4): evidence made
//! from two sessions of one device under one boot count, taken from a device or from the host,
//! and about the own key; the records of each slot, written, failed and given back.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits};
use super::copied::{EVIDENCE_FORM, REFERENCE_FORM, reference_record_length};
use super::events::Event;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::records::{ONLY_INDEX, RECORD_HEADER_LENGTH};
use super::store::{StoreContent, StoreQueue};
use super::transmit::{Destination, TransportAddress};
use super::unit_group_support::{Bytes, EPOCH_STEP, TestGroup, key_pair_from};
use super::unit_manage_support::*;
use super::unit_packets_support::{CERTIFICATE_PACKETS, device_private, sealed_by};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, poll_message};
use super::unit_state::confirm_with;
use super::unit_support::*;
use super::{AddressSlot, CopiedSlot, EventSlot, KeyReference, LogRecord, QueueSlot, StoreSlot, TakenSessionSlot};
use crate::codec::{
    AddressedSessionAnnouncement, AnnouncedSession, Announcement, AnnouncementWithLine, AnyMessage, CopiedKeyEvidence,
    Element, EvidencePacketContent, LineIndex, MAX_TAIL_LENGTH, MESSAGE_HEADER_LENGTH, Number, OWN_MINOR_VERSION,
    PacketContent, REGISTERED_SUITES, SessionAnnouncement,
};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::tests::sign_signed;
use crate::status::Status;

/// The copied keys a core of these tests keeps.
pub(super) const TEST_COPIED_KEYS: u32 = 2;
/// The slot the first evidence takes.
pub(super) const FIRST_SLOT: u32 = 0;
/// One slot for the keys of other devices.
const ONE_SLOT: u32 = 1;
/// The slot of evidence about the own key: after the `max_copied_keys` slots for other keys.
const OWN_SLOT: u32 = TEST_COPIED_KEYS;
/// The slot after it.
const SECOND_SLOT: u32 = 1;
/// A byte of the key reference of a record made by a test.
const FILLER_BYTE: u8 = 0x5A;
/// Bytes of the cipher suite in the records of copied keys.
const SUITE_LENGTH: usize = 2;
/// The bit flipped to make another value of a field.
const FLIPPED_BIT: u8 = 1;
/// The packets the host sends a member after it revokes a key the member exchanges packets with:
/// the certificate, its two names and the evidence.
const TEST_EVIDENCE_PACKETS: u8 = 4;
/// The length of the transfer the tests try to open.
const TRANSFER_LENGTH: u32 = 64;
/// The application protocol of that transfer.
const PROTOCOL: u16 = 7;

/// How often the record of a raised boot count fails to be written before it is written.
const FAILED_WRITES: usize = 2;
/// More outputs than a device has before it stops because its key is copied.
const MOST_OUTPUTS: usize = 8;

/// The configuration of these tests: that of most tests, with room for copied keys.
pub(super) fn copied_config() -> Config {
    config_with(Limits { max_copied_keys: TEST_COPIED_KEYS, ..test_limits() }, KeyLocation::InLibrary)
}

/// The configuration of a host of these tests.
pub(super) fn copied_host_config() -> Config {
    config_with(
        Limits { max_copied_keys: TEST_COPIED_KEYS, max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() },
        KeyLocation::InLibrary,
    )
}

/// Three devices of one group whose announcements of the first round passed, and those
/// announcements.
pub(super) fn settled_group(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup, Vec<Passed>) {
    let (nodes, group) = started_group(memories, copied_config());
    settle_first_round(nodes, group)
}

/// Two group members and the host, which holds the full group state, whose announcements of the
/// first round passed, and those announcements.
pub(super) fn settled_hosted_group(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup, Vec<Passed>) {
    settled_hosted_group_of(memories, copied_host_config())
}

/// As [`settled_hosted_group`], with the configuration `config`.
fn settled_hosted_group_of(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, TestGroup, Vec<Passed>) {
    let mut nodes = nodes_in(memories, config);
    let group = group_of(&nodes, HOST_LINE);
    for (index, node) in nodes.iter_mut().enumerate() {
        if index == HOST {
            super::unit_session_support::join_as_host(&mut node.core, &group);
        } else {
            super::unit_session_support::join(&mut node.core, &group, LineIndex::at(index).unwrap());
        }
    }
    settle_first_round(nodes, group)
}

/// Passes the announcements of the first round of `nodes` and settles them.
pub(super) fn settle_first_round(
    mut nodes: Vec<Node<'_>>,
    group: TestGroup,
) -> (Vec<Node<'_>>, TestGroup, Vec<Passed>) {
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    assert!(settle(&mut nodes).is_empty());
    (nodes, group, first_round)
}

/// The announcement of `earlier` with another `session_key` and the same boot count, signed by the
/// device of `node`: a second session of the device under one boot count.
pub(super) fn second_session(node: &Node<'_>, group: &TestGroup, earlier: &[u8]) -> Vec<u8> {
    let session = session_in(earlier);
    let mut session_key = session.session_key.to_vec();
    *session_key.last_mut().unwrap() ^= FLIPPED_BIT;
    let later = signed_again(node, group, &SessionAnnouncement { session_key: &session_key, ..session });
    with_line_of(earlier, &later)
}

/// The announcement `announcement` in the `AnnouncementWithLine` of `earlier`, with the line of the
/// device.
pub(super) fn with_line_of(earlier: &[u8], announcement: &[u8]) -> Vec<u8> {
    let AnyMessage::AnnouncementWithLine(with_line) = AnyMessage::decode(earlier, first_suite()).unwrap() else {
        panic!("not an announcement with a line")
    };
    let message = AnnouncementWithLine { announcement: Announcement::Session(session_in(announcement)), ..with_line };
    let mut bytes = Bytes::default();
    message.write(first_suite(), &mut bytes).unwrap();
    bytes.0
}

/// A `CopiedKeyEvidence` about `device_key` of the announcements in `first` and `second`, each
/// with the Group of `group`.
pub(super) fn evidence_of(group: &TestGroup, device_key: &[u8], first: &[u8], second: &[u8]) -> Vec<u8> {
    evidence_between(device_key, (group, first), (group, second))
}

/// As [`evidence_of`], each announcement beside the group it is signed over.
pub(super) fn evidence_between(device_key: &[u8], first: (&TestGroup, &[u8]), second: (&TestGroup, &[u8])) -> Vec<u8> {
    let suite = first_suite();
    let evidence = CopiedKeyEvidence {
        minor_version: OWN_MINOR_VERSION,
        cipher_suite: suite,
        device_key,
        first: AnnouncedSession { group: first.0.group(), announcement: Announcement::Session(session_in(first.1)) },
        second: AnnouncedSession { group: second.0.group(), announcement: Announcement::Session(session_in(second.1)) },
        tail: &[],
    };
    let mut bytes = Bytes::default();
    evidence.write(suite, &mut bytes).unwrap();
    bytes.0
}

/// Valid evidence about a key of no line of `group`: the announcements `first` and `second`,
/// of one boot count, made the stranger's and signed with its key.
fn stranger_evidence(group: &TestGroup, first: &[u8], second: &[u8]) -> Vec<u8> {
    let crypto = suite_crypto(first_suite()).unwrap();
    let (private, public) = key_pair_from(crypto, Signer::Device, STRANGER_KEY_CANDIDATE);
    let device = group.key_reference(&public);
    let announced =
        |bytes: &[u8]| signed_with(&private, group, &SessionAnnouncement { device: &device, ..session_in(bytes) });
    evidence_of(group, &public, &announced(first), &announced(second))
}

/// The key reference of that stranger.
fn stranger_reference(group: &TestGroup) -> KeyReference {
    let crypto = suite_crypto(first_suite()).unwrap();
    let (_, public) = key_pair_from(crypto, Signer::Device, STRANGER_KEY_CANDIDATE);
    KeyReference::new(&group.key_reference(&public)).unwrap()
}

/// The first byte of the candidates of the stranger's key: not the key of a node, and below the
/// group order of every suite.
const STRANGER_KEY_CANDIDATE: u8 = 0x20;

/// The valid evidence about the second group member: its first announcement and a second session.
fn evidence_about_second(nodes: &[Node<'_>], group: &TestGroup, first_round: &[Passed]) -> Vec<u8> {
    let earlier = from_node(first_round, SECOND);
    let later = second_session(&nodes[SECOND], group, &earlier);
    evidence_of(group, &nodes[SECOND].public, &earlier, &later)
}

/// The events `node` reported since this was last asked.
pub(super) fn events_of(node: &mut Node<'_>) -> Vec<Event> {
    node.take_events();
    core::mem::take(&mut node.events)
}

/// Gives `bytes` from node `from` to node `to`, which takes them as copied key evidence: the call
/// succeeds and records no discard (format 7.3).
fn taken_as_evidence(nodes: &mut [Node<'_>], to: usize, from: usize, bytes: &[u8]) {
    let before = nodes[to].core.last_error().copied();
    assert_eq!(give_to(nodes, to, from, bytes), Ok(()));
    assert_eq!(nodes[to].core.last_error().copied(), before, "no record of a discard");
}

/// Checks that `polled` is the record of evidence of slot `index` holding `evidence`.
pub(super) fn assert_evidence_record(polled: &Polled, index: u32, evidence: &[u8]) {
    assert_eq!((polled.kind, polled.index, polled.version), (RecordKind::CopiedKeyEvidence, index, EVIDENCE_FORM));
    assert_eq!((polled.operation, polled.secret), (StoreOperation::Write, false));
    let (suite, body) = polled.bytes[RECORD_HEADER_LENGTH..].split_at(SUITE_LENGTH);
    assert_eq!(suite, first_suite().value().to_be_bytes());
    assert_eq!(body, evidence);
}

/// Checks that `polled` is the record of the key reference of `node` in slot `index`.
pub(super) fn assert_reference_record(polled: &Polled, index: u32, node: &Node<'_>) {
    assert_eq!((polled.kind, polled.index, polled.version), (RecordKind::CopiedKeyReference, index, REFERENCE_FORM));
    assert_eq!(polled.bytes.len(), reference_record_length(first_suite()));
    let (suite, device) = polled.bytes[RECORD_HEADER_LENGTH..].split_at(SUITE_LENGTH);
    assert_eq!(suite, first_suite().value().to_be_bytes());
    assert_eq!(device, node.device().as_bytes());
}

/// Confirms `polled` as written.
pub(super) fn written(node: &mut Node<'_>, polled: &Polled) {
    node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
}

/// The evidence `node` sent to the host now, checked to be the only message.
fn evidence_sent_to_host(nodes: &mut [Node<'_>], from: usize) -> Vec<u8> {
    let sent = poll_message(&mut nodes[from].core).unwrap();
    assert!(poll_message(&mut nodes[from].core).is_none());
    assert_eq!(sent.destination, Destination::Device { device: nodes[HOST].device(), address: nodes[HOST].address });
    sent.bytes
}

/// Checks that `node` takes nothing more from the device of `copied` and opens no transfer to it.
fn assert_cut_off(nodes: &mut [Node<'_>], to: usize, copied: usize, earlier: &[u8]) {
    assert_eq!(give_to(nodes, to, copied, earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), Rule::CopiedKey);
    assert!(poll_message(&mut nodes[to].core).is_none(), "nothing is sent back to a copied key");
    let device = nodes[copied].device();
    assert!(nodes[to].core.peer(u32::try_from(slot_of(&nodes[to].core, &device)).unwrap()).unwrap().marks.key_copied);
    assert_eq!(
        nodes[to].core.open_transfer(MESSAGE_TIME, device.as_bytes(), TRANSFER_LENGTH, PROTOCOL),
        Err(Status::PeerKeyCopied)
    );
}

#[test]
fn a_second_session_under_one_boot_count_is_evidence_that_goes_to_the_host() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    taken_as_evidence(&mut nodes, FIRST, SECOND, &later);
    // The record of the evidence first; nothing is acted on before it is stored.
    let expected = evidence_of(&group, &nodes[SECOND].public, &earlier, &later);
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &expected);
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert!(!events_of(&mut nodes[FIRST]).iter().any(|event| matches!(event, Event::CopiedKeyEvidence { .. })));
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    written(&mut nodes[FIRST], &record);
    let second = nodes[SECOND].device();
    assert!(events_of(&mut nodes[FIRST]).contains(&Event::CopiedKeyEvidence { device: second }));
    // Then the evidence goes to the host, and the key reference alone is kept.
    assert_eq!(evidence_sent_to_host(&mut nodes, FIRST), expected);
    let reference = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_reference_record(&reference, FIRST_SLOT, &nodes[SECOND]);
    written(&mut nodes[FIRST], &reference);
    let deletion = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(
        (deletion.kind, deletion.index, deletion.operation),
        (RecordKind::CopiedKeyEvidence, FIRST_SLOT, StoreOperation::Delete)
    );
    written(&mut nodes[FIRST], &deletion);
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    assert_cut_off(&mut nodes, FIRST, SECOND, &earlier);
    // The same evidence again is not kept twice.
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &expected), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::CopiedKey);
}

/// Has the first member answer the second one, whose session it holds under a higher boot count, with the
/// announcement held, and then take evidence that the key of the second one is copied; `lent` says whether the
/// application has the first part of that answer before.
fn copied_while_it_is_answered(nodes: &mut [Node<'_>], group: &TestGroup, first_round: &[Passed], lent: bool) {
    let earlier = from_node(first_round, SECOND);
    let held = with_boot_count(&nodes[SECOND], group, &earlier, HIGHER_BOOT_COUNT);
    give_to(nodes, FIRST, SECOND, &held).unwrap();
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    assert_eq!(give_to(nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    if lent {
        assert!(nodes[FIRST].core.poll_transmit().unwrap().is_some());
        assert!(nodes[FIRST].core.transmit.is_some(), "the answer has another part");
    }
    let other = second_session(&nodes[SECOND], group, &held);
    taken_as_evidence(nodes, FIRST, SECOND, &other);
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(record.kind, RecordKind::CopiedKeyEvidence);
    written(&mut nodes[FIRST], &record);
    events_of(&mut nodes[FIRST]);
}

/// A boot count above that of the first session of a device.
const HIGHER_BOOT_COUNT: Number = Number::of(3);

#[test]
fn an_answer_that_waits_for_a_device_is_not_sent_once_its_key_is_kept_as_copied() {
    for lent in [false, true] {
        let mut memories = memories(&copied_config(), DEVICES);
        let (mut nodes, group, first_round) = settled_group(&mut memories);
        copied_while_it_is_answered(&mut nodes, &group, &first_round, lent);
        // The evidence for the host is the one message left.
        evidence_sent_to_host(&mut nodes, FIRST);
    }
}

#[test]
fn a_copied_device_stays_in_the_list_with_nothing_of_its_session_and_its_marks_are_reported() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    let second = nodes[SECOND].device();
    let seen = |nodes: &[Node<'_>]| {
        let slot = u32::try_from(slot_of(&nodes[FIRST].core, &second)).unwrap();
        let peer = nodes[FIRST].core.peer(slot).unwrap();
        let shown = (peer.boot_count, peer.last_received, peer.address_count, peer.display_name.to_vec());
        (peer.device, peer.marks, shown)
    };
    let (_, marks, (boot_count, last_received, address_count, name)) = seen(&nodes);
    assert!(!marks.key_copied && boot_count > None && last_received > 0 && address_count > 0 && !name.is_empty());
    let count = nodes[FIRST].core.state().peer_count;
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    taken_as_evidence(&mut nodes, FIRST, SECOND, &later);
    while let Some(polled) = poll_record(&mut nodes[FIRST].core) {
        written(&mut nodes[FIRST], &polled);
    }
    assert!(events_of(&mut nodes[FIRST]).contains(&Event::CopiedKeyEvidence { device: second }));
    assert_eq!(nodes[FIRST].core.state().peer_count, count);
    let (device, marks, session) = seen(&nodes);
    assert_eq!(device, second);
    assert!(marks.key_copied && !marks.key_revoked);
    assert_eq!(session, (None, 0, 0, vec![]));
    assert_eq!(nodes[FIRST].core.peer_address(second.as_bytes(), 0), Err(Status::InvalidArgument));
    let slot = slot_of(&nodes[FIRST].core, &second);
    assert_eq!(nodes[FIRST].core.latest_address(slot), TransportAddress::EMPTY);
    let part = super::peers::PeerPart::DisplayName { length: crate::codec::MAX_DISPLAY_NAME_LENGTH };
    let held = super::peers::peer_part(nodes[FIRST].core.areas.peer_bytes, first_suite(), slot, part).unwrap();
    assert!(held.iter().all(|byte| *byte == 0), "the display name is erased");
    // Its announcement is held still.
    assert!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().announcement_length > 0);
    // The host revokes the key once it has the evidence: the member reports the mark.
    let evidence = evidence_sent_to_host(&mut nodes, FIRST);
    give_to(&mut nodes, HOST, FIRST, &evidence).unwrap();
    while let Some(polled) = poll_record(&mut nodes[HOST].core) {
        written(&mut nodes[HOST], &polled);
        events_of(&mut nodes[HOST]);
    }
    settle(&mut nodes);
    while let Some(polled) = poll_record(&mut nodes[FIRST].core) {
        written(&mut nodes[FIRST], &polled);
    }
    assert!(events_of(&mut nodes[FIRST]).contains(&Event::KeyRevocationChanged { device: second, revoked: true }));
    assert_eq!(seen(&nodes).2, (None, 0, 0, vec![]));
}

#[test]
fn a_device_that_stops_writes_no_evidence_about_another_key_and_reports_none() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    taken_as_evidence(&mut nodes, FIRST, SECOND, &later);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    nodes[FIRST].core.stop(StopReason::BootCountExhausted).unwrap();
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert_eq!(nodes[FIRST].event_kinds(), [super::events::EVENT_KIND_STOPPED]);
    assert!(nodes[FIRST].core.copied_table.iter().all(|slot| *slot == CopiedSlot::default()));
}

#[test]
fn a_device_that_stops_while_the_reference_of_evidence_passed_is_written_deletes_nothing_after() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    taken_as_evidence(&mut nodes, FIRST, SECOND, &later);
    let evidence_record = poll_record(&mut nodes[FIRST].core).unwrap();
    written(&mut nodes[FIRST], &evidence_record);
    let _ = poll_message(&mut nodes[FIRST].core).unwrap();
    let reference = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(reference.kind, RecordKind::CopiedKeyReference);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    nodes[FIRST].core.stop(StopReason::BootCountExhausted).unwrap();
    written(&mut nodes[FIRST], &reference);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "the record of the evidence passed is not deleted");
    assert_eq!(nodes[FIRST].event_kinds(), [super::events::EVENT_KIND_STOPPED]);
}

#[test]
fn a_device_that_stops_still_writes_the_evidence_about_its_own_key() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    give_to(&mut nodes, FIRST, SECOND, &evidence).unwrap();
    nodes[FIRST].core.stop(StopReason::BootCountExhausted).unwrap();
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&record, OWN_SLOT, &evidence);
}

#[test]
fn evidence_from_any_device_is_checked_before_it_is_kept() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    let key = nodes[SECOND].public.clone();
    // One session twice, two boot counts, an announcement of another device, or one of another
    // epoch than its Group: not evidence.
    let mut other_boot_count = session_in(&later);
    other_boot_count.boot_count = other_boot_count.boot_count.plus(1);
    let other_boot_count = signed_again(&nodes[SECOND], &group, &other_boot_count);
    let host_announcement = from_node(&first_round, HOST);
    let mut other_epoch = session_in(&later);
    other_epoch.epoch = other_epoch.epoch.checked_add(EPOCH_STEP).unwrap();
    let other_epoch = signed_again(&nodes[SECOND], &group, &other_epoch);
    let malformed = [
        evidence_of(&group, &key, &earlier, &earlier),
        evidence_of(&group, &key, &earlier, &other_boot_count),
        evidence_of(&group, &key, &earlier, &host_announcement),
        evidence_of(&group, &key, &earlier, &other_epoch),
    ];
    for evidence in &malformed {
        assert_eq!(give_to(&mut nodes, FIRST, HOST, evidence), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Malformed);
    }
    // Evidence of another suite than the group's.
    let mut other_suite = evidence_of(&group, &key, &earlier, &later);
    let suite_field = MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH + SUITE_LENGTH;
    let other = REGISTERED_SUITES.iter().find(|suite| **suite != first_suite()).unwrap();
    other_suite[suite_field].copy_from_slice(&other.value().to_be_bytes());
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &other_suite), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::CipherSuite);
    // A signature that does not verify with the key of the evidence.
    let mut forged = session_in(&later);
    let mut signature = forged.device_signature.to_vec();
    *signature.last_mut().unwrap() ^= FLIPPED_BIT;
    forged.device_signature = &signature;
    let mut forged_bytes = Bytes::default();
    forged.write(first_suite(), &mut forged_bytes).unwrap();
    let forged = evidence_of(&group, &key, &earlier, &forged_bytes.0);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &forged), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Signature);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "nothing of evidence refused is kept");
    // Valid evidence from any device is kept and passed to the host.
    let valid = evidence_of(&group, &key, &earlier, &later);
    give_to(&mut nodes, FIRST, HOST, &valid).unwrap();
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &valid);
    written(&mut nodes[FIRST], &record);
    assert_eq!(evidence_sent_to_host(&mut nodes, FIRST), valid);
    assert_cut_off(&mut nodes, FIRST, SECOND, &earlier);
}

#[test]
fn evidence_about_a_device_whose_session_is_not_held_is_discarded_unchecked() {
    let mut settled_memories = memories(&copied_config(), DEVICES);
    let (nodes, group, first_round) = settled_group(&mut settled_memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    // The same devices in a group whose announcements have not passed yet: the first member
    // holds no session of the second.
    let mut fresh = memories(&copied_config(), DEVICES);
    let (mut strangers, _) = started_group(&mut fresh, copied_config());
    let mut broken = evidence.clone();
    *broken.last_mut().unwrap() ^= FLIPPED_BIT;
    for bytes in [&evidence, &broken] {
        assert_eq!(give_to(&mut strangers, FIRST, HOST, bytes), Err(Status::Discarded));
        assert_eq!(discarded_by(&strangers[FIRST].core), Rule::LineNotHeld);
    }
    assert!(poll_record(&mut strangers[FIRST].core).is_none());
    assert!(nodes[FIRST].core.peer_slot(nodes[SECOND].device().as_bytes()).is_some());
}

#[test]
fn evidence_from_the_host_writes_only_the_key_reference() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    let AnyMessage::CopiedKeyEvidence(read) = AnyMessage::decode(&evidence, first_suite()).unwrap() else {
        panic!("not evidence")
    };
    let first = nodes[FIRST].device();
    let packet =
        sealed_by(&mut nodes[HOST].core, &first, &PacketContent::Evidence(EvidencePacketContent { evidence: read }));
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    let reference = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_reference_record(&reference, FIRST_SLOT, &nodes[SECOND]);
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    written(&mut nodes[FIRST], &reference);
    let second = nodes[SECOND].device();
    assert!(events_of(&mut nodes[FIRST]).contains(&Event::CopiedKeyEvidence { device: second }));
    assert!(poll_message(&mut nodes[FIRST].core).is_none(), "the host is not sent its own evidence");
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    let earlier = from_node(&first_round, SECOND);
    assert_cut_off(&mut nodes, FIRST, SECOND, &earlier);
}

#[test]
fn evidence_about_its_own_key_stops_the_device_also_after_a_restart() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, SECOND, HOST, &evidence).unwrap();
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_evidence_record(&record, OWN_SLOT, &evidence);
    assert_eq!(nodes[SECOND].core.state().role, Role::Member, "nothing is acted on before it is stored");
    written(&mut nodes[SECOND], &record);
    let state = nodes[SECOND].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
    assert!(events_of(&mut nodes[SECOND]).contains(&Event::Stopped { reason: StopReason::OwnKeyCopied }));
    assert!(poll_message(&mut nodes[SECOND].core).is_none());

    // After a restart the record alone stops it before its session starts.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let mut restarted = device_core(&mut memory, copied_config(), SECOND);
    let line = LineIndex::at(SECOND).unwrap();
    for (kind, bytes) in group.member_records(line) {
        load(&mut restarted.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut restarted.core, RecordKind::CopiedKeyEvidence, OWN_SLOT, &record.bytes, SESSION_LOAD_PART).unwrap();
    assert_eq!(restarted.core.start_session(START), Err(Status::Stopped));
    let state = restarted.core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}

#[test]
fn evidence_about_its_own_key_not_written_stops_the_device_once_it_is() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, SECOND, HOST, &evidence).unwrap();
    let core = &mut nodes[SECOND].core;
    let failed = poll_record(core).unwrap();
    core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(core).is_none());
    assert_eq!(core.state().role, Role::Member);
    core.handle_timeout(MESSAGE_TIME).unwrap();
    let again = poll_record(core).unwrap();
    assert_evidence_record(&again, OWN_SLOT, &evidence);
    written(&mut nodes[SECOND], &again);
    assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn a_record_of_evidence_that_fails_to_be_written_is_asked_for_again() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, FIRST, HOST, &evidence).unwrap();
    let failed = poll_record(&mut nodes[FIRST].core).unwrap();
    nodes[FIRST].core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(!events_of(&mut nodes[FIRST]).iter().any(|event| matches!(event, Event::CopiedKeyEvidence { .. })));
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    // It is asked for again as time passes, or at once when the same evidence comes again.
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    let again = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&again, FIRST_SLOT, &evidence);
    nodes[FIRST].core.confirm_store(again.store_id, Status::StorageFailed.value(), 0).unwrap();
    give_to(&mut nodes, FIRST, HOST, &evidence).unwrap();
    let again = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&again, FIRST_SLOT, &evidence);
    written(&mut nodes[FIRST], &again);
    assert_eq!(evidence_sent_to_host(&mut nodes, FIRST), evidence);
    // A record of the key reference that fails is asked for again, and so is the deletion after it.
    let failed = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(failed.kind, RecordKind::CopiedKeyReference);
    nodes[FIRST].core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "the evidence is kept");
    assert!(poll_message(&mut nodes[FIRST].core).is_none(), "the host has it already");
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    let reference = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_reference_record(&reference, FIRST_SLOT, &nodes[SECOND]);
    written(&mut nodes[FIRST], &reference);
    for result in [Status::StorageFailed, Status::Ok] {
        let deletion = poll_record(&mut nodes[FIRST].core).unwrap();
        assert_eq!((deletion.kind, deletion.operation), (RecordKind::CopiedKeyEvidence, StoreOperation::Delete));
        nodes[FIRST].core.confirm_store(deletion.store_id, result.value(), 0).unwrap();
        assert!(poll_record(&mut nodes[FIRST].core).is_none());
        nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    }
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
}

#[test]
fn a_key_reference_of_evidence_from_the_host_that_fails_is_asked_for_again() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    let evidence = AnyMessage::decode(&evidence, first_suite()).unwrap();
    let AnyMessage::CopiedKeyEvidence(evidence) = evidence else { panic!() };
    assert!(nodes[FIRST].core.take_evidence_packet(&evidence).is_ok());
    let failed = poll_record(&mut nodes[FIRST].core).unwrap();
    nodes[FIRST].core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    let copied = |event: &Event| matches!(event, Event::CopiedKeyEvidence { .. });
    assert!(!events_of(&mut nodes[FIRST]).iter().any(copied), "nothing is acted on before it is stored");
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    let again = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_reference_record(&again, FIRST_SLOT, &nodes[SECOND]);
    written(&mut nodes[FIRST], &again);
    assert!(events_of(&mut nodes[FIRST]).iter().any(copied));
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
}

/// Restarts the first group member in `memory` with its records of `group` and `copied`, each a
/// record of a copied key under its slot; the records it writes as its session starts.
fn restarted_with<'m>(
    memory: &'m mut Memory,
    group: &TestGroup,
    copied: &[(RecordKind, u32, Vec<u8>)],
) -> (Node<'m>, Result<Vec<Polled>, Status>) {
    let mut node = device_core(memory, copied_config(), FIRST);
    let line = LineIndex::at(FIRST).unwrap();
    for (kind, bytes) in group.member_records(line) {
        load(&mut node.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    for (kind, index, bytes) in copied {
        if let Err(status) = load_at(&mut node.core, *kind, *index, bytes, SESSION_LOAD_PART) {
            return (node, Err(status));
        }
    }
    if let Err(status) = node.core.start_session(START) {
        return (node, Err(status));
    }
    let mut stored = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        written(&mut node, &polled);
        stored.push(polled);
    }
    (node, Ok(stored))
}

#[test]
fn records_of_copied_keys_given_back_are_kept_and_a_stale_evidence_is_deleted() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let earlier = from_node(&first_round, SECOND);
    let later = second_session(&nodes[SECOND], &group, &earlier);
    taken_as_evidence(&mut nodes, FIRST, SECOND, &later);
    let evidence_record = poll_record(&mut nodes[FIRST].core).unwrap();
    written(&mut nodes[FIRST], &evidence_record);
    let _ = poll_message(&mut nodes[FIRST].core).unwrap();
    let reference_record = poll_record(&mut nodes[FIRST].core).unwrap();
    let evidence = (RecordKind::CopiedKeyEvidence, FIRST_SLOT, evidence_record.bytes.clone());
    let reference = (RecordKind::CopiedKeyReference, FIRST_SLOT, reference_record.bytes.clone());

    // Both records of one slot: the evidence was passed, and its record is deleted.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (mut restarted, stored) = restarted_with(&mut memory, &group, &[evidence.clone(), reference.clone()]);
    let deletions: Vec<(RecordKind, u32)> = stored
        .unwrap()
        .iter()
        .filter(|polled| polled.operation == StoreOperation::Delete)
        .map(|polled| (polled.kind, polled.index))
        .collect();
    assert_eq!(deletions, [(RecordKind::CopiedKeyEvidence, FIRST_SLOT)]);
    assert!(poll_message(&mut restarted.core).is_some_and(|sent| sent.destination == Destination::AllDevices));
    assert!(poll_message(&mut restarted.core).is_none(), "the evidence is not sent again");
    let device = nodes[SECOND].device();
    let address = nodes[SECOND].address;
    assert_eq!(give(&mut restarted.core, &address, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&restarted.core), Rule::CopiedKey);
    assert!(restarted.core.peer_slot(device.as_bytes()).is_none());
    assert_eq!(
        restarted.core.open_transfer(MESSAGE_TIME, device.as_bytes(), TRANSFER_LENGTH, PROTOCOL),
        Err(Status::PeerKeyCopied)
    );

    // The evidence alone was not passed yet: it goes to the host once it announces itself.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (mut restarted, stored) = restarted_with(&mut memory, &group, core::slice::from_ref(&evidence));
    assert!(stored.unwrap().iter().all(|polled| polled.kind != RecordKind::CopiedKeyReference));
    let sent_by = |core: &mut super::Core<'_>| -> Vec<(Destination, Vec<u8>)> {
        core::iter::from_fn(|| poll_message(core)).map(|sent| (sent.destination, sent.bytes)).collect()
    };
    let message = &evidence.2[RECORD_HEADER_LENGTH + SUITE_LENGTH..];
    assert!(sent_by(&mut restarted.core).iter().all(|(_, bytes)| bytes != message), "no address to send it to");
    let address = nodes[HOST].address;
    give(&mut restarted.core, &address, &from_node(&first_round, HOST)).unwrap();
    let to_host = Destination::Device { device: nodes[HOST].device(), address };
    let sent = sent_by(&mut restarted.core);
    assert_eq!(sent.iter().filter(|(to, bytes)| *to == to_host && bytes == message).count(), 1);
    // The same announcement again brings it no second time.
    let _ = give(&mut restarted.core, &address, &from_node(&first_round, HOST));
    assert!(sent_by(&mut restarted.core).iter().all(|(_, bytes)| bytes != message));
    let reference_again = poll_record(&mut restarted.core).unwrap();
    assert_reference_record(&reference_again, FIRST_SLOT, &nodes[SECOND]);

    // Evidence that does not check as format 7.3 says is refused.
    let mut forged = evidence.2.clone();
    *forged.last_mut().unwrap() ^= FLIPPED_BIT;
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (_, unchecked) = restarted_with(&mut memory, &group, &[(RecordKind::CopiedKeyEvidence, FIRST_SLOT, forged)]);
    assert_eq!(unchecked.unwrap_err(), Status::InvalidRecord);

    // A record twice, or two records of one slot about two devices, is refused.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (_, twice) = restarted_with(&mut memory, &group, &[reference.clone(), reference.clone()]);
    assert_eq!(twice.unwrap_err(), Status::InvalidRecord);
    let mut other = reference_record.bytes.clone();
    *other.last_mut().unwrap() ^= FLIPPED_BIT;
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (_, mixed) =
        restarted_with(&mut memory, &group, &[evidence, (RecordKind::CopiedKeyReference, FIRST_SLOT, other)]);
    assert_eq!(mixed.unwrap_err(), Status::InvalidRecord);
    // The slot of the own key holds nothing about another key.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let (_, in_own_slot) = restarted_with(
        &mut memory,
        &group,
        &[(RecordKind::CopiedKeyReference, OWN_SLOT, reference_record.bytes.clone())],
    );
    assert_eq!(in_own_slot.unwrap_err(), Status::InvalidRecord);
    // Records of another suite of the build than the others or the group, in any order.
    let Some(other) = built_suites().into_iter().find(|suite| *suite != first_suite()) else { return };
    let mut other_suite = reference_record.bytes[..RECORD_HEADER_LENGTH].to_vec();
    other_suite.extend_from_slice(&other.value().to_be_bytes());
    other_suite.resize(reference_record_length(other), FILLER_BYTE);
    let other_suite = (RecordKind::CopiedKeyReference, SECOND_SLOT, other_suite);
    for records in
        [vec![other_suite.clone()], vec![other_suite.clone(), reference.clone()], vec![reference, other_suite]]
    {
        let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
        let (mut node, refused) = restarted_with(&mut memory, &group, &records);
        assert_eq!(refused.unwrap_err(), Status::InvalidRecord);
        // The core goes no further.
        assert_eq!(node.core.start_session(START), Err(Status::WrongState));
        let (kind, index, bytes) = &records[0];
        assert_eq!(load_at(&mut node.core, *kind, *index, bytes, SESSION_LOAD_PART), Err(Status::WrongState));
    }
}

/// The announcement of `earlier` with `boot_count`, signed again by the device of `node`.
fn with_boot_count(node: &Node<'_>, group: &TestGroup, earlier: &[u8], boot_count: Number) -> Vec<u8> {
    let later = signed_again(node, group, &SessionAnnouncement { boot_count, ..session_in(earlier) });
    with_line_of(earlier, &later)
}

#[test]
fn an_announcement_of_its_own_session_under_another_key_stops_the_device() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    // The own announcement come back, and one not signed with the own key, are no evidence.
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &own), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Session);
    let copy = second_session(&nodes[SECOND], &group, &own);
    let mut forged = session_in(&copy);
    let mut signature = forged.device_signature.to_vec();
    *signature.last_mut().unwrap() ^= FLIPPED_BIT;
    forged.device_signature = &signature;
    let mut forged_bytes = Bytes::default();
    forged.write(first_suite(), &mut forged_bytes).unwrap();
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &forged_bytes.0), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Signature);
    assert!(poll_record(&mut nodes[SECOND].core).is_none());
    // Another session under the own boot count: the two are the evidence.
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_evidence_record(&record, OWN_SLOT, &evidence_of(&group, &nodes[SECOND].public, &copy, &own));
    assert_eq!(nodes[SECOND].core.state().role, Role::Member, "nothing is acted on before it is stored");
    written(&mut nodes[SECOND], &record);
    let state = nodes[SECOND].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}

/// An `AddressedSessionAnnouncement` of another session of the device of `node` under the boot count of
/// its announcement `earlier`, signed with its key and addressed to a session of the device `addressee`.
fn addressed_second_session(node: &Node<'_>, group: &TestGroup, earlier: &[u8], addressee: &[u8]) -> Vec<u8> {
    let suite = first_suite();
    let crypto = suite_crypto(suite).unwrap();
    let lengths = suite.lengths();
    let session = session_in(earlier);
    let mut session_key = session.session_key.to_vec();
    *session_key.last_mut().unwrap() ^= FLIPPED_BIT;
    let filler = vec![FILLER_BYTE; lengths.encapsulation.max(lengths.hash)];
    let unsigned = AddressedSessionAnnouncement {
        minor_version: OWN_MINOR_VERSION,
        epoch: session.epoch,
        device: session.device,
        session_key: &session_key,
        boot_count: session.boot_count,
        addressee,
        addressee_session: &filler[..lengths.hash],
        encapsulation: &filler[..lengths.encapsulation],
        tail: &[],
        device_signature: session.device_signature,
    };
    let mut to_be_signed = Bytes::default();
    unsigned.write_to_be_signed(suite, &mut to_be_signed).unwrap();
    let randomness = vec![FILLER_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let mut signature = vec![0; lengths.device_signature];
    let private = device_private(&node.core);
    sign_signed(crypto, Signer::Device, &private, &group.group(), &to_be_signed.0, &randomness, &mut signature)
        .unwrap();
    let mut whole = Bytes::default();
    AddressedSessionAnnouncement { device_signature: &signature, ..unsigned }.write(suite, &mut whole).unwrap();
    whole.0
}

#[test]
fn an_addressed_announcement_under_the_own_key_is_evidence_whoever_it_is_addressed_to() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    // Another session under the own boot count answers the first member: the copy of the key made a pipe.
    let first = nodes[FIRST].device();
    let copy = addressed_second_session(&nodes[SECOND], &group, &own, first.as_bytes());
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    let AnyMessage::AddressedSessionAnnouncement(addressed) = AnyMessage::decode(&copy, first_suite()).unwrap() else {
        panic!("not an addressed announcement")
    };
    let evidence = CopiedKeyEvidence {
        minor_version: OWN_MINOR_VERSION,
        cipher_suite: first_suite(),
        device_key: &nodes[SECOND].public,
        first: AnnouncedSession { group: group.group(), announcement: Announcement::Addressed(addressed) },
        second: AnnouncedSession { group: group.group(), announcement: Announcement::Session(session_in(&own)) },
        tail: &[],
    };
    let mut bytes = Bytes::default();
    evidence.write(first_suite(), &mut bytes).unwrap();
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_evidence_record(&record, OWN_SLOT, &bytes.0);
    written(&mut nodes[SECOND], &record);
    let state = nodes[SECOND].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}

#[test]
fn an_announcement_under_the_own_key_with_a_higher_boot_count_is_answered_and_then_stops_the_device() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let own_boot_count = session_in(&own).boot_count;
    let higher = own_boot_count.plus(TEST_COPIED_KEYS);
    let copy = with_boot_count(&nodes[SECOND], &group, &own, higher);
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    // The boot count is raised to that of the copy, and a session announced with it.
    let boot = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_eq!(boot.kind, RecordKind::BootCountAndSeed);
    assert_eq!(nodes[SECOND].core.state().boot_count, Some(higher));
    written(&mut nodes[SECOND], &boot);
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    written(&mut nodes[SECOND], &record);
    assert_eq!(nodes[SECOND].core.state().role, Role::Member, "the announcement goes first");
    let announced = poll_message(&mut nodes[SECOND].core).unwrap();
    assert_eq!(announced.destination, Destination::AllDevices);
    assert_eq!(session_in(&announced.bytes).boot_count, higher);
    assert_evidence_record(&record, OWN_SLOT, &evidence_of(&group, &nodes[SECOND].public, &copy, &announced.bytes));
    nodes[SECOND].take_events();
    let state = nodes[SECOND].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
    // Another device holds the copy: the announcement of the same boot count is evidence there.
    give_to(&mut nodes, FIRST, SECOND, &copy).unwrap();
    taken_as_evidence(&mut nodes, FIRST, SECOND, &announced.bytes);
}

#[test]
fn a_raised_boot_count_that_cannot_be_written_is_as_before_and_raised_again_by_the_next_copy() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    for (copied, from) in [(SECOND, FIRST), (HOST, FIRST)] {
        let own = from_node(&first_round, copied);
        let own_boot_count = session_in(&own).boot_count;
        let higher = own_boot_count.plus(TEST_COPIED_KEYS);
        let copy = if copied == HOST {
            // The host announces its session without a line.
            let copy = SessionAnnouncement { boot_count: higher, ..session_in(&own) };
            signed_again(&nodes[HOST], &group, &copy)
        } else {
            with_boot_count(&nodes[copied], &group, &own, higher)
        };
        // Each time the record fails, nothing is announced and no evidence is written.
        for _ in 0..FAILED_WRITES {
            taken_as_evidence(&mut nodes, copied, from, &copy);
            let raised = poll_record(&mut nodes[copied].core).unwrap();
            assert_eq!(raised.kind, RecordKind::BootCountAndSeed);
            nodes[copied].core.confirm_store(raised.store_id, Status::StorageFailed.value(), 0).unwrap();
            assert_eq!(nodes[copied].core.state().boot_count, Some(own_boot_count));
            assert_eq!(nodes[copied].core.state().stop_reason, StopReason::None);
            assert!(poll_message(&mut nodes[copied].core).is_none());
            assert!(poll_record(&mut nodes[copied].core).is_none());
            // Its own announcement come back is no reason to raise it.
            assert_eq!(give_to(&mut nodes, copied, from, &own), Err(Status::Discarded));
            assert_eq!(discarded_by(&nodes[copied].core), Rule::Session);
        }
        taken_as_evidence(&mut nodes, copied, from, &copy);
        let raised = poll_record(&mut nodes[copied].core).unwrap();
        assert_eq!(raised.kind, RecordKind::BootCountAndSeed);
        assert!(poll_message(&mut nodes[copied].core).is_none(), "nothing before its record is confirmed");
        written(&mut nodes[copied], &raised);
        assert_eq!(nodes[copied].core.state().boot_count, Some(higher));
        let (mut announced, mut evidence) = (None, None);
        for _ in 0..MOST_OUTPUTS {
            if let Some(record) = poll_record(&mut nodes[copied].core) {
                written(&mut nodes[copied], &record);
                evidence = evidence.or((record.kind == RecordKind::CopiedKeyEvidence).then_some(record));
            }
            announced = announced.or(poll_message(&mut nodes[copied].core));
            nodes[copied].take_events();
        }
        let announced = announced.unwrap();
        assert_eq!(session_in(&announced.bytes).boot_count, higher);
        let expected = evidence_of(&group, &nodes[copied].public, &copy, &announced.bytes);
        assert_evidence_record(&evidence.unwrap(), OWN_SLOT, &expected);
        let state = nodes[copied].core.state();
        assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
    }
}

/// Restarts the second group member in `memory` with its device key, its records of `group` and the
/// record `boot` of its boot count, and starts its session.
fn second_restarted<'m>(memory: &'m mut Memory, group: &TestGroup, boot: &Polled) -> super::Core<'m> {
    let config = copied_config();
    let mut core = memory.core(config);
    load(&mut core, RecordKind::BootCountAndSeed, &boot.bytes, SESSION_LOAD_PART).unwrap();
    load(&mut core, RecordKind::DeviceKey, &device_key_record(config, SECOND), SESSION_LOAD_PART).unwrap();
    for (kind, bytes) in group.member_records(LineIndex::at(SECOND).unwrap()) {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    core
}

#[test]
fn a_restart_before_a_raised_boot_count_is_announced_raises_it_again() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let higher = session_in(&own).boot_count.plus(TEST_COPIED_KEYS);
    let copy = with_boot_count(&nodes[SECOND], &group, &own, higher);
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    let raised = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_eq!(raised.kind, RecordKind::BootCountAndSeed);
    assert!(poll_message(&mut nodes[SECOND].core).is_none(), "nothing is announced before its record is confirmed");
    // The record was written, and the power went before anything was announced: the device raises the boot
    // count once more, and again announces nothing before that is written.
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let mut core = second_restarted(&mut memory, &group, &raised);
    let again = higher.plus(1);
    assert_eq!(core.state().boot_count, Some(again));
    assert!(poll_message(&mut core).is_none());
    let next = store_next(&mut core);
    assert_eq!(next.kind, RecordKind::BootCountAndSeed);
    assert_ne!(next.bytes, raised.bytes);
    assert_eq!(session_in(&poll_message(&mut core).unwrap().bytes).boot_count, again);
    // The copy, of an earlier session now, is no evidence of its own any more.
    assert_eq!(give(&mut core, &nodes[FIRST].address, &copy), Err(Status::Discarded));
    assert_eq!(discarded_by(&core), Rule::Session);
    assert_eq!(core.state().role, Role::Member);
}

#[test]
fn an_earlier_announcement_of_its_own_is_no_evidence() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, _, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &own), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Session);
    assert!(poll_record(&mut nodes[SECOND].core).is_none());
    assert_eq!(nodes[SECOND].core.state().role, Role::Member);
}

/// Fails the record of the session that `core` begins next: it holds no session then, and the boot count of
/// the record written before.
fn next_session_not_written(core: &mut super::Core<'_>) {
    core.start_session(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_with(core, Status::StorageFailed), [(RecordKind::BootCountAndSeed, ONLY_INDEX)]);
    assert_eq!(core.session.map(|session| session.boot_count), None);
}

/// Checks that `node` of `group`, which holds no session, takes `copy` as the first half of evidence about its
/// key: it begins no session for it, and stops once it announces its next one, with the boot count of `copy`.
fn assert_stops_at_its_next_session(node: &mut Node<'_>, from: &TransportAddress, group: &TestGroup, copy: &[u8]) {
    let boot_count = session_in(copy).boot_count;
    assert_eq!(give(&mut node.core, from, copy), Ok(()));
    // The same once more changes nothing: one half is held.
    assert_eq!(give(&mut node.core, from, copy), Err(Status::Discarded));
    assert_eq!(discarded_by(&node.core), Rule::CopiedKey);
    node.core.handle_timeout(MESSAGE_TIME).unwrap();
    assert!(poll_record(&mut node.core).is_none());
    assert!(poll_message(&mut node.core).is_none());
    assert_eq!(node.core.state().stop_reason, StopReason::None);
    node.core.start_session(MESSAGE_TIME).unwrap();
    let (mut announced, mut evidence) = (None, None);
    for _ in 0..MOST_OUTPUTS {
        if let Some(record) = poll_record(&mut node.core) {
            written(node, &record);
            evidence = evidence.or((record.kind == RecordKind::CopiedKeyEvidence).then_some(record));
        }
        announced = announced.or(poll_message(&mut node.core));
        node.take_events();
    }
    let announced = announced.unwrap();
    assert_eq!(session_in(&announced.bytes).boot_count, boot_count);
    let expected = evidence_of(group, &node.public, copy, &announced.bytes);
    assert_evidence_record(&evidence.unwrap(), OWN_SLOT, &expected);
    assert_eq!(node.core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn a_copy_with_the_boot_count_of_a_session_never_announced_stops_the_device_at_its_next_session() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let from = nodes[FIRST].address;
    let second = &mut nodes[SECOND];
    // The record of one session is written only after the next session began, and the record of that one
    // fails.
    second.core.start_session(MESSAGE_TIME).unwrap();
    let unannounced = poll_record(&mut second.core).unwrap();
    second.core.start_session(MESSAGE_TIME).unwrap();
    written(second, &unannounced);
    confirm_with(&mut second.core, Status::StorageFailed);
    let boot_count = session_in(&own).boot_count.plus(1);
    assert_eq!((second.core.boot_count, second.core.session.is_none()), (Some(boot_count), true));
    let copy = with_boot_count(second, &group, &own, boot_count);
    assert_stops_at_its_next_session(second, &from, &group, &copy);
}

#[test]
fn without_a_session_the_last_announcement_come_back_is_no_evidence_and_one_under_another_key_is() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let from = nodes[FIRST].address;
    let second = &mut nodes[SECOND];
    next_session_not_written(&mut second.core);
    assert_eq!(second.core.boot_count, Some(session_in(&own).boot_count));
    assert_eq!(give(&mut second.core, &from, &own), Err(Status::Discarded));
    assert_eq!(discarded_by(&second.core), Rule::Session);
    let copy = second_session(second, &group, &own);
    assert_stops_at_its_next_session(second, &from, &group, &copy);
}

#[test]
fn an_announcement_with_the_boot_count_given_back_at_the_start_is_no_evidence_without_a_session() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    let boot = store_next(&mut nodes[SECOND].core);
    let announced = with_boot_count(&nodes[SECOND], &group, &own, session_in(&own).boot_count.plus(1));
    let mut memory = Memory::new(&copied_config(), PIPE_FILL_BYTE);
    let mut core = second_restarted(&mut memory, &group, &boot);
    confirm_with(&mut core, Status::StorageFailed);
    assert!(core.session.is_none());
    // The core cannot tell whether it announced a session with it before the restart.
    assert_eq!(give(&mut core, &nodes[FIRST].address, &announced), Err(Status::Discarded));
    assert_eq!(discarded_by(&core), Rule::Session);
}

#[test]
fn an_announcement_under_the_own_key_of_another_epoch_is_no_evidence() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let copy_bytes = second_session(&nodes[SECOND], &group, &own);
    let copy = session_in(&copy_bytes);
    let other_epoch = SessionAnnouncement { epoch: copy.epoch.checked_add(1).unwrap(), ..copy };
    let other_epoch = with_line_of(&own, &signed_again(&nodes[SECOND], &group, &other_epoch));
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &other_epoch), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Epoch);
    assert!(poll_record(&mut nodes[SECOND].core).is_none());
}

#[test]
fn evidence_about_the_own_key_waits_for_the_first_session_announced() {
    for record_written in [true, false] {
        let mut memories = memories(&copied_config(), DEVICES);
        let (mut nodes, group, first_round) = settled_group(&mut memories);
        let own = from_node(&first_round, SECOND);
        let higher = session_in(&own).boot_count.plus(TEST_COPIED_KEYS);
        let copy = with_boot_count(&nodes[SECOND], &group, &own, higher);
        taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
        // The session of the raised boot count ends before it is announced, or its record is not written.
        if !record_written {
            let raised = poll_record(&mut nodes[SECOND].core).unwrap();
            nodes[SECOND].core.confirm_store(raised.store_id, Status::StorageFailed.value(), 0).unwrap();
        }
        nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
        // The next one takes the same boot count, with which nothing was announced: the evidence is whole.
        assert_eq!(nodes[SECOND].core.state().boot_count, Some(higher), "{record_written}");
        let (mut announced, mut evidence) = (None, None);
        for _ in 0..MOST_OUTPUTS {
            if let Some(record) = poll_record(&mut nodes[SECOND].core) {
                written(&mut nodes[SECOND], &record);
                evidence = evidence.or((record.kind == RecordKind::CopiedKeyEvidence).then_some(record));
            }
            announced = announced.or(poll_message(&mut nodes[SECOND].core));
            nodes[SECOND].take_events();
        }
        let announced = announced.unwrap();
        assert_eq!(session_in(&announced.bytes).boot_count, higher);
        let expected = evidence_of(&group, &nodes[SECOND].public, &copy, &announced.bytes);
        assert_evidence_record(&evidence.unwrap(), OWN_SLOT, &expected);
        assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::OwnKeyCopied);
    }
}

#[test]
fn evidence_about_the_own_key_whole_before_its_record_has_room_outlives_its_session() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let copy = second_session(&nodes[SECOND], &group, &own);
    // The announcement of the own session is made already: with the table of records full, the evidence
    // waits, whole.
    let core = &mut nodes[SECOND].core;
    fill_records(core);
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    let core = &mut nodes[SECOND].core;
    core.end_own_session();
    StoreQueue::unqueue(core.store_table, |content| matches!(content, StoreContent::CertificateNumber));
    core.handle_timeout(MESSAGE_TIME).unwrap();
    let record = poll_record(core).unwrap();
    assert_evidence_record(&record, OWN_SLOT, &evidence_of(&group, &nodes[SECOND].public, &copy, &own));
}

/// The record of the key reference of `node`, as a device that keeps/// The record of the key reference of `node`, as a device that keeps its key as copied writes it.
pub(super) fn reference_record(node: &Node<'_>) -> Vec<u8> {
    let kind = u16::try_from(RecordKind::CopiedKeyReference.value()).unwrap();
    let mut record = Vec::new();
    for value in [kind, REFERENCE_FORM, first_suite().value()] {
        record.extend_from_slice(&value.to_be_bytes());
    }
    record.extend_from_slice(node.device().as_bytes());
    record
}

/// The lines a group state certificate in `record` revokes.
pub(super) fn revoked_in(record: &[u8]) -> Vec<LineIndex> {
    let message = &record[super::group::with_header(0)..];
    let AnyMessage::GroupStateCertificate(certificate) = AnyMessage::decode(message, first_suite()).unwrap() else {
        panic!("not a certificate")
    };
    certificate.revoked.indexes().collect()
}

/// The line of the first group member.
pub(super) const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second group member.
const SECOND_LINE: LineIndex = LineIndex::of(1);

#[test]
fn the_host_keeps_evidence_revokes_the_line_and_passes_the_evidence_to_the_members_it_concerns() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    taken_as_evidence(&mut nodes, HOST, FIRST, &later);
    let record = poll_record(&mut nodes[HOST].core).unwrap();
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    assert_evidence_record(&record, FIRST_SLOT, &evidence);
    written(&mut nodes[HOST], &record);
    let first = nodes[FIRST].device();
    assert!(events_of(&mut nodes[HOST]).contains(&Event::CopiedKeyEvidence { device: first }));
    // A certificate that revokes the line follows; the host keeps the record of the evidence.
    let certificate = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!(certificate.kind, RecordKind::GroupStateCertificate);
    assert_eq!(revoked_in(&certificate.bytes), [FIRST_LINE]);
    written(&mut nodes[HOST], &certificate);
    assert!(poll_record(&mut nodes[HOST].core).is_none());
    // The second member takes the certificate and then the evidence, from the host.
    let host_messages = collect(&mut nodes);
    assert!(host_messages.iter().all(|message| message.from == HOST && reaches(&nodes, message, SECOND)));
    assert_eq!(host_messages.len(), usize::from(TEST_EVIDENCE_PACKETS));
    for message in &host_messages {
        give_to(&mut nodes, SECOND, HOST, &message.bytes).unwrap();
    }
    let reference = loop {
        let polled = poll_record(&mut nodes[SECOND].core).unwrap();
        written(&mut nodes[SECOND], &polled);
        if polled.kind == RecordKind::CopiedKeyReference {
            break polled;
        }
    };
    assert_reference_record(&reference, FIRST_SLOT, &nodes[FIRST]);
    assert!(events_of(&mut nodes[SECOND]).contains(&Event::CopiedKeyEvidence { device: first }));
    assert!(poll_message(&mut nodes[SECOND].core).is_none(), "the evidence from the host is not sent back");
    // Neither takes anything more from the first member.
    assert_cut_off(&mut nodes, SECOND, FIRST, &earlier);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::CopiedKey);

    // After a restart the record revokes the line again.
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut restarted = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut restarted.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut restarted.core, RecordKind::CopiedKeyEvidence, FIRST_SLOT, &record.bytes, SESSION_LOAD_PART).unwrap();
    restarted.core.start_session(START).unwrap();
    let mut revoked = Vec::new();
    while let Some(polled) = poll_record(&mut restarted.core) {
        written(&mut restarted, &polled);
        if polled.kind == RecordKind::GroupStateCertificate {
            revoked.push(revoked_in(&polled.bytes));
        }
    }
    // The first certificate of the restarted host revokes it, and so does each after: none issued
    // without it.
    assert_eq!(revoked.first().map(Vec::as_slice), Some(&[FIRST_LINE][..]), "the first certificate");
    assert!(revoked.iter().all(|lines| lines == &[FIRST_LINE]), "{revoked:?}");
    let address = nodes[FIRST].address;
    assert_eq!(give(&mut restarted.core, &address, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&restarted.core), Rule::CopiedKey);
}

#[test]
fn the_host_takes_evidence_only_about_a_line_of_its_group_state() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let stranger = vec![FILLER_BYTE; first_suite().lengths().device_key];
    let about_stranger = evidence_of(&group, &stranger, &earlier, &later);
    assert_eq!(give_to(&mut nodes, HOST, SECOND, &about_stranger), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::LineNotHeld);
    // Evidence about a line, from any member, is kept.
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    give_to(&mut nodes, HOST, SECOND, &evidence).unwrap();
    assert_evidence_record(&poll_record(&mut nodes[HOST].core).unwrap(), FIRST_SLOT, &evidence);
}

#[test]
fn a_host_that_keeps_only_the_key_reference_of_a_line_takes_evidence_about_it_in_its_slot() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    // The record of the key reference the host kept as a group member, before it became the host.
    let reference = reference_record(&nodes[FIRST]);
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut host = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut host.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut host.core, RecordKind::CopiedKeyReference, FIRST_SLOT, &reference, SESSION_LOAD_PART).unwrap();
    host.core.start_session(START).unwrap();
    while let Some(polled) = poll_record(&mut host.core) {
        written(&mut host, &polled);
    }
    let address = nodes[SECOND].address;
    let evidence = evidence_of(&group, &nodes[FIRST].public, &earlier, &later);
    give(&mut host.core, &address, &evidence).unwrap();
    // The evidence takes the slot of the reference; the line was revoked for the reference.
    let record = poll_record(&mut host.core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &evidence);
    written(&mut host, &record);
    let first = nodes[FIRST].device();
    assert!(events_of(&mut host).contains(&Event::CopiedKeyEvidence { device: first }));
    assert!(poll_record(&mut host.core).is_none());
    // Kept once: the same evidence again is discarded.
    assert_eq!(give(&mut host.core, &address, &evidence), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::CopiedKey);

    // The record of the evidence it passed is given back beside the key reference: the host keeps
    // it rather than deleting it, and every certificate revokes the line.
    let mut evidence_record = Vec::new();
    for value in [u16::try_from(RecordKind::CopiedKeyEvidence.value()).unwrap(), EVIDENCE_FORM, first_suite().value()] {
        evidence_record.extend_from_slice(&value.to_be_bytes());
    }
    evidence_record.extend_from_slice(&evidence);
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut host = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut host.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut host.core, RecordKind::CopiedKeyEvidence, FIRST_SLOT, &evidence_record, SESSION_LOAD_PART).unwrap();
    load_at(&mut host.core, RecordKind::CopiedKeyReference, FIRST_SLOT, &reference, SESSION_LOAD_PART).unwrap();
    host.core.start_session(START).unwrap();
    let mut revoked = Vec::new();
    while let Some(polled) = poll_record(&mut host.core) {
        assert_ne!(polled.operation, StoreOperation::Delete);
        written(&mut host, &polled);
        if polled.kind == RecordKind::GroupStateCertificate {
            revoked.push(revoked_in(&polled.bytes));
        }
    }
    assert!(!revoked.is_empty());
    assert!(revoked.iter().all(|lines| lines == &[FIRST_LINE]), "{revoked:?}");
    assert_eq!(give(&mut host.core, &address, &evidence), Err(Status::Discarded));
    assert_eq!(discarded_by(&host.core), Rule::CopiedKey);

    // Records of one device in two slots are refused.
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut host = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut host.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut host.core, RecordKind::CopiedKeyReference, FIRST_SLOT, &reference, SESSION_LOAD_PART).unwrap();
    let elsewhere =
        load_at(&mut host.core, RecordKind::CopiedKeyEvidence, SECOND_SLOT, &evidence_record, SESSION_LOAD_PART);
    assert_eq!(elsewhere, Err(Status::InvalidRecord));
}

/// Devices of the test of evidence packets: the copied member, a member that exchanges no
/// packets with it, one that does, and the host.
const EVIDENCE_DEVICES: usize = 4;
/// The member that exchanges no packets with the copied one.
const APART: usize = 1;
/// The member that exchanges packets with the copied one.
const BESIDE: usize = 2;
/// The host of that test.
const EVIDENCE_HOST: usize = 3;

#[test]
fn the_host_sends_evidence_only_to_members_that_exchange_packets_with_the_copied_device() {
    let mut memories = memories(&copied_host_config(), EVIDENCE_DEVICES);
    let mut nodes = nodes_in(&mut memories, copied_host_config());
    let host_line = LineIndex::at(EVIDENCE_HOST).unwrap();
    let mut group = group_of(&nodes, host_line);
    let line = |position: usize| LineIndex::at(position).unwrap();
    group.lines[FIRST].permissions = vec![line(BESIDE), host_line];
    group.lines[APART].permissions = vec![host_line];
    // The member beside exchanges packets with the copied one by the permission of the copied one.
    group.lines[BESIDE].permissions = vec![host_line];
    group.sign();
    for (index, node) in nodes.iter_mut().enumerate() {
        if index == EVIDENCE_HOST {
            super::unit_session_support::join_as_host(&mut node.core, &group);
        } else {
            super::unit_session_support::join(&mut node.core, &group, line(index));
        }
    }
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..EVIDENCE_DEVICES {
            if reaches(&nodes, message, to) {
                let _ = give_to(&mut nodes, to, message.from, &message.bytes);
            }
        }
    }
    settle(&mut nodes);
    // The host finds the receiver's line by its key in the group state it hosts, not by the index
    // it kept of the session, which a later group state may have moved: here the two members
    // are kept under each other's index.
    for (member, other) in [(APART, BESIDE), (BESIDE, APART)] {
        let device = nodes[member].device();
        let slot = slot_of(&nodes[EVIDENCE_HOST].core, &device);
        nodes[EVIDENCE_HOST].core.peer_table[slot].peer.as_mut().unwrap().line_index = Some(line(other));
    }
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    taken_as_evidence(&mut nodes, EVIDENCE_HOST, FIRST, &later);
    let record = poll_record(&mut nodes[EVIDENCE_HOST].core).unwrap();
    written(&mut nodes[EVIDENCE_HOST], &record);
    let first = nodes[FIRST].device();
    assert!(events_of(&mut nodes[EVIDENCE_HOST]).contains(&Event::CopiedKeyEvidence { device: first }));
    let certificate = poll_record(&mut nodes[EVIDENCE_HOST].core).unwrap();
    written(&mut nodes[EVIDENCE_HOST], &certificate);
    // One poll of everything waiting: a certificate and two names to each member left, the evidence only to the
    // one that exchanges packets with the copied device.
    let sent = collect(&mut nodes);
    let to = |position: usize| sent.iter().filter(|message| reaches(&nodes, message, position)).count();
    assert_eq!((to(FIRST), to(APART), to(BESIDE)), (0, CERTIFICATE_PACKETS, usize::from(TEST_EVIDENCE_PACKETS)));
    let beside: Vec<Vec<u8>> =
        sent.iter().filter(|message| reaches(&nodes, message, BESIDE)).map(|message| message.bytes.clone()).collect();
    for bytes in &beside {
        give_to(&mut nodes, BESIDE, EVIDENCE_HOST, bytes).unwrap();
    }
    let kinds: Vec<RecordKind> = core::iter::from_fn(|| poll_record(&mut nodes[BESIDE].core)).map(|r| r.kind).collect();
    assert!(kinds.contains(&RecordKind::CopiedKeyReference));
}

#[test]
fn the_host_keeps_the_key_reference_alone_of_a_copied_device_that_the_group_owner_removes() {
    let keys = OwnerKeys::new();
    let config = config_with(Limits { max_copied_keys: TEST_COPIED_KEYS, ..managing_limits() }, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    host_starts(&mut nodes[HOST], &mut storages[HOST], &group);
    for (member, line) in [(FIRST, FIRST_LINE), (SECOND, SECOND_LINE)] {
        member_starts(&mut nodes[member], &mut storages[member], &group, line);
    }
    let first_round = collect(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                // What the host sends beside its first certificate comes twice.
                let _ = give_to(&mut nodes, to, message.from, &message.bytes);
            }
        }
    }
    bring_up(&mut nodes, &mut storages);
    let later = second_session(&nodes[FIRST], &group, &from_node(&first_round, FIRST));
    taken_as_evidence(&mut nodes, HOST, FIRST, &later);
    let copied = nodes[FIRST].device();
    let (host, storage) = (&mut nodes[HOST], &mut storages[HOST]);
    storage.store_all(host);
    let held = |storage: &Storage| {
        [RecordKind::CopiedKeyEvidence, RecordKind::CopiedKeyReference].map(|kind| storage.has(kind))
    };
    assert_eq!(held(storage), [true, false]);
    host.core.draft_begin().unwrap();
    host.core.draft_remove_member(copied.as_bytes()).unwrap();
    approve_drafted(host, storage, &keys);
    assert_eq!(held(storage), [false, true]);
    assert!(host.core.is_copied(copied));
}

#[test]
fn a_host_keeps_the_records_of_a_copied_key_whatever_is_polled_before_it_takes_them() {
    let config = copied_host_config();
    let mut memories = memories(&config, DEVICES);
    let (nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let mut evidence = Vec::new();
    for value in [u16::try_from(RecordKind::CopiedKeyEvidence.value()).unwrap(), EVIDENCE_FORM, first_suite().value()] {
        evidence.extend_from_slice(&value.to_be_bytes());
    }
    evidence.extend_from_slice(&evidence_of(&group, &nodes[FIRST].public, &earlier, &later));
    let of_group = group.host_records().into_iter();
    let mut records = of_group.map(|(kind, bytes)| (kind, index_of(kind, &bytes, &config), bytes)).collect::<Vec<_>>();
    records.push((RecordKind::CopiedKeyEvidence, FIRST_SLOT, evidence));
    records.push((RecordKind::CopiedKeyReference, FIRST_SLOT, reference_record(&nodes[FIRST])));
    for first in 0..records.len() {
        let mut memory = Memory::new(&config, PIPE_FILL_BYTE);
        let mut host = device_core(&mut memory, config, HOST);
        for (kind, index, bytes) in records.iter().cycle().skip(first).take(records.len()) {
            load_at(&mut host.core, *kind, *index, bytes, SESSION_LOAD_PART).unwrap();
            poll_between_records(&mut host.core);
        }
        host.core.start_session(START).unwrap();
        while let Some(polled) = poll_record(&mut host.core) {
            assert_eq!(polled.operation, StoreOperation::Write, "{first} {:?}", polled.kind);
            written(&mut host, &polled);
        }
        assert!(host.core.is_copied(nodes[FIRST].device()), "{first}");
    }
}

#[test]
fn the_host_deletes_evidence_given_back_about_a_device_its_group_state_does_not_name() {
    let mut memories = memories(&copied_host_config(), DEVICES);
    let (nodes, group, first_round) = settled_hosted_group(&mut memories);
    let earlier = from_node(&first_round, FIRST);
    let later = second_session(&nodes[FIRST], &group, &earlier);
    let mut record = Vec::new();
    for value in [u16::try_from(RecordKind::CopiedKeyEvidence.value()).unwrap(), EVIDENCE_FORM, first_suite().value()] {
        record.extend_from_slice(&value.to_be_bytes());
    }
    record.extend_from_slice(&stranger_evidence(&group, &earlier, &later));
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut restarted = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut restarted.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    load_at(&mut restarted.core, RecordKind::CopiedKeyEvidence, FIRST_SLOT, &record, SESSION_LOAD_PART).unwrap();
    restarted.core.start_session(START).unwrap();
    let (mut deleted, mut kept) = (Vec::new(), Vec::new());
    while let Some(polled) = poll_record(&mut restarted.core) {
        written(&mut restarted, &polled);
        if polled.operation == StoreOperation::Delete {
            deleted.push((polled.kind, polled.index));
        } else if polled.kind == RecordKind::CopiedKeyReference {
            kept.push((polled.index, polled.bytes.clone()));
        }
    }
    assert_eq!(deleted, [(RecordKind::CopiedKeyEvidence, FIRST_SLOT)]);
    // It goes on keeping the key as copied, and so it does after its next start: what it holds is what
    // its records give back.
    let stranger = stranger_reference(&group);
    assert!(restarted.core.is_copied(stranger));
    let mut memory = Memory::new(&copied_host_config(), PIPE_FILL_BYTE);
    let mut again = device_core(&mut memory, copied_host_config(), HOST);
    for (kind, bytes) in group.host_records() {
        load(&mut again.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    for (index, bytes) in &kept {
        load_at(&mut again.core, RecordKind::CopiedKeyReference, *index, bytes, SESSION_LOAD_PART).unwrap();
    }
    again.core.start_session(START).unwrap();
    assert!(again.core.is_copied(stranger));
    assert!(
        core::iter::from_fn(|| poll_record(&mut again.core))
            .all(|polled| polled.kind != RecordKind::CopiedKeyReference)
    );
}

#[test]
fn evidence_about_the_own_key_stops_a_device_with_no_room_for_copied_keys() {
    let config = config_with(Limits { max_copied_keys: 0, ..test_limits() }, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (nodes, group) = started_group(&mut memories, config);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    let own = from_node(&first_round, SECOND);
    let copy = second_session(&nodes[SECOND], &group, &own);
    taken_as_evidence(&mut nodes, SECOND, FIRST, &copy);
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    // With no slot for other keys, the own key's is the first.
    assert_evidence_record(&record, FIRST_SLOT, &evidence_of(&group, &nodes[SECOND].public, &copy, &own));
    written(&mut nodes[SECOND], &record);
    assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn evidence_about_the_own_key_stops_a_device_whose_slots_for_other_keys_are_full() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    // Both slots for other keys take evidence, about the first member and about the host.
    for copied in [FIRST, HOST] {
        let earlier = from_node(&first_round, copied);
        let session = session_in(&earlier);
        let mut session_key = session.session_key.to_vec();
        *session_key.last_mut().unwrap() ^= FLIPPED_BIT;
        let later = signed_again(&nodes[copied], &group, &SessionAnnouncement { session_key: &session_key, ..session });
        let about = evidence_of(&group, &nodes[copied].public, &earlier, &later);
        give_to(&mut nodes, SECOND, HOST, &about).unwrap();
    }
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, SECOND, HOST, &evidence).unwrap();
    let records: Vec<Polled> = core::iter::from_fn(|| poll_record(&mut nodes[SECOND].core)).collect();
    let indexes: Vec<u32> = records.iter().map(|polled| polled.index).collect();
    assert_eq!(indexes, [FIRST_SLOT, SECOND_SLOT, OWN_SLOT]);
    assert_evidence_record(&records[usize::try_from(OWN_SLOT).unwrap()], OWN_SLOT, &evidence);
    for polled in &records {
        written(&mut nodes[SECOND], polled);
    }
    nodes[SECOND].core.advance_and_log();
    assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn whole_evidence_about_the_own_key_is_taken_while_its_slot_waits_for_the_own_announcement() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    // An announcement under the own key with a higher boot count: the slot waits for the own
    // announcement of that boot count, which waits for the record of the boot count.
    let own_boot_count = nodes[SECOND].core.state().boot_count;
    let copy = second_session(&nodes[SECOND], &group, &own);
    let higher = SessionAnnouncement { boot_count: own_boot_count.unwrap().plus(1), ..session_in(&copy) };
    let higher = signed_again(&nodes[SECOND], &group, &higher);
    taken_as_evidence(&mut nodes, SECOND, FIRST, &higher);
    // Whole evidence about the own key comes meanwhile: it is taken, and stops the device.
    let evidence = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, SECOND, HOST, &evidence).unwrap();
    let records: Vec<Polled> = core::iter::from_fn(|| poll_record(&mut nodes[SECOND].core)).collect();
    let record = records.iter().find(|polled| polled.kind == RecordKind::CopiedKeyEvidence).unwrap();
    assert_evidence_record(record, OWN_SLOT, &evidence);
    for polled in &records {
        written(&mut nodes[SECOND], polled);
    }
    while poll_message(&mut nodes[SECOND].core).is_some() {}
    nodes[SECOND].core.advance_and_log();
    assert_eq!(nodes[SECOND].core.state().stop_reason, StopReason::OwnKeyCopied);
}

#[test]
fn the_slot_of_the_own_key_takes_evidence_about_no_other_key_and_about_the_own_key_once() {
    let config = config_with(Limits { max_copied_keys: ONE_SLOT, ..test_limits() }, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (nodes, group) = started_group(&mut memories, config);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    let about = |nodes: &[Node<'_>], copied: usize| {
        let earlier = from_node(&first_round, copied);
        let session = session_in(&earlier);
        let mut session_key = session.session_key.to_vec();
        *session_key.last_mut().unwrap() ^= FLIPPED_BIT;
        let later = signed_again(&nodes[copied], &group, &SessionAnnouncement { session_key: &session_key, ..session });
        evidence_of(&group, &nodes[copied].public, &earlier, &later)
    };
    let first = about(&nodes, FIRST);
    give_to(&mut nodes, SECOND, HOST, &first).unwrap();
    // The one slot for other keys is taken: evidence about the host finds no room.
    let host = about(&nodes, HOST);
    assert_eq!(give_to(&mut nodes, SECOND, HOST, &host), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Capacity);
    // Evidence about the own key takes its slot, once.
    let own = evidence_about_second(&nodes, &group, &first_round);
    give_to(&mut nodes, SECOND, HOST, &own).unwrap();
    assert_eq!(give_to(&mut nodes, SECOND, HOST, &own), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::CopiedKey);
    let indexes: Vec<u32> =
        core::iter::from_fn(|| poll_record(&mut nodes[SECOND].core)).map(|polled| polled.index).collect();
    assert_eq!(indexes, [FIRST_SLOT, ONE_SLOT]);
}

#[test]
fn an_announcement_under_the_own_key_with_the_longest_tail_stops_the_device_and_one_longer_changes_nothing() {
    let mut memories = memories(&copied_config(), DEVICES);
    let (mut nodes, group, first_round) = settled_group(&mut memories);
    let own = from_node(&first_round, SECOND);
    let session = session_in(&own);
    let higher = session.boot_count.plus(TEST_COPIED_KEYS);
    let tailed = |nodes: &[Node<'_>], tail: &[u8]| {
        let later = SessionAnnouncement { minor_version: OWN_MINOR_VERSION + 1, boot_count: higher, tail, ..session };
        signed_again(&nodes[SECOND], &group, &later)
    };
    let too_long = tailed(&nodes, &[0; MAX_TAIL_LENGTH + 1]);
    let before = nodes[SECOND].core.state().boot_count;
    assert_eq!(give_to(&mut nodes, SECOND, FIRST, &too_long), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[SECOND].core), Rule::Capacity);
    assert_eq!(nodes[SECOND].core.state().boot_count, before);
    assert!(poll_record(&mut nodes[SECOND].core).is_none());
    // One with the longest tail is evidence, kept whole, and the device stops.
    let longest = with_line_of(&own, &tailed(&nodes, &[0; MAX_TAIL_LENGTH]));
    taken_as_evidence(&mut nodes, SECOND, FIRST, &longest);
    let boot = poll_record(&mut nodes[SECOND].core).unwrap();
    written(&mut nodes[SECOND], &boot);
    let record = poll_record(&mut nodes[SECOND].core).unwrap();
    assert_eq!(record.kind, RecordKind::CopiedKeyEvidence);
    written(&mut nodes[SECOND], &record);
    poll_message(&mut nodes[SECOND].core).unwrap();
    nodes[SECOND].take_events();
    let state = nodes[SECOND].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::OwnKeyCopied));
}

/// Transfers and queued data packets of the core of the wipe test.
const WIPED_TRANSFERS: u32 = 2;
/// Bytes of the payload of the data packet the wipe test leaves in the queue.
const QUEUED_PAYLOAD: usize = 16;
/// A byte of that payload.
const PAYLOAD_BYTE: u8 = 0x3C;

#[test]
fn the_wipe_of_a_host_with_peers_pipes_transfers_and_copied_keys_leaves_every_table_empty() {
    let config = config_with(
        Limits {
            max_copied_keys: TEST_COPIED_KEYS,
            max_hosted_members: TEST_HOSTED_MEMBERS,
            max_open_transfers: WIPED_TRANSFERS,
            max_queued_packets: WIPED_TRANSFERS,
            ..test_limits()
        },
        KeyLocation::InLibrary,
    );
    let mut memories = memories(&config, DEVICES);
    {
        let (mut nodes, group, first_round) = settled_hosted_group_of(&mut memories, config);
        let earlier = from_node(&first_round, FIRST);
        let later = second_session(&nodes[FIRST], &group, &earlier);
        taken_as_evidence(&mut nodes, HOST, FIRST, &later);
        while let Some(polled) = poll_record(&mut nodes[HOST].core) {
            written(&mut nodes[HOST], &polled);
        }
        // A transfer to the second member with a data packet waiting.
        let second = nodes[SECOND].device();
        let core = &mut nodes[HOST].core;
        let number = core.open_transfer(MESSAGE_TIME, second.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
        let payload = [PAYLOAD_BYTE; QUEUED_PAYLOAD];
        core.send_data(MESSAGE_TIME, second.as_bytes(), number, crate::codec::MIN_PACKET_NUMBER, false, &payload)
            .unwrap();
        assert!(core.peer_table.iter().any(|slot| slot.peer.as_ref().is_some_and(|peer| peer.pipe.keys.is_some())));
        assert!(core.copied_table.iter().any(|slot| *slot != CopiedSlot::default()));
        assert!(core.taken_sessions.iter().any(|slot| *slot != TakenSessionSlot::default()));
        assert!(core.transfer_table.iter().any(|slot| slot.transfer.is_some()));
        assert!(core.queue_table.iter().any(|slot| *slot != QueueSlot::default()));
        assert!(core.event_table.iter().any(|slot| *slot != EventSlot::default()));
        assert!(core.address_table.iter().any(|slot| *slot != AddressSlot::default()));
        core.wipe().unwrap();
    }
    let memory = &memories[HOST];
    assert!(memory.bytes.iter().all(|byte| *byte == 0), "every area is zero");
    assert!(memory.store.iter().all(|slot| *slot == StoreSlot::default()));
    assert!(memory.log.iter().all(|record| *record == LogRecord::default()));
    assert!(memory.events.iter().all(|slot| *slot == EventSlot::default()));
    assert!(memory.peers.iter().all(|slot| slot.peer.is_none()));
    assert!(memory.addresses.iter().all(|slot| *slot == AddressSlot::default()));
    assert!(memory.copied.iter().all(|slot| *slot == CopiedSlot::default()));
    assert!(memory.taken_sessions.iter().all(|slot| *slot == TakenSessionSlot::default()));
    assert!(memory.transfers.iter().all(|slot| slot.transfer.is_none()));
    assert!(memory.queue.iter().all(|slot| *slot == QueueSlot::default()));
}
