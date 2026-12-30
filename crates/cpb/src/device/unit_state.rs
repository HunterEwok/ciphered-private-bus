// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of taking a later group state (format 6.7, 7.4, 9.7, 9.11; `api.md` 5.2): a group
//! member that holds an earlier group state asks the host for it, writes its records as the next
//! generation, and acts on it only once they are written; the host answers each state request with
//! a group state update packet; and each check of format 7.4 and 9.7 refuses an update that breaks
//! it.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits};
use super::events::{EVENT_KIND_GROUP_DISPLAY_NAMES, EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_READY, Event};
use super::group::NEXT_INDEX;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::records::ONLY_INDEX;
use super::store::StoreQueue;
use super::transfers::EndReason;
use super::transmit::TransportAddress;
use super::unit_group_support::*;
use super::unit_packets_support::{
    CertificateFields, certificate, certificate_packet, device_private, sealed_by, sealed_bytes_by,
};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, join, poll_message};
use super::unit_support::*;
use crate::codec::{
    AnyMessage, Element, FIRST_HOST_NUMBER, GroupState, HostLine, KeyAbsenceProof, LineIndex, List,
    MAX_OWN_LINE_ELEMENTS, MessageKind, Number, OWN_MINOR_VERSION, PacketContent, PacketKind, Place, ProvenLine,
    Reader, StateRequestPacketContent,
};
use crate::status::Status;

/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The group state number the group members start from.
pub(super) const EARLIER: Number = Number::of(2);
/// The group state number the host holds.
pub(super) const LATER: Number = EARLIER.plus(1);
/// What a display name has more in a group state that changes it.
const RENAMED: &[u8] = b" renamed";
/// The length of a transfer the tests open.
const TRANSFER_LENGTH: u32 = 64;
/// The application protocol of the transfers of the tests.
const PROTOCOL: u16 = 0x0C0A;
/// The records of one generation in the order they are written: the group state last.
const GENERATION_KINDS: [RecordKind; 3] = [RecordKind::OwnLine, RecordKind::HostLine, RecordKind::GroupState];

/// Transfers the tests may hold open at once.
const OPEN_TRANSFERS: u32 = 2;
/// Packets the tests may queue.
const QUEUED_PACKETS: u32 = 2;
/// The receive window of the tests.
const RECEIVE_WINDOW: u32 = 8;

/// The configuration of a core that can host the group of the tests and hold transfers.
pub(super) fn state_config() -> Config {
    config_with(state_limits(), KeyLocation::InLibrary)
}

/// The limits of [`state_config`].
pub(super) fn state_limits() -> Limits {
    Limits {
        max_hosted_members: TEST_HOSTED_MEMBERS,
        max_open_transfers: OPEN_TRANSFERS,
        max_queued_packets: QUEUED_PACKETS,
        receive_window: RECEIVE_WINDOW,
        ..test_limits()
    }
}

/// `group` with the group state number `number`, signed again.
pub(super) fn numbered(mut group: TestGroup, number: Number) -> TestGroup {
    group.group_state_number = number;
    group.sign();
    group
}

/// The host of `group` starts from its records and confirms those waiting.
pub(super) fn host_joins(core: &mut Core<'_>, group: &TestGroup) {
    for (kind, bytes) in group.host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    while let Some(polled) = poll_record(core) {
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    }
}

/// Gives the host its records of `group`, starts its session and passes messages among the nodes
/// until none is left before the record of its first certificate is written: the group members, on
/// an earlier group state, made their pipes with it. The `HostLine`s it owes them then are lost on
/// the way, so that they learn of the later group state from that certificate (format 9.6, 9.11).
pub(super) fn host_joins_pipes(nodes: &mut [Node<'_>], group: &TestGroup) {
    host_joins_pipes_apart(nodes, group, &[Rule::GroupStateNumber]);
}

/// As [`host_joins_pipes`], where the messages discarded on the way fail the checks `apart`.
pub(super) fn host_joins_pipes_apart(nodes: &mut [Node<'_>], group: &TestGroup, apart: &[Rule]) {
    for (kind, bytes) in group.host_records() {
        load(&mut nodes[HOST].core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    nodes[HOST].core.start_session(START).unwrap();
    let mut certificate = None;
    while let Some(polled) = poll_record(&mut nodes[HOST].core) {
        if polled.kind == RecordKind::GroupStateCertificate {
            certificate = Some(polled.store_id);
        } else {
            nodes[HOST].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        }
    }
    settle_apart_by(nodes, apart);
    nodes[HOST].core.confirm_store(certificate.unwrap(), Status::Ok.value(), 0).unwrap();
    for _ in 0..HOST {
        let lost = poll_message(&mut nodes[HOST].core).unwrap();
        assert!(matches!(AnyMessage::decode(&lost.bytes, group.suite).unwrap(), AnyMessage::HostLine(_)));
    }
}

/// Two group members on the group state [`EARLIER`] and the host on [`LATER`] of the same lines,
/// their pipes with the host made by [`host_joins_pipes`]; and the group of the host.
pub(super) fn members_behind(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    members_behind_with(memories, host_config())
}

/// As [`members_behind`], where the later group state gives each group member another display name: a member
/// that takes it from a `HostLine` holds the name of the group and not its own.
pub(super) fn renamed_members_behind(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    members_behind_to(memories, host_config(), renamed)
}

/// `group` with another display name of each group member, not signed again.
pub(super) fn renamed(mut group: TestGroup) -> TestGroup {
    for member in [FIRST, SECOND] {
        group.lines[member].name.extend_from_slice(RENAMED);
    }
    group
}

/// As [`members_behind`], with the configuration `config` of the host.
fn members_behind_with(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, TestGroup) {
    members_behind_to(memories, config, |group| group)
}

/// As [`members_behind_with`], where `change` changes the later group state.
fn members_behind_to(
    memories: &mut [Memory],
    config: Config,
    change: impl FnOnce(TestGroup) -> TestGroup,
) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, config);
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    let later = numbered(change(earlier), LATER);
    host_joins_pipes(&mut nodes, &later);
    (nodes, later)
}

/// Passes messages among nodes on two group states until none sends: the certificate packet and
/// the line packets of the other group state are discarded (format 9.6, 9.13), and nothing else.
pub(super) fn settle_apart(nodes: &mut [Node<'_>]) {
    settle_apart_by(nodes, &[Rule::GroupStateNumber]);
}

/// As [`settle_apart`], where the messages discarded fail the checks `apart`, each of them at least once.
fn settle_apart_by(nodes: &mut [Node<'_>], apart: &[Rule]) {
    let discarded = settle(nodes);
    assert!(discarded.iter().all(|(_, rule)| apart.contains(rule)), "{discarded:?}");
    assert!(apart.iter().all(|rule| discarded.iter().any(|(_, by)| by == rule)), "{discarded:?}");
}

/// The records waiting in `core`, polled and confirmed with `result`: their kinds and indexes.
pub(super) fn confirm_with(core: &mut Core<'_>, result: Status) -> Vec<(RecordKind, u32)> {
    core::iter::from_fn(|| {
        let polled = poll_record(core)?;
        core.confirm_store(polled.store_id, result.value(), 0).unwrap();
        Some((polled.kind, polled.index))
    })
    .collect()
}

/// The records of one generation under the next record index.
fn next_generation() -> Vec<(RecordKind, u32)> {
    GENERATION_KINDS.iter().map(|kind| (*kind, NEXT_INDEX)).collect()
}

/// The group state number and readiness of node `node`.
pub(super) fn number_and_ready(nodes: &[Node<'_>], node: usize) -> (Option<Number>, bool) {
    let state = nodes[node].core.state();
    (state.group_state_number, state.ready)
}

#[test]
fn a_member_takes_the_later_group_state_of_the_host_once_its_records_are_written() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    // The certificate names a later group state: each member asks for it, and the host answers.
    settle_apart(&mut nodes);
    for member in [FIRST, SECOND] {
        assert_eq!(number_and_ready(&nodes, member), (Some(EARLIER), false), "nothing is taken before it is written");
        // Once the three are written, the group state is taken with the certificate that came
        // with it, whose number is written next.
        let written = confirm_with(&mut nodes[member].core, Status::Ok);
        assert_eq!(written[..GENERATION_KINDS.len()], next_generation());
        assert_eq!(written[GENERATION_KINDS.len()..], [(RecordKind::CertificateNumber, ONLY_INDEX)]);
    }
    assert_eq!(settle(&mut nodes), []);
    for member in [FIRST, SECOND] {
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), true));
        assert_eq!(nodes[member].core.state().role, Role::Member);
        let kinds = nodes[member].event_kinds();
        let accepted = kinds.iter().position(|kind| *kind == EVENT_KIND_GROUP_STATE_ACCEPTED).unwrap();
        let ready = kinds.iter().rposition(|kind| *kind == EVENT_KIND_READY).unwrap();
        assert!(accepted < ready, "the group state is reported before the readiness it brings");
        let (own, group_name) = nodes[member].core.held_names();
        assert!(!own.is_empty() && !group_name.is_empty(), "the update brings the names");
    }
}

#[test]
fn a_confirmation_erases_the_record_lent_but_not_the_next_one_being_lent() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    let core = &mut nodes[FIRST].core;
    let first = poll_record(core).unwrap();
    // The first part of the next record is lent before the first record is confirmed.
    let (next_id, next_kind, next_length, mut next) = {
        let part = core.poll_store().unwrap().unwrap();
        (part.store_id, part.record_kind, usize::try_from(part.record_length).unwrap(), part.part.to_vec())
    };
    assert!(next.len() < next_length, "lent in more than one part");
    // Nothing of the longer record lent before stays beside it.
    assert!(first.bytes.len() > next_length);
    assert!(core.areas.record_out[next_length..].iter().all(|byte| *byte == 0));
    core.confirm_store(first.store_id, Status::Ok.value(), 0).unwrap();
    while next.len() < next_length {
        next.extend_from_slice(core.poll_store().unwrap().unwrap().part);
    }
    let made = match next_kind {
        RecordKind::GroupState => &core.areas.next_group_state[..],
        RecordKind::OwnLine => &core.areas.next_own_line[..],
        RecordKind::HostLine => &core.areas.next_host_line[..],
        other => panic!("not a record of a generation: {other:?}"),
    };
    assert_eq!(next, made[..next_length]);
    core.confirm_store(next_id, Status::Ok.value(), 0).unwrap();
    assert!(core.areas.record_out.iter().all(|byte| *byte == 0));
}

#[test]
fn a_member_that_stops_takes_no_group_state_whose_records_were_being_written() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    let core = &mut nodes[FIRST].core;
    let lent = poll_record(core).unwrap();
    core.stop(StopReason::OwnKeyCopied).unwrap();
    core.confirm_store(lent.store_id, Status::Ok.value(), 0).unwrap();
    assert!(poll_record(core).is_none(), "the other records of the generation are not written");
    let state = core.state();
    assert_eq!((state.role, state.group_state_number, state.ready), (Role::Stopped, Some(EARLIER), false));
    assert_eq!(nodes[FIRST].event_kinds(), [super::events::EVENT_KIND_STOPPED]);
}

/// Confirms the records `core` gives, that of the kind `failing` as one that failed; returns them.
pub(super) fn fail_record(core: &mut Core<'_>, failing: RecordKind) -> Vec<Polled> {
    core::iter::from_fn(|| {
        let polled = poll_record(core)?;
        let result = if polled.kind == failing { Status::StorageFailed } else { Status::Ok };
        core.confirm_store(polled.store_id, result.value(), 0).unwrap();
        Some(polled)
    })
    .collect()
}

/// What makes the core ask for a record that failed again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AskedAgain {
    /// `cpb_core_handle_timeout`.
    AsTimePasses,
    /// `cpb_core_start_session`.
    WithTheNextSession,
}

impl AskedAgain {
    /// Both of them.
    pub(super) const ALL: [Self; 2] = [Self::AsTimePasses, Self::WithTheNextSession];

    /// Gives `core` that call.
    pub(super) fn call(self, core: &mut Core<'_>) {
        match self {
            Self::AsTimePasses => core.handle_timeout(MESSAGE_TIME).unwrap(),
            Self::WithTheNextSession => core.start_session(MESSAGE_TIME).unwrap(),
        }
    }
}

/// The kinds, indices and bytes of `records` that are of a generation.
fn of_generation(records: &[Polled]) -> Vec<(RecordKind, u32, Vec<u8>)> {
    let is_of_generation = |polled: &&Polled| GENERATION_KINDS.contains(&polled.kind);
    records.iter().filter(is_of_generation).map(|polled| (polled.kind, polled.index, polled.bytes.clone())).collect()
}

/// The records of `core`, each confirmed as written.
fn written_by(core: &mut Core<'_>) -> Vec<Polled> {
    core::iter::from_fn(|| StoreQueue::holds(core.store_table, |_| true).then(|| store_next(core))).collect()
}

#[test]
fn the_records_of_a_later_group_state_that_failed_are_asked_for_again_with_the_same_bytes() {
    for failing in GENERATION_KINDS {
        for again in AskedAgain::ALL {
            let mut memories = memories(&host_config(), DEVICES);
            let (mut nodes, _) = members_behind(&mut memories);
            settle_apart(&mut nodes);
            confirm_with(&mut nodes[SECOND].core, Status::Ok);
            let first = of_generation(&fail_record(&mut nodes[FIRST].core, failing));
            // Those that would follow the one that failed are not written.
            assert_eq!(first.last().unwrap().0, failing);
            assert_eq!(number_and_ready(&nodes, FIRST).0, Some(EARLIER));
            again.call(&mut nodes[FIRST].core);
            let second = of_generation(&written_by(&mut nodes[FIRST].core));
            let kinds: Vec<_> =
                first.iter().take(first.len() - 1).chain(&second).map(|(kind, index, _)| (*kind, *index)).collect();
            assert_eq!(kinds, next_generation(), "each is written once: {failing:?} {again:?}");
            assert_eq!(second.first(), first.last(), "{failing:?} {again:?}");
            settle(&mut nodes);
            confirm_with(&mut nodes[FIRST].core, Status::Ok);
            settle(&mut nodes);
            assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true), "{failing:?} {again:?}");
        }
    }
}

#[test]
fn a_group_state_that_comes_while_a_record_of_another_failed_is_asked_for_afterwards() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    fail_record(core, RecordKind::OwnLine);
    let ahead = host_line_message(&numbered(later, LATER.plus(1)), FIRST_LINE);
    assert_eq!(give(core, &anyone(), &ahead), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
    assert!(core.pending_state.unwrap().ask_host_after);
    core.handle_timeout(MESSAGE_TIME).unwrap();
    confirm_with(core, Status::Ok);
    assert_eq!(core.state().group_state_number, Some(LATER));
    assert!(core.state_request_owed);
}

/// When a certificate of the earlier group state comes, of which the records of the later one leave no copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EarlierCertificate {
    /// Before the later group state: it waits, and gives way to the certificate of that one.
    GivesWay,
    /// After the later group state: it is discarded.
    ComesLate,
}

/// The host revokes the key of the second group member, and may send its certificate.
fn host_revokes_second(nodes: &mut [Node<'_>]) {
    let core = &mut nodes[HOST].core;
    core.revoke_copied_line(SECOND_LINE).unwrap();
    core.advance_and_log();
    confirm_with(core, Status::Ok);
}

/// The host revokes the key of the second group member. The first one, on the earlier group state, is given a
/// certificate of that one with the same revocation, `when` says, while the number of the one before is
/// being written, and a record of the later group state is not written.
fn a_revocation_outlives_a_later_group_state_not_written(when: EarlierCertificate) {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let earlier = numbered(later, EARLIER);
    let host_private = device_private(&nodes[HOST].core);
    let before = fields_of(&earlier);
    let revoking =
        CertificateFields { host_number: FIRST_HOST_NUMBER.plus(1), revoked: vec![SECOND_LINE], ..fields_of(&earlier) };
    let give_certificate = |nodes: &mut [Node<'_>], fields: &CertificateFields| {
        let receiver = nodes[FIRST].device();
        let issued = certificate(&earlier, fields, &host_private);
        let packet = certificate_packet(&mut nodes[HOST].core, &receiver, &issued);
        give_to(nodes, FIRST, HOST, &packet)
    };
    give_certificate(&mut nodes, &before).unwrap();
    let number = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(number.kind, RecordKind::CertificateNumber);
    host_revokes_second(&mut nodes);
    if when == EarlierCertificate::GivesWay {
        give_certificate(&mut nodes, &revoking).unwrap();
        settle(&mut nodes);
    } else {
        settle(&mut nodes);
        assert_eq!(give_certificate(&mut nodes, &revoking), Err(Status::Discarded));
        assert_eq!(nodes[FIRST].core.last_error().unwrap().rule, Rule::Capacity);
    }
    assert!(nodes[FIRST].core.pending_state.is_some());
    confirm_with(&mut nodes[FIRST].core, Status::StorageFailed);
    nodes[FIRST].core.confirm_store(number.store_id, Status::Ok.value(), 0).unwrap();
    settle(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true));

    // As time passes, the core asks for the records again, in the same session.
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert_eq!(nodes[FIRST].core.certificate_marks(Some(SECOND_LINE)), (false, true));
}

#[test]
fn a_certificate_that_gave_way_to_a_group_state_not_written_is_made_up_for_in_the_session() {
    a_revocation_outlives_a_later_group_state_not_written(EarlierCertificate::GivesWay);
}

#[test]
fn a_certificate_discarded_beside_a_group_state_not_written_is_made_up_for_in_the_session() {
    a_revocation_outlives_a_later_group_state_not_written(EarlierCertificate::ComesLate);
}

#[test]
fn a_later_certificate_of_the_group_state_being_written_is_asked_for_once_that_one_is_held() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    assert!(nodes[FIRST].core.pending_state.is_some());
    // The host revokes the key of the second group member while the records are being written.
    host_revokes_second(&mut nodes);
    settle(&mut nodes);
    assert!(!nodes[FIRST].core.state_request_owed, "nothing is taken before the group state is held");
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert_eq!(nodes[FIRST].core.certificate_marks(Some(SECOND_LINE)), (false, true));
}

#[test]
fn a_group_state_after_the_one_being_written_is_asked_for_once_that_one_is_held() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    let after = numbered(later, LATER.plus(1));
    let host_private = device_private(&nodes[HOST].core);
    let issued = certificate(&after, &fields_of(&after), &host_private);
    let receiver = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &receiver, &issued);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert!(!nodes[FIRST].core.state_request_owed, "the answer would be discarded now");
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert!(nodes[FIRST].core.state_request_owed);
}

#[test]
fn a_certificate_not_later_than_that_of_the_group_state_being_written_asks_the_host_for_nothing() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    let host_number = nodes[HOST].core.state().host_number;
    let host_private = device_private(&nodes[HOST].core);
    let issued = certificate(
        &later,
        &CertificateFields { host_number: host_number.unwrap(), ..fields_of(&later) },
        &host_private,
    );
    let receiver = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &receiver, &issued);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert!(!nodes[FIRST].core.state_request_owed);
}

#[test]
fn transfers_end_when_the_member_takes_a_later_group_state() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    host_joins_pipes(&mut nodes, &later);
    settle_apart(&mut nodes);
    // While their records of the later group state are written, both members take a certificate of the
    // earlier one from the host, whose number is written before them, and open a transfer in it.
    let host_private = device_private(&nodes[HOST].core);
    let issued = certificate(&earlier, &fields_of(&earlier), &host_private);
    let mut being_written = Vec::new();
    for member in [FIRST, SECOND] {
        let receiver = nodes[member].device();
        let packet = certificate_packet(&mut nodes[HOST].core, &receiver, &issued);
        give_to(&mut nodes, member, HOST, &packet).unwrap();
        while let Some(polled) = poll_record(&mut nodes[member].core) {
            if polled.kind == RecordKind::CertificateNumber {
                nodes[member].core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
            } else {
                being_written.push((member, polled.store_id));
            }
        }
        assert_eq!(number_and_ready(&nodes, member), (Some(EARLIER), true));
    }
    let receiver = nodes[SECOND].device();
    let transfer =
        nodes[FIRST].core.open_transfer(MESSAGE_TIME, receiver.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    settle(&mut nodes);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();

    for (_, store_id) in being_written.iter().filter(|(member, _)| *member == FIRST) {
        nodes[FIRST].core.confirm_store(*store_id, Status::Ok.value(), 0).unwrap();
    }
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    nodes[FIRST].take_events();
    let ended = nodes[FIRST].events.iter().find_map(|event| match event {
        Event::TransferEnded { transfer: ended, reason } => Some((ended.transfer_number, *reason)),
        _ => None,
    });
    assert_eq!(ended, Some((transfer, EndReason::GroupStateChanged)));
}

#[test]
fn while_one_group_state_is_written_the_member_takes_no_other() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    let update = update_content(&nodes, &later, FIRST, EARLIER);
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
}

#[test]
fn an_update_is_taken_only_as_format_7_4_and_9_7_allow() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    // Offers of a group state after the one the member now holds, each breaking one check.
    let ahead = numbered(later, LATER.plus(1));
    let host_private = device_private(&nodes[HOST].core);
    let offer = |change: fn(&mut UpdateParts)| {
        update_with(&host_private, &ahead, FIRST, |parts| {
            parts.number = LATER.get();
            change(parts);
        })
    };
    let refused = [
        (offer(|parts| parts.own = SECOND_LINE.get()), Rule::LineNotHeld),
        (offer(|parts| parts.own_name = SECOND_LINE.get()), Rule::Malformed),
        (offer(|parts| parts.number = EARLIER.get()), Rule::GroupStateNumber),
        (offer(|parts| parts.broken_signature = true), Rule::Signature),
    ];
    for (update, rule) in refused {
        let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert!(poll_record(&mut nodes[FIRST].core).is_none(), "a refused offer writes nothing");
    }
    // Only the host sends an update.
    let update = offer(|_| {});
    let packet = sealed_between(&mut nodes, SECOND, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::PacketKindForKey);
    // Its record names the packet and the kind of its content.
    let record = nodes[FIRST].core.last_error().unwrap();
    assert_eq!(
        (record.message_kind, record.packet_kind),
        (u32::from(MessageKind::Packet.value()), u32::from(PacketKind::GroupStateUpdate.value()))
    );
    // The offer that breaks none is written, now under the first record index.
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    let written = confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let generation: Vec<(RecordKind, u32)> = GENERATION_KINDS.iter().map(|kind| (*kind, ONLY_INDEX)).collect();
    assert_eq!(written[..GENERATION_KINDS.len()], generation);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER.plus(1)), true));
}

#[test]
fn the_host_answers_a_state_request_whatever_number_it_names() {
    // The number may be of the epoch before, whose group states are numbered on their own.
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    let host = nodes[HOST].device();
    for number in [LATER.plus(1), LATER, EARLIER] {
        let request = PacketContent::StateRequest(StateRequestPacketContent { group_state_number: number });
        let packet = sealed_by(&mut nodes[FIRST].core, &host, &request);
        give_to(&mut nodes, HOST, FIRST, &packet).unwrap();
        let slot = nodes[HOST].core.peer_slot(nodes[FIRST].device().as_bytes()).unwrap();
        let owed = nodes[HOST].core.peer_table[slot].peer.as_ref().and_then(|peer| peer.update_owed);
        assert_eq!(owed, Some(number));
    }
}

/// The fields of the first certificate of the group state of `group`.
pub(super) fn fields_of(group: &TestGroup) -> CertificateFields {
    CertificateFields {
        group_state_number: group.group_state_number,
        ..CertificateFields::of(group, FIRST_HOST_NUMBER)
    }
}

/// The second line.
const SECOND_LINE: LineIndex = LineIndex::of(1);

/// What an update of the tests is made of, by line index.
pub(super) struct UpdateParts {
    /// The group state number named as the receiver's.
    pub(super) number: u32,
    /// The index of the line given as the receiver's.
    pub(super) own: u16,
    /// The index of the line whose display name is given as the receiver's.
    pub(super) own_name: u16,
    /// Whether a byte of the owner signature of the group state is changed.
    pub(super) broken_signature: bool,
    /// The fields of its group state certificate: those of the group state, unless a test names
    /// others.
    pub(super) certificate: CertificateFields,
    /// The private key its certificate is signed with: the host's, unless a test names another.
    pub(super) certificate_private: Vec<u8>,
}

/// The content of an update of `group` to node `to`, which names `number` as its group state:
/// encoded, its kind first.
fn update_content(nodes: &[Node<'_>], group: &TestGroup, to: usize, number: Number) -> Vec<u8> {
    update_with(&device_private(&nodes[HOST].core), group, to, |parts| parts.number = number.get())
}

/// As [`update_content`] with the parts that `change` sets; the certificate is signed with the
/// host's private key `host_private`.
pub(super) fn update_with(
    host_private: &[u8],
    group: &TestGroup,
    to: usize,
    change: impl FnOnce(&mut UpdateParts),
) -> Vec<u8> {
    let own = LineIndex::at(to).unwrap();
    let mut parts = UpdateParts {
        number: EARLIER.get(),
        own: own.get(),
        own_name: own.get(),
        broken_signature: false,
        certificate: fields_of(group),
        certificate_private: host_private.to_vec(),
    };
    change(&mut parts);
    let issued = certificate(group, &parts.certificate, &parts.certificate_private);
    let mut bytes = vec![PacketKind::GroupStateUpdate.value()];
    bytes.extend_from_slice(&parts.number.to_be_bytes());
    // No owner key update within one epoch: a list of four length bytes.
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    let mut state = group.state.clone();
    if parts.broken_signature {
        *state.last_mut().unwrap() ^= 1;
    }
    bytes.extend_from_slice(&state);
    bytes.extend_from_slice(&TestGroup::group_name());
    bytes.extend_from_slice(&group.proven_line(group.host));
    let mut named = group.proven_line(LineIndex::of(parts.own));
    named.extend_from_slice(&group.salted_name(LineIndex::of(parts.own_name)));
    bytes.extend_from_slice(&u16::try_from(named.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(&named);
    // No neighbors beside the receiver's line: a list of two length bytes.
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&issued);
    bytes
}

/// `content` sealed by node `from` for node `to`.
pub(super) fn sealed_between(nodes: &mut [Node<'_>], from: usize, to: usize, content: &[u8]) -> Vec<u8> {
    let receiver = nodes[to].device();
    sealed_bytes_by(&mut nodes[from].core, &receiver, content)
}

/// `content` read as a packet content of the suite of the tests.
pub(super) fn decoded(content: &[u8]) -> PacketContent<'_> {
    PacketContent::decode(content, first_suite()).unwrap()
}

#[test]
fn a_peer_takes_its_place_in_the_later_group_state_from_its_line() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, host_config());
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    // In the later group state the two group members change places.
    let mut later = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let (first, second) = (usize::from(FIRST_INDEX), usize::from(SECOND_INDEX));
    later.lines.swap(first, second);
    // Each line keeps the permissions of its place: to every line but its own.
    let permissions = later.lines[first].permissions.clone();
    later.lines[first].permissions = later.lines[second].permissions.clone();
    later.lines[second].permissions = permissions;
    let later = numbered(later, LATER);
    host_joins_pipes(&mut nodes, &later);
    settle_apart(&mut nodes);
    for member in [FIRST, SECOND] {
        confirm_with(&mut nodes[member].core, Status::Ok);
    }
    settle(&mut nodes);
    for (member, other, place) in [(FIRST, SECOND, FIRST_INDEX), (SECOND, FIRST, SECOND_INDEX)] {
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), true));
        let other_device = nodes[other].device();
        let slot = slot_of(&nodes[member].core, &other_device);
        let peer = nodes[member].core.peer_table[slot].peer.as_ref().unwrap();
        assert!(peer.line_held);
        assert_eq!(peer.line_index, Some(LineIndex::of(place)), "the other member now stands where this one stood");
    }
}

#[test]
fn a_line_is_taken_without_room_for_the_event_of_its_display_name() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    for member in [FIRST, SECOND] {
        confirm_with(&mut nodes[member].core, Status::Ok);
    }
    // The application of the first group member takes no event while the line of the second one comes, which
    // it sends once.
    nodes[FIRST].take_events();
    fill_events(&mut nodes[FIRST].core);
    assert_eq!(settle_unpolled(&mut nodes), []);
    let second = nodes[SECOND].device();
    let core = &mut nodes[FIRST].core;
    let peer = core.peer_table[slot_of(core, &second)].peer.as_ref().unwrap();
    assert_eq!((peer.line_held, peer.place_unknown, peer.line_index), (true, false, Some(LineIndex::of(SECOND_INDEX))));
    // Its name is reported once, when the table of events has room.
    let mut names = Vec::new();
    while let Some((event, _)) = core.poll_event().unwrap() {
        if let Event::PeerDisplayName { device, name } = event
            && device == second
        {
            names.push(core.event_bytes(name).to_vec());
        }
    }
    let (own_name, _) = nodes[SECOND].core.held_names();
    assert_eq!(names, [own_name]);
}

/// The index of the first group member in the earlier group state.
const FIRST_INDEX: u16 = 0;
/// The index of the second group member in the earlier group state.
const SECOND_INDEX: u16 = 1;

/// A `HostLine` of `group` for line `own` of it, in the clear.
pub(super) fn host_line_message(group: &TestGroup, own: LineIndex) -> Vec<u8> {
    host_line_of_lines(group, &group.proven_line(group.host), &group.proven_line(own))
}

/// A `HostLine` of the group state of `group` with the encoded lines `host_bytes` as the host's
/// and `own_bytes` as the receiver's, in the clear.
pub(super) fn host_line_of_lines(group: &TestGroup, host_bytes: &[u8], own_bytes: &[u8]) -> Vec<u8> {
    let suite = group.suite;
    let place = Place::new("HostLine", "own_line", "7.4");
    let message = HostLine {
        minor_version: OWN_MINOR_VERSION,
        owner_key_updates: List::empty(suite),
        group_state: GroupState::read(&mut Reader::new(&group.state), suite).unwrap(),
        host_line: ProvenLine::read(&mut Reader::new(host_bytes), suite).unwrap(),
        own_line: List::from_encoded(own_bytes, suite, MAX_OWN_LINE_ELEMENTS, place).unwrap(),
        own_absence: KeyAbsenceProof { neighbors: List::empty(suite) },
        tail: &[],
    };
    let mut bytes = Bytes::default();
    message.write(suite, &mut bytes).unwrap();
    bytes.0
}

/// An address from which anyone delivers a `HostLine`.
pub(super) fn anyone() -> TransportAddress {
    TransportAddress::new(b"anyone").unwrap()
}

#[test]
fn a_member_takes_a_later_group_state_from_a_host_line_and_its_names_with_its_certificate() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut memories);
    let message = host_line_message(&later, LineIndex::at(FIRST).unwrap());
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), next_generation());
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
    assert_eq!(nodes[FIRST].core.held_names(), (&[][..], &[][..]), "a HostLine carries no names");
    let kinds = nodes[FIRST].event_kinds();
    assert_eq!(kinds.iter().filter(|kind| **kind == EVENT_KIND_GROUP_STATE_ACCEPTED).count(), 1);

    // In its session with the host it takes the certificate and the names after it. That of the group, which
    // stayed, it held; its own goes into the record of the same generation. The other member, still behind, is
    // not looked at here.
    settle(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), [(RecordKind::OwnLine, NEXT_INDEX)]);
    let (own, group_name) = nodes[FIRST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty());
    let held = [own.to_vec(), group_name.to_vec(), later.application_data_hash.clone()];
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    let (kinds, named) = names_reported(&mut nodes[FIRST]);
    assert_eq!(named, [held], "the names are reported once");
    assert!(!kinds.contains(&EVENT_KIND_GROUP_STATE_ACCEPTED), "the names change the group state held in nothing else");
}

/// The kinds of the events of `node`, polled now, and the display names and the application data hash that each
/// `CPB_EVENT_GROUP_DISPLAY_NAMES` among them lends.
fn names_reported(node: &mut Node<'_>) -> (Vec<u32>, Vec<[Vec<u8>; 3]>) {
    let (mut kinds, mut lent) = (Vec::new(), Vec::new());
    while let Some((event, _)) = node.core.poll_event().unwrap() {
        kinds.push(event.kind());
        if let Event::GroupDisplayNames {
            epoch,
            group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        } = event
        {
            let state = node.core.state();
            assert_eq!((epoch, Some(group_state_number), role), (state.epoch, state.group_state_number, Role::Member));
            lent.push([own_name, group_name, application_data_hash].map(|place| node.core.event_bytes(place).to_vec()));
        }
    }
    (kinds, lent)
}

#[test]
fn names_that_stay_in_a_later_group_state_from_a_host_line_are_held_and_reported_once_after_it() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    nodes[FIRST].event_kinds();
    let before = nodes[FIRST].core.held_names();
    let held = [before.0.to_vec(), before.1.to_vec(), later.application_data_hash.clone()];
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    // The acceptance has no names; the event of them follows, though the host has given none.
    let (event, _) = nodes[FIRST].core.poll_event().unwrap().unwrap();
    let Event::GroupStateAccepted { own_name, group_name, .. } = event else { panic!("{event:?}") };
    assert!([own_name, group_name].iter().all(|name| nodes[FIRST].core.event_bytes(*name).is_empty()));
    let (kinds, named) = names_reported(&mut nodes[FIRST]);
    assert_eq!((kinds, named), (vec![EVENT_KIND_GROUP_DISPLAY_NAMES], vec![held]));
    // The records have them, and those that the host gives with its certificate change nothing.
    settle(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), []);
    settle(&mut nodes);
    assert!(!nodes[FIRST].event_kinds().contains(&EVENT_KIND_GROUP_DISPLAY_NAMES), "once for a group state");
}

#[test]
fn the_names_of_a_group_state_taken_without_them_are_reported_in_a_later_session_too() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut memories);
    // Among them are the names of the group state it started with.
    nodes[FIRST].events.clear();
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(names_reported(&mut nodes[FIRST]).1.len(), 0, "the host has not given them");
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    // `settle` keeps the events it polled.
    settle(&mut nodes);
    let kinds = nodes[FIRST].event_kinds();
    assert_eq!(kinds.iter().filter(|kind| **kind == EVENT_KIND_GROUP_DISPLAY_NAMES).count(), 1, "{kinds:?}");
}

#[test]
fn names_that_come_while_their_group_state_is_written_come_again_in_the_same_session() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut memories);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    let boot_count = nodes[FIRST].core.state().boot_count;
    // The host gives its update packet, with the names, before the records are confirmed.
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, &later, FIRST, |_| ());
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(names_reported(&mut nodes[FIRST]).1.len(), 0);
    settle(&mut nodes);
    nodes[FIRST].events.clear();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(names_reported(&mut nodes[FIRST]).1.len(), 1);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count, "in the same session");
}

#[test]
fn names_that_a_later_group_state_overtakes_are_not_reported() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut memories);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    nodes[FIRST].take_events();
    fill_events(&mut nodes[FIRST].core);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert!(nodes[FIRST].core.names_to_report.is_some(), "the names wait for room");
    // The later group state is written meanwhile; it is taken with the first room, before the names.
    let after = host_line_message(&numbered(renamed(later), LATER.plus(1)), FIRST_LINE);
    give(&mut nodes[FIRST].core, &anyone(), &after).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let (kinds, named) = names_reported(&mut nodes[FIRST]);
    assert!(kinds.contains(&EVENT_KIND_GROUP_STATE_ACCEPTED), "{kinds:?}");
    assert!(named.is_empty(), "{named:?}");
}

/// The configuration of a host whose tables have room for every output of a test left unpolled.
fn roomy_host_config() -> Config {
    config_with(
        Limits { max_queued_outputs: ROOMY_QUEUED_OUTPUTS, max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() },
        KeyLocation::InLibrary,
    )
}

/// The display names and the application data hash each `CPB_EVENT_GROUP_STATE_ACCEPTED` of `node` lends,
/// polled now.
fn accepted(node: &mut Node<'_>) -> Vec<[Vec<u8>; 3]> {
    let mut lent = Vec::new();
    while let Some((event, _)) = node.core.poll_event().unwrap() {
        if let Event::GroupStateAccepted { own_name, group_name, application_data_hash, .. } = event {
            lent.push([own_name, group_name, application_data_hash].map(|place| node.core.event_bytes(place).to_vec()));
        }
    }
    lent
}

#[test]
fn the_event_of_a_group_state_lends_what_was_held_however_late_it_is_polled() {
    let mut line_memories = memories(&roomy_host_config(), DEVICES);
    let (mut nodes, later) = members_behind_with(&mut line_memories, roomy_host_config());
    let message = host_line_message(&later, LineIndex::at(FIRST).unwrap());
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    // The names come and are written before the application polls the acceptance.
    settle_unpolled(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let (own, group_name) = nodes[FIRST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty());
    // A HostLine carries no names, but the application data hash is in its group state.
    let data_hash = later.application_data_hash;
    assert_eq!(accepted(&mut nodes[FIRST]), [[Vec::new(), Vec::new(), data_hash.clone()]]);

    // An update that brings the names lends them with its acceptance.
    let mut update_memories = memories(&roomy_host_config(), DEVICES);
    let (mut nodes, _) = members_behind_with(&mut update_memories, roomy_host_config());
    settle_apart(&mut nodes);
    nodes[FIRST].take_events();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_unpolled(&mut nodes);
    let (own, group_name) = nodes[FIRST].core.held_names();
    let held = [own.to_vec(), group_name.to_vec(), data_hash];
    assert!(held.iter().all(|bytes| !bytes.is_empty()));
    assert_eq!(accepted(&mut nodes[FIRST]), [held]);
}

#[test]
fn the_names_of_the_group_state_held_wait_for_no_room_in_the_table_of_events() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut memories);
    let message = host_line_message(&later, LineIndex::at(FIRST).unwrap());
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    // The names are being written; the certificate that came with them is taken already.
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    nodes[FIRST].take_events();
    fill_events(&mut nodes[FIRST].core);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let (own, group_name) = nodes[FIRST].core.held_names();
    assert!(!own.is_empty() && !group_name.is_empty());
    // They are reported once there is room.
    assert_eq!(names_reported(&mut nodes[FIRST]).1.len(), 1);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
}

#[test]
fn a_host_line_not_later_than_the_group_state_held_or_naming_the_host_itself_changes_nothing() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let ahead = numbered(later.clone(), LATER.plus(1));
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let same = host_line_message(&earlier, LineIndex::at(FIRST).unwrap());
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &same), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::GroupStateNumber);
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    // Nor does the group state the host itself serves, and a later one that names it is not taken so.
    for (offered, rule) in [(later, Rule::GroupStateNumber), (ahead, Rule::Host)] {
        let to_host = host_line_message(&offered, LineIndex::at(FIRST).unwrap());
        assert_eq!(give(&mut nodes[HOST].core, &anyone(), &to_host), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[HOST].core), rule);
        assert!(poll_record(&mut nodes[HOST].core).is_none());
    }
    // Whether it names the host is told by the key of its host's line, not by its index: the host
    // at another line is the host still.
    let members = [nodes[HOST].public.clone(), nodes[FIRST].public.clone(), nodes[SECOND].public.clone()];
    let moved = numbered(TestGroup::new(first_suite(), &members, MOVED_HOST_LINE), LATER.plus(1));
    let message = host_line_of_lines(&moved, &moved.proven_line(MOVED_HOST_LINE), &moved.proven_line(MOVED_FIRST_LINE));
    assert_eq!(give(&mut nodes[HOST].core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Host);
    assert!(poll_record(&mut nodes[HOST].core).is_none());
}

/// The line of the host in a later group state whose lines are in another order.
const MOVED_HOST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the first member in that group state.
const MOVED_FIRST_LINE: LineIndex = LineIndex::of(1);
