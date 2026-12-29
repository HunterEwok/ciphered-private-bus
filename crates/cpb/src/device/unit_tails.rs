// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages of a later minor version with the longest tail there is, in every place where the core takes
//! one without it (format 3.3): they are taken, kept, passed on and given back like any other, and a tail
//! one byte longer is beyond what a device has room for.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::bootstrap_checks::write_new_device_content;
use super::bootstrap_codes::{CodeForm, CodeNames};
use super::config::Config;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::short_code_records::counts_in_a_row;
use super::transmit::Destination;
use super::unit_bootstrap_support as pair;
use super::unit_chain::{UPDATE_LIST, assert_moved, host_line_with, ready_nodes_with, with_links, write_records};
use super::unit_copied::{
    assert_evidence_record, copied_host_config, evidence_of, second_session, settle_first_round, written,
};
use super::unit_group_support::{Bytes, TestGroup};
use super::unit_manage_support::{
    OwnerKeys, approve_with_seed, managed_group, managing_config, member_starts, settle_stored, update,
};
use super::unit_packets_support::{LATER_MINOR_VERSION, device_private, sealed_bytes_by};
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, assert_removed, without_first};
use super::unit_session_support::{SESSION_LOAD_PART, START, join, join_as_host, poll_message};
use super::unit_short_code_support::{
    issue_short, messages_now, open_window, pass, short_code_suites, signed_again as signed_by_device, type_code,
};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, host_joins, host_joins_pipes, host_line_message, number_and_ready, numbered,
    state_config, update_with,
};
use super::unit_support::*;
use super::unit_take_copy::give_copy;
use crate::codec::{
    AnyMessage, CipherSuite, DisplayNames, Element, FullGroupState, LineIndex, MAX_DISPLAY_NAME_LENGTH,
    MAX_TAIL_LENGTH, MESSAGE_HEADER_LENGTH, MessageKind, Number, OWN_MAJOR_VERSION, PacketKind, Place,
    SessionAnnouncement, read_message_header, with_tail,
};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// A byte of the tails.
const TAIL_BYTE: u8 = 0xE7;
/// The longest tail, and one a byte longer.
const LONGEST: &[u8] = &[TAIL_BYTE; MAX_TAIL_LENGTH];
const TOO_LONG: &[u8] = &[TAIL_BYTE; MAX_TAIL_LENGTH + 1];
/// The bytes of the length in the header of a message (format 3.1).
const LENGTH_FIELD: core::ops::Range<usize> = 3..MESSAGE_HEADER_LENGTH;
/// A boot count above that of the first session of a device.
const HIGHER_BOOT_COUNT: Number = Number::of(3);
/// Owner key updates that a member missed.
const LINKS: usize = 2;
/// Bytes of the parts of a group copy.
const PART: usize = 97;
/// The cores of a bootstrapping.
const PAIR: usize = 2;
/// The record index of the first slot of copied keys.
const FIRST_SLOT: u32 = 0;
/// The line of the first member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;

/// `config` with one suite, so that no area is longer than the messages of that suite need.
fn of_one_suite(config: Config) -> Config {
    Config::new(&[first_suite()], *config.limits(), KeyLocation::InLibrary, 0).unwrap()
}

/// `message` with `tail`, in a later minor version. A signature of it is no longer one of its bytes.
fn tailed(suite: CipherSuite, message: &[u8], tail: &[u8]) -> Vec<u8> {
    let read = AnyMessage::decode(message, suite).unwrap();
    let mut out = Bytes::default();
    with_tail(&read, tail).unwrap().encode(suite, &mut out).unwrap();
    out.0
}

/// The announcement of node `from` in `message` with `tail`, signed again.
fn tailed_announcement(
    nodes: &[Node<'_>],
    group: &TestGroup,
    from: usize,
    announcement: &[u8],
    tail: &[u8],
) -> Vec<u8> {
    let bytes = tailed(first_suite(), announcement, tail);
    let unsigned = Passed { from, destination: Destination::AllDevices, bytes };
    signed_by_device(&nodes[from], first_suite(), Some(group), &unsigned).bytes
}

/// The announcement at the end of `message`.
fn announcement_in(message: &[u8]) -> &[u8] {
    let length = |announcement: &[u8]| {
        let header = read_message_header(announcement).unwrap();
        MESSAGE_HEADER_LENGTH.checked_add(usize::try_from(header.length.unwrap()).unwrap()).unwrap()
    };
    let announced = |start: &usize| {
        let rest = &message[*start..];
        read_message_header(rest).is_ok_and(|header| header.kind == MessageKind::SessionAnnouncement)
            && length(rest) == rest.len()
    };
    let start = (MESSAGE_HEADER_LENGTH..message.len()).find(announced).unwrap();
    &message[start..]
}

/// `message`, which ends with an announcement, with `announcement` in its place.
fn with_announcement(message: &[u8], announcement: &[u8]) -> Vec<u8> {
    let (before, _) = message.split_at(message.len().checked_sub(announcement_in(message).len()).unwrap());
    let mut changed = [before, announcement].concat();
    let length = u32::try_from(changed[MESSAGE_HEADER_LENGTH..].len()).unwrap();
    changed[LENGTH_FIELD].copy_from_slice(&length.to_be_bytes());
    changed
}

/// The announcement at the end of `message` of node `from`, with `tail` and signed again, in `message`.
fn tailed_inside(nodes: &[Node<'_>], group: &TestGroup, from: usize, message: &[u8], tail: &[u8]) -> Vec<u8> {
    let announcement = tailed_announcement(nodes, group, from, announcement_in(message), tail);
    with_announcement(message, &announcement)
}

/// Makes a message with the tail given, of the nodes of a test.
type MessageWithTail<'t> = dyn Fn(&[Node<'_>], &[u8]) -> Vec<u8> + 't;

/// Checks that node `to` discards what `make` makes with a tail longer than any for its limits, and takes
/// what it makes with the longest tail, from node `from`; that message.
fn takes_the_longest(nodes: &mut [Node<'_>], to: usize, from: usize, make: &MessageWithTail<'_>) -> Vec<u8> {
    let too_long = make(nodes, TOO_LONG);
    beyond_the_limits(nodes, to, from, &too_long);
    let longest = make(nodes, LONGEST);
    assert_eq!(give_to(nodes, to, from, &longest), Ok(()), "{:?}", nodes[to].core.last_error());
    longest
}

/// Checks that node `to` discards `message` from node `from` for its limits.
fn beyond_the_limits(nodes: &mut [Node<'_>], to: usize, from: usize, message: &[u8]) {
    assert_eq!(give_to(nodes, to, from, message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), Rule::Capacity);
}

/// `message` of the group owner with `tail`, signed again over `group` with `private`.
fn tailed_by_owner(group: &TestGroup, private: &[u8], message: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut longer = tailed(group.suite, message, tail);
    let end = longer.len().checked_sub(group.suite.lengths().owner_signature).unwrap();
    let (content, signature) = longer.split_at_mut(end);
    signature.copy_from_slice(&group.owner_signature(private, content));
    longer
}

/// The owner key updates that lead through `groups`, each with `tail`.
fn tailed_links(groups: &[TestGroup], tail: &[u8]) -> Vec<Vec<u8>> {
    let link = |pair: &[TestGroup]| {
        let update = pair[0].owner_key_update(&pair[1]);
        tailed_by_owner(&pair[0], &pair[1].confirming_private, &update, tail)
    };
    groups.windows(2).map(link).collect()
}

/// `group` with the longest tails in its group state and its owner key confirmation, and its number `number`.
fn with_tails_of_the_state(mut group: TestGroup, number: Number) -> TestGroup {
    group.group_state_number = number;
    group.confirmation_tail = LONGEST.to_vec();
    group.sign_with_tail(LATER_MINOR_VERSION, LONGEST);
    group
}

/// Two members and the host of a group whose group state has the longest tails, before their first round.
fn tailed_group(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, of_one_suite(copied_host_config()));
    let group = with_tails_of_the_state(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &group, LineIndex::at(member).unwrap());
    }
    join_as_host(&mut nodes[HOST].core, &group);
    (nodes, group)
}

#[test]
fn a_group_lives_on_a_group_state_with_the_longest_tails() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let (nodes, group) = tailed_group(&mut memories);
    let (mut nodes, _, _) = settle_first_round(nodes, group);
    confirm_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(settle(&mut nodes), []);
    for node in [FIRST, SECOND, HOST] {
        confirm_with(&mut nodes[node].core, Status::Ok);
        assert_eq!(number_and_ready(&nodes, node), (Some(EARLIER), true));
    }
}

#[test]
fn members_take_a_later_group_state_with_the_longest_tails_from_their_host() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let mut nodes = nodes_in(&mut memories, of_one_suite(copied_host_config()));
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    let later = with_tails_of_the_state(earlier, LATER);
    host_joins_pipes(&mut nodes, &later);
    // One member takes it from a HostLine, the other from a group state update packet it asks for.
    let line = host_line_message(&later, FIRST_LINE);
    let longest = tailed(first_suite(), &line, LONGEST);
    give(&mut nodes[FIRST].core, &anyone(), &longest).unwrap();
    for _ in 0..DEVICES {
        for member in [FIRST, SECOND] {
            confirm_with(&mut nodes[member].core, Status::Ok);
        }
        settle(&mut nodes);
    }
    for member in [FIRST, SECOND] {
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), true));
    }
    // What the member holds is what its records give back.
    let records = [
        (RecordKind::Group, later.group_record()),
        (RecordKind::GroupState, later.group_state_record()),
        (RecordKind::HostLine, later.host_line_record()),
        (RecordKind::OwnLine, later.own_line_record(FIRST_LINE)),
    ];
    let mut memory = Memory::new(&of_one_suite(copied_host_config()), 0);
    let mut again = device_core(&mut memory, of_one_suite(copied_host_config()), FIRST);
    for (kind, bytes) in records {
        load(&mut again.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    again.core.start_session(MESSAGE_TIME).unwrap();
    assert_eq!(again.core.state().role, Role::Member);
}

/// The announcement in `first`, which node `from` sent, of a later session with the boot count
/// [`HIGHER_BOOT_COUNT`].
fn later_announcement(nodes: &[Node<'_>], group: &TestGroup, from: usize, first: &[u8]) -> Vec<u8> {
    let later = SessionAnnouncement { boot_count: HIGHER_BOOT_COUNT, ..session_in(first) };
    with_announcement(first, &signed_again(&nodes[from], group, &later))
}

#[test]
fn an_announcement_with_the_longest_tails_is_kept_and_sent_back_as_it_came() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let (mut nodes, group) = tailed_group(&mut memories);
    let first = from_node(&announcements(&mut nodes), SECOND);
    let later = later_announcement(&nodes, &group, SECOND, &first);
    let too_long = tailed_inside(&nodes, &group, SECOND, &later, TOO_LONG);
    beyond_the_limits(&mut nodes, FIRST, SECOND, &too_long);
    // The message around the announcement has a tail beside that of the announcement.
    let inside = tailed_inside(&nodes, &group, SECOND, &later, LONGEST);
    takes_the_longest(&mut nodes, FIRST, SECOND, &|_, tail| tailed(first_suite(), &inside, tail));
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    // An announcement of an earlier session is answered with the one held.
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &first), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    assert_eq!(poll_message(&mut nodes[FIRST].core).unwrap().bytes, announcement_in(&inside));
}

#[test]
fn an_answer_with_the_longest_tail_is_taken() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let (mut nodes, group) = tailed_group(&mut memories);
    let first = from_node(&announcements(&mut nodes), FIRST);
    give_to(&mut nodes, HOST, FIRST, &first).unwrap();
    let answer = poll_message(&mut nodes[HOST].core).unwrap().bytes;
    assert_eq!(read_message_header(&answer).unwrap().kind, MessageKind::AddressedSessionAnnouncement);
    takes_the_longest(&mut nodes, FIRST, HOST, &|nodes, tail| tailed_announcement(nodes, &group, HOST, &answer, tail));
}

#[test]
fn evidence_with_the_longest_tails_is_kept_passed_on_and_given_back() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let (nodes, group) = tailed_group(&mut memories);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    let first = from_node(&first_round, SECOND);
    let earlier = tailed_inside(&nodes, &group, SECOND, &later_announcement(&nodes, &group, SECOND, &first), LONGEST);
    let other = tailed_inside(&nodes, &group, SECOND, &second_session(&nodes[SECOND], &group, &earlier), LONGEST);
    // The core makes evidence of two announcements with the longest tails and sends it to the host.
    give_to(&mut nodes, FIRST, SECOND, &earlier).unwrap();
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    give_to(&mut nodes, FIRST, SECOND, &other).unwrap();
    let made = evidence_of(&group, &nodes[SECOND].public, &earlier, &other);
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &made);
    written(&mut nodes[FIRST], &record);
    assert_eq!(poll_message(&mut nodes[FIRST].core).unwrap().bytes, made);
    // The host takes it, with a tail of its own too, and passes it on in a packet.
    let longest = takes_the_longest(&mut nodes, HOST, FIRST, &|_, tail| tailed(first_suite(), &made, tail));
    let record = poll_record(&mut nodes[HOST].core).unwrap();
    assert_evidence_record(&record, FIRST_SLOT, &longest);
    written(&mut nodes[HOST], &record);
    assert_eq!(settle(&mut nodes), []);
    // Its record gives it back.
    let mut memory = Memory::new(&of_one_suite(copied_host_config()), 0);
    let mut again = device_core(&mut memory, of_one_suite(copied_host_config()), HOST);
    load(&mut again.core, RecordKind::CopiedKeyEvidence, &record.bytes, SESSION_LOAD_PART).unwrap();
}

#[test]
fn an_evidence_packet_with_the_longest_tails_is_taken() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let (nodes, group) = tailed_group(&mut memories);
    let (mut nodes, group, first_round) = settle_first_round(nodes, group);
    let earlier = tailed_inside(&nodes, &group, SECOND, &from_node(&first_round, SECOND), LONGEST);
    let other = tailed_inside(&nodes, &group, SECOND, &second_session(&nodes[SECOND], &group, &earlier), LONGEST);
    let made = evidence_of(&group, &nodes[SECOND].public, &earlier, &other);
    let device = nodes[FIRST].device();
    for (tail, taken) in [(TOO_LONG, Err(Status::Discarded)), (LONGEST, Ok(()))] {
        let evidence = tailed(first_suite(), &made, tail);
        let content = [&[PacketKind::Evidence.value()], &evidence[..]].concat();
        let packet = sealed_bytes_by(&mut nodes[HOST].core, &device, &content);
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), taken);
    }
    assert_eq!(poll_record(&mut nodes[FIRST].core).unwrap().kind, RecordKind::CopiedKeyReference);
}

#[test]
fn owner_key_updates_with_the_longest_tails_lead_a_member_on() {
    let mut memories = memories(&of_one_suite(state_config()), DEVICES);
    let (mut nodes, mut groups) = ready_nodes_with(&mut memories, of_one_suite(state_config()), LINKS);
    let reached = with_tails_of_the_state(groups.pop().unwrap(), LATER);
    groups.push(reached);
    let line = tailed(first_suite(), &host_line_message(&groups[LINKS], FIRST_LINE), LONGEST);
    takes_the_longest(&mut nodes, FIRST, HOST, &|_, tail| host_line_with(&line, &tailed_links(&groups, tail)));
    write_records(&mut nodes[FIRST].core);
    assert_moved(&mut nodes[FIRST], &groups[LINKS]);
    // The other member takes them from a group state update packet.
    let device = nodes[SECOND].device();
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, &groups[LINKS], SECOND, |parts| {
        parts.certificate.tail = LONGEST.to_vec();
    });
    for (tail, taken) in [(TOO_LONG, Err(Status::Discarded)), (LONGEST, Ok(()))] {
        let content = with_links(&update, UPDATE_LIST, &tailed_links(&groups, tail));
        let packet = sealed_bytes_by(&mut nodes[HOST].core, &device, &content);
        assert_eq!(give_to(&mut nodes, SECOND, HOST, &packet), taken);
    }
    write_records(&mut nodes[SECOND].core);
    assert_moved(&mut nodes[SECOND], &groups[LINKS]);
}

#[test]
fn a_removed_member_and_its_host_understand_each_other_with_the_longest_tails() {
    let mut memories = memories(&of_one_suite(copied_host_config()), DEVICES);
    let mut nodes = nodes_in(&mut memories, of_one_suite(copied_host_config()));
    let earlier = with_tails_of_the_state(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    let removing = with_tails_of_the_state(without_first(&nodes, REMOVING), REMOVING);
    host_joins(&mut nodes[HOST].core, &removing);
    let announcement = from_node(&announcements(&mut nodes), FIRST);
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let notice = poll_message(&mut nodes[HOST].core).unwrap().bytes;
    takes_the_longest(&mut nodes, FIRST, HOST, &|_, tail| tailed(first_suite(), &notice, tail));
    let with_state = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_eq!(read_message_header(&with_state).unwrap().kind, MessageKind::AnnouncementWithState);
    // Each of its tails: that of the announcement in it, its own and those of the group state.
    let too_long = tailed_inside(&nodes, &earlier, FIRST, &with_state, TOO_LONG);
    beyond_the_limits(&mut nodes, HOST, FIRST, &too_long);
    let inside = tailed_inside(&nodes, &earlier, FIRST, &with_state, LONGEST);
    takes_the_longest(&mut nodes, HOST, FIRST, &|_, tail| tailed(first_suite(), &inside, tail));
    let line = poll_message(&mut nodes[HOST].core).unwrap().bytes;
    takes_the_longest(&mut nodes, FIRST, HOST, &|_, tail| tailed(first_suite(), &line, tail));
    assert_removed(&mut nodes[FIRST]);
}

#[test]
fn a_group_closure_with_the_longest_tail_ends_the_group_and_its_record_is_given_back() {
    let mut memories = memories(&of_one_suite(state_config()), DEVICES);
    let (mut nodes, groups) = ready_nodes_with(&mut memories, of_one_suite(state_config()), 1);
    let group = &groups[0];
    let closure = |tail: &[u8]| tailed_by_owner(group, &groups[1].confirming_private, &group.group_closure(), tail);
    takes_the_longest(&mut nodes, FIRST, HOST, &|_, tail| closure(tail));
    let written = write_records(&mut nodes[FIRST].core);
    let record = group.group_closure_record(&closure(LONGEST));
    assert_eq!(written, [(RecordKind::GroupClosure, record.clone())]);
    assert_eq!(nodes[FIRST].core.state().stop_reason, StopReason::GroupClosed);
    for (record, taken) in
        [(group.group_closure_record(&closure(TOO_LONG)), Err(Status::InvalidRecord)), (record, Ok(()))]
    {
        let mut memory = Memory::new(&of_one_suite(state_config()), 0);
        let mut again = device_core(&mut memory, of_one_suite(state_config()), FIRST);
        assert_eq!(load(&mut again.core, RecordKind::GroupClosure, &record, SESSION_LOAD_PART), taken);
    }
}

/// `message` of node `from` in a bootstrapping with `tail`, signed again: over the group of the host, or, for
/// the announcement of a new device, over what the code of `names` names (format 8.2).
fn tailed_in_bootstrapping(
    nodes: &[Node<'_>],
    group: &TestGroup,
    names: &CodeNames<'_>,
    message: &Passed,
    tail: &[u8],
) -> Passed {
    let suite = group.suite;
    let longer = Passed { bytes: tailed(suite, &message.bytes, tail), ..message.clone() };
    if pair::kind_of(&message.bytes) != MessageKind::NewDeviceAnnouncement {
        return signed_by_device(&nodes[message.from], suite, Some(group), &longer);
    }
    let mut bytes = longer.bytes;
    let end = bytes.len().checked_sub(suite.lengths().device_signature).unwrap();
    let (to_be_signed, signature) = bytes.split_at_mut(end);
    let mut content = Bytes::default();
    let place = Place::new("NewDeviceContent", "to_be_signed", "8.2");
    write_new_device_content(suite, names, &|sink| sink.put(to_be_signed, place), &mut content).unwrap();
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let private = device_private(&nodes[message.from].core);
    crypto.sign(Signer::Device, &private, &[&content.0], &randomness, signature).unwrap();
    Passed { bytes, ..longer }
}

/// Checks that the messages of `kind` that node `from` sends in a bootstrapping by the code of `form` are taken
/// with the longest tail and no longer one.
fn bootstraps_with(from: usize, kind: MessageKind, form: CodeForm) {
    let mut memories = memories(&pair::bootstrap_config(), PAIR);
    let change = |group| with_tails_of_the_state(group, EARLIER);
    let (mut nodes, group) = pair::host_and_new_with(first_suite(), &mut memories, change);
    let (host, new) = (nodes[pair::HOST].device(), nodes[pair::NEW].device());
    let (code, names) = if form == CodeForm::ByDevice {
        let code = pair::issue_own(&mut nodes[pair::NEW]);
        nodes[pair::HOST].core.accept_bootstrapping_code(START, pair::VALID_SECONDS, &code).unwrap();
        (code, CodeNames::ByDevice { new_device: new.as_bytes() })
    } else {
        let (code, _) = pair::issue(&mut nodes[pair::HOST], None);
        (code, CodeNames::ByHost { group: group.group(), host: host.as_bytes(), new_device: None })
    };
    pair::start(&mut nodes[pair::NEW], &code);
    let message = pair::message_of_bootstrapping(&mut nodes, from, kind);
    for (tail, taken) in [(TOO_LONG, Err(Rule::Capacity)), (LONGEST, Ok(()))] {
        let longer = tailed_in_bootstrapping(&nodes, &group, &names, &message, tail);
        assert_eq!(pass(&mut nodes, &longer), taken, "{kind:?} {form:?}");
    }
}

#[test]
fn the_messages_of_bootstrapping_are_taken_with_the_longest_tail() {
    bootstraps_with(pair::NEW, MessageKind::NewDeviceAnnouncement, CodeForm::ByHost);
    bootstraps_with(pair::NEW, MessageKind::NewDeviceAnnouncement, CodeForm::ByDevice);
    bootstraps_with(pair::HOST, MessageKind::BootstrapHostAnnouncement, CodeForm::ByHost);
    bootstraps_with(pair::NEW, MessageKind::BootstrapDeviceAnnouncement, CodeForm::ByHost);
}

#[test]
fn a_new_device_takes_a_group_state_with_the_longest_tails_from_a_code_with_the_longest_tail() {
    let forms = [CodeForm::ByHost, CodeForm::ByHostNamed, CodeForm::ByDevice];
    for form in forms {
        let mut memories = memories(&pair::bootstrap_config(), PAIR);
        let change = |group| with_tails_of_the_state(group, EARLIER);
        let (mut nodes, _) = pair::host_and_new_with(first_suite(), &mut memories, change);
        let new = nodes[pair::NEW].device();
        let code = match form {
            CodeForm::ByHost => pair::issue(&mut nodes[pair::HOST], None).0,
            CodeForm::ByHostNamed => pair::issue(&mut nodes[pair::HOST], Some(&new)).0,
            _ => pair::issue_own(&mut nodes[pair::NEW]),
        };
        let [too_long, longest] = [TOO_LONG, LONGEST].map(|tail| tailed(first_suite(), &code, tail));
        let refused = nodes[pair::NEW].core.start_bootstrapping(START, &too_long, pair::PROPOSED_NAME);
        assert_eq!(refused, Err(Status::Capacity));
        if form == CodeForm::ByDevice {
            let host = &mut nodes[pair::HOST].core;
            let refused = host.accept_bootstrapping_code(START, pair::VALID_SECONDS, &too_long);
            assert_eq!(refused, Err(Status::Capacity));
            host.accept_bootstrapping_code(START, pair::VALID_SECONDS, &longest).unwrap();
        }
        // The place of the code holds the longest name beside it.
        let name = [TAIL_BYTE; MAX_DISPLAY_NAME_LENGTH];
        nodes[pair::NEW].core.start_bootstrapping(START, &longest, &name).unwrap();
        let (_, discarded) = pair::settle_all(&mut nodes);
        assert_eq!(discarded, []);
        assert_eq!(nodes[pair::NEW].core.state().group_state_number, Some(EARLIER));
        assert_eq!(nodes[pair::HOST].core.admission_request(0).unwrap().proposed_display_name, name);
    }
}

#[test]
fn the_messages_of_a_short_code_are_taken_with_the_longest_tail() {
    let kinds = [
        MessageKind::ShortCodeAnnouncement,
        MessageKind::ShortCodeHostAnnouncement,
        MessageKind::ShortCodeDeviceAnnouncement,
        MessageKind::ShortCodeConfirmation,
        MessageKind::ShortCodeDeviceConfirmation,
    ];
    for suite in short_code_suites() {
        let in_a_row = counts_in_a_row(suite);
        for kind in kinds.into_iter().filter(|kind| in_a_row || *kind != MessageKind::ShortCodeDeviceConfirmation) {
            let mut memories = memories(&pair::bootstrap_config(), PAIR);
            let (mut nodes, group) = pair::host_and_new_of(suite, &mut memories);
            let mut disk = pair::Disk::default();
            let digits = issue_short(&mut nodes[pair::NEW], &mut disk);
            type_code(&mut nodes[pair::HOST], &digits);
            open_window(&mut nodes[pair::NEW]);
            // The bootstrap packet goes with the confirmation of the host.
            let message = loop {
                let message = messages_now(&mut nodes, &mut disk).remove(0);
                if pair::kind_of(&message.bytes) == kind {
                    break message;
                }
                assert_eq!(pass(&mut nodes, &message), Ok(()));
            };
            for (tail, taken) in [(TOO_LONG, Err(Rule::Capacity)), (LONGEST, Ok(()))] {
                let longer = Passed { bytes: tailed(suite, &message.bytes, tail), ..message.clone() };
                let node = &nodes[message.from];
                let longer = match kind {
                    MessageKind::ShortCodeAnnouncement => signed_by_device(node, suite, None, &longer),
                    MessageKind::ShortCodeConfirmation => longer,
                    _ => signed_by_device(node, suite, Some(&group), &longer),
                };
                assert_eq!(pass(&mut nodes, &longer), taken, "{kind:?}");
            }
        }
    }
}

/// A group copy of the last of `groups` whose updates lead there, every message in it with the longest tails
/// but the one of `kind`, which has `tail`.
fn tailed_copy(groups: &[TestGroup], recovery_private: &[u8], kind: MessageKind, tail: &[u8]) -> Vec<u8> {
    let of = |other: MessageKind| if other == kind { tail } else { LONGEST };
    let last = groups.last().unwrap();
    let updates = tailed_links(groups, of(MessageKind::OwnerKeyUpdate)).concat();
    let without_tails = last.full_group_state();
    let AnyMessage::FullGroupState(full) = AnyMessage::decode(&without_tails, last.suite).unwrap() else {
        panic!("not a full group state")
    };
    let minor_version = LATER_MINOR_VERSION;
    let display_names = DisplayNames { minor_version, tail: of(MessageKind::DisplayNames), ..full.display_names };
    let tail_of_state = of(MessageKind::FullGroupState);
    let mut state = Bytes::default();
    let full = FullGroupState { minor_version, display_names, tail: tail_of_state, ..full };
    full.write(last.suite, &mut state).unwrap();
    let proof = last.recovery_key_proof();
    let proof = tailed_by_owner(last, recovery_private, &proof, of(MessageKind::RecoveryKeyProof));
    let updates_length = u32::try_from(updates.len()).unwrap().to_be_bytes();
    let suite = last.suite.value().to_be_bytes();
    let content = [&suite[..], &updates_length, &updates, &state.0, &proof, of(MessageKind::GroupCopy)].concat();
    let length = u32::try_from(content.len()).unwrap().to_be_bytes();
    let header = [&[OWN_MAJOR_VERSION, minor_version, MessageKind::GroupCopy.value()][..], &length].concat();
    [header, content].concat()
}

#[test]
fn a_group_copy_with_the_longest_tails_makes_a_host_that_leads_the_group_on() {
    let keys = OwnerKeys::new();
    let config = of_one_suite(managing_config());
    let mut restarted = [Memory::new(&config, 0), Memory::new(&config, 0)];
    let [first_restart, second_restart] = &mut restarted;
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    let reached = with_tails_of_the_state(group.in_next_epoch(LATER), LATER);
    let groups = [group, reached];
    let recovery = groups[1].in_next_epoch(LATER).confirming_private;
    let next = keys.next(1);
    let kinds = [
        MessageKind::OwnerKeyUpdate,
        MessageKind::DisplayNames,
        MessageKind::FullGroupState,
        MessageKind::RecoveryKeyProof,
        MessageKind::GroupCopy,
    ];
    let (node, storage) = (&mut nodes[SECOND], &mut storages[SECOND]);
    for kind in kinds {
        let copy = tailed_copy(&groups, &recovery, kind, TOO_LONG);
        assert_eq!(give_copy(&mut node.core, &copy, next, copy.len()), Err(Status::Capacity), "{kind:?}");
        assert!(poll_record(&mut node.core).is_none());
    }
    let copy = tailed_copy(&groups, &recovery, MessageKind::GroupCopy, LONGEST);
    give_copy(&mut node.core, &copy, next, PART).unwrap();
    storage.store_all(node);
    // It starts from its records, and the owner key is updated on it.
    let mut host = storage.try_start(first_restart, config).unwrap();
    assert_eq!(host.core.state().role, Role::HostWithoutGroupState);
    update(&mut host, &keys, 1);
    storage.store_all(&mut host);
    host.core.draft_begin().unwrap();
    let owner_key = keys.owner_of(&host.core);
    approve_with_seed(&mut host, storage, &owner_key);
    keys.answer(&mut host.core);
    storage.store_all(&mut host);
    let reached = host.core.state();
    assert_eq!(reached.role, Role::Host);
    // It starts from them as a host too, and leads on a member of the first epoch.
    nodes[SECOND] = storages[SECOND].try_start(second_restart, config).unwrap();
    storages[SECOND].store_all(&mut nodes[SECOND]);
    member_starts(&mut nodes[FIRST], &mut storages[FIRST], &groups[0], FIRST_LINE);
    settle_stored(&mut nodes[..HOST], &mut storages[..HOST]);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.role, state.epoch, state.ready), (Role::Member, reached.epoch, true));
}
