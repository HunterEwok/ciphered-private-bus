// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the display names of a group state and the packets that bring them (format 6.3, 9.15;
//! `api.md` 5.2): nothing in the exchange waits for a name, a wrong one changes nothing, and the records of
//! the group state held take one that comes late.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::events::{EVENT_KIND_PACKET_ACCEPTED, EVENT_KIND_TRANSFER_OPENED, Event};
use super::group::{LONGEST_SALTED_NAME, NEXT_INDEX, put_name_in_record};
use super::name_packets::NamesOwed;
use super::names::{RecordKind, Rule};
use super::records::ONLY_INDEX;
use super::store::{StoreContent, StoreQueue};
use super::unit_group_support::{FIRST_GENERATION, TestGroup};
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, join, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, host_joins, host_line_message, number_and_ready, numbered, state_config,
};
use super::unit_support::*;
use super::{Core, RecordLength};
use crate::codec::{
    DisplayNamePacketContent, Element, LineIndex, LinePacketContent, NamedParty, Number, PacketContent, ProvenLine,
    Reader, SaltedName,
};
use crate::status::Status;

/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second group member.
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The length of a transfer the tests open.
const TRANSFER_LENGTH: u32 = 16;
/// The application protocol of the transfers of the tests.
const PROTOCOL: u16 = 0x0D0F;
/// The payload of the transfers.
const PAYLOAD: [u8; 16] = [0x3B; 16];
/// The sessions a restarted device begins, the last with a higher boot count than that before the restart.
const SESSIONS_AFTER_LOSS: usize = 2;
/// The two records that hold a name, in the order in which they are written.
const NAMED_RECORDS: [RecordKind; 2] = [RecordKind::GroupState, RecordKind::OwnLine];

/// Has `core` hold the group state of `group`, in which its line is `line`, without the name of the group and
/// the own one, as a device that took it from a `HostLine`.
pub(super) fn lose_names(core: &mut Core<'_>, group: &TestGroup, line: LineIndex) {
    let held = core.group.as_mut().unwrap();
    let group_state = group.group_state_record_of(held.generation, false);
    let own_line = group.own_line_record_of(line, held.generation, false);
    (held.group_name, held.own_name) = (false, false);
    core.areas.group_state[..group_state.len()].copy_from_slice(&group_state);
    core.areas.own_line[..own_line.len()].copy_from_slice(&own_line);
    core.group_records.group_state = RecordLength::new(group_state.len());
    core.group_records.own_line = RecordLength::new(own_line.len());
}

/// The records of the member of line `line` of `group`: with the name in those of `named` alone.
fn records_named(group: &TestGroup, line: LineIndex, named: &[RecordKind]) -> Vec<(RecordKind, Vec<u8>)> {
    let has = |kind| named.contains(&kind);
    vec![
        (RecordKind::Group, group.group_record()),
        (RecordKind::GroupState, group.group_state_record_of(FIRST_GENERATION, has(RecordKind::GroupState))),
        (RecordKind::OwnLine, group.own_line_record_of(line, FIRST_GENERATION, has(RecordKind::OwnLine))),
        (RecordKind::HostLine, group.host_line_record()),
    ]
}

/// The member of line `line` of `group` starts from its records, with the name in those of `named` alone.
fn join_named(core: &mut Core<'_>, group: &TestGroup, line: LineIndex, named: &[RecordKind]) {
    for (kind, bytes) in records_named(group, line, named) {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_with(core, Status::Ok);
}

/// What a message is, as far as these tests tell messages apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sort {
    /// A line packet.
    Line,
    /// A display name packet.
    Name,
    /// Any other message.
    Other,
}

/// The line packets sent and the names owed to each device `core` holds a session of.
fn owed_by(core: &Core<'_>) -> Vec<Option<(u8, NamesOwed)>> {
    core.peer_table.iter().map(|entry| entry.peer.as_ref().map(|peer| (peer.lines_sent, peer.names_owed))).collect()
}

/// The next message `node` sends, and what it is.
fn next_sent(nodes: &mut [Node<'_>], from: usize) -> Option<(Passed, Sort)> {
    let before = owed_by(&nodes[from].core);
    let sent = poll_message(&mut nodes[from].core)?;
    let after = owed_by(&nodes[from].core);
    let sort = if lines_of(&before) != lines_of(&after) {
        Sort::Line
    } else if names_owed(&after) < names_owed(&before) {
        Sort::Name
    } else {
        Sort::Other
    };
    Some((Passed { from, destination: sent.destination, bytes: sent.bytes }, sort))
}

/// The line packets sent, of [`owed_by`].
fn lines_of(owed: &[Option<(u8, NamesOwed)>]) -> Vec<Option<u8>> {
    owed.iter().map(|peer| peer.map(|(lines, _)| lines)).collect()
}

/// How many names are owed, of [`owed_by`].
fn names_owed(owed: &[Option<(u8, NamesOwed)>]) -> usize {
    let of_peer = |(_, names): &(u8, NamesOwed)| [names.own, names.group, names.receiver];
    owed.iter().flatten().flat_map(of_peer).filter(|owed| *owed).count()
}

/// Every message the nodes send now, in the order of the nodes, and what each is.
fn all_sent(nodes: &mut [Node<'_>]) -> Vec<(Passed, Sort)> {
    let mut sent = Vec::new();
    for from in 0..nodes.len() {
        while let Some(next) = next_sent(nodes, from) {
            sent.push(next);
        }
    }
    sent
}

/// Passes messages until none is left, but for those of which `lost` says by the sender and by what they are
/// that they are lost; gives the node and the check of each discarded.
fn pass_but(nodes: &mut [Node<'_>], lost: impl Fn(usize, Sort) -> bool) -> Vec<(usize, Rule)> {
    pass_watching(nodes, lost, |_| ())
}

/// As [`pass_but`], where `watch` sees the nodes after each message given.
fn pass_watching(
    nodes: &mut [Node<'_>],
    lost: impl Fn(usize, Sort) -> bool,
    watch: impl Fn(&[Node<'_>]),
) -> Vec<(usize, Rule)> {
    let mut discarded = Vec::new();
    loop {
        let sent = all_sent(nodes);
        if sent.is_empty() {
            return discarded;
        }
        for (message, sort) in sent {
            for to in 0..nodes.len() {
                if lost(message.from, sort) || !reaches(nodes, &message, to) {
                    continue;
                }
                match give_to(nodes, to, message.from, &message.bytes) {
                    Ok(()) => write_certificate_number(&mut nodes[to].core),
                    Err(status) => {
                        assert_eq!(status, Status::Discarded);
                        discarded.push((to, discarded_by(&nodes[to].core)));
                    }
                }
                nodes[to].take_events();
                watch(nodes);
            }
        }
    }
}

/// Two group members whose records hold no names, and the host, their sessions started; and their group.
fn unnamed_members(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = nodes_in(memories, state_config());
    let group = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    join_named(&mut nodes[FIRST].core, &group, FIRST_LINE, &[]);
    join_named(&mut nodes[SECOND].core, &group, SECOND_LINE, &[]);
    host_joins(&mut nodes[HOST].core, &group);
    (nodes, group)
}

/// A display name packet of node `from` to node `to`, with the encoded salted name `name`.
fn name_packet(
    nodes: &mut [Node<'_>],
    (from, to): (usize, usize),
    group_state_number: Number,
    named_party: NamedParty,
    name: &[u8],
) -> Vec<u8> {
    let name = SaltedName::read(&mut Reader::new(name), first_suite()).unwrap();
    let content = PacketContent::DisplayName(DisplayNamePacketContent { group_state_number, named_party, name });
    let device = nodes[to].device();
    sealed_by(&mut nodes[from].core, &device, &content)
}

/// Gives node `to` a packet of node `from`; the check, if it was discarded.
fn outcome(nodes: &mut [Node<'_>], (from, to): (usize, usize), packet: &[u8]) -> Result<(), Rule> {
    match give_to(nodes, to, from, packet) {
        Ok(()) => Ok(()),
        Err(Status::Discarded) => Err(discarded_by(&nodes[to].core)),
        Err(status) => panic!("{status:?}"),
    }
}

/// `name`, encoded, with its last byte changed: no name of the group.
fn changed(mut name: Vec<u8>) -> Vec<u8> {
    *name.last_mut().unwrap() ^= 1;
    name
}

/// Whether node `node` holds the name of the group and its own.
fn names_of(nodes: &[Node<'_>], node: usize) -> (bool, bool) {
    let held = nodes[node].core.group.unwrap();
    (held.group_name, held.own_name)
}

/// The names of the group and of the first member that `CPB_EVENT_GROUP_DISPLAY_NAMES` gave, at each such
/// event `core` has.
fn group_names_reported(core: &mut Core<'_>) -> Vec<[Vec<u8>; 2]> {
    let mut names = Vec::new();
    while let Some((event, _)) = core.poll_event().unwrap() {
        if let Event::GroupDisplayNames { own_name, group_name, .. } = event {
            names.push([group_name, own_name].map(|place| core.event_bytes(place).to_vec()));
        }
    }
    names
}

/// The display names of other devices that `core` reports now.
fn peer_names_reported(core: &mut Core<'_>) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    while let Some((event, _)) = core.poll_event().unwrap() {
        if let Event::PeerDisplayName { name, .. } = event {
            names.push(core.event_bytes(name).to_vec());
        }
    }
    names
}

/// The name in the encoded salted name `name`.
fn plain(name: &[u8]) -> Vec<u8> {
    SaltedName::read(&mut Reader::new(name), first_suite()).unwrap().name.0.to_vec()
}

/// The first member sends the second a transfer, which that takes whole.
fn transfer_runs(nodes: &mut [Node<'_>]) {
    let second = nodes[SECOND].device();
    nodes[SECOND].core.set_receive_limit(PROTOCOL, TRANSFER_LENGTH).unwrap();
    let transfer = nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    nodes[FIRST].core.send_data(MESSAGE_TIME, second.as_bytes(), transfer, Number::FIRST, true, &PAYLOAD).unwrap();
    nodes[SECOND].event_kinds();
    assert_eq!(pass_but(nodes, |_, sort| sort == Sort::Name), []);
    let kinds = nodes[SECOND].event_kinds();
    assert!(kinds.contains(&EVENT_KIND_TRANSFER_OPENED) && kinds.contains(&EVENT_KIND_PACKET_ACCEPTED), "{kinds:?}");
}

#[test]
fn lines_and_transfers_go_on_while_every_name_is_lost() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    assert_eq!(pass_but(&mut nodes, |_, sort| sort == Sort::Name), []);
    for (member, other) in [(FIRST, SECOND), (SECOND, FIRST)] {
        assert_eq!(number_and_ready(&nodes, member), (Some(EARLIER), true));
        assert_eq!(names_of(&nodes, member), (false, false));
        assert!(!nodes[member].core.state_request_owed, "nothing is asked for a name");
        let device = nodes[other].device();
        let peer = nodes[member].core.peer_table[slot_of(&nodes[member].core, &device)].peer.as_ref().unwrap();
        assert!(peer.line_held && peer.display_name.is_none());
    }
    transfer_runs(&mut nodes);
}

/// The names a host sends two members: that of the group and of the receiver after a certificate packet to each,
/// and its own after the line packet to one.
const NAMES_TO_TWO_MEMBERS: usize = 5;

/// What a host sends a device, as far as the test of the order tells packets apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Certificate,
    Update,
    Line,
    Name,
    /// A packet of a transfer.
    Transfer,
}

/// What `core` owes the device of slot `slot`: how many packets of each sort but those of transfers.
fn owed_to(core: &Core<'_>, slot: usize) -> [(Sent, usize); 4] {
    let peer = core.peer_table[slot].peer.as_ref().unwrap();
    [
        (Sent::Certificate, usize::from(peer.certificate_owed)),
        (Sent::Update, usize::from(peer.update_owed.is_some())),
        (Sent::Line, usize::from(peer.lines_owed)),
        (Sent::Name, names_owed(&[Some((peer.lines_sent, peer.names_owed))])),
    ]
}

/// The next packet `core` sends, by what it owes less after it.
fn next_owed_sent(core: &mut Core<'_>, slots: [usize; 2]) -> Option<(usize, Sent)> {
    let before = slots.map(|slot| owed_to(core, slot));
    poll_message(core)?;
    for (slot, before) in slots.into_iter().zip(before) {
        for ((sort, owed), (_, left)) in before.into_iter().zip(owed_to(core, slot)) {
            if left < owed {
                return Some((slot, sort));
            }
        }
    }
    Some((slots[0], Sent::Transfer))
}

#[test]
fn a_name_gives_way_to_what_the_exchange_needs_and_goes_before_the_packets_of_transfers() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    assert_eq!(pass_but(&mut nodes, |_, _| false), []);
    let devices = [FIRST, SECOND].map(|member| nodes[member].device());
    let host = &mut nodes[HOST].core;
    let [first, second] = devices.map(|device| slot_of(host, &device));
    // One member is owed its names and the packets of a transfer, the other all that the exchange waits for.
    let peer = host.peer_table[first].peer.as_mut().unwrap();
    (peer.names_owed.group, peer.names_owed.receiver) = (true, true);
    host.open_transfer(MESSAGE_TIME, devices[0].as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    let peer = host.peer_table[second].peer.as_mut().unwrap();
    (peer.certificate_owed, peer.update_owed, peer.lines_owed) = (true, Some(EARLIER), 1);
    let sent: Vec<_> = core::iter::from_fn(|| next_owed_sent(host, [first, second])).collect();
    let place_of = |(slot, sort)| sent.iter().position(|packet| *packet == (slot, sort)).unwrap();
    let last_needed = [Sent::Certificate, Sent::Update, Sent::Line].map(|sort| place_of((second, sort)));
    let names: Vec<_> = (0..sent.len()).filter(|place| sent[*place].1 == Sent::Name).collect();
    assert!(last_needed.into_iter().max() < names.first().copied(), "{sent:?}");
    assert!(names.last().copied() < Some(place_of((first, Sent::Transfer))), "{sent:?}");
    assert_eq!(names.len(), NAMES_TO_TWO_MEMBERS, "{sent:?}");
}

#[test]
fn a_member_without_names_asks_the_host_for_nothing() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    let nothing_asked = |nodes: &[Node<'_>]| {
        assert!(nodes.iter().all(|node| !node.core.state_request_owed));
        let mut sessions = nodes[HOST].core.peer_table.iter().filter_map(|entry| entry.peer.as_ref());
        assert!(sessions.all(|peer| peer.update_owed.is_none()));
    };
    assert_eq!(pass_watching(&mut nodes, |_, _| false, nothing_asked), []);
    // The names came without it, after the certificate.
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(names_of(&nodes, FIRST), (true, true));
}

#[test]
fn an_own_name_that_comes_late_goes_out_alone_and_its_line_not_again() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    // The names of the host reach the first member, whose records are not written yet: it sends its line, and
    // no name.
    assert_eq!(pass_but(&mut nodes, |from, sort| (from, sort) == (SECOND, Sort::Name)), []);
    let lines = lines_of(&owed_by(&nodes[FIRST].core));
    assert!(lines.iter().flatten().all(|sent| *sent > 0), "{lines:?}");
    assert_eq!(names_of(&nodes, FIRST), (false, false), "a name is held once its record is written");
    nodes[SECOND].take_events();
    let written = confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(written, NAMED_RECORDS.map(|kind| (kind, ONLY_INDEX)));
    // It goes to the other member and to the host, each once.
    let sent = all_sent(&mut nodes);
    assert_eq!(sent.iter().map(|(message, sort)| (message.from, *sort)).collect::<Vec<_>>(), [(FIRST, Sort::Name); 2]);
    assert_eq!(lines_of(&owed_by(&nodes[FIRST].core)), lines);
    let to_second = sent.iter().find(|(message, _)| reaches(&nodes, message, SECOND)).unwrap();
    give_to(&mut nodes, SECOND, FIRST, &to_second.0.bytes).unwrap();
    assert_eq!(peer_names_reported(&mut nodes[SECOND].core), [plain(&group.salted_name(FIRST_LINE))]);
}

#[test]
fn a_name_that_comes_before_its_line_is_discarded_and_the_next_one_after_the_line_taken() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let group = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    join(&mut nodes[FIRST].core, &group, FIRST_LINE);
    join(&mut nodes[SECOND].core, &group, SECOND_LINE);
    host_joins(&mut nodes[HOST].core, &group);
    // The host tells the first member of a group state in which it does not know the line of the second one
    // yet: the packets with it are lost, the names after them are not.
    let later = numbered(group, LATER);
    pass_but(&mut nodes, |_, _| false);
    for member in [FIRST, SECOND] {
        let line = LineIndex::at(member).unwrap();
        give(&mut nodes[member].core, &anyone(), &host_line_message(&later, line)).unwrap();
        confirm_with(&mut nodes[member].core, Status::Ok);
    }
    let second = nodes[SECOND].device();
    let slot = slot_of(&nodes[FIRST].core, &second);
    let peer_of_second = |nodes: &[Node<'_>]| {
        let peer = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap();
        (peer.line_held, peer.place_unknown, peer.name_report, peer.lines_owed, peer.lines_sent)
    };
    nodes[FIRST].take_events();
    let before = peer_of_second(&nodes);
    let (between, name) = ((SECOND, FIRST), later.salted_name(SECOND_LINE));
    let early = name_packet(&mut nodes, between, LATER, NamedParty::Sender, &name);
    assert_eq!(outcome(&mut nodes, between, &early), Err(Rule::LineNotHeld));
    assert_eq!(peer_of_second(&nodes), before, "nothing else changed");
    assert_eq!(peer_names_reported(&mut nodes[FIRST].core), <[Vec<u8>; 0]>::default());
    // After the line the next one is taken.
    let bytes = later.proven_line(SECOND_LINE);
    let line = ProvenLine::read(&mut Reader::new(&bytes), first_suite()).unwrap();
    let content = PacketContent::Line(LinePacketContent { group_state_number: LATER, line });
    let first = nodes[FIRST].device();
    let line_packet = sealed_by(&mut nodes[SECOND].core, &first, &content);
    assert_eq!(outcome(&mut nodes, between, &line_packet), Ok(()));
    let next = name_packet(&mut nodes, between, LATER, NamedParty::Sender, &name);
    assert_eq!(outcome(&mut nodes, between, &next), Ok(()));
    assert_eq!(peer_names_reported(&mut nodes[FIRST].core), [plain(&name)]);
}

#[test]
fn a_name_with_another_hash_is_discarded_and_changes_nothing() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    assert_eq!(pass_but(&mut nodes, |_, sort| sort == Sort::Name), []);
    nodes[FIRST].event_kinds();
    let names = [
        (HOST, NamedParty::Group, TestGroup::group_name()),
        (HOST, NamedParty::Receiver, group.salted_name(FIRST_LINE)),
        (HOST, NamedParty::Sender, group.salted_name(HOST_LINE)),
        (SECOND, NamedParty::Sender, group.salted_name(SECOND_LINE)),
    ];
    let lengths = |core: &Core<'_>| (core.group_records.group_state, core.group_records.own_line);
    for (from, party, name) in names {
        let (between, held) = ((from, FIRST), lengths(&nodes[FIRST].core));
        let wrong = name_packet(&mut nodes, between, EARLIER, party, &changed(name.clone()));
        assert_eq!(outcome(&mut nodes, between, &wrong), Err(Rule::Malformed), "{party:?} of {from}");
        // Nor is the name of one party that of another, nor one of another group state.
        let other = if party == NamedParty::Group { group.salted_name(FIRST_LINE) } else { TestGroup::group_name() };
        let wrong = name_packet(&mut nodes, between, EARLIER, party, &other);
        assert_eq!(outcome(&mut nodes, between, &wrong), Err(Rule::Malformed), "{party:?} of {from}");
        let of_another = name_packet(&mut nodes, between, LATER, party, &name);
        assert_eq!(outcome(&mut nodes, between, &of_another), Err(Rule::GroupStateNumber), "{party:?} of {from}");
        assert_eq!(lengths(&nodes[FIRST].core), held);
        assert_eq!(names_of(&nodes, FIRST), (false, false));
        assert!(poll_record(&mut nodes[FIRST].core).is_none(), "no record is written");
        assert!(nodes[FIRST].event_kinds().is_empty(), "nothing is reported");
    }
    transfer_runs(&mut nodes);
}

#[test]
fn a_name_is_taken_from_any_sender_and_once() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    assert_eq!(pass_but(&mut nodes, |_, sort| sort == Sort::Name), []);
    nodes[FIRST].event_kinds();
    // The hash decides, whoever sends the names of the group and of the device.
    let names = [(NamedParty::Group, TestGroup::group_name()), (NamedParty::Receiver, group.salted_name(FIRST_LINE))];
    let between = (SECOND, FIRST);
    for (party, name) in &names {
        let packet = name_packet(&mut nodes, between, EARLIER, *party, name);
        assert_eq!(outcome(&mut nodes, between, &packet), Ok(()));
        // While its record waits it is not taken again.
        let packet = name_packet(&mut nodes, between, EARLIER, *party, name);
        assert_eq!(outcome(&mut nodes, between, &packet), Ok(()));
    }
    let written = confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(written, NAMED_RECORDS.map(|kind| (kind, ONLY_INDEX)));
    let reported = [plain(&names[0].1), plain(&names[1].1)];
    assert_eq!(group_names_reported(&mut nodes[FIRST].core), [reported]);
    let of_second = group.salted_name(SECOND_LINE);
    let packet = name_packet(&mut nodes, between, EARLIER, NamedParty::Sender, &of_second);
    assert_eq!(outcome(&mut nodes, between, &packet), Ok(()));
    assert_eq!(peer_names_reported(&mut nodes[FIRST].core), [plain(&of_second)]);
    // Each again: no record and no event.
    for (party, name) in names.iter().cloned().chain([(NamedParty::Sender, of_second)]) {
        let packet = name_packet(&mut nodes, between, EARLIER, party, &name);
        assert_eq!(outcome(&mut nodes, between, &packet), Ok(()));
        assert!(poll_record(&mut nodes[FIRST].core).is_none());
        assert!(nodes[FIRST].event_kinds().is_empty());
    }
}

#[test]
fn a_host_takes_the_name_of_a_member_and_no_other() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    assert_eq!(pass_but(&mut nodes, |_, sort| sort == Sort::Name), []);
    nodes[HOST].take_events();
    let between = (FIRST, HOST);
    for (party, name) in
        [(NamedParty::Group, TestGroup::group_name()), (NamedParty::Receiver, group.salted_name(HOST_LINE))]
    {
        let packet = name_packet(&mut nodes, between, EARLIER, party, &name);
        assert_eq!(outcome(&mut nodes, between, &packet), Err(Rule::None));
    }
    let name = group.salted_name(FIRST_LINE);
    let packet = name_packet(&mut nodes, between, EARLIER, NamedParty::Sender, &name);
    assert_eq!(outcome(&mut nodes, between, &packet), Ok(()));
    assert_eq!(peer_names_reported(&mut nodes[HOST].core), [plain(&name)]);
    assert!(poll_record(&mut nodes[HOST].core).is_none());
}

#[test]
fn a_loss_of_power_between_the_records_of_the_two_names_leaves_one_and_the_other_comes_after() {
    for written in NAMED_RECORDS {
        let mut memories = memories(&state_config(), DEVICES);
        let mut again = Memory::new(&state_config(), PIPE_FILL_BYTE);
        let (mut nodes, group) = unnamed_members(&mut memories);
        pass_but(&mut nodes, |_, _| false);
        let of_line = |kind| {
            records_named(&group, FIRST_LINE, &NAMED_RECORDS).iter().find(|(of, _)| *of == kind).unwrap().1.clone()
        };
        let polled: Vec<Polled> = core::iter::from_fn(|| poll_record(&mut nodes[FIRST].core)).collect();
        assert_eq!(polled.iter().map(|record| record.kind).collect::<Vec<_>>(), NAMED_RECORDS);
        for record in &polled {
            // The record with the name, of the same generation.
            assert_eq!(record.bytes, of_line(record.kind));
        }
        assert_eq!(names_of(&nodes, FIRST), (false, false));
        // One of the two reached the storage before the loss of power.
        let mut started = device_core(&mut again, state_config(), FIRST);
        for (kind, bytes) in records_named(&group, FIRST_LINE, &[written]) {
            load(&mut started.core, kind, &bytes, SESSION_LOAD_PART).unwrap();
        }
        // Twice, since the boot count of the session before the loss is not among the records given.
        for _ in 0..SESSIONS_AFTER_LOSS {
            started.core.start_session(START).unwrap();
            confirm_with(&mut started.core, Status::Ok);
        }
        assert_eq!(
            group_names_reported(&mut started.core),
            <[[Vec<u8>; 2]; 0]>::default(),
            "one alone is not reported"
        );
        nodes[FIRST] = started;
        assert_ne!(names_of(&nodes, FIRST).0, names_of(&nodes, FIRST).1);
        // The certificate of its next session brings the names, and the one it lacks is written.
        pass_but(&mut nodes, |_, _| false);
        let lacked = NAMED_RECORDS.into_iter().find(|kind| *kind != written).unwrap();
        assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), [(lacked, ONLY_INDEX)]);
        assert_eq!(names_of(&nodes, FIRST), (true, true));
        let names = [plain(&TestGroup::group_name()), plain(&group.salted_name(FIRST_LINE))];
        assert_eq!(group_names_reported(&mut nodes[FIRST].core), [names]);
    }
}

#[test]
fn a_name_whose_record_fails_is_not_held_and_the_record_is_asked_for_again() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    pass_but(&mut nodes, |_, _| false);
    let both = NAMED_RECORDS.map(|kind| (kind, ONLY_INDEX));
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::StorageFailed), both);
    assert_eq!(names_of(&nodes, FIRST), (false, false));
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true), "the group state stays in force");
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), []);
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    assert_eq!(confirm_with(&mut nodes[FIRST].core, Status::Ok), both);
    assert_eq!(names_of(&nodes, FIRST), (true, true));
    assert_eq!(group_names_reported(&mut nodes[FIRST].core).len(), 1);
}

#[test]
fn the_records_of_names_wait_for_room_in_the_table_of_records() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    pass_but(&mut nodes, |_, sort| sort == Sort::Name);
    fill_records(&mut nodes[FIRST].core);
    let names = [(NamedParty::Group, TestGroup::group_name()), (NamedParty::Receiver, group.salted_name(FIRST_LINE))];
    for (party, name) in &names {
        let packet = name_packet(&mut nodes, (HOST, FIRST), EARLIER, *party, name);
        assert_eq!(outcome(&mut nodes, (HOST, FIRST), &packet), Ok(()));
    }
    let of_names = |content: StoreContent| matches!(content, StoreContent::HeldName { .. });
    let core = &mut nodes[FIRST].core;
    let mut waiting = (0..core.store_table.len()).filter_map(|slot| StoreQueue::entry(core.store_table, slot));
    assert!(!waiting.any(|(_, content)| of_names(content)));
    StoreQueue::unqueue(core.store_table, |_| true);
    assert_eq!(core.poll_event().map(|event| event.is_none()), Ok(true));
    assert_eq!(confirm_with(core, Status::Ok), NAMED_RECORDS.map(|kind| (kind, ONLY_INDEX)));
}

#[test]
fn a_later_group_state_drops_the_records_of_names_that_wait() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = unnamed_members(&mut memories);
    pass_but(&mut nodes, |_, sort| sort == Sort::Name);
    let later = numbered(group, LATER);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    // The names of the group state held come while the records of the later one are written.
    let packet = name_packet(&mut nodes, (HOST, FIRST), EARLIER, NamedParty::Group, &TestGroup::group_name());
    assert_eq!(outcome(&mut nodes, (HOST, FIRST), &packet), Ok(()));
    let core = &mut nodes[FIRST].core;
    let written = confirm_with(core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
    // No record of the group state before is written with the bytes of the later one.
    assert_eq!(written.iter().filter(|(_, index)| *index == ONLY_INDEX).count(), 0, "{written:?}");
    assert!(written.contains(&(RecordKind::GroupState, NEXT_INDEX)));
    assert_eq!(names_of(&nodes, FIRST), (false, false));
}

#[test]
fn a_name_put_into_a_record_makes_the_record_that_has_it() {
    let mut memories = memories(&state_config(), DEVICES);
    let nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE);
    let suite = first_suite();
    let of = |named: bool| {
        [
            group.group_state_record_of(FIRST_GENERATION, named),
            group.own_line_record_of(FIRST_LINE, FIRST_GENERATION, named),
        ]
    };
    let names = [TestGroup::group_name(), group.salted_name(FIRST_LINE)];
    for (index, kind) in NAMED_RECORDS.into_iter().enumerate() {
        let (without, with) = (&of(false)[index], &of(true)[index]);
        let name = SaltedName::read(&mut Reader::new(&names[index]), suite).unwrap();
        let mut area = without.clone();
        area.resize(without.len().checked_add(LONGEST_SALTED_NAME).unwrap(), 0);
        let length = put_name_in_record(kind, suite, &name, &mut area, without.len()).unwrap();
        assert_eq!(&area[..length], &with[..], "{kind:?}");
        // A record that has one takes no other, and an area without room takes none.
        assert_eq!(put_name_in_record(kind, suite, &name, &mut area, length), Err(Status::Internal));
        let mut short = without.clone();
        assert_eq!(put_name_in_record(kind, suite, &name, &mut short, without.len()), Err(Status::Internal));
        assert_eq!(&short, without);
    }
}

#[test]
fn a_host_finds_the_name_of_a_member_by_its_key_and_not_by_the_index_kept_of_its_session() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    pass_but(&mut nodes, |_, sort| sort == Sort::Name);
    // A later group state may have moved the lines: here each member is kept under the index of the other.
    for (member, other) in [(FIRST, SECOND_LINE), (SECOND, FIRST_LINE)] {
        let device = nodes[member].device();
        let slot = slot_of(&nodes[HOST].core, &device);
        nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap().line_index = Some(other);
    }
    confirm_with(&mut nodes[HOST].core, Status::Ok);
    nodes[HOST].core.certify_group_state(MESSAGE_TIME).unwrap();
    confirm_with(&mut nodes[HOST].core, Status::Ok);
    assert_eq!(pass_but(&mut nodes, |_, _| false), []);
    for member in [FIRST, SECOND] {
        confirm_with(&mut nodes[member].core, Status::Ok);
        assert_eq!(names_of(&nodes, member), (true, true));
    }
}

#[test]
fn a_record_of_a_name_that_waits_is_not_lent_once_another_generation_is_held() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = unnamed_members(&mut memories);
    pass_but(&mut nodes, |_, _| false);
    let core = &mut nodes[FIRST].core;
    // The areas hold the records of another generation by now.
    core.group.as_mut().unwrap().generation = FIRST_GENERATION.checked_add(1).unwrap();
    assert!(poll_record(core).is_none());
}
