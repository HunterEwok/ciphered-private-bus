// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Nothing but the names themselves depends on the display name packets (format 6.3, 9.15). The network loses them,
//! brings them before the line they belong to, late or more than once: the devices exchange transfers all the same,
//! send what they would have sent, and tell each name at most once. A name that was lost comes with the next group state
//! certificate of the host, a group member that gets its own name late gives it to the devices that have its line, and
//! after a start the name comes from the records.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use core::cell::Cell;
use core::ops::RangeInclusive;
use std::collections::BTreeMap;

use cpb_conformance::captured::supported_suites;
use cpb_conformance::group::{
    GROUP_NAME, Group, Member, approve_held_devices, begin_member_sessions, bootstrap_with_host_code,
    group_with_members, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, approve, approve_in_flight};
use cpb_conformance::observe::{STATE_REQUEST_LENGTH, deliver_holding, required, sent_to};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, NamePackets, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4E41_4D45_5041_434B;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
/// The two group members beside the host, by their positions among the members of the group.
const TWO_MEMBERS: usize = 2;
const ONE_MEMBER: usize = 1;
const LATE: usize = 0;
const OTHER: usize = 1;
/// The display name of the group in the group state that a member takes from a `HostLine`.
const NEW_GROUP_NAME: &[u8] = b"group renamed meanwhile";
/// The same in the group state after that.
const LATER_GROUP_NAME: &[u8] = b"group renamed again";
/// The display name of a new device.
const NEW_DEVICE_NAME: &[u8] = b"named late";
/// How often a member asks for the group state after a `HostLine` (format 9.11).
const ONE_REQUEST: usize = 1;
/// The display name packets that the host sends after a certificate packet: of the group and of the receiver.
const NAMES_OF_THE_HOST: usize = 2;
/// How often a device is given a packet that comes again.
const COPIES: usize = 2;
/// How many display name packets a device that holds its name sends another in a group state: one after each of its
/// line packets, of which there is a second if the first may have come too early (format 9.13, 9.15).
const NAMES_AFTER_ITS_LINES: RangeInclusive<usize> = 1..=2;

/// Whether `envelope` goes from `sender` to the device of `receiver` alone.
fn goes(envelope: &Envelope, sender: &Member, receiver: &Member) -> bool {
    envelope.from == Participant::Device(sender.device)
        && matches!(&envelope.destination, Destination::Device { key_reference, .. }
            if *key_reference == receiver.reference)
}

fn is_a_name(envelope: &Envelope) -> bool {
    World::is_as_long_as_a_name(envelope)
}

fn is_a_request(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes) == Some(PACKET) && envelope.bytes.len() == STATE_REQUEST_LENGTH
}

/// Gives each of `envelopes` to its recipients.
fn hand_over(world: &mut World, envelopes: &[Envelope]) -> Result<(), Failure> {
    for envelope in envelopes {
        for recipient in world.recipients(envelope) {
            let _ = world.deliver_to(envelope, recipient)?;
        }
    }
    Ok(())
}

/// How many display name packets `sender` sent the device of `receiver` since `mark`.
fn names_sent(world: &World, sender: &Member, receiver: &Member, mark: usize) -> usize {
    let packets = sent_to(world, sender.device, mark, PACKET, &receiver.reference);
    packets.iter().filter(|envelope| world.brings_a_name(envelope)).count()
}

/// How many state requests `sender` sent since `mark`.
fn requests_sent(world: &World, sender: &Member, mark: usize) -> usize {
    world.sent_since(Participant::Device(sender.device), mark).into_iter().filter(|sent| is_a_request(sent)).count()
}

/// The names that `device` reported of the device of `peer` since `mark`.
fn names_of(world: &World, device: &Member, peer: &Member, mark: usize) -> Vec<Vec<u8>> {
    world
        .events_since(Participant::Device(device.device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME)
        .filter_map(|event| match &event.detail {
            EventDetail::Device { device, display_name, .. } if *device == peer.reference => Some(display_name.clone()),
            _ => None,
        })
        .collect()
}

/// The names of itself and of the group that `device` told since `mark` for a group state it held already.
fn own_names(world: &World, device: &Member, mark: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    world
        .events_since(Participant::Device(device.device), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES)
        .filter_map(|event| match &event.detail {
            EventDetail::GroupState { own_display_name, group_display_name, .. } => {
                Some((own_display_name.clone(), group_display_name.clone()))
            }
            _ => None,
        })
        .collect()
}

/// How the late member comes to take a group state from a `HostLine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Past {
    /// It is a group member that did not hear of the last group state. The group owner cannot change its display name,
    /// so it holds it from the group state before, whose line has the same hash.
    Member,
    /// It is a new device that did not hear of the first group state that names it: it never had its display name.
    NewDevice,
}

/// A group of a host and two members, of which one comes late.
struct Three {
    world: World,
    group: Group,
    late: Member,
    other: Member,
}

impl Three {
    /// All three hold the sessions of each other.
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
        begin_member_sessions(&mut world, test, &group)?;
        let (late, other) = (member_at(&group, LATE)?, member_at(&group, OTHER)?);
        Ok(Self { world, group, late, other })
    }

    /// The host and the other member hold a group state with the late one, which did not hear of it.
    fn with_a_late_one(test: &str, suite: cpb_cipher_suite, past: Past) -> Result<Self, Failure> {
        if past == Past::Member {
            let mut run = Self::new(test, suite)?;
            run.misses_a_group_state(test)?;
            return Ok(run);
        }
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
        begin_member_sessions(&mut world, test, &group)?;
        let other = group.members.first().cloned().ok_or("the group has no member")?;
        let device = new_device(&mut world, test, "new device", suite)?;
        bootstrap_with_host_code(&mut world, test, &group, device, NEW_DEVICE_NAME)?;
        let participant = Participant::Device(device);
        world.isolated.push(participant);
        let late = approve_held_devices(&mut world, test, &mut group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let late = late.first().cloned().ok_or("the group owner added no device")?;
        Ok(Self { world, group, late, other })
    }

    /// The three devices.
    fn devices(&self) -> [Member; 3] {
        [self.group.host.clone(), self.late.clone(), self.other.clone()]
    }

    /// One transfer each way between every two of the three devices.
    fn transfers_go_both_ways(&mut self, test: &str) -> Result<(), Failure> {
        let devices = self.devices();
        for sender in &devices {
            for receiver in devices.iter().filter(|receiver| receiver.device != sender.device) {
                transfer_goes_through(&mut self.world, test, "format 6.3, 9.5, 9.15", sender, receiver)?;
            }
        }
        Ok(())
    }

    /// The group owner approves a group state that the late member does not hear of.
    fn misses_a_group_state(&mut self, test: &str) -> Result<(), Failure> {
        let participant = Participant::Device(self.late.device);
        self.world.isolated.push(participant);
        approve(&mut self.world, test, &self.group, &[Change::GroupName(NEW_GROUP_NAME)])?;
        self.world.isolated.retain(|isolated| *isolated != participant);
        Ok(())
    }

    /// The late member begins a new session: its announcement, which the host answers with a `HostLine`, is in flight.
    /// Gives the mark before it.
    fn announces_itself(&mut self, test: &str) -> Result<usize, Failure> {
        let mark = self.world.mark();
        let call = self.world.start_session(self.late.device)?;
        step_ok(&self.world, test, "api.md 3.1, 4.3", call)?;
        Ok(mark)
    }

    /// The late member takes the group state from a `HostLine`. What it then asks the host is lost or comes too early, as
    /// `request` says, and every display name packet of the host to it is lost, and every group state update packet,
    /// which holds the names too. Gives the mark before its session.
    fn lacks_its_names(&mut self, test: &str, request: Request) -> Result<usize, Failure> {
        let mark = self.announces_itself(test)?;
        let (late, host) = (self.late.clone(), self.group.host.clone());
        // A group state update packet holds what a HostLine holds, the certificate and the names: of the packets of the
        // host it alone is longer.
        let host_line = Cell::new(usize::MAX);
        let brings_names = |envelope: &Envelope| {
            if message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE) {
                host_line.set(envelope.bytes.len());
            }
            let is_a_packet = message_kind(&envelope.bytes) == Some(PACKET);
            goes(envelope, &host, &late)
                && (is_a_name(envelope) || (is_a_packet && envelope.bytes.len() > host_line.get()))
        };
        let held = deliver_holding(&mut self.world, |envelope| {
            let is_an_announcement = message_kind(&envelope.bytes) != Some(PACKET);
            let is_held = is_a_request(envelope) || (request == Request::BeforeTheAnnouncement && is_an_announcement);
            brings_names(envelope) || (is_held && goes(envelope, &late, &host))
        })?;
        let held: Vec<Envelope> = held.into_iter().filter(|envelope| goes(envelope, &late, &host)).collect();
        let (requests, announcements): (Vec<Envelope>, Vec<Envelope>) = held.into_iter().partition(is_a_request);
        step(
            &self.world,
            test,
            "format 7.2, 9.11",
            "a group member that took a group state from the HostLine of its host asks the host for it once",
            &format!("state requests {}, announcements held {}", requests.len(), announcements.len()),
            requests.len() == ONE_REQUEST && announcements.is_empty() == (request == Request::Lost),
        )?;
        if request == Request::BeforeTheAnnouncement {
            hand_over(&mut self.world, &requests)?;
            hand_over(&mut self.world, &announcements)?;
        }
        let _lost = deliver_holding(&mut self.world, brings_names)?;
        let state = state_of(&mut self.world, late.device)?;
        let number = state_of(&mut self.world, host.device)?.group_state_number;
        step(
            &self.world,
            test,
            "format 9.6",
            "the certificate packet of the host makes the group member ready in the group state of its host",
            &format!("ready {}, group state {} of {number}", state.ready, state.group_state_number),
            state.ready && state.group_state_number == number,
        )?;
        Ok(mark)
    }

    /// The group owner approves a next group state. The late member begins a session of which both others hear, and
    /// exchanges packets with the other member, which holds the group state before, as it does: neither needs an
    /// announcement of the other any more. Then the `HostLine` reaches it; the packets of the host with its names, and
    /// its state request, are lost. Gives the mark before its session and what the host sent the other member, which has
    /// not reached it.
    fn is_ahead_without_its_names(&mut self, test: &str) -> Result<(usize, Vec<Envelope>), Failure> {
        let (late, host, other) = (self.late.clone(), self.group.host.clone(), self.other.clone());
        let is_for_the_other = |envelope: &Envelope| goes(envelope, &host, &other);
        let participant = Participant::Device(late.device);
        self.world.isolated.push(participant);
        approve_in_flight(&mut self.world, test, &self.group, &[Change::GroupName(LATER_GROUP_NAME)])?;
        let mut kept = deliver_holding(&mut self.world, is_for_the_other)?;
        self.world.isolated.retain(|isolated| *isolated != participant);
        let mark = self.announces_itself(test)?;
        let held =
            deliver_holding(&mut self.world, |envelope| is_for_the_other(envelope) || goes(envelope, &host, &late))?;
        let (for_the_other, answers): (Vec<Envelope>, Vec<Envelope>) = held.into_iter().partition(is_for_the_other);
        kept.extend(for_the_other);
        // Of the packets of the host a group state update packet alone is longer than a HostLine: it holds the names too.
        let host_line = answers
            .iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE));
        let longest = host_line.ok_or("the host sent no HostLine")?.bytes.len();
        let is_lost = |envelope: &Envelope| {
            let brings_names = is_a_name(envelope)
                || (message_kind(&envelope.bytes) == Some(PACKET) && envelope.bytes.len() > longest);
            (goes(envelope, &host, &late) && brings_names) || (goes(envelope, &late, &host) && is_a_request(envelope))
        };
        let answers: Vec<Envelope> = answers.into_iter().filter(|envelope| !is_lost(envelope)).collect();
        hand_over(&mut self.world, &answers)?;
        let held = deliver_holding(&mut self.world, |envelope| is_for_the_other(envelope) || is_lost(envelope))?;
        kept.extend(held.into_iter().filter(is_for_the_other));
        let (ahead, behind) = (state_of(&mut self.world, late.device)?, state_of(&mut self.world, other.device)?);
        step(
            &self.world,
            test,
            "format 7.4, 9.6",
            "a group member is ready in the group state of a HostLine while another one holds the group state before",
            &format!(
                "ready {}, group states {} and {}",
                ahead.ready, ahead.group_state_number, behind.group_state_number
            ),
            ahead.ready && ahead.group_state_number > behind.group_state_number,
        )?;
        Ok((mark, kept))
    }

    /// The host certifies its group state again; what follows is in flight.
    fn certifies(&mut self, test: &str) -> Result<(), Failure> {
        let call = self.world.certify_group_state(self.group.host.device)?;
        step_ok(&self.world, test, "api.md 7.1, format 6.7", call)
    }

    /// What the late member told of itself and the group, and the two others of it, since `mark`; and how many display
    /// name packets it sent each of them.
    fn told(&self, mark: usize) -> Told {
        let others = [&self.group.host, &self.other];
        Told {
            own: own_names(&self.world, &self.late, mark),
            of_it: others.map(|device| names_of(&self.world, device, &self.late, mark)),
            sent: others.map(|device| names_sent(&self.world, &self.late, device, mark)),
        }
    }

    /// Whether `told` is what comes about before the host has given the late member its names.
    fn is_due_before(&self, past: Past, told: &Told) -> bool {
        let [to_host, to_other] = &told.of_it;
        told.own.is_empty()
            && match past {
                // Each reports the name once in the new session, also if it holds it from before (format 9.15).
                Past::Member => {
                    [to_host, to_other].iter().all(|names| **names == [self.late.name.clone()])
                        && told.sent.iter().all(|sent| NAMES_AFTER_ITS_LINES.contains(sent))
                }
                Past::NewDevice => to_host.is_empty() && to_other.is_empty() && told.sent == [0, 0],
            }
    }

    /// Whether `told` is what comes about once the host has given it its names, where `before` came about before that.
    fn is_due_after(&self, past: Past, before: &Told, told: &Told) -> bool {
        let group_name = if past == Past::Member { NEW_GROUP_NAME } else { GROUP_NAME };
        told.own == [(self.late.name.clone(), group_name.to_vec())]
            && match past {
                Past::Member => told.of_it == before.of_it && told.sent == before.sent,
                Past::NewDevice => {
                    told.of_it.iter().all(|names| *names == [self.late.name.clone()]) && told.sent == [1, 1]
                }
            }
    }
}

/// What becomes of the state request of a member that took a group state from a `HostLine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    Lost,
    /// It reaches the host before the addressed session announcement of the member, so the host has no key for it.
    BeforeTheAnnouncement,
}

/// What the devices told of the names of the late member.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Told {
    own: Vec<(Vec<u8>, Vec<u8>)>,
    of_it: [Vec<Vec<u8>>; 2],
    sent: [usize; 2],
}

impl Told {
    /// For a result line.
    fn listed(&self) -> String {
        let text = |name: &Vec<u8>| String::from_utf8_lossy(name).into_owned();
        let own: Vec<_> = self.own.iter().map(|(own, group)| (text(own), text(group))).collect();
        let of_it = self.of_it.each_ref().map(|names| names.iter().map(text).collect::<Vec<_>>());
        format!(
            "it told its own name and that of the group {own:?}; the host and the other member told of it {of_it:?}; it \
             sent them display name packets {:?}",
            self.sent
        )
    }
}

/// The state request of a group member that took its group state from a `HostLine` is lost, or overtakes the
/// announcement that answers the host, and every packet of the host with names is lost: the member, one that did not
/// hear of the last group state or a new device, gets neither its own name nor that of the group. It exchanges transfers
/// with the host and with the other member both ways, and asks for nothing more. A member that has its name from the
/// group state before gives it to both without waiting for the host. The names come with the next certificate of the
/// host; a new device then gives its name to both, which have its line.
///
/// Requirement: R-107
/// Requirement: T-145
/// Requirement: T-146
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn transfers_go_both_ways_while_a_member_lacks_its_name() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/display_name_packets.rs::transfers_go_both_ways_while_a_member_lacks_its_name";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for (past, request) in [Past::Member, Past::NewDevice]
            .into_iter()
            .flat_map(|past| [Request::Lost, Request::BeforeTheAnnouncement].map(move |request| (past, request)))
        {
            let mut run = Three::with_a_late_one(TEST, suite, past)?;
            let mark = run.lacks_its_names(TEST, request)?;
            run.transfers_go_both_ways(TEST)?;
            let before = run.told(mark);
            let claim = required(
                TEST,
                &["T-145", "T-146"],
                "format 6.3, 9.11, 9.15",
                "a group member that got no display names with its group state exchanges transfers with the host and \
                 another group member and reports no names of its own; if it has its display name from the group state \
                 before, it sends it after its line packets, and each of the two reports it once; a new device sends none",
            );
            let observed = format!("{suite:?}, {past:?}, state request {request:?}: {}", before.listed());
            if record(&run.world, claim, &observed, run.is_due_before(past, &before))? == Outcome::Failed {
                failed.push(observed);
            }
            run.certifies(TEST)?;
            settle_network(&mut run.world, TEST)?;
            let after = run.told(mark);
            let requests = requests_sent(&run.world, &run.late, mark);
            let claim = required(
                TEST,
                &["T-145", "T-146", "R-107"],
                "format 9.6, 9.11, 9.15; api.md A.2",
                "after the next certificate packet of the host the group member reports its display name and that of the \
                 group by one CPB_EVENT_GROUP_DISPLAY_NAMES; a new device sends its own to each device that has its line, \
                 which reports it by one CPB_EVENT_PEER_DISPLAY_NAME, and a member that had it before sends it no more; \
                 it has asked the host for the group state once and for no name",
            );
            let observed = format!(
                "{suite:?}, {past:?}, state request {request:?}: {}; state requests {requests}",
                after.listed()
            );
            let held = run.is_due_after(past, &before, &after) && requests == ONE_REQUEST;
            if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
            run.transfers_go_both_ways(TEST)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Two group members exchanged packets, and then one takes the next group state from a `HostLine`, without its display
/// name, while the other holds the group state before. Neither sends the other an addressed session announcement again,
/// and the other discards the line in the announcement to all, which is of a group state it does not hold. When it takes
/// the group state it can learn the line from a line packet alone, and that waits for no name.
///
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_line_packet_goes_out_while_its_sender_lacks_its_name() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/display_name_packets.rs::a_line_packet_goes_out_while_its_sender_lacks_its_name";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for past in [Past::Member, Past::NewDevice] {
            let mut run = Three::with_a_late_one(TEST, suite, past)?;
            let _ = run.lacks_its_names(TEST, Request::Lost)?;
            run.transfers_go_both_ways(TEST)?;
            let (mark, kept) = run.is_ahead_without_its_names(TEST)?;
            let (host, late, other) = (run.group.host.clone(), run.late.clone(), run.other.clone());
            hand_over(&mut run.world, &kept)?;
            settle_network(&mut run.world, TEST)?;
            let numbers = [&host, &late, &other].map(|device| state_of(&mut run.world, device.device));
            let numbers: Vec<u32> =
                numbers.into_iter().map(|state| Ok(state?.group_state_number)).collect::<Result<_, Failure>>()?;
            let own = own_names(&run.world, &late, mark).len();
            let mut went = Vec::new();
            for (sender, receiver) in [(&late, &other), (&other, &late)] {
                went.push(transfer_goes_through(&mut run.world, TEST, "format 9.13", sender, receiver).is_ok());
            }
            let claim = required(
                TEST,
                &["T-145"],
                "format 7.2, 9.13, 9.15",
                "a group member that lacks a display name sends its line packet to another one that takes the group \
                 state after it, and the two exchange transfers both ways",
            );
            let observed = format!(
                "{suite:?}, {past:?}: group states {numbers:?}, names told {own}, transfers taken to and from the other \
                 {went:?}"
            );
            let is_one_state = numbers.windows(TWO_MEMBERS).all(|pair| pair.first() == pair.last());
            let held = is_one_state && own == 0 && !went.contains(&false);
            if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The name of the group and that of the member come one after the other, in either order: the member tells them once it
/// holds both, and neither a copy of the first nor copies of both bring an event or another display name packet.
///
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_tells_its_names_once_it_holds_both() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/display_name_packets.rs::a_member_tells_its_names_once_it_holds_both";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for is_turned in [false, true] {
            let mut run = Three::with_a_late_one(TEST, suite, Past::NewDevice)?;
            let mark = run.lacks_its_names(TEST, Request::Lost)?;
            run.certifies(TEST)?;
            let (host, late) = (run.group.host.clone(), run.late.clone());
            let mut names =
                deliver_holding(&mut run.world, |envelope| is_a_name(envelope) && goes(envelope, &host, &late))?;
            step(
                &run.world,
                TEST,
                "format 9.6, 9.15",
                "after its certificate packet the host sends the group member the display names of the group and of the \
                 member, in two packets",
                &format!("display name packets {}", names.len()),
                names.len() == NAMES_OF_THE_HOST,
            )?;
            if is_turned {
                names.reverse();
            }
            let [first, second] = names.as_slice() else { return Err(Failure::from("the names are not two")) };
            for _ in 0..COPIES {
                hand_over(&mut run.world, core::slice::from_ref(first))?;
            }
            settle_network(&mut run.world, TEST)?;
            let with_one = run.told(mark);
            for _ in 0..COPIES {
                hand_over(&mut run.world, core::slice::from_ref(second))?;
            }
            hand_over(&mut run.world, &names)?;
            settle_network(&mut run.world, TEST)?;
            let with_both = run.told(mark);
            let claim = required(
                TEST,
                &["T-145"],
                "format 9.15, C.3; api.md A.2",
                "a group member that holds one of its two names reports none; with the other it reports both by one \
                 CPB_EVENT_GROUP_DISPLAY_NAMES; it sends its own name once to each device that has its line, and copies \
                 of the packets change nothing",
            );
            let observed = format!(
                "{suite:?}, the later packet first {is_turned}: with one: {}; with both: {}",
                with_one.listed(),
                with_both.listed()
            );
            let held = with_one.own.is_empty() && run.is_due_after(Past::NewDevice, &with_one, &with_both);
            if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What every device sent since a mark beside display name packets: how many messages of each kind and length.
type Sent = BTreeMap<(usize, Option<u32>, usize), usize>;

/// What came of an exchange.
struct Exchanged {
    world: World,
    sent: Sent,
    /// The state requests of all devices.
    requests: usize,
    /// How many names of other devices they reported.
    told: usize,
}

/// What the devices do in a new session of each, in a next group state, and after a member fell behind, over a network
/// that treats the display names as `names` says.
fn exchange(test: &str, suite: cpb_cipher_suite, names: NamePackets) -> Result<Exchanged, Failure> {
    let mut run = Three::new(test, suite)?;
    run.world.faults.names = names;
    let mark = run.world.mark();
    begin_member_sessions(&mut run.world, test, &run.group)?;
    run.transfers_go_both_ways(test)?;
    run.misses_a_group_state(test)?;
    run.announces_itself(test)?;
    settle_network(&mut run.world, test)?;
    run.transfers_go_both_ways(test)?;
    run.certifies(test)?;
    settle_network(&mut run.world, test)?;
    let mut sent = Sent::new();
    let (mut requests, mut told) = (0_usize, 0_usize);
    for device in run.devices() {
        for envelope in run.world.sent_since(Participant::Device(device.device), mark) {
            if !run.world.brings_a_name(envelope) {
                let what = (device.device, message_kind(&envelope.bytes).map(|kind| kind.0), envelope.bytes.len());
                let count = sent.entry(what).or_default();
                *count = count.saturating_add(1);
            }
        }
        requests = requests.saturating_add(requests_sent(&run.world, &device, mark));
        let events = run.world.events_since(Participant::Device(device.device), mark);
        let names = events.iter().filter(|event| event.kind == cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME).count();
        told = told.saturating_add(names);
    }
    Ok(Exchanged { world: run.world, sent, requests, told })
}

/// Every display name packet is lost: each device exchanges transfers with each other one, in new sessions, in a next
/// group state and after one of them fell behind. No device reports the name of another, and each sends what it sends
/// when the names arrive, no state request more.
///
/// Requirement: R-107
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_that_get_no_name_do_all_they_do_with_the_names() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/display_name_packets.rs::devices_that_get_no_name_do_all_they_do_with_the_names";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let usual = exchange(TEST, suite, NamePackets::AsOthers)?;
        let nameless = exchange(TEST, suite, NamePackets::Lost)?;
        let claim = required(
            TEST,
            &["R-107"],
            "format 6.3, 9.11, 9.15",
            "devices of which none gets a display name packet send each other the transfers, and every other message as \
             often as when the names arrive, state requests included; none reports the name of another device",
        );
        let differing: Vec<_> =
            usual.sent.iter().filter(|(what, count)| nameless.sent.get(what) != Some(count)).collect();
        let observed = format!(
            "{suite:?}: names of other devices reported {} where they arrive, {} where they are lost; state requests {} \
             and {}; messages sent otherwise {differing:?}",
            usual.told, nameless.told, usual.requests, nameless.requests
        );
        let held =
            nameless.told == 0 && usual.told > 0 && nameless.requests == usual.requests && nameless.sent == usual.sent;
        if record(&nameless.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// When the display name packets come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coming {
    /// Before the messages that were sent with them, the line packet among them.
    Early,
    /// Each twice, at the time of the others.
    Twice,
    /// After all other messages.
    Last,
}

/// Delivers what is in flight and what follows, and the display name packets as `coming` says.
fn deliver_names(world: &mut World, coming: Coming) -> Result<(), Failure> {
    let mut last = Vec::new();
    while !world.network.is_empty() {
        let (names, others): (Vec<Envelope>, Vec<Envelope>) = world.take_in_flight().into_iter().partition(is_a_name);
        match coming {
            Coming::Early => {
                hand_over(world, &names)?;
                hand_over(world, &others)?;
            }
            Coming::Twice => {
                hand_over(world, &others)?;
                for _ in 0..COPIES {
                    hand_over(world, &names)?;
                }
            }
            Coming::Last => {
                hand_over(world, &others)?;
                last.extend(names);
            }
        }
    }
    hand_over(world, &last)
}

/// The display name packets come before the line they belong to, twice, or after everything else, while a group member
/// begins a new session after a start and while it takes a group state from a `HostLine`: no device reports the name of
/// another more than once in one of the two, each shows it at the end unless it came too early, and transfers go
/// through both ways.
///
/// Requirement: R-107
/// Requirement: T-145
/// Requirement: T-146
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_that_come_early_late_or_twice_change_nothing_else() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/display_name_packets.rs::names_that_come_early_late_or_twice_change_nothing_else";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for coming in [Coming::Early, Coming::Twice, Coming::Last] {
            for is_behind in [false, true] {
                let mut run = Three::new(TEST, suite)?;
                let mark = if is_behind {
                    run.misses_a_group_state(TEST)?;
                    run.announces_itself(TEST)?
                } else {
                    let mark = run.world.mark();
                    run.world.lose_power(run.late.device)?;
                    let call = run.world.start_device(run.late.device, Start::default())?;
                    step_ok(&run.world, TEST, "api.md 3.1", call)?;
                    mark
                };
                deliver_names(&mut run.world, coming)?;
                run.transfers_go_both_ways(TEST)?;
                let mut most = own_names(&run.world, &run.late, mark).len();
                let mut hidden = 0_usize;
                let devices = run.devices();
                for (device, peer) in devices.iter().flat_map(|device| devices.iter().map(move |peer| (device, peer))) {
                    if device.device == peer.device || ![device.device, peer.device].contains(&run.late.device) {
                        continue;
                    }
                    most = most.max(names_of(&run.world, device, peer, mark).len());
                    let holder = run.world.devices.get_mut(device.device).ok_or("no such device")?;
                    let is_shown =
                        holder.peer_named(&peer.reference)?.is_some_and(|peer| peer.display_name.length != 0);
                    hidden = hidden.saturating_add(usize::from(!is_shown));
                }
                let claim = required(
                    TEST,
                    &["R-107", "T-145", "T-146"],
                    "format 9.15; api.md A.2",
                    "display name packets that come before the line of their sender, twice or last bring at most one \
                     event for each name, the devices show the names that came with or after the line, and transfers go \
                     through between all devices",
                );
                let observed = format!(
                    "{suite:?}, names {coming:?}, a HostLine first {is_behind}: at most {most} events of one name, names \
                     not shown {hidden}"
                );
                let held = most <= 1 && (hidden == 0 || coming == Coming::Early);
                if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member starts again, and every display name packet of the host is lost: it tells its names from its records
/// and gives the others its own with its line. Another group member then starts while the host is out of reach: it
/// learns the name of the first from the first, which has it from its records. Without a certificate in its session it
/// sends the first no line, and so no name either.
///
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn after_a_start_a_member_gives_its_name_from_its_records() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/display_name_packets.rs::after_a_start_a_member_gives_its_name_from_its_records";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut run = Three::new(TEST, suite)?;
        let (host, first, second) = (run.group.host.clone(), run.other.clone(), run.late.clone());
        run.world.lose_power(second.device)?;
        run.world.lose_power(first.device)?;
        let mark = run.world.mark();
        let call = run.world.start_device(first.device, Start::default())?;
        step_ok(&run.world, TEST, "api.md 3.1", call)?;
        let lost = deliver_holding(&mut run.world, |envelope| is_a_name(envelope) && goes(envelope, &host, &first))?;
        let from_the_records = own_names(&run.world, &first, mark);
        let to_the_host = names_sent(&run.world, &first, &host, mark);
        let alone = run.world.mark();
        run.world.isolated.push(Participant::Device(host.device));
        let call = run.world.start_device(second.device, Start::default())?;
        step_ok(&run.world, TEST, "api.md 3.1", call)?;
        settle_network(&mut run.world, TEST)?;
        let is_ready = state_of(&mut run.world, second.device)?.ready;
        let learned = names_of(&run.world, &second, &first, alone);
        let sent = names_sent(&run.world, &second, &first, alone);
        let claim = required(
            TEST,
            &["T-145"],
            "format 6.3, 9.13, 9.15; api.md A.2",
            "a group member that started without a display name packet of its host reports its names once and sends its \
             own from its records after each of its line packets; a group member that starts while the host is out of \
             reach reports that name by one CPB_EVENT_PEER_DISPLAY_NAME, and, as it has no group state certificate in \
             its session, sends no display name",
        );
        let observed = format!(
            "{suite:?}: display name packets of the host lost {}, names from the records {}, sent to the host \
             {to_the_host}; without the host: ready {is_ready}, names of the other member told {:?}, sent {sent}",
            lost.len(),
            from_the_records.len(),
            learned.iter().map(|name| String::from_utf8_lossy(name)).collect::<Vec<_>>()
        );
        // Beside the two names after its certificate packet the host sends its own after each of its line packets.
        let held = lost.len() >= NAMES_OF_THE_HOST
            && from_the_records.len() == 1
            && to_the_host > 0
            && !is_ready
            && learned == [first.name.clone()]
            && sent == 0;
        if record(&run.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
