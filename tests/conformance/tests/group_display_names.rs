// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How the application of a group member learns the display names of the group and of its device (format 6.3, 7.4,
//! 9.7, 9.15; api.md A.2). A group state that comes in a packet of the host brings them, and
//! `CPB_EVENT_GROUP_STATE_ACCEPTED` tells them. A `HostLine` carries none: that event is then without names, and
//! `CPB_EVENT_GROUP_DISPLAY_NAMES` tells them once, for the group state it holds, when the host has given them: with the
//! group state that the member asks for once after the `HostLine` (format 9.11), or in the two packets after each
//! certificate packet. The member asks for no name: one that is lost comes with the next certificate. After each start
//! `CPB_EVENT_GROUP_DISPLAY_NAMES` tells a group member and a host once the names they have in their records.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use core::ops::RangeInclusive;

use cpb_conformance::captured::supported_suites;
use cpb_conformance::catalog::{remove_member_and_tell_it, restart};
use cpb_conformance::group::{
    GROUP_NAME, Group, HOST_NAME, Member, admit_held_devices, bootstrap_with_host_code, created_group_with,
    hosted_group, new_device_with, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, approve};
use cpb_conformance::observe::{STATE_REQUEST_LENGTH, deliver_holding, held_names, required};
use cpb_conformance::runs::open_run_transfer;
use cpb_conformance::states::message_kind;
use cpb_conformance::waiting::FEWEST_QUEUED_OUTPUTS;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4752_4F55_505F_4E41;
/// The display name of the group member.
const MEMBER_NAME: &[u8] = b"member told of names";
/// The display names of the group in the group state the member did not hear of, and in the one after it.
const UNHEARD_NAME: &[u8] = b"name it did not hear of";
const LATER_NAME: &[u8] = b"later name";
/// The greatest session lifetime in a group state that changes it and leaves the names as they are, in seconds.
const LATER_SESSION_LIFETIME: u32 = 7_200;
/// The length of a transfer whose setup packet fills a place for events.
const SHORT_TRANSFER: u32 = 1;
const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
const NAMES: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES;

/// How often a member asks its host for the group state: once after a `HostLine`, which leaves out the certificate,
/// and never for a name.
const ASKED_ONCE: RangeInclusive<usize> = 1..=1;
const NOT_ASKED: RangeInclusive<usize> = 0..=0;
/// The same after a start: whether the member asked before its power failed is in none of its records.
const ASKED_AT_MOST_ONCE: RangeInclusive<usize> = 0..=1;
/// How often a device starts again in a test of what each start tells.
const STARTS: usize = 2;

/// How a group member comes to a new session.
#[derive(Clone, Copy, Debug)]
enum NewSession {
    /// Its application begins one.
    Begun,
    /// Its power fails, and it starts again from its records.
    AfterPowerLoss,
}

/// What an event told of a group state.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Told {
    kind: cpb_event_kind,
    number: u32,
    own_name: Vec<u8>,
    group_name: Vec<u8>,
}

impl Told {
    fn named(kind: cpb_event_kind, number: u32, group_name: &[u8]) -> Self {
        Self { kind, number, own_name: MEMBER_NAME.to_vec(), group_name: group_name.to_vec() }
    }

    /// What a start tells of a group state in the records of the device called `own_name`.
    fn at_a_start(own_name: &[u8], number: u32, group_name: &[u8]) -> Self {
        Self { own_name: own_name.to_vec(), ..Self::named(NAMES, number, group_name) }
    }

    const fn nameless(number: u32) -> Self {
        Self { kind: ACCEPTED, number, own_name: Vec::new(), group_name: Vec::new() }
    }
}

/// These for a result line.
fn listed(told: &[Told]) -> String {
    let texts = told.iter().map(|told| {
        let [own, group] = [&told.own_name, &told.group_name].map(|name| String::from_utf8_lossy(name));
        format!("{:?} of group state {} named {own:?} and {group:?}", told.kind, told.number)
    });
    format!("[{}]", texts.collect::<Vec<_>>().join(", "))
}

/// What a device told of group states and names since `mark`.
fn told_by(world: &World, device: usize, mark: usize) -> Vec<Told> {
    world
        .events_since(Participant::Device(device), mark)
        .into_iter()
        .filter(|event| [ACCEPTED, NAMES].contains(&event.kind))
        .filter_map(|event| match &event.detail {
            EventDetail::GroupState { group_state_number, own_display_name, group_display_name, .. } => Some(Told {
                kind: event.kind,
                number: *group_state_number,
                own_name: own_display_name.clone(),
                group_name: group_display_name.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// A group with one member.
struct Named {
    world: World,
    group: Group,
    member: Member,
    /// The number of the group state the member holds at the beginning.
    first: u32,
}

impl Named {
    fn new(test: &str, config: DeviceConfig, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, test, suite)?;
        let device = new_device_with(&mut world, test, "member", config)?;
        bootstrap_with_host_code(&mut world, test, &group, device, MEMBER_NAME)?;
        let admitted = admit_held_devices(&mut world, test, &mut group)?;
        let member = admitted.first().cloned().ok_or("the member was not admitted")?;
        let first = state_of(&mut world, device)?.group_state_number;
        Ok(Self { world, group, member, first })
    }

    const fn participant(&self) -> Participant {
        Participant::Device(self.member.device)
    }

    /// The group owner approves a group state that the member does not hear of, and the member then begins a new
    /// session: its announcement is in flight, which the host answers with a `HostLine`. Gives the mark before it.
    fn falls_behind(&mut self, test: &str) -> Result<usize, Failure> {
        self.misses(test, &Change::GroupName(UNHEARD_NAME))
    }

    /// As `falls_behind`, where the group state that the member does not hear of has `change`.
    fn misses(&mut self, test: &str, change: &Change<'_>) -> Result<usize, Failure> {
        let participant = self.participant();
        self.world.isolated.push(participant);
        approve(&mut self.world, test, &self.group, core::slice::from_ref(change))?;
        self.world.isolated.retain(|isolated| *isolated != participant);
        let mark = self.world.mark();
        let call = self.world.start_session(self.member.device)?;
        step_ok(&self.world, test, "api.md 3.1, 4.3", call)?;
        Ok(mark)
    }

    /// As `falls_behind`; the member then has the group state from the `HostLine`, and the answer of the host with
    /// the names, which this gives, has not reached it.
    fn lacks_names(&mut self, test: &str) -> Result<(usize, Envelope), Failure> {
        let mark = self.falls_behind(test)?;
        let answer = held_names(&mut self.world, self.group.host.device, &self.member)?;
        let told = self.told_since(mark);
        step(
            &self.world,
            test,
            "format 7.4, 9.11; api.md A.2",
            "a group member that fell behind takes the group state from the HostLine of its host, reports it without \
             names and asks the host for its group state",
            &listed(&told),
            told == [Told::nameless(self.unheard())],
        )?;
        Ok((mark, answer))
    }

    /// As `falls_behind`; the member then has the group state from the `HostLine`, and no packet has gone either way.
    fn exchanges_no_packet(&mut self, test: &str) -> Result<usize, Failure> {
        let mark = self.falls_behind(test)?;
        let _ = deliver_holding(&mut self.world, |envelope| {
            message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
        })?;
        let told = self.told_since(mark);
        step(
            &self.world,
            test,
            "format 7.4; api.md A.2",
            "a group member that fell behind takes the group state from the HostLine of its host before any packet, \
             and reports it without names",
            &listed(&told),
            told == [Told::nameless(self.unheard())],
        )?;
        Ok(mark)
    }

    /// The member comes to a new session, and the network settles. Gives the mark before it.
    fn comes_to(&mut self, test: &str, session: NewSession) -> Result<usize, Failure> {
        let mark = self.world.mark();
        match session {
            NewSession::Begun => {
                let call = self.world.start_session(self.member.device)?;
                step_ok(&self.world, test, "api.md 3.1, 4.3", call)?;
                settle_network(&mut self.world, test)?;
            }
            NewSession::AfterPowerLoss => restart(&mut self.world, test, self.member.device)?,
        }
        Ok(mark)
    }

    /// How many state request packets the member sent since `mark`: the kind of a packet is sealed, its length is not.
    fn requests_since(&self, mark: usize) -> usize {
        self.world
            .sent_since(self.participant(), mark)
            .into_iter()
            .filter(|envelope| {
                message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
                    && envelope.bytes.len() == STATE_REQUEST_LENGTH
            })
            .count()
    }

    /// Records whether the member sent `expected` state request packets since `mark`; gives how many if not.
    fn asks(
        &self,
        test: &str,
        says: &str,
        (mark, expected): (usize, RangeInclusive<usize>),
        when: &str,
    ) -> Result<Option<String>, Failure> {
        let asked = self.requests_since(mark);
        let observed = format!("{when}: state request packets {asked}, due {expected:?}");
        let held = expected.contains(&asked);
        record(&self.world, required(test, &["T-062"], "format 9.7, 9.11, 9.15", says), &observed, held)?;
        Ok((!held).then_some(observed))
    }

    /// The number of the group state the member did not hear of.
    const fn unheard(&self) -> u32 {
        self.first.saturating_add(1)
    }

    /// What the member told of group states and names since `mark`.
    fn told_since(&self, mark: usize) -> Vec<Told> {
        told_by(&self.world, self.member.device, mark)
    }

    /// Whether the member took a `HostLine` since `mark`.
    fn took_a_host_line(&self, mark: usize) -> bool {
        self.world.deliveries_since(self.participant(), mark).iter().any(|(envelope, call)| {
            call.is_ok() && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE)
        })
    }

    /// Every packet that reached the member since `mark` reaches it again.
    fn packets_come_again(&mut self, mark: usize) -> Result<usize, Failure> {
        let packets: Vec<Envelope> = self
            .world
            .deliveries_since(self.participant(), mark)
            .into_iter()
            .filter(|(envelope, _)| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET))
            .map(|(envelope, _)| envelope.clone())
            .collect();
        for packet in &packets {
            let _ = self.world.deliver_to(packet, self.participant())?;
        }
        Ok(packets.len())
    }

    /// Whether the application of the member leaves its events in the core.
    fn leaves_events(&mut self, leaves_events: bool) -> Result<(), Failure> {
        self.world.devices.get_mut(self.member.device).ok_or("no such device")?.leaves_events = leaves_events;
        Ok(())
    }

    /// The application of the member takes no event while the host opens as many transfers to it as its core holds
    /// outputs. Gives the answers of the core to their setup packets.
    fn events_fill_the_core(&mut self) -> Result<Vec<cpb_status>, Failure> {
        self.leaves_events(true)?;
        let mark = self.world.mark();
        for _ in 0..FEWEST_QUEUED_OUTPUTS {
            open_run_transfer(&mut self.world, &self.group.host, &self.member, SHORT_TRANSFER)?;
            for envelope in self.world.take_in_flight() {
                for recipient in self.world.recipients(&envelope) {
                    let _ = self.world.deliver_to(&envelope, recipient)?;
                }
            }
        }
        Ok(self.world.deliveries_since(self.participant(), mark).iter().map(|(_, call)| call.status).collect())
    }

    /// Records whether the member told `expected` since `mark`, and nothing more; gives what it told if not.
    fn tells(
        &self,
        (test, suite): (&str, cpb_cipher_suite),
        says: &str,
        (mark, expected): (usize, &[Told]),
        more: &str,
    ) -> Result<Option<String>, Failure> {
        let told = self.told_since(mark);
        let observed = format!("{suite:?}: {}{more}", listed(&told));
        let held = told == expected;
        record(&self.world, required(test, &["T-062"], "format 6.3, 7.4, 9.7; api.md A.2", says), &observed, held)?;
        Ok((!held).then_some(observed))
    }
}

/// A group member fell behind and has the group state from a `HostLine`: its application is told of it without names,
/// and then once of the names. The packets of the host given again, and another session of the member, tell it
/// nothing more.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_follow_a_host_line_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::names_follow_a_host_line_once";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let mark = run.falls_behind(TEST)?;
        settle_network(&mut run.world, TEST)?;
        let is_brought = run.took_a_host_line(mark);
        step(
            &run.world,
            TEST,
            "format 7.4",
            "the host brings a group member that announces itself with an earlier group state the last one in a \
             HostLine",
            &format!("HostLine taken {is_brought}"),
            is_brought,
        )?;
        let number = run.unheard();
        let expected = [Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)];
        let says = "a group member that takes a group state from a HostLine reports it with empty names and, once \
                    the host has given it the names, CPB_EVENT_GROUP_DISPLAY_NAMES once, with the names of the group \
                    and of the device in that group state";
        failed.extend(run.tells((TEST, suite), says, (mark, &expected), "")?);
        let again = run.packets_come_again(mark)?;
        settle_network(&mut run.world, TEST)?;
        let call = run.world.start_session(run.member.device)?;
        step_ok(&run.world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut run.world, TEST)?;
        let says = "packets of the host given again, and a new session, bring a group member that has the names no \
                    second CPB_EVENT_GROUP_DISPLAY_NAMES and no second CPB_EVENT_GROUP_STATE_ACCEPTED";
        let more = format!("; packets given again {again}");
        failed.extend(run.tells((TEST, suite), says, (mark, &expected), &more)?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How the host gives a group member the names of a group state that it took from a `HostLine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamesOfTheHost {
    /// With the first answer to its state request or the first certificate packet.
    AtOnce,
    /// After the next certificate packet: the first ones were lost.
    WithTheNextCertificate,
}

/// The group state that a member takes from a `HostLine` has the names of the one before, which it holds: it reports them
/// all the same, once, after the group state and no later than it has taken both from the host. Whether it waits for
/// the host is its own affair.
///
/// Requirement: T-062
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_that_did_not_change_are_told_once_after_a_host_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::names_that_did_not_change_are_told_once_after_a_host_line";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for names in [NamesOfTheHost::AtOnce, NamesOfTheHost::WithTheNextCertificate] {
            let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
            let mark = run.misses(TEST, &Change::SessionLifetime(LATER_SESSION_LIFETIME))?;
            let number = run.unheard();
            let expected = [Told::nameless(number), Told::named(NAMES, number, GROUP_NAME)];
            if names == NamesOfTheHost::WithTheNextCertificate {
                let _lost = held_names(&mut run.world, run.group.host.device, &run.member)?;
                let told = run.told_since(mark);
                let says = "a group member that takes from a HostLine a group state with the names it holds reports it \
                            with empty names, and until the host gives it the names reports them at most once";
                let observed = format!("{suite:?}, {names:?}, before: {}", listed(&told));
                let held = !told.is_empty() && expected.starts_with(&told);
                let claim = required(TEST, &["T-062", "T-145"], "format 7.4, 9.15; api.md A.2", says);
                if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                    failed.push(observed);
                }
                let call = run.world.certify_group_state(run.group.host.device)?;
                step_ok(&run.world, TEST, "api.md 7.1, format 6.7", call)?;
            }
            settle_network(&mut run.world, TEST)?;
            let says = "a group member that takes from a HostLine a group state with the names it holds reports it with \
                        empty names, and the names by one CPB_EVENT_GROUP_DISPLAY_NAMES after that, at the latest once \
                        it has taken both from the host";
            failed.extend(run.tells((TEST, suite), says, (mark, &expected), &format!("; {names:?}"))?);
            let again = run.packets_come_again(mark)?;
            settle_network(&mut run.world, TEST)?;
            let _ = run.comes_to(TEST, NewSession::Begun)?;
            let says = "packets of the host given again, and a new session, bring no second \
                        CPB_EVENT_GROUP_DISPLAY_NAMES of names that did not change";
            let more = format!("; {names:?}, packets given again {again}");
            failed.extend(run.tells((TEST, suite), says, (mark, &expected), &more)?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group state that comes in a packet of the host brings the names, and no event tells them again.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_with_names_is_told_in_one_event() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::a_group_state_with_names_is_told_in_one_event";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let mark = run.world.mark();
        approve(&mut run.world, TEST, &run.group, &[Change::GroupName(LATER_NAME)])?;
        run.packets_come_again(mark)?;
        let call = run.world.start_session(run.member.device)?;
        step_ok(&run.world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut run.world, TEST)?;
        let expected = [Told::named(ACCEPTED, run.unheard(), LATER_NAME)];
        let says = "a group member that takes a group state from the group state update packet of its host reports it \
                    with the names of the group and of the device, and no CPB_EVENT_GROUP_DISPLAY_NAMES, also after \
                    the packets come again and after a new session";
        failed.extend(run.tells((TEST, suite), says, (mark, &expected), "")?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The names reach a member whose core is full of events that its application has not taken: they are told once the
/// application takes the events.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_wait_for_room_among_the_events() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::names_wait_for_room_among_the_events";
    let suite = life_cycle_suite();
    let mut config = DeviceConfig::new(suite);
    config.limits.max_queued_outputs = FEWEST_QUEUED_OUTPUTS;
    let mut run = Named::new(TEST, config, suite)?;
    let (mark, answer) = run.lacks_names(TEST)?;
    let filled = run.events_fill_the_core()?;
    let mut given = vec![run.world.deliver_to(&answer, run.participant())?.status];
    run.leaves_events(false)?;
    run.world.settle(run.participant())?;
    // A core that had no room for the packet did not take it: its application gives it again.
    if given != [cpb_status::CPB_STATUS_OK] {
        given.push(run.world.deliver_to(&answer, run.participant())?.status);
    }
    run.world.tell_time(run.member.device, run.world.now)?;
    settle_network(&mut run.world, TEST)?;
    let number = run.unheard();
    let expected = [Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)];
    let says = "a group member whose core holds as many events as it has room for when the names come reports \
                CPB_EVENT_GROUP_DISPLAY_NAMES once its application has taken them";
    let more = format!("; setup packets before the names {filled:?}, the packet with the names {given:?}");
    let failed = run.tells((TEST, suite), says, (mark, &expected), &more)?;
    fail_if_any(TEST, SEED, &failed.into_iter().collect::<Vec<_>>())
}

/// A later group state reaches a member before the names of the one it has from a `HostLine`: it is told of the later
/// one with its names, and of the names of the earlier one no more, also when the packet with them comes at last.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_of_an_earlier_group_state_are_not_told() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::names_of_an_earlier_group_state_are_not_told";
    let suite = life_cycle_suite();
    let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
    let (mark, answer) = run.lacks_names(TEST)?;
    approve(&mut run.world, TEST, &run.group, &[Change::GroupName(LATER_NAME)])?;
    let given = run.world.deliver_to(&answer, run.participant())?.status;
    settle_network(&mut run.world, TEST)?;
    let number = run.unheard();
    let expected = [Told::nameless(number), Told::named(ACCEPTED, number.saturating_add(1), LATER_NAME)];
    let says = "a group member that takes a later group state before the names of the one it held reports the later \
                one with its names, and no CPB_EVENT_GROUP_DISPLAY_NAMES for the earlier one";
    let more = format!("; the packet with the earlier names {given:?}");
    let failed = run.tells((TEST, suite), says, (mark, &expected), &more)?;
    fail_if_any(TEST, SEED, &failed.into_iter().collect::<Vec<_>>())
}

/// A group member loses power after it stored the group state from a `HostLine` and before the names came, whether it
/// has asked its host for the group state or not: the names come in the session after the restart and are told once.
///
/// Requirement: T-062
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_come_in_the_session_after_a_power_loss() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::names_come_in_the_session_after_a_power_loss";
    let suite = life_cycle_suite();
    let mut failed = Vec::new();
    for has_asked in [false, true] {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let mark = if has_asked { run.lacks_names(TEST)?.0 } else { run.exchanges_no_packet(TEST)? };
        let start = run.comes_to(TEST, NewSession::AfterPowerLoss)?;
        let when = format!("asked before the power loss {has_asked}");
        let says = "a group member that lost power while it had a group state from a HostLine without its names asks \
                    the host for its group state at most once in the session after the restart";
        failed.extend(run.asks(TEST, says, (start, ASKED_AT_MOST_ONCE), &when)?);
        let number = run.unheard();
        let expected = [Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)];
        let says = "a group member that lost power before the names of its group state came reports them after the \
                    restart by one CPB_EVENT_GROUP_DISPLAY_NAMES, and the group state no second time";
        failed.extend(run.tells((TEST, suite), says, (mark, &expected), &format!("; {when}"))?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How the host comes to send the names again.
#[derive(Clone, Copy, Debug)]
enum NextCertificate {
    /// It certifies its group state again in the same session of the member.
    InTheSession,
    /// The member begins a new session.
    InTheNextSession,
}

/// Every packet with the names is lost: the member asks for them neither in that session nor later. They come with the
/// next certificate of the host, in the same session or in the next one, and are told once.
///
/// Requirement: T-062
/// Requirement: T-145
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_lost_on_the_way_come_with_the_next_certificate() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::names_lost_on_the_way_come_with_the_next_certificate";
    let suite = life_cycle_suite();
    let mut failed = Vec::new();
    for next in [NextCertificate::InTheSession, NextCertificate::InTheNextSession] {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let (mark, _lost) = run.lacks_names(TEST)?;
        let _ = run.packets_come_again(mark)?;
        settle_network(&mut run.world, TEST)?;
        let number = run.unheard();
        let says = "a group member that lost every packet with the names of its group state reports none";
        let nameless = [Told::nameless(number)];
        failed.extend(run.tells((TEST, suite), says, (mark, &nameless), &format!("; {next:?}, before"))?);
        let later = run.world.mark();
        match next {
            NextCertificate::InTheSession => {
                let call = run.world.certify_group_state(run.group.host.device)?;
                step_ok(&run.world, TEST, "api.md 7.1, format 6.7", call)?;
                settle_network(&mut run.world, TEST)?;
            }
            NextCertificate::InTheNextSession => {
                let _ = run.comes_to(TEST, NewSession::Begun)?;
            }
        }
        let says =
            "a group member asks its host for the group state once after a HostLine, also when the answer is lost";
        failed.extend(run.asks(TEST, says, (mark, ASKED_ONCE), &format!("in all, {next:?}"))?);
        let says = "a group member that lacks the names of its group state asks nobody for them";
        failed.extend(run.asks(TEST, says, (later, NOT_ASKED), &format!("after the loss, {next:?}"))?);
        let expected = [Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)];
        let says = "names that were lost on the way and came after the next certificate of the host are reported by one \
                    CPB_EVENT_GROUP_DISPLAY_NAMES";
        failed.extend(run.tells((TEST, suite), says, (mark, &expected), &format!("; {next:?}"))?);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member that has the names of its group state, from a `HostLine` and the packet after it or from a packet
/// alone, neither asks for them nor tells them again in a new session; after a power loss it tells them once more and
/// does not ask.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn stored_names_are_not_asked_for_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::stored_names_are_not_asked_for_again";
    let suite = life_cycle_suite();
    let mut failed = Vec::new();
    for is_behind in [true, false] {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let number = run.unheard();
        let (mark, mut expected) = if is_behind {
            let mark = run.falls_behind(TEST)?;
            settle_network(&mut run.world, TEST)?;
            (mark, vec![Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)])
        } else {
            let mark = run.world.mark();
            approve(&mut run.world, TEST, &run.group, &[Change::GroupName(LATER_NAME)])?;
            (mark, vec![Told::named(ACCEPTED, number, LATER_NAME)])
        };
        for session in [NewSession::Begun, NewSession::AfterPowerLoss] {
            let when = format!("group state from a HostLine {is_behind}, new session {session:?}");
            let start = run.comes_to(TEST, session)?;
            let says = "a group member that has stored the names of its group state does not ask its host for them in \
                        a new session, also after a power loss";
            failed.extend(run.asks(TEST, says, (start, NOT_ASKED), &when)?);
            if matches!(session, NewSession::AfterPowerLoss) {
                let name = if is_behind { UNHEARD_NAME } else { LATER_NAME };
                expected.push(Told::named(NAMES, number, name));
            }
            let says = "a group member that has reported the names of its group state reports neither them nor the \
                        group state again in a new session, and after a power loss the names alone, once";
            failed.extend(run.tells((TEST, suite), says, (mark, &expected), &format!("; {when}"))?);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member and a host start again from the records of a group state with its names: each start tells the names
/// once, and a second session of the same start tells them no more.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn each_start_tells_the_names_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::each_start_tells_the_names_once";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
        let holders = [(run.member.device, MEMBER_NAME), (run.group.host.device, HOST_NAME)];
        for ((device, own_name), start) in
            holders.into_iter().flat_map(|holder| (0..STARTS).map(move |start| (holder, start)))
        {
            let mark = run.world.mark();
            restart(&mut run.world, TEST, device)?;
            let first = told_by(&run.world, device, mark);
            let call = run.world.start_session(device)?;
            step_ok(&run.world, TEST, "api.md 3.1, 4.3", call)?;
            settle_network(&mut run.world, TEST)?;
            let both = told_by(&run.world, device, mark);
            let asked = run.requests_since(mark);
            let claim = required(
                TEST,
                &["T-062"],
                "format 6.3; api.md 3.1, A.2",
                "a group member and a host that hold a group state with its names in their records report \
                 CPB_EVENT_GROUP_DISPLAY_NAMES once after each start, with the names of the group and of the device, \
                 not again in a second session of that start, and ask nobody for them",
            );
            let name = String::from_utf8_lossy(own_name);
            let observed = format!(
                "{suite:?}, {name:?}, start {start}: {}; with the second session: {}; state request packets {asked}",
                listed(&first),
                listed(&both)
            );
            let expected = [Told::at_a_start(own_name, run.first, GROUP_NAME)];
            let held = first == expected && both == expected && NOT_ASKED.contains(&asked);
            if record(&run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The names came after a `HostLine` and were stored, and the power failed before the application took their event: the
/// start tells them.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_whose_event_a_power_loss_took_come_after_the_start() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::names_whose_event_a_power_loss_took_come_after_the_start";
    let suite = life_cycle_suite();
    let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
    let (mark, answer) = run.lacks_names(TEST)?;
    run.leaves_events(true)?;
    let call = run.world.deliver_to(&answer, run.participant())?;
    step_ok(&run.world, TEST, "api.md 4.2, format 9.7", call)?;
    let number = run.unheard();
    let before = run.told_since(mark);
    let start = run.world.mark();
    run.world.lose_power(run.member.device)?;
    run.leaves_events(false)?;
    let call = run.world.start_device(run.member.device, Start::default())?;
    step_ok(&run.world, TEST, "api.md 3.1", call)?;
    settle_network(&mut run.world, TEST)?;
    let mut failed = Vec::new();
    let says = "a group member that stored the names of its group state does not ask its host for them after a start, \
                also if its application never took their event";
    failed.extend(run.asks(TEST, says, (start, NOT_ASKED), "after the start")?);
    let expected = [Told::nameless(number), Told::named(NAMES, number, UNHEARD_NAME)];
    let says = "a group member that lost power after it stored the names of its group state and before its application \
                took their event reports them after the start by one CPB_EVENT_GROUP_DISPLAY_NAMES";
    failed.extend(run.tells((TEST, suite), says, (mark, &expected), &format!("; before: {}", listed(&before)))?);
    fail_if_any(TEST, SEED, &failed)
}

/// The application of a group member whose core holds the fewest outputs takes no event after the start until the core
/// is full: the names are told once it takes them.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn names_after_a_start_wait_for_room_among_the_events() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::names_after_a_start_wait_for_room_among_the_events";
    let suite = life_cycle_suite();
    let mut config = DeviceConfig::new(suite);
    config.limits.max_queued_outputs = FEWEST_QUEUED_OUTPUTS;
    let mut run = Named::new(TEST, config, suite)?;
    let mark = run.world.mark();
    run.leaves_events(true)?;
    restart(&mut run.world, TEST, run.member.device)?;
    let filled = run.events_fill_the_core()?;
    let before = run.told_since(mark);
    run.leaves_events(false)?;
    run.world.settle(run.participant())?;
    run.world.tell_time(run.member.device, run.world.now)?;
    settle_network(&mut run.world, TEST)?;
    let expected = [Told::named(NAMES, run.first, GROUP_NAME)];
    let says = "a group member whose core has no room for one more event after a start reports \
                CPB_EVENT_GROUP_DISPLAY_NAMES once its application takes the events";
    let more = format!("; setup packets while no event is taken {filled:?}, told by then {}", listed(&before));
    let failed = run.tells((TEST, suite), says, (mark, &expected), &more)?;
    fail_if_any(TEST, SEED, &failed.into_iter().collect::<Vec<_>>())
}

/// A group member starts again from the records of a group state that came with a `HostLine`, without names: the start
/// tells none, and they are told once the host has given them.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_start_tells_no_names_that_the_records_lack() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_display_names.rs::a_start_tells_no_names_that_the_records_lack";
    let suite = life_cycle_suite();
    let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
    run.exchanges_no_packet(TEST)?;
    let participant = run.participant();
    run.world.isolated.push(participant);
    let mark = run.world.mark();
    restart(&mut run.world, TEST, run.member.device)?;
    let mut failed = Vec::new();
    let says = "a group member that starts with a group state from a HostLine without its names, and hears of nobody, \
                reports neither the group state nor names";
    failed.extend(run.tells((TEST, suite), says, (mark, &[]), "")?);
    run.world.isolated.retain(|isolated| *isolated != participant);
    let _ = run.comes_to(TEST, NewSession::Begun)?;
    let expected = [Told::named(NAMES, run.unheard(), UNHEARD_NAME)];
    let says = "a group member that started without the names of its group state reports them once its host has given \
                them, by one CPB_EVENT_GROUP_DISPLAY_NAMES";
    failed.extend(run.tells((TEST, suite), says, (mark, &expected), "")?);
    fail_if_any(TEST, SEED, &failed)
}

/// A later group state reaches a group member after a start whose events its application has not taken yet: the names
/// of the group state before are told before the later one or not at all.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_later_group_state_overtakes_no_names_of_a_start() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::a_later_group_state_overtakes_no_names_of_a_start";
    let suite = life_cycle_suite();
    let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
    let mark = run.world.mark();
    run.leaves_events(true)?;
    restart(&mut run.world, TEST, run.member.device)?;
    approve(&mut run.world, TEST, &run.group, &[Change::GroupName(LATER_NAME)])?;
    run.leaves_events(false)?;
    run.world.settle(run.participant())?;
    settle_network(&mut run.world, TEST)?;
    let of_the_start = Told::named(NAMES, run.first, GROUP_NAME);
    let later = Told::named(ACCEPTED, run.unheard(), LATER_NAME);
    let told = run.told_since(mark);
    let observed = listed(&told);
    let claim = required(
        TEST,
        &["T-062"],
        "format 6.3, 9.7; api.md A.2",
        "a group member that takes a later group state before its application takes the events of the start reports \
         the later one last, once and with its names, and before it at most the names of the one in its records",
    );
    let held = told == [of_the_start, later.clone()] || told == [later];
    let failed = record(&run.world, claim, &observed, held)? == Outcome::Failed;
    fail_if_any(TEST, SEED, &failed.then_some(observed).into_iter().collect::<Vec<_>>())
}

/// A device that the group owner removed and that has stopped, and a host whose group has no group state yet, start
/// again: neither tells names.
///
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_start_without_a_group_state_in_use_tells_no_names() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/group_display_names.rs::a_start_without_a_group_state_in_use_tells_no_names";
    let suite = life_cycle_suite();
    let mut run = Named::new(TEST, DeviceConfig::new(suite), suite)?;
    let removed = run.member.device;
    let mut group = run.group.clone();
    remove_member_and_tell_it(&mut run.world, TEST, &mut group, &run.member)?;
    let host = created_group_with(&mut run.world, TEST, DeviceConfig::new(suite))?.host.device;
    let mut failed = Vec::new();
    for (device, who) in [(removed, "removed group member"), (host, "host without a group state")] {
        let mark = run.world.mark();
        run.world.lose_power(device)?;
        let prepared = run.world.prepare_device(device, Start::default())?;
        let started = run.world.start_session(device)?;
        settle_network(&mut run.world, TEST)?;
        let told = told_by(&run.world, device, mark);
        let claim = required(
            TEST,
            &["T-062"],
            "format 6.3; api.md 3.1, A.2",
            "a stopped device and a host without a group state report no CPB_EVENT_GROUP_DISPLAY_NAMES after a start",
        );
        let observed = format!("{who}: {:?}, session {:?}; told {}", prepared.status, started.status, listed(&told));
        if record(&run.world, claim, &observed, told.is_empty())? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
