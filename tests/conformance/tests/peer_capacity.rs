// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The stated limit of the sessions a core holds at once (`cpb_core_limits.max_peers`; format 7.5,
//! 9.5): a core whose table of sessions is full takes no announcement of a device whose session it does
//! not hold. A group member that holds sessions of devices that have not shown their line in the group
//! state it holds forgets them then and begins a new session, in which there is room; one that holds none
//! goes on as it is. The memory of boot counts has a limit too, which the implementation chooses: a core
//! without room for one more begins a new session. The tests check that a stated limit holds; the
//! measurements on which the limits of memory and time are stated are made on the devices and are outside
//! these tests.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::{held_boot_count, is_announcement};
use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bootstrap_captured, bytes_change, bytes_of, holds_pipe_with, is_named, join,
    sealed, start_and_pair, supported_suites,
};
use cpb_conformance::catalog::{remove_member, restart};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, approve_held_devices_in_flight, bootstrap_with_host_code, event_kinds,
    hosted_group, new_device_with, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::largest_boot_count::{
    reach_the_largest_boot_count, record_near_the_largest_boot_count, start_near_the_largest_boot_count,
};
use cpb_conformance::manage::{Change, approve_in_flight};
use cpb_conformance::observe::{deliver_holding, required};
use cpb_conformance::states::{discard_claim, discards_naming, message_kind};
use cpb_conformance::{Failure, fail_if_any, record, skip};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x5045_4552_5331;
const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
/// Room for the sessions of the host and of one other device.
const HOST_AND_ONE_OTHER: u32 = 2;
/// Room for the sessions of two devices.
const TWO_DEVICES: u32 = 2;
/// Room for the sessions of the host and of three other devices.
const HOST_AND_THREE_OTHERS: u32 = 4;
/// The display name the group member with little room proposes.
const MEMBER_NAME: &[u8] = b"member with little room";
/// The sessions a member begins when it has no room for one more device.
const ONE_NEW_SESSION: u32 = 1;
/// The display name of the group in the group state the member has not heard of.
const LATER_GROUP_NAME: &[u8] = b"later name";
/// The number of the transfer another member opens.
const FIRST_TRANSFER: i128 = 1;

/// A group whose one core member has room for few sessions; the other members are captured devices.
struct Room {
    world: World,
    captured: Captured,
    group: Group,
    member: Member,
}

/// An announcement of a device whose session the core member does not hold, given to it.
struct Given {
    /// Whether it discarded it for want of room and began one new session, which it announced.
    began_anew: bool,
    /// What it did.
    observed: String,
}

/// A message that fails one check, with what it is and the check.
struct Failing {
    what: &'static str,
    bytes: Vec<u8>,
    check: cpb_check,
}

/// A group whose one core member has room for the sessions of `sessions` devices.
fn room_for(test: &str, suite: cpb_cipher_suite, sessions: u32) -> Result<Room, Failure> {
    room_started_with(test, suite, sessions, None)
}

/// As `room_for`; the core member starts with `boot_count`, if it is given, in place of the record of its own.
fn room_started_with(
    test: &str,
    suite: cpb_cipher_suite,
    sessions: u32,
    boot_count: Option<(RecordName, Record)>,
) -> Result<Room, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = hosted_group(&mut world, test, suite)?;
    let mut config = DeviceConfig::new(suite);
    config.limits.max_peers = sessions;
    let member = new_device_with(&mut world, test, "member", config)?;
    if let Some(boot_count) = boot_count {
        start_near_the_largest_boot_count(&mut world, test, member, boot_count)?;
    }
    bootstrap_with_host_code(&mut world, test, &group, member, MEMBER_NAME)?;
    let admitted = admit_held_devices(&mut world, test, &mut group)?;
    let member = admitted.first().cloned().ok_or("the member was not admitted")?;
    Ok(Room { world, captured, group, member })
}

/// A group whose one core member has room for the sessions of the host and of one other device, and holds
/// that of the captured member it gives.
fn full_room(test: &str, suite: cpb_cipher_suite) -> Result<(Room, CapturedDevice), Failure> {
    let mut room = room_for(test, suite, HOST_AND_ONE_OTHER)?;
    let first = room.join_and_pair(test, "first other member")?;
    Ok((room, first))
}

impl Room {
    /// The boot count of the session of the device `reference` the core member holds, if it holds one.
    fn held(&mut self, reference: &[u8]) -> Result<Option<u32>, Failure> {
        held_boot_count(&mut self.world, self.member.device, reference)
    }

    /// The boot count of the core member's own session.
    fn own_boot_count(&mut self) -> Result<u32, Failure> {
        Ok(state_of(&mut self.world, self.member.device)?.boot_count)
    }

    /// Brings a captured device into the group; it and the core member then hold a pipe.
    fn join_and_pair(&mut self, test: &str, name: &str) -> Result<CapturedDevice, Failure> {
        let Self { world, captured, group, member } = self;
        let device = join(world, test, captured, group, name)?;
        start_and_pair(world, test, captured, &device, &member.reference)?;
        Ok(device)
    }

    /// The group owner leaves the captured member `device` out. No message tells the core member of it
    /// (format 9.7).
    fn leave_out(&mut self, test: &str, device: &CapturedDevice) -> Result<(), Failure> {
        let line = self.group.captured.iter().find(|member| member.reference == device.reference).cloned();
        let member = line.ok_or("the group does not name the captured device")?;
        remove_member(&mut self.world, test, &mut self.group, &member)
    }

    /// Delivers what is in flight and what follows, but for the session announcements of `unheard` and
    /// for all that `silent` sends the core member, which never arrive.
    fn deliver(&mut self, unheard: &[&CapturedDevice], silent: Option<&CapturedDevice>) -> Result<(), Failure> {
        let sent_by = |device: &CapturedDevice, from: Participant| from == Participant::Captured(device.position);
        let member = &self.member.reference;
        let address = self.world.devices.get(self.member.device).ok_or("no such device")?.address.clone();
        deliver_holding(&mut self.world, |envelope| {
            let to_the_member = match &envelope.destination {
                Destination::Device { key_reference, .. } => key_reference == member,
                Destination::Reply { address: to } => *to == address,
                Destination::AllDevices | Destination::Application => false,
            };
            let announced = is_announcement(envelope);
            (announced && unheard.iter().any(|device| sent_by(device, envelope.from)))
                || ((announced || to_the_member) && silent.is_some_and(|device| sent_by(device, envelope.from)))
        })?;
        Ok(())
    }

    /// The group owner admits a captured device for each name in `called`, all in one group state. The core
    /// member takes that group state, but no session announcement of theirs and nothing `silent` sends.
    fn join_unheard<const COUNT: usize>(
        &mut self,
        test: &str,
        called: [&str; COUNT],
        silent: Option<&CapturedDevice>,
    ) -> Result<[CapturedDevice; COUNT], Failure> {
        let mut joined = Vec::new();
        for name in called {
            joined.push(bootstrap_captured(&mut self.world, test, &self.captured, &self.group, name)?);
        }
        approve_held_devices_in_flight(&mut self.world, test, &mut self.group)?;
        self.deliver(&joined.iter().collect::<Vec<_>>(), silent)?;
        for device in &joined {
            let named = is_named(&self.captured, &mut self.world, device)?;
            step(
                &self.world,
                test,
                "format 9.7",
                "a captured device takes the group state that names it",
                &format!("named {named}"),
                named,
            )?;
        }
        joined.try_into().map_err(|_| Failure::from("a device did not join"))
    }

    /// The group owner approves a group state in which neither the core member nor any of `parted` may send to the
    /// other. The core member takes it and the lines of `parted` in it, but no announcement of `unheard`, and holds the
    /// sessions of `parted` no more.
    fn part_from(&mut self, test: &str, parted: &[CapturedDevice], unheard: &[CapturedDevice]) -> Result<(), Failure> {
        let own = self.member.reference.clone();
        let changes: Vec<_> = parted
            .iter()
            .flat_map(|other| [(&own, &other.reference), (&other.reference, &own)])
            .map(|(sender, receiver)| Change::Permission { sender, receiver, allowed: false })
            .collect();
        let before = self.own_boot_count()?;
        approve_in_flight(&mut self.world, test, &self.group, &changes)?;
        self.deliver(&unheard.iter().collect::<Vec<_>>(), None)?;
        let mut held = Vec::new();
        for other in parted {
            // It may have shown its line before the core member took the group state.
            let shown = self.announcement(other, [])?;
            let _ = self.world.inject(Participant::Device(self.member.device), &other.address, shown)?;
            held.push(self.held(&other.reference)?);
        }
        let sessions_begun = self.own_boot_count()?.saturating_sub(before);
        step(
            &self.world,
            test,
            "format 7.1, 7.2, 7.5; api.md cpb_peer_state",
            "a group member holds no session of another once the group state it holds no longer links the two, and goes \
             on with its own",
            &format!("boot counts of the sessions held {held:?}; sessions the member began {sessions_begun}"),
            sessions_begun == 0 && held.iter().all(Option::is_none),
        )
    }

    /// An announcement of its session that `request` asks of `device`, with its line in the group state it
    /// holds.
    fn announcement<const PARTS: usize>(
        &mut self,
        device: &CapturedDevice,
        request: [(&str, Value); PARTS],
    ) -> Result<Vec<u8>, Failure> {
        Ok(bytes_of(&self.captured.command(&mut self.world, device, "announcement", request)?, "bytes")?)
    }

    /// The captured `device`, whose session the core member holds, shows it its line in the group state it
    /// holds.
    fn show_line(&mut self, test: &str, device: &CapturedDevice) -> Result<(), Failure> {
        let shown = self.announcement(device, [])?;
        let call = self.world.inject(Participant::Device(self.member.device), &device.address, shown)?;
        step_ok(&self.world, test, "format 7.5", call)
    }

    /// Gives the core member an announcement of a device whose session it does not hold.
    fn give(&mut self, from_address: &[u8], announcement: Vec<u8>) -> Result<Given, Failure> {
        let participant = Participant::Device(self.member.device);
        let before = self.own_boot_count()?;
        let mark = self.world.mark();
        let call = self.world.inject(participant, from_address, announcement)?;
        let after = self.own_boot_count()?;
        let checks: Vec<cpb_check> = self.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let announced =
            self.world.sent_since(participant, mark).into_iter().filter(|envelope| is_announcement(envelope)).count();
        let started = reported(&self.world, participant, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        let observed = format!(
            "{} returned {:?}; checks {checks:?}; own boot count {before} then {after}; {announced} session \
             announcements sent; events: {}",
            call.function,
            call.status,
            event_kinds(&self.world, participant, mark)
        );
        let began_anew = call.status == cpb_status::CPB_STATUS_DISCARDED
            && checks.contains(&cpb_check::CPB_CHECK_CAPACITY)
            && after.checked_sub(before) == Some(ONE_NEW_SESSION)
            && started
            && announced > 0;
        Ok(Given { began_anew, observed })
    }

    /// Whether the core member takes a setup packet of `device` under the keys of their pipe, which both
    /// then have.
    fn takes_a_setup_packet_of(&mut self, test: &str, device: &CapturedDevice) -> Result<bool, Failure> {
        let Self { world, captured, member, .. } = self;
        if !holds_pipe_with(world, captured, device, &member.reference)? {
            return Ok(false);
        }
        let changes = json::object([("transfer_number", Value::Number(FIRST_TRANSFER))]);
        let setup = sealed(world, captured, device, &member.reference, Content::honest("SetupPacketContent", changes))?;
        let mark = world.mark();
        world.inject(Participant::Device(member.device), &device.address, setup)?;
        settle_network(world, test)?;
        Ok(reported(world, Participant::Device(member.device), mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED))
    }

    /// Announcements of `device` that each fail one check.
    fn announcements_that_fail(&mut self, device: &CapturedDevice) -> Result<[Failing; 3], Failure> {
        let state = self.captured.command(&mut self.world, device, "state", [])?;
        let boot_count = state.get("boot_count").and_then(Value::as_number).ok_or("no boot count")?;
        let raised = json::object([("boot_count", Value::Number(boot_count.saturating_add(1)))]);
        let unsigned = self.announcement(device, [("signed_changes", raised)])?;
        let host = json::hex(&self.group.host.reference);
        let elsewhere = self.announcement(device, [("peer", host), ("changes", json::object([]))])?;
        let rejected = self.captured.command(&mut self.world, device, "rejected_session_key", [])?;
        let key = json::object([("session_key", bytes_change(&bytes_of(&rejected, "key")?))]);
        let rejected = self.announcement(device, [("changes", key)])?;
        Ok([
            Failing {
                what: "a boot count raised after the signature",
                bytes: unsigned,
                check: cpb_check::CPB_CHECK_SIGNATURE,
            },
            Failing { what: "addressed to the host", bytes: elsewhere, check: cpb_check::CPB_CHECK_ADDRESSEE },
            Failing {
                what: "a session public key that Encap rejects",
                bytes: rejected,
                check: cpb_check::CPB_CHECK_MALFORMED,
            },
        ])
    }
}

/// A group member whose limits give room for the sessions of the host and of one other device holds that
/// of the first other member, which has shown its line in the group state the member holds. The
/// announcement of the second other member finds the table full: the member discards it naming
/// `CPB_CHECK_CAPACITY`, sends nothing and stays in its session. It keeps the session it holds: a setup
/// packet of the first other member opens a transfer.
///
/// Requirement: R-094
/// Requirement: T-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut room, first) = full_room(TEST, suite)?;
        let [second] = room.join_unheard(TEST, ["second other member"], None)?;
        room.show_line(TEST, &first)?;
        room.deliver(&[&second], None)?;
        let expected = "a group member whose cpb_core_limits.max_peers gives room for the host and one other device, \
                        and which holds the session of the first other member with its line in the group state it \
                        holds, discards the announcement of the second: CPB_STATUS_DISCARDED, the log names \
                        CPB_CHECK_CAPACITY, nothing sent, stored or reported, and it stays in its session";
        let claim = discard_claim(TEST, &["R-094", "T-016"], "api.md cpb_core_limits.max_peers; format 7.5", expected);
        let announcement = room.announcement(&second, [])?;
        let device = room.member.device;
        let check = cpb_check::CPB_CHECK_CAPACITY;
        if !discards_naming(&mut room.world, claim, device, &second.address, announcement, check)? {
            failed.push(format!("{suite:?}: the announcement of the second other member was not discarded"));
        }
        let opened = room.takes_a_setup_packet_of(TEST, &first)?;
        let claim = required(
            TEST,
            &["R-094"],
            "api.md cpb_core_limits.max_peers; format 7.5, 9.5",
            "the group member keeps the session it holds while its table is full: a setup packet of the first other \
             member opens a transfer (CPB_EVENT_TRANSFER_OPENED)",
        );
        let observed =
            format!("transfer opened {opened}; boot count of the first held {:?}", room.held(&first.reference)?);
        if record(&room.world, claim, &observed, opened)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member with room for the host and three others, whose table is full: it holds the session of a
/// member that was left out since, of one whose line in the latest group state did not reach it, and of
/// one that has shown its line there. A fourth, which that group state admitted, has no place.
struct Crowd {
    room: Room,
    left_out: CapturedDevice,
    silent: CapturedDevice,
    shown: CapturedDevice,
    fourth: CapturedDevice,
}

/// The boot counts of the sessions of the four other devices of a `Crowd` the core member holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    left_out: Option<u32>,
    silent: Option<u32>,
    shown: Option<u32>,
    fourth: Option<u32>,
}

impl Crowd {
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut room = room_for(test, suite, HOST_AND_THREE_OTHERS)?;
        let left_out = room.join_and_pair(test, "member left out")?;
        let silent = room.join_and_pair(test, "member not heard")?;
        let shown = room.join_and_pair(test, "member heard")?;
        room.leave_out(test, &left_out)?;
        let [fourth] = room.join_unheard(test, ["fourth member"], Some(&silent))?;
        room.show_line(test, &shown)?;
        room.deliver(&[&fourth], Some(&silent))?;
        let mut crowd = Self { room, left_out, silent, shown, fourth };
        let held = crowd.held()?;
        step(
            &crowd.room.world,
            test,
            "format 7.5, 9.7",
            "a group member goes on holding the sessions it holds, also of a member that was left out, when it takes a \
             group state that still links it with the others",
            &format!("boot counts held: {held:?}"),
            held.left_out.is_some() && held.silent.is_some() && held.shown.is_some() && held.fourth.is_none(),
        )?;
        Ok(crowd)
    }

    fn held(&mut self) -> Result<Held, Failure> {
        let Self { room, left_out, silent, shown, fourth } = self;
        Ok(Held {
            left_out: room.held(&left_out.reference)?,
            silent: room.held(&silent.reference)?,
            shown: room.held(&shown.reference)?,
            fourth: room.held(&fourth.reference)?,
        })
    }

    /// Gives the core member the announcement of the fourth member.
    fn announce_the_fourth(&mut self) -> Result<Given, Failure> {
        let announcement = self.room.announcement(&self.fourth, [])?;
        self.room.give(&self.fourth.address, announcement)
    }
}

/// The announcement of a fourth other member finds the table of the group member full. The member
/// discards it naming `CPB_CHECK_CAPACITY`, forgets the sessions of the member that was left out and of
/// the one whose line has not reached it, and begins one new session, which it announces; the session of
/// the one that has shown its line it goes on holding (format 7.5).
///
/// Requirement: R-094
/// Requirement: F-045
/// Requirement: T-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_room_forgets_the_sessions_without_a_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_member_without_room_forgets_the_sessions_without_a_line";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut crowd = Crowd::new(TEST, suite)?;
        let before = crowd.held()?;
        let given = crowd.announce_the_fourth()?;
        let after = crowd.held()?;
        let claim = required(
            TEST,
            &["R-094", "F-045", "T-016"],
            "format 7.1, 7.5; api.md cpb_core_limits.max_peers",
            "a group member without room for the session of one more device discards its announcement, which passes \
             the checks: CPB_STATUS_DISCARDED, the log names CPB_CHECK_CAPACITY; it forgets the sessions of the \
             devices that have not shown their line in the group state it holds and begins one new session: its boot \
             count is one higher, it reports CPB_EVENT_SESSION_STARTED and announces the session; it still holds the \
             session of the device that has shown its line",
        );
        let expected = Held { left_out: None, silent: None, shown: before.shown, fourth: None };
        let observed = format!("{}; boot counts held before: {before:?}, after: {after:?}", given.observed);
        if record(&crowd.room.world, claim, &observed, given.began_anew && after == expected)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The new session is then delivered to all. The fourth other member answers it and has a place, the one
/// whose session was forgotten sees the higher boot count and answers it too, and the one whose session
/// stayed goes on: each of the three holds a pipe with the group member, which takes a setup packet of
/// it. The member that was left out gets no place, and no second new session begins (format 7.2, 7.5).
///
/// Requirement: F-045
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn every_pipe_is_made_again_after_a_new_session_for_want_of_room() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::every_pipe_is_made_again_after_a_new_session_for_want_of_room";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut crowd = Crowd::new(TEST, suite)?;
        let before = crowd.room.own_boot_count()?;
        let given = crowd.announce_the_fourth()?;
        settle_network(&mut crowd.room.world, TEST)?;
        let held = crowd.held()?;
        let begun = crowd.room.own_boot_count()?.saturating_sub(before);
        let mut taken = Vec::new();
        for device in [crowd.silent.clone(), crowd.shown.clone(), crowd.fourth.clone()] {
            taken.push(crowd.room.takes_a_setup_packet_of(TEST, &device)?);
        }
        let claim = required(
            TEST,
            &["F-045"],
            "format 7.2, 7.5, 9.5",
            "in the new session a group member began for want of room it holds the sessions of the device that found no \
             room, of the one whose session it forgot and of the one whose session it kept, and takes a setup packet \
             of each under the keys of a new pipe; it holds no session of the member that was left out, and it began \
             one session, not more",
        );
        let observed = format!(
            "boot counts held {held:?}; sessions begun {begun}; setup packet taken of the one not heard, the one \
             heard and the fourth {taken:?}; at the announcement: {}",
            given.observed
        );
        let paired = held.silent.is_some() && held.shown.is_some() && held.fourth.is_some();
        let right = begun == ONE_NEW_SESSION && paired && held.left_out.is_none() && taken.iter().all(|taken| *taken);
        if record(&crowd.room.world, claim, &observed, right)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member in the session under the largest boot count holds the sessions of the host and of a device that
/// was left out, and has room for no more. For the announcement of another device it would begin a new session, and
/// there is none left: it stops (format 7.5, 13.2). It has discarded the announcement as always, and says so.
///
/// Requirement: F-033
/// Requirement: R-094
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_room_and_without_a_session_left_stops() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_member_without_room_and_without_a_session_left_stops";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let near_the_largest = record_near_the_largest_boot_count(TEST, suite)?;
        let mut room = room_started_with(TEST, suite, HOST_AND_ONE_OTHER, Some(near_the_largest))?;
        let device = room.member.device;
        reach_the_largest_boot_count(&mut room.world, TEST, device)?;
        let first = room.join_and_pair(TEST, "first other member")?;
        room.leave_out(TEST, &first)?;
        let [second] = room.join_unheard(TEST, ["second other member"], None)?;
        let before = state_of(&mut room.world, device)?;
        let first_held = room.held(&first.reference)?;
        step(
            &room.world,
            TEST,
            "format 7.5, 13.2",
            "the group member goes on in its session under the largest boot count and holds the session of the device \
             that was left out",
            &format!("role {:?}, boot count {}; of the first held {first_held:?}", before.role, before.boot_count),
            before.role == cpb_role::CPB_ROLE_MEMBER && before.boot_count == u32::MAX && first_held.is_some(),
        )?;
        let announcement = room.announcement(&second, [])?;
        let participant = Participant::Device(device);
        let mark = room.world.mark();
        let given = room.give(&second.address, announcement)?;
        let state = state_of(&mut room.world, device)?;
        let is_logged =
            room.world.logs_since(participant, mark).iter().any(|log| {
                log.status == cpb_status::CPB_STATUS_DISCARDED && log.check == cpb_check::CPB_CHECK_CAPACITY
            });
        let is_discarded = room
            .world
            .deliveries_since(participant, mark)
            .iter()
            .all(|(_, call)| call.status == cpb_status::CPB_STATUS_DISCARDED);
        let sent = room.world.sent_since(participant, mark).len();
        let claim = required(
            TEST,
            &["F-033", "R-094"],
            "format 7.5, 13.2; api.md 3.3, 4.1",
            "a group member in the session under the largest boot count that has no room for the session of one more \
             device discards its announcement: CPB_STATUS_DISCARDED, the log names CPB_CHECK_CAPACITY; it can begin \
             no new session and stops: CPB_EVENT_STOPPED, CPB_ROLE_STOPPED with CPB_STOP_BOOT_COUNT_EXHAUSTED, \
             nothing sent",
        );
        let observed = format!(
            "{}; role {:?}, stop reason {:?}; messages sent {sent}",
            given.observed, state.role, state.stop_reason
        );
        let right = is_discarded
            && is_logged
            && sent == 0
            && state.role == cpb_role::CPB_ROLE_STOPPED
            && state.stop_reason == cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED
            && reported(&room.world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
        if record(&room.world, claim, &observed, right)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Two other members are admitted at once to the group of a member that has room for the host and one
/// other device and holds the session of one that was left out. The announcement of the first of the two
/// makes the member begin a new session, in which that device gets the place. That of the second finds the
/// table full again, but of devices that have shown their line: the member discards it and begins no
/// other session (format 7.5).
///
/// Requirement: R-094
/// Requirement: F-045
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_room_begins_one_new_session_not_two() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/peer_capacity.rs::a_member_without_room_begins_one_new_session_not_two";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut room, first) = full_room(TEST, suite)?;
        room.leave_out(TEST, &first)?;
        let [second, third] = room.join_unheard(TEST, ["second other member", "third other member"], None)?;
        let announcement = room.announcement(&second, [])?;
        let given = room.give(&second.address, announcement)?;
        room.deliver(&[&third], None)?;
        let held = [room.held(&first.reference)?, room.held(&second.reference)?, room.held(&third.reference)?];
        let claim = required(
            TEST,
            &["F-045"],
            "format 7.5",
            "a group member that holds the session of the host and of a device that was left out, and has room for no \
             more, begins one new session at the announcement of another device and holds the session of that device \
             in it, not of the one that was left out",
        );
        let observed = format!("boot counts held of the first, second and third {held:?}; {}", given.observed);
        let right = given.began_anew && matches!(held, [None, Some(_), None]);
        if record(&room.world, claim, &observed, right)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let expected = "the group member, whose table is full of devices that have shown their line in the group state \
                        it holds, discards the announcement of the third: CPB_STATUS_DISCARDED, the log names \
                        CPB_CHECK_CAPACITY, nothing sent, stored or reported, and it stays in its new session";
        let claim = discard_claim(TEST, &["R-094"], "format 7.5", expected);
        let announcement = room.announcement(&third, [])?;
        let (device, check) = (room.member.device, cpb_check::CPB_CHECK_CAPACITY);
        if !discards_naming(&mut room.world, claim, device, &third.address, announcement, check)? {
            failed.push(format!("{suite:?}: the announcement of the third was not discarded alone"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The table of a group member is full, one session in it is of a member that was left out, and another
/// member was admitted. Announcements of that one that fail a check, one with a boot count it was not
/// signed with, one addressed to the host and one whose session public key `Encap` rejects, are
/// discarded: the group member forgets no session and begins none. The right one after them makes it
/// begin a new session (format 4.9, 7.1, 7.2, 7.5).
///
/// Requirement: F-045
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_that_fails_a_check_begins_no_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/peer_capacity.rs::an_announcement_that_fails_a_check_begins_no_session";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut room, first) = full_room(TEST, suite)?;
        room.leave_out(TEST, &first)?;
        let [second] = room.join_unheard(TEST, ["second other member"], None)?;
        let before = (room.held(&first.reference)?, room.own_boot_count()?);
        for Failing { what, bytes, check } in room.announcements_that_fail(&second)? {
            let expected = "a group member without room for one more session, which holds one of a device that has not \
                            shown its line in the group state the member holds, discards an announcement of another \
                            device that fails a check: CPB_STATUS_DISCARDED, the log names the check, nothing sent, \
                            stored or reported";
            let claim = discard_claim(TEST, &["F-045"], "format 4.9, 7.1, 7.2, 7.5", expected);
            let device = room.member.device;
            let discarded = discards_naming(&mut room.world, claim, device, &second.address, bytes, check)?;
            let after = (room.held(&first.reference)?, room.own_boot_count()?);
            let claim = required(
                TEST,
                &["F-045"],
                "format 7.5",
                "at an announcement that fails a check the group member forgets no session and begins none",
            );
            let observed = format!(
                "{what}: boot count of the session held before {:?}, after {:?}; own boot count {} then {}",
                before.0, after.0, before.1, after.1
            );
            let kept = before.0.is_some() && after == before;
            if record(&room.world, claim, &observed, kept)? == Outcome::Failed || !discarded {
                failed.push(format!("{suite:?}: discarded {discarded}; {observed}"));
            }
        }
        let right = room.announcement(&second, [])?;
        let given = room.give(&second.address, right)?;
        let held = room.held(&first.reference)?;
        let claim = required(
            TEST,
            &["F-045"],
            "format 7.5",
            "the right announcement of that device, given after them, makes the group member forget the session \
             without a line and begin a new session",
        );
        let observed = format!("{}; boot count held of the member left out {held:?}", given.observed);
        if record(&room.world, claim, &observed, given.began_anew && held.is_none())? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member with room for two sessions starts again while its host is out of reach and takes those
/// of two other members. The host, back with a later group state, shows it to the member in a `HostLine`:
/// neither of the two has shown its line in it. The host's own announcement, that of a new session or its
/// answer addressed to the member's session, then finds no room: the member discards it, forgets the two and
/// begins a new session, in which it holds the session of the host (format 7.4, 7.5).
///
/// Requirement: R-094
/// Requirement: F-045
/// Requirement: T-013
/// Requirement: T-014
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_without_room_for_its_host_begins_a_new_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_member_without_room_for_its_host_begins_a_new_session";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for (kind, row) in [(SESSION_ANNOUNCEMENT, "T-013"), (ADDRESSED_ANNOUNCEMENT, "T-014")] {
            let mut room = room_for(TEST, suite, TWO_DEVICES)?;
            let others = [
                join(&mut room.world, TEST, &room.captured, &mut room.group, "first other member")?,
                join(&mut room.world, TEST, &room.captured, &mut room.group, "second other member")?,
            ];
            let announcement = room.meet_the_host_without_room(TEST, &others, kind)?;
            let given = room.give(&announcement.from_address, announcement.bytes)?;
            let forgotten = room.held(&others[0].reference)?.is_none() && room.held(&others[1].reference)?.is_none();
            settle_network(&mut room.world, TEST)?;
            let host = room.group.host.reference.clone();
            let held = room.held(&host)?;
            let rows = ["R-094", "F-045", row];
            let claim = required(
                TEST,
                &rows,
                "format 7.4, 7.5, C.3",
                "a group member without room for the session of its host discards the host's announcement, addressed \
                 to its session or not, naming CPB_CHECK_CAPACITY, forgets the sessions of the devices that have not \
                 shown their line in the group state it holds and begins one new session, in which it holds the \
                 session of the host",
            );
            let observed = format!(
                "{kind:?}: {}; the sessions of the two others forgotten {forgotten}; boot count of the host's session \
                 held then {held:?}",
                given.observed
            );
            let right = given.began_anew && forgotten && held.is_some();
            if record(&room.world, claim, &observed, right)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

impl Room {
    /// The core member starts again without its host and takes the sessions of `others`; the host then
    /// shows it a later group state, and its announcement of `kind`, which this gives, has not arrived: its
    /// answer to the member's session, or that of its next session. The two others are out of reach from then on.
    fn meet_the_host_without_room(
        &mut self,
        test: &str,
        others: &[CapturedDevice; 2],
        kind: cpb_message_kind,
    ) -> Result<Envelope, Failure> {
        let host = Participant::Device(self.group.host.device);
        self.world.isolated.push(host);
        restart(&mut self.world, test, self.member.device)?;
        approve_in_flight(&mut self.world, test, &self.group, &[Change::GroupName(LATER_GROUP_NAME)])?;
        let _ = self.world.take_in_flight();
        self.world.isolated.retain(|participant| *participant != host);
        self.world.isolated.extend(others.iter().map(|device| Participant::Captured(device.position)));
        let before = state_of(&mut self.world, self.member.device)?.group_state_number;
        let call = self.world.start_session(self.member.device)?;
        step_ok(&self.world, test, "api.md 3.1", call)?;
        let answers = deliver_holding(&mut self.world, |envelope| envelope.from == host && is_announcement(envelope))?;
        let after = state_of(&mut self.world, self.member.device)?.group_state_number;
        let host_reference = self.group.host.reference.clone();
        let of_the_host = self.held(&host_reference)?;
        let of_the_others = [self.held(&others[0].reference)?, self.held(&others[1].reference)?];
        step(
            &self.world,
            test,
            "format 7.4, 7.5",
            "a group member that holds the sessions of two others and none of its host takes a later group state from \
             the HostLine of the host and goes on holding the two",
            &format!(
                "group state number {before} then {after}; boot counts held of the two {of_the_others:?}, of the host \
                 {of_the_host:?}"
            ),
            after > before && of_the_host.is_none() && of_the_others.iter().all(Option::is_some),
        )?;
        if kind == ADDRESSED_ANNOUNCEMENT {
            let answer = answers.into_iter().find(|envelope| message_kind(&envelope.bytes) == Some(kind));
            return Ok(answer.ok_or("the host did not answer the session of the group member")?);
        }
        let mark = self.world.mark();
        let call = self.world.start_session(self.group.host.device)?;
        step_ok(&self.world, test, "api.md 3.1", call)?;
        let announced = self.world.sent_since(host, mark).into_iter().find(|envelope| is_announcement(envelope));
        let announced = announced.cloned().ok_or("the host announced no session")?;
        let _ = self.world.take_in_flight();
        Ok(announced)
    }
}

/// A group member holds the sessions of as many others as it has room for. One group state admits as many again, whose
/// announcements do not arrive yet, and the next parts it from the earlier ones by their permissions: it holds none of
/// their sessions any more but remembers the boot count of each key. Then the later ones announce themselves one after
/// another, all in that group state, since the next one begins a new session. The member has room for as many keys as
/// sessions at least. When it has none for one more, it discards the announcement and begins a new session, in which it
/// takes that member's session; it never holds the session without a trace of what it forgot (format 7.1, 7.5).
///
/// Requirement: R-093
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_room_for_one_more_boot_count_begins_a_new_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/peer_capacity.rs::no_room_for_one_more_boot_count_begins_a_new_session";
    const EARLIER_ONES: [&str; 3] = ["first earlier member", "second earlier member", "third earlier member"];
    const LATER_ONES: [&str; 3] = ["first later member", "second later member", "third later member"];
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut room = room_for(TEST, suite, HOST_AND_THREE_OTHERS)?;
        let mut earlier = Vec::new();
        for name in EARLIER_ONES {
            earlier.push(room.join_and_pair(TEST, name)?);
        }
        let later = room.join_unheard(TEST, LATER_ONES, None)?;
        room.part_from(TEST, &earlier, &later)?;
        let mut lacked_room = false;
        for (device, name) in later.iter().zip(LATER_ONES) {
            let announcement = room.announcement(device, [])?;
            let before = room.own_boot_count()?;
            let given = room.give(&device.address, announcement)?;
            settle_network(&mut room.world, TEST)?;
            let held = room.held(&device.reference)?;
            let sessions_begun = room.own_boot_count()?.saturating_sub(before);
            lacked_room = sessions_begun > 0;
            let claim = required(
                TEST,
                &["R-093"],
                "format 7.1, 7.5; api.md cpb_core_limits.max_peers",
                "a group member that remembers the boot counts of devices whose sessions it no longer holds, and has \
                 places for more sessions, takes the session of one device after another: in the session it is in, or, if \
                 it has no room to remember one more device key, by discarding the announcement and beginning one new \
                 session",
            );
            let observed = format!(
                "{suite:?}: {name}: boot count of its session held {held:?}; sessions the member began {sessions_begun}; \
                 at the announcement: {}",
                given.observed
            );
            let in_the_new_one = given.began_anew && sessions_begun == ONE_NEW_SESSION;
            if record(&room.world, claim, &observed, held.is_some() && (!lacked_room || in_the_new_one))?
                == Outcome::Failed
            {
                failed.push(observed);
            }
            if lacked_room {
                break;
            }
        }
        if !lacked_room {
            skip(
                SEED,
                TEST,
                "format 7.5",
                "a group member that has no room to remember one more device key",
                &format!(
                    "{suite:?}: with room for {HOST_AND_THREE_OTHERS} sessions it remembers the boot counts of all the \
                     {} others that one group state lets it meet",
                    EARLIER_ONES.len().saturating_add(LATER_ONES.len())
                ),
            )?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
