// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The place of a closed bootstrapping code (api.md 7.2, 10): it is free as soon as the code closes, whatever
//! closed it, so the host opens a new code though its application has not taken the event of the closing yet
//! and its queue of events may be full; the event comes once there is room for it, and none is lost.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{SHORT_CODE_WINDOW_SECONDS, short_code_suites};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group_with,
    new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{next_owner_keys, owner_moved};
use cpb_conformance::observe::{deliver_holding, milliseconds, required};
use cpb_conformance::open_codes::{MOST_CODES, closed_codes, fill_with_issued_codes};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, member_at, open_run_transfer, run_suite, send_run_packet, take_sent_by,
};
use cpb_conformance::short_codes::SESPAKE_SUITE;
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{
    CPB_MAX_SHORT_CODE_FAILURES, CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW, CPB_MIN_PBKDF_ITERATIONS, cpb_check,
    cpb_cipher_suite, cpb_code_close_reason, cpb_message_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x504c_4143_4553;
/// The outputs the host holds between two polls: fewer than its open codes.
const FEW_OUTPUTS: u32 = 32;
/// The data packets a group member sends the host: more than its queue has room for events.
const PACKETS_SENT: u32 = 48;
/// The most times the host is told one time while its deadline is not after it.
const TIMES_TOLD: usize = 8;
/// How often every open code is revoked and the places filled again before the application takes the events.
const ROUNDS: usize = 3;
/// The display name the new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// The digits of a short code, as the core writes them.
const DIGITS: &str = "0123456789";

/// What closes a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedBy {
    /// A new device is bootstrapped with it.
    Use,
    /// Its time passes: that of every code of the host at once.
    Time,
    /// The checks of a short code fail as often as the format allows.
    FailedChecks,
    /// The application revokes it: every code of the host in turn.
    Revocation,
    /// The group owner updates the owner key on the host, which closes every code the host issued.
    OwnerKeyUpdate,
}

impl ClosedBy {
    /// The reason the event of the closing gives (api.md A.2).
    const fn reason(self) -> cpb_code_close_reason {
        match self {
            Self::Use => cpb_code_close_reason::CPB_CODE_USED,
            Self::Time => cpb_code_close_reason::CPB_CODE_TIME_PASSED,
            Self::FailedChecks => cpb_code_close_reason::CPB_CODE_FAILED_CHECKS,
            Self::Revocation => cpb_code_close_reason::CPB_CODE_REVOKED,
            Self::OwnerKeyUpdate => cpb_code_close_reason::CPB_CODE_OWNER_KEY_UPDATED,
        }
    }
}

/// Each way a code closes, with a cipher suite that has it.
fn ways_to_close(test: &str) -> Result<Vec<(cpb_cipher_suite, ClosedBy)>, Failure> {
    let suite = run_suite(test)?;
    let mut ways =
        [ClosedBy::Use, ClosedBy::Time, ClosedBy::Revocation, ClosedBy::OwnerKeyUpdate].map(|by| (suite, by)).to_vec();
    // The host counts the attempts of the suite with SESPAKE in another way (format 8.6).
    let (sespake, others): (Vec<_>, Vec<_>) =
        short_code_suites().into_iter().partition(|suite| *suite == SESPAKE_SUITE);
    ways.extend(others.into_iter().take(1).chain(sespake).map(|suite| (suite, ClosedBy::FailedChecks)));
    Ok(ways)
}

/// How much room the queue of events of the host has when a code closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    /// The application has taken every event before.
    Empty,
    /// One event of a data packet fewer than fill it, which `usize` packets do.
    OnePacket(usize),
    /// The host discards one more data packet, which it has no room to report.
    None,
}

/// What came of the step that closes a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The host took it.
    Taken,
    /// The host has no room for the events of the step itself, so it has not taken it yet: the code is still
    /// open.
    Waits,
}

/// A host that has no place for another code.
struct FullHost {
    world: World,
    group: Group,
    by: ClosedBy,
    /// The data packets a group member sent it, not delivered.
    packets: Vec<Envelope>,
    /// The codes that close, in ascending order of their numbers.
    closing: Vec<u32>,
    /// The messages of a new device at which its code closes, not delivered.
    last_messages: Vec<Envelope>,
}

impl FullHost {
    /// A host with as many codes open as it has room for, one of them, or all, about to close as `by` says.
    fn prepare(test: &str, suite: cpb_cipher_suite, by: ClosedBy) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(suite);
        config.limits.max_queued_outputs = FEW_OUTPUTS;
        config.limits.max_bootstrapping_codes = MOST_CODES;
        let mut group = hosted_group_with(&mut world, test, config)?;
        let sender = new_device(&mut world, test, "sender", suite)?;
        bootstrap_with_host_code(&mut world, test, &group, sender, b"sender")?;
        admit_held_devices(&mut world, test, &mut group)?;
        begin_member_sessions(&mut world, test, &group)?;
        let packets = packets_to_the_host(&mut world, test, &group)?;
        let host = group.host.device;
        let (used, last_messages) = match by {
            ClosedBy::Use => {
                let (code_id, messages) = code_about_to_be_used(&mut world, test, suite, host)?;
                (Some(code_id), messages)
            }
            ClosedBy::FailedChecks => {
                let (code_id, messages) = code_at_its_last_failed_check(&mut world, test, suite, host)?;
                (Some(code_id), messages)
            }
            ClosedBy::Time | ClosedBy::Revocation | ClosedBy::OwnerKeyUpdate => (None, Vec::new()),
        };
        let issued = fill_with_issued_codes(&mut world, test, host)?;
        let mut closing = used.map_or(issued, |code_id| vec![code_id]);
        closing.sort_unstable();
        Ok(Self { world, group, by, packets, closing, last_messages })
    }

    const fn host(&self) -> usize {
        self.group.host.device
    }

    /// Whether the application of the host leaves its events in the core from now on.
    fn leave_events(&mut self, leaves: bool) -> Result<(), Failure> {
        let host = self.host();
        self.world.devices.get_mut(host).ok_or("the group has no host")?.leaves_events = leaves;
        self.world.settle(Participant::Device(host))?;
        Ok(())
    }

    /// The application takes no event any more, and the queue fills until it has `room`; gives how many
    /// data packets the host took.
    fn fill_the_queue(&mut self, test: &str, room: Room) -> Result<usize, Failure> {
        self.leave_events(true)?;
        let given = match room {
            Room::Empty => 0,
            Room::OnePacket(fill) => fill.saturating_sub(1),
            Room::None => self.packets.len(),
        };
        let host = Participant::Device(self.host());
        let mark = self.world.mark();
        let mut taken = 0usize;
        let mut refused = None;
        for packet in self.packets.iter().take(given) {
            let status = self.world.deliver_to(packet, host)?.status;
            if status != cpb_status::CPB_STATUS_OK {
                refused = Some(status);
                break;
            }
            taken = taken.saturating_add(1);
        }
        let is_named = self.names_no_room(mark);
        let filled = refused == Some(cpb_status::CPB_STATUS_DISCARDED) && is_named;
        step(
            &self.world,
            test,
            "api.md 10, A.5; cpb_core_limits.max_queued_outputs",
            &format!(
                "a host with room for {FEW_OUTPUTS} outputs whose events are not taken accepts data packets until it \
                 has no room to report one, which it discards, naming CPB_CHECK_CAPACITY"
            ),
            &format!("{given} given, {taken} taken, then {refused:?}, CPB_CHECK_CAPACITY named {is_named}"),
            if room == Room::None { filled } else { refused.is_none() },
        )?;
        Ok(taken)
    }

    /// Whether the log of the host named `CPB_CHECK_CAPACITY` since `mark`.
    fn names_no_room(&self, mark: usize) -> bool {
        let logs = self.world.logs_since(Participant::Device(self.host()), mark);
        logs.iter().any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY)
    }

    /// Takes the step at which the codes close.
    fn close(&mut self, test: &str) -> Result<Step, Failure> {
        match self.by {
            ClosedBy::Use | ClosedBy::FailedChecks => self.give_last_messages(),
            ClosedBy::Time => self.let_time_pass(test),
            ClosedBy::Revocation => {
                for code_id in self.closing.clone() {
                    let call = self.world.revoke_bootstrapping_code(self.host(), code_id)?;
                    step_ok(&self.world, test, "api.md 7.2, A.1", call)?;
                }
                Ok(Step::Taken)
            }
            ClosedBy::OwnerKeyUpdate => self.update_owner_key(test),
        }
    }

    /// The host is given the messages of the new device at which its code closes. It may have no room to
    /// report what a message brings beside the closing, such as an admission request, and then discards it.
    fn give_last_messages(&mut self) -> Result<Step, Failure> {
        let mark = self.world.mark();
        let host = Participant::Device(self.host());
        for envelope in self.last_messages.clone() {
            let _ = self.world.deliver_to(&envelope, host)?;
        }
        Ok(if self.names_no_room(mark) { Step::Waits } else { Step::Taken })
    }

    /// The time of the codes passes, and the host is told so.
    fn let_time_pass(&mut self, test: &str) -> Result<Step, Failure> {
        let host = self.host();
        let end = self.world.now.saturating_add(milliseconds(CODE_VALID_SECONDS));
        for _ in 0..TIMES_TOLD {
            let call = self.world.tell_time(host, end)?;
            step_ok(&self.world, test, "api.md 4.2", call)?;
            if self.world.deadlines.get(host).copied().flatten().is_none_or(|deadline| deadline > end) {
                break;
            }
        }
        Ok(Step::Taken)
    }

    /// The group owner updates the owner key on the host. The host moves to the next epoch only once it has
    /// room to report the change; until then the codes of the epoch it is in stay open.
    fn update_owner_key(&mut self, test: &str) -> Result<Step, Failure> {
        let host = self.host();
        let epoch = state_of(&mut self.world, host)?.epoch;
        let (next, after_next) = next_owner_keys(&mut self.world, &self.group)?;
        let call = self.world.update_owner_key(host, &next, &after_next)?;
        step_ok(&self.world, test, "api.md 8.4, format 11.4", call)?;
        owner_moved(&mut self.world, &self.group, &after_next)?;
        let has_moved = state_of(&mut self.world, host)?.epoch != epoch;
        Ok(if has_moved { Step::Taken } else { Step::Waits })
    }

    /// The application takes the events again; a host that had no room for the events of the closing step
    /// goes on with it, or is given the message it discarded once more.
    fn take_events(&mut self, step: Step) -> Result<(), Failure> {
        self.leave_events(false)?;
        if step == Step::Waits {
            let _ = self.give_last_messages()?;
        }
        Ok(())
    }
}

/// A group member opens a transfer to the host and sends `PACKETS_SENT` data packets, which are taken off the
/// network.
fn packets_to_the_host(world: &mut World, test: &str, group: &Group) -> Result<Vec<Envelope>, Failure> {
    let member = member_at(group, 0)?;
    let (status, transfer) = open_run_transfer(world, &member, &group.host, PACKETS_SENT)?;
    settle_network(world, test)?;
    let mut statuses = vec![status];
    for packet in FIRST_DATA_PACKET..=PACKETS_SENT {
        statuses.push(send_run_packet(world, &member, &group.host, transfer, packet, false)?);
    }
    let packets = take_sent_by(world, member.device);
    let is_sent = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
        && u32::try_from(packets.len()).is_ok_and(|sent| sent == PACKETS_SENT);
    step(
        world,
        test,
        "api.md 6.1, format 9.5",
        &format!("a group member opens a transfer to the host and sends {PACKETS_SENT} data packets"),
        &format!("{} packets sent, statuses {statuses:?}", packets.len()),
        is_sent,
    )?;
    Ok(packets)
}

/// A new device that took the bootstrap packet of the host: the number of its code, and its acknowledgement,
/// which the network holds.
fn code_about_to_be_used(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    host: usize,
) -> Result<(u32, Vec<Envelope>), Failure> {
    let device = new_device(world, test, "new device", suite)?;
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2", call)?;
    let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.2", call)?;
    let held = held_of(world, test, device, cpb_message_kind::CPB_MESSAGE_PACKET)?;
    Ok((issued.code_id, held))
}

/// A short code typed with other digits, one failed check before the host closes it: the number of the code,
/// and the announcement of the new device at which it closes, which the network holds. In the suite with
/// SESPAKE the host learns of no failure and closes the code at the attempt after the last it counts (format
/// 8.6).
fn code_at_its_last_failed_check(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    host: usize,
) -> Result<(u32, Vec<Envelope>), Failure> {
    let device = new_device(world, test, "new device", suite)?;
    let (call, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let (call, typed) = world.enter_short_code(host, CODE_VALID_SECONDS, &other_digits(&digits))?;
    step_ok(world, test, "api.md 7.3", call)?;
    let failed_before = if suite == SESPAKE_SUITE {
        CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW
    } else {
        CPB_MAX_SHORT_CODE_FAILURES.saturating_sub(1)
    };
    for _ in 0..failed_before {
        let _ = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        settle_network(world, test)?;
        let _ = world.close_short_code_window(device)?;
    }
    let _ = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
    let held = held_of(world, test, device, cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT)?;
    Ok((typed.code_id, held))
}

/// Other digits of the same length: each digit one on.
fn other_digits(digits: &str) -> String {
    let next = |digit: char| {
        let place = DIGITS.find(digit).unwrap_or(0);
        DIGITS.chars().cycle().nth(place.saturating_add(1)).unwrap_or(digit)
    };
    digits.chars().map(next).collect()
}

/// Delivers what is in flight but the messages of `kind` that `device` sends, which it gives.
fn held_of(world: &mut World, test: &str, device: usize, kind: cpb_message_kind) -> Result<Vec<Envelope>, Failure> {
    let sender = Participant::Device(device);
    let held =
        deliver_holding(world, |envelope| envelope.from == sender && message_kind(&envelope.bytes) == Some(kind))?;
    step(
        world,
        test,
        "format 8.4, 8.6",
        &format!("the new device sends one {kind:?}, at which its code closes on the host"),
        &format!("{} sent", held.len()),
        held.len() == 1,
    )?;
    Ok(held)
}

/// The numbers of the codes in `closed`, in ascending order, and whether each closed for `reason`.
fn numbers_of(closed: &[(u32, u32)], reason: cpb_code_close_reason) -> (Vec<u32>, bool) {
    let mut numbers: Vec<u32> = closed.iter().map(|(code_id, _)| *code_id).collect();
    numbers.sort_unstable();
    (numbers, closed.iter().all(|(_, given)| *given == reason.0))
}

/// One code, or every code, closes on a host that has no place for another, with `room` in its queue of
/// events; gives how many data packets the host took before, and what was observed if it did not hold.
fn place_after_closing(
    test: &str,
    suite: cpb_cipher_suite,
    by: ClosedBy,
    room: Room,
) -> Result<(usize, Option<String>), Failure> {
    let mut full = FullHost::prepare(test, suite, by)?;
    let host = full.host();
    let taken = full.fill_the_queue(test, room)?;
    let mark = full.world.mark();
    let step = full.close(test)?;
    let opened_before = fill_with_issued_codes(&mut full.world, test, host)?;
    full.take_events(step)?;
    let opened_after = fill_with_issued_codes(&mut full.world, test, host)?;
    let closed = closed_codes(&full.world, host, mark);
    let (numbers, is_reason_right) = numbers_of(&closed, by.reason());
    let opened: Vec<u32> = opened_before.iter().chain(&opened_after).copied().collect();
    let mut not_open = Vec::new();
    for code_id in &opened {
        let status = full.world.revoke_bootstrapping_code(host, *code_id)?.status;
        if status != cpb_status::CPB_STATUS_OK {
            not_open.push((*code_id, status));
        }
    }
    let expected_before = if step == Step::Taken { full.closing.len() } else { 0 };
    let held = opened_before.len() == expected_before
        && opened.len() == full.closing.len()
        && numbers == full.closing
        && is_reason_right
        && not_open.is_empty();
    let observed = format!(
        "{suite:?}, closed by {by:?}, room {room:?}: codes that close {:?}, step {step:?}; codes opened before the \
         events are taken {opened_before:?}, after {opened_after:?}; closed (code_id, reason) {closed:?}; new codes not \
         open {not_open:?}",
        full.closing
    );
    let expected = "a host with every place taken has the place of a code free as soon as the code closes, whatever \
                    closed it and though the application has taken no event since: \
                    cpb_core_issue_bootstrapping_code returns CPB_STATUS_OK as often as codes closed, then \
                    CPB_STATUS_CAPACITY, and the new codes are open; once the events are taken, \
                    CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED has come once for each closed code, with its reason. If the \
                    host has no room to report what else the step brings, it takes the step only once the events are \
                    taken, and the code is open until then";
    let claim = required(test, &[], "api.md 7.2, 10, A.1, A.2; format 8.1", expected);
    let is_failed = record(&full.world, claim, &observed, held)? == Outcome::Failed;
    Ok((taken, is_failed.then_some(observed)))
}

/// A host with as many codes open as it has room for closes one of them, or all, for each reason a code
/// closes, while its application takes no events: with an empty queue of events, a full one, and one with
/// room for one data packet more. The places are free at once, and no event is lost.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_place_of_a_closed_code_is_free_before_its_event_is_taken() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_places.rs::the_place_of_a_closed_code_is_free_before_its_event_is_taken";
    let mut failed = Vec::new();
    for (suite, by) in ways_to_close(TEST)? {
        let (_, observed) = place_after_closing(TEST, suite, by, Room::Empty)?;
        failed.extend(observed);
        let (fill, observed) = place_after_closing(TEST, suite, by, Room::None)?;
        failed.extend(observed);
        let (_, observed) = place_after_closing(TEST, suite, by, Room::OnePacket(fill))?;
        failed.extend(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The application of a host revokes every open code and fills the places again, several times, and takes no
/// event meanwhile, with a full queue of events. However many codes the host then still opens, it reports
/// each code it closed, once.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_closing_is_lost_when_codes_are_revoked_and_issued_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_places.rs::no_closing_is_lost_when_codes_are_revoked_and_issued_again";
    let by = ClosedBy::Revocation;
    let mut full = FullHost::prepare(TEST, run_suite(TEST)?, by)?;
    let host = full.host();
    let _ = full.fill_the_queue(TEST, Room::None)?;
    let mark = full.world.mark();
    let mut open = full.closing.clone();
    let mut revoked = Vec::new();
    for _ in 0..ROUNDS {
        for code_id in open {
            let call = full.world.revoke_bootstrapping_code(host, code_id)?;
            step_ok(&full.world, TEST, "api.md 7.2, A.1", call)?;
            revoked.push(code_id);
        }
        open = fill_with_issued_codes(&mut full.world, TEST, host)?;
    }
    full.take_events(Step::Taken)?;
    let closed = closed_codes(&full.world, host, mark);
    let (numbers, is_reason_right) = numbers_of(&closed, by.reason());
    revoked.sort_unstable();
    check(
        &full.world,
        required(
            TEST,
            &[],
            "api.md 7.2, 10, A.1, A.2",
            "a host whose queue of events is full, and on which every open code is revoked and new ones issued, several \
             times, reports CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED with CPB_CODE_REVOKED once for each code revoked, once \
             the application takes its events",
        ),
        &format!("revoked {revoked:?}; closed (code_id, reason) {closed:?}"),
        numbers == revoked && is_reason_right,
    )
}
