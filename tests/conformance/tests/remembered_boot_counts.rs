// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The highest boot count a device took of another in its own session (format 7.2, 7.5): it stays for
//! the rest of that session, also after a group state ended the pipe of the two. Linked again, the
//! device discards a session announcement of the other with a lower boot count and sends nothing back;
//! one with the same or a higher boot count opens a new pipe. The end of its own session clears what it
//! remembers of the devices whose sessions it does not hold; the sessions it holds stay unless it
//! restarts or an owner key update ends the sessions of every device. A captured device announces its
//! earlier sessions again. A group member that no group state tells of the removal of another device still
//! holds its session: `schedule_hosts.rs` tests that.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::announcements::{
    all_announced, alone, announced, announced_again, encapsulations_to, held_boot_count, hold_announcements_of,
    release,
};
use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, bytes_of, holds_pipe_with, is_named, join, sealed, start_and_pair,
    supported_suites,
};
use cpb_conformance::catalog::{remove_member, restart, update_owner_key};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, approve_held_devices, begin_member_sessions, event_kinds, group_with_members,
    reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{Change, approve, approve_in_flight};
use cpb_conformance::observe::{holds_record, required, sent_kinds};
use cpb_conformance::states::{discard_claim, discards, message_kind, sends_back};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x424f_4f54_434f_554e;
/// One core group member beside the captured one.
const ONE_MEMBER: usize = 1;
/// The transfer the captured device opens under the keys of a new pipe.
const FIRST_TRANSFER: i128 = 1;
/// The display name of the captured group member.
const CAPTURED_NAME: &str = "captured member";
/// What a receiver did with an announcement it was given.
struct Given {
    /// Whether it took it.
    taken: bool,
    /// What it returned, logged, sent, held and reported.
    observed: String,
}

/// The boot count of the announcement given after the one with the lower boot count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    /// That of the last session the receiver took.
    Equal,
    /// That of a later session.
    Higher,
}

/// A receiver in the core that took two sessions of a captured device in its own session.
struct Pair {
    world: World,
    captured: Captured,
    group: Group,
    receiver: Member,
    sender: CapturedDevice,
    /// The announcements of the two sessions, as read.
    earlier: Value,
    later: Value,
    /// The announcements the captured device sent in the later session, as bytes, each without its line.
    sent_in_the_later: Vec<Vec<u8>>,
    /// The checks the receiver logged when it was given the earlier session while it held the later one.
    named_while_held: Vec<cpb_check>,
}

/// The checks `device` logged since `mark`.
fn checks_since(world: &World, device: usize, mark: usize) -> Vec<cpb_check> {
    world.logs_since(Participant::Device(device), mark).iter().map(|log| log.check).collect()
}

/// A core receiver, the host if `is_host` and a group member otherwise, that held a pipe with an earlier
/// session of a captured group member and holds one with its later session.
fn pair(test: &str, suite: cpb_cipher_suite, is_host: bool) -> Result<Pair, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let sender = join(&mut world, test, &captured, &mut group, CAPTURED_NAME)?;
    begin_member_sessions(&mut world, test, &group)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    let receiver = if is_host { group.host.clone() } else { member };
    let mark = world.mark();
    start_and_pair(&mut world, test, &captured, &sender, &receiver.reference)?;
    let earlier = announced(&mut world, &captured, &sender, mark)?;
    let mark = world.mark();
    start_and_pair(&mut world, test, &captured, &sender, &receiver.reference)?;
    let later = announced(&mut world, &captured, &sender, mark)?;
    let sent_in_the_later = all_announced(&mut world, &captured, &sender, mark)?;
    let lower = announced_again(&mut world, &captured, &sender, &earlier)?;
    let mark = world.mark();
    let _ = world.inject(Participant::Device(receiver.device), &sender.address, lower)?;
    let named_while_held = checks_since(&world, receiver.device, mark);
    settle_network(&mut world, test)?;
    Ok(Pair { world, captured, group, receiver, sender, earlier, later, sent_in_the_later, named_while_held })
}

/// The changes that let each of the devices `one` and `other` send to the other, or neither.
fn permissions<'a>(one: &'a [u8], other: &'a [u8], allowed: bool) -> [Change<'a>; 2] {
    [(one, other), (other, one)].map(|(sender, receiver)| Change::Permission { sender, receiver, allowed })
}

impl Pair {
    /// The group owner approves a group state that no longer lets either of the two send to the other; the
    /// receiver learns it from its own line and from that of the captured device.
    fn part(&mut self, test: &str) -> Result<(), Failure> {
        let changes = permissions(&self.sender.reference, &self.receiver.reference, false);
        approve(&mut self.world, test, &self.group, &changes)?;
        let held = self.held_boot_count()?;
        step(
            &self.world,
            test,
            "format 7.2, 7.5; api.md cpb_peer_state",
            "a device holds no session of another once the group state it holds no longer links the two",
            &format!("boot count of the session held {held:?}"),
            held.is_none(),
        )
    }

    /// The group owner parts the two devices, then approves a group state that links them again; gives the
    /// announcements the captured device sent in the second, undelivered.
    fn part_and_link_again(&mut self, test: &str) -> Result<Vec<Envelope>, Failure> {
        self.part(test)?;
        self.link_again(test)
    }

    /// The second half of `part_and_link_again`.
    fn link_again(&mut self, test: &str) -> Result<Vec<Envelope>, Failure> {
        let changes = permissions(&self.sender.reference, &self.receiver.reference, true);
        approve_in_flight(&mut self.world, test, &self.group, &changes)?;
        let Self { world, captured, sender, .. } = self;
        let held = hold_announcements_of(world, sender)?;
        let named = is_named(captured, world, sender)?;
        step(
            world,
            test,
            "format 7.1, 9.7",
            "the captured device takes the group state that links the two again and announces its session with its \
             line in it",
            &format!("{} announcements", held.len()),
            !held.is_empty() && named,
        )?;
        Ok(held)
    }

    /// Gives the receiver an announcement of the captured device. It takes it if it answers with an
    /// addressed session announcement to that device; it reports the session only once each of the two
    /// has encapsulated a secret to the other, since no transfer can begin before (format 7.2, 10.2;
    /// api.md A.2).
    fn give(&mut self, announcement: Vec<u8>) -> Result<Given, Failure> {
        let participant = Participant::Device(self.receiver.device);
        let held = self.held_boot_count()?;
        let mark = self.world.mark();
        let call = self.world.inject(participant, &self.sender.address, announcement)?;
        let sent = self.sent_by_the_receiver(mark)?;
        let now_held = self.held_boot_count()?;
        let addressed = format!("AddressedSessionAnnouncement of the receiver to {CAPTURED_NAME}");
        let observed = format!(
            "{} returned {:?}; checks {:?}; sent {sent:?}; boot count of the session held before {held:?}, after \
             {now_held:?}; events: {}",
            call.function,
            call.status,
            checks_since(&self.world, self.receiver.device, mark),
            event_kinds(&self.world, participant, mark)
        );
        Ok(Given { taken: call.is_ok() && sent.contains(&addressed), observed })
    }

    /// An announcement of the captured device in the epoch it holds now.
    fn announcement_after_the_update(&mut self, first: AfterTheUpdate) -> Result<Vec<u8>, Failure> {
        let Self { world, captured, sender, earlier, later, .. } = self;
        if first == AfterTheUpdate::LowerBootCount {
            return announced_again(world, captured, sender, earlier);
        }
        let boot_count = later.get("boot_count").cloned().ok_or("the announcement has no boot count")?;
        let changes = json::object([("boot_count", boot_count)]);
        let request = [("changes", changes), ("fresh_session_key", Value::Bool(true))];
        let answer = captured.command(world, sender, "announcement", request)?;
        Ok(bytes_of(&answer, "bytes")?)
    }

    /// The encapsulations in the addressed session announcements the receiver sent the captured device
    /// since `mark`.
    fn encapsulations_since(&mut self, mark: usize) -> Result<Vec<Vec<u8>>, Failure> {
        encapsulations_to(&mut self.world, &self.captured, &self.sender, self.receiver.device, mark)
    }

    /// The boot count of the session of the captured device the receiver holds, if it holds one.
    fn held_boot_count(&mut self) -> Result<Option<u32>, Failure> {
        held_boot_count(&mut self.world, self.receiver.device, &self.sender.reference)
    }

    /// What the receiver sent since `mark`: of each message its type, whose announcement it is and to
    /// whom an addressed one is addressed, as the second reader of the format reads them.
    fn sent_by_the_receiver(&mut self, mark: usize) -> Result<Vec<String>, Failure> {
        let Self { world, captured, receiver, sender, .. } = self;
        let sent: Vec<Vec<u8>> = world
            .sent_since(Participant::Device(receiver.device), mark)
            .iter()
            .map(|envelope| envelope.bytes.clone())
            .collect();
        let name_of = |reference: Vec<u8>| {
            if reference == sender.reference {
                CAPTURED_NAME
            } else if reference == receiver.reference {
                "the receiver"
            } else {
                "another device"
            }
        };
        let mut told = Vec::new();
        for bytes in sent {
            let inner = alone(world, captured, sender, bytes)?;
            let message = captured.read(world, sender, &inner)?;
            let mut text = message.type_name;
            if text.ends_with("SessionAnnouncement") {
                text = format!("{text} of {}", name_of(bytes_of(&message.value, "device")?));
            }
            if message.value.get("addressee").is_some() {
                text = format!("{text} to {}", name_of(bytes_of(&message.value, "addressee")?));
            }
            told.push(text);
        }
        Ok(told)
    }

    /// Whether the two hold a pipe under whose keys the receiver takes a setup packet.
    fn exchanges_packets(&mut self) -> Result<bool, Failure> {
        let Self { world, captured, receiver, sender, .. } = self;
        if !holds_pipe_with(world, captured, sender, &receiver.reference)? {
            return Ok(false);
        }
        let changes = json::object([("transfer_number", Value::Number(FIRST_TRANSFER))]);
        let content = Content::honest("SetupPacketContent", changes);
        let packet = sealed(world, captured, sender, &receiver.reference, content)?;
        let participant = Participant::Device(receiver.device);
        let mark = world.mark();
        world.inject(participant, &sender.address, packet)?;
        Ok(world.events_since(participant, mark).iter().any(|event| {
            event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
                && matches!(&event.detail, EventDetail::Transfer { peer, .. } if *peer == sender.reference)
        }))
    }

    /// Gives the receiver, which holds no session of the captured device now, the earlier session again:
    /// it discards it by the check it named while it held the later one, and sends nothing. Gives what was
    /// not so.
    fn discards_the_earlier_session(&mut self, test: &str) -> Result<Vec<String>, Failure> {
        let mut failed = Vec::new();
        let lower = announced_again(&mut self.world, &self.captured, &self.sender, &self.earlier)?;
        let expected = "a device that took a session of another in its own session, and holds none of it since a \
                        group state ended their pipe, discards an announcement of the other with a lower boot \
                        count once a later group state links the two again: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(test, &["R-092"], "format 7.2, 7.5", expected);
        let held = self.held_boot_count()?;
        let mark = self.world.mark();
        if !discards(&mut self.world, claim, self.receiver.device, &self.sender.address, lower)? {
            failed.push("the earlier session was not discarded".to_owned());
        }
        let named = checks_since(&self.world, self.receiver.device, mark);
        let sent = self.sent_by_the_receiver(mark)?;
        let claim = required(
            test,
            &["R-092"],
            "format 7.5",
            "a device that holds no session of the other has no announcement of it to send back: it sends nothing",
        );
        let observed = format!("boot count of the session held before {held:?}; sent {sent:?}");
        if record(&self.world, claim, &observed, sent.is_empty())? == Outcome::Failed {
            failed.push(observed);
        }
        let claim = required(
            test,
            &[],
            "format 7.5; api.md A.5",
            "the log record of that discard names the check it names for a boot count below that of a session the \
             device holds",
        );
        let observed = format!("named {named:?}, while it held the later session {:?}", self.named_while_held);
        let same = !named.is_empty() && named == self.named_while_held;
        if record(&self.world, claim, &observed, same)? == Outcome::Failed {
            failed.push(observed);
        }
        Ok(failed)
    }
}

/// A group member took an earlier and then a later session of a captured one. A group state parts the
/// two by their permissions, and the next links them again, all in one session of the group member. It discards the earlier session, takes the later one again as a
/// new pipe and takes one with a higher boot count (format 7.2, 7.5).
///
/// Requirement: R-092
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_lower_boot_count_is_discarded_after_the_two_are_linked_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/remembered_boot_counts.rs::a_lower_boot_count_is_discarded_after_the_two_are_linked_again";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for then in [Then::Equal, Then::Higher] {
            let mut two = pair(TEST, suite, false)?;
            let held = two.part_and_link_again(TEST)?;
            let wrong = two.discards_the_earlier_session(TEST)?;
            failed.extend(wrong.into_iter().map(|what| format!("{suite:?}: {what}")));
            let (taken, observed) = match then {
                Then::Equal => {
                    let given = give_the_same_session(TEST, &mut two)?;
                    release(&mut two.world, TEST, &held)?;
                    (given.taken, given.observed)
                }
                Then::Higher => {
                    two.captured.command(&mut two.world, &two.sender, "start_session", [])?;
                    settle_network(&mut two.world, TEST)?;
                    let held_now = two.held_boot_count()?;
                    let before = two.later.get("boot_count").and_then(Value::as_number);
                    let is_later = held_now.map(i128::from) > before;
                    (
                        is_later,
                        format!("boot count of the session held {held_now:?}, of the last one before {before:?}"),
                    )
                }
            };
            let exchanges = two.exchanges_packets()?;
            let claim = required(
                TEST,
                &[],
                "format 7.2, 7.5, 9.5",
                "a device linked again takes an announcement of the other with the boot count it remembers, or with \
                 a higher one, as that of a new pipe, and takes a setup packet under its keys",
            );
            let observed = format!("{then:?}: taken {taken}, setup packet taken {exchanges}; {observed}");
            if record(&two.world, claim, &observed, taken && exchanges)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives the receiver the later session again.
fn give_the_same_session(test: &str, two: &mut Pair) -> Result<Given, Failure> {
    let equal = announced_again(&mut two.world, &two.captured, &two.sender, &two.later)?;
    let given = two.give(equal)?;
    settle_network(&mut two.world, test)?;
    Ok(given)
}

/// A group member linked again with a captured one, whose session it no longer holds, is given an
/// announcement with the boot count it remembers and another session public key. It holds one
/// announcement, not two, so it has no evidence that the key is copied: it takes the session, reports no
/// evidence and keeps none (format 7.3, 7.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_remembered_boot_count_alone_is_no_evidence() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::a_remembered_boot_count_alone_is_no_evidence";
    const EVIDENCE_RECORDS: [cpb_record_kind; 2] =
        [cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE];
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut two = pair(TEST, suite, false)?;
        let _ = two.part_and_link_again(TEST)?;
        let request = [("fresh_session_key", Value::Bool(true))];
        let answer = two.captured.command(&mut two.world, &two.sender, "announcement", request)?;
        let device = two.receiver.device;
        let participant = Participant::Device(device);
        let mark = two.world.mark();
        let Given { taken, observed } = two.give(bytes_of(&answer, "bytes")?)?;
        let evidence = reported(&two.world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
        let kept = EVIDENCE_RECORDS.into_iter().any(|kind| holds_record(&two.world, device, kind));
        let claim = required(
            TEST,
            &[],
            "format 7.3, 7.5",
            "a device that remembers the boot count of a session it no longer holds takes an announcement with that \
             boot count and another session public key: it answers with an addressed session announcement, reports no \
             CPB_EVENT_COPIED_KEY_EVIDENCE and keeps \
             neither evidence nor the reference of the key",
        );
        let observed = format!("taken {taken}, evidence kept {kept}; {observed}");
        if record(&two.world, claim, &observed, taken && !evidence && !kept)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member and a host took two sessions of a captured group member. Given the earlier one again in a
/// new session of its own, each takes it and answers, if it holds no session of that device: after a
/// restart, or, for the group member, after a group state that parted the two before its session ended
/// without a restart. What it remembered went with its session (format 7.1, 7.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_of_the_receiver_takes_any_boot_count() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::a_new_session_of_the_receiver_takes_any_boot_count";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for (is_host, restarts) in [(false, true), (false, false), (true, true)] {
            let mut two = pair(TEST, suite, is_host)?;
            two.captured.set(&mut two.world, &two.sender, "answer_announcements", Value::Bool(false))?;
            if restarts {
                restart(&mut two.world, TEST, two.receiver.device)?;
            } else {
                two.part(TEST)?;
                begin_session(TEST, &mut two)?;
                let _ = two.link_again(TEST)?;
            }
            let lower = announced_again(&mut two.world, &two.captured, &two.sender, &two.earlier)?;
            let Given { taken, observed } = two.give(lower)?;
            let claim = required(
                TEST,
                &[],
                "format 7.1, 7.5",
                "a device in a new session of its own that holds no session of another takes an announcement of it \
                 with a boot count below one it took in its session before: it answers with an addressed session \
                 announcement to that device",
            );
            let observed = format!("host {is_host}, restarted {restarts}: taken {taken}; {observed}");
            if record(&two.world, claim, &observed, taken)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The receiver ends its session and begins a new one without a restart; the network settles.
fn begin_session(test: &str, two: &mut Pair) -> Result<(), Failure> {
    let call = two.world.start_session(two.receiver.device)?;
    step_ok(&two.world, test, "api.md 3.1", call)?;
    settle_network(&mut two.world, test)
}

/// A group member and a host that hold a session of a captured group member each begin a new session of
/// their own without a restart, while the captured device is silent. Their pipe with it ends, and its
/// session, which did not end, they still hold: given its earlier session, they send back the
/// announcement they hold. They answer the held one once in the new session, as for a new pipe: as soon as
/// the session has begun or when that announcement comes again (format 7.2, 7.3, 7.5).
///
/// Requirement: R-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_of_the_receiver_keeps_the_sessions_it_holds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::a_new_session_of_the_receiver_keeps_the_sessions_it_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for is_host in [false, true] {
            let mut two = pair(TEST, suite, is_host)?;
            two.captured.set(&mut two.world, &two.sender, "answer_announcements", Value::Bool(false))?;
            let before = two.encapsulations_since(0)?;
            let mark = two.world.mark();
            begin_session(TEST, &mut two)?;
            let lower = announced_again(&mut two.world, &two.captured, &two.sender, &two.earlier)?;
            let claim = required(
                TEST,
                &["R-033"],
                "format 7.3, 7.5",
                "a device that began a new session of its own without a restart still holds the session of another: \
                 given an announcement of it with a lower boot count, it sends back the one it holds, alone and as \
                 it is, with no event, no write and no other change",
            );
            let (device, address) = (two.receiver.device, &two.sender.address);
            if !sends_back(&mut two.world, claim, device, address, lower, &two.sent_in_the_later)? {
                failed.push(format!("{suite:?}, host {is_host}: the announcement held was not sent back alone"));
            }
            settle_network(&mut two.world, TEST)?;
            let unasked = two.encapsulations_since(mark)?.len();
            let repeated = two.world.mark();
            let Given { observed, .. } = give_the_same_session(TEST, &mut two)?;
            let discarded = two
                .world
                .logs_since(Participant::Device(two.receiver.device), repeated)
                .iter()
                .any(|log| log.status == cpb_status::CPB_STATUS_DISCARDED);
            let answers = two.encapsulations_since(mark)?;
            let distinct: BTreeSet<_> = answers.iter().collect();
            let claim = required(
                TEST,
                &["R-033"],
                "format 7.2, 7.5",
                "in its new session the device takes the announcement of the session it holds again and answers that \
                 session once, as for a new pipe: from the start of its new session until after the announcement came \
                 again it makes one addressed session announcement to that device, with a new encapsulation, which it may \
                 send again as it is",
            );
            let observed = format!(
                "host {is_host}: addressed session announcements to that device in the new session before its \
                 announcement came again {unasked}, in all {}, with {} encapsulations; at the repeated one: {observed}",
                answers.len(),
                distinct.len()
            );
            let answered = distinct.len() == 1 && answers.iter().all(|answer| !before.contains(answer));
            if record(&two.world, claim, &observed, answered && !discarded)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The first announcement of a captured device that a receiver is given after an owner key update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterTheUpdate {
    /// One with a boot count below that of the session the receiver held before.
    LowerBootCount,
    /// One with the boot count of that session and another session public key.
    AnotherSessionKey,
}

/// A group member and a host each hold a session of a captured group member when the group owner updates
/// the owner key. A session is of one epoch, so the sessions of all devices end: the receiver holds none of the
/// captured device any more and remembers nothing of it. The first announcement of that device in the new
/// epoch is taken as one of a device it knows no session of, also with a lower boot count than before, or with
/// the same one and another session public key: it is answered, not sent back or discarded, and is no
/// evidence of a copied key (format 6.5, 7.1, 7.3, 7.5).
///
/// Requirement: R-033
/// Requirement: R-092
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_owner_key_update_ends_the_sessions_of_other_devices() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::an_owner_key_update_ends_the_sessions_of_other_devices";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for is_host in [false, true] {
            for first in [AfterTheUpdate::LowerBootCount, AfterTheUpdate::AnotherSessionKey] {
                let mut two = pair(TEST, suite, is_host)?;
                two.captured.set(&mut two.world, &two.sender, "answer_announcements", Value::Bool(false))?;
                let before = two.held_boot_count()?;
                pass_to_the_next_epoch(TEST, &mut two)?;
                let held = two.held_boot_count()?;
                let claim = required(
                    TEST,
                    &["R-033"],
                    "format 6.5, 7.1, 7.5; api.md cpb_peer_state",
                    "a device that took an owner key update holds no session of another device until it takes an \
                     announcement of the new epoch",
                );
                let observed = format!("host {is_host}: boot count of the session held {before:?}, then {held:?}");
                if record(&two.world, claim, &observed, before.is_some() && held.is_none())? == Outcome::Failed {
                    failed.push(format!("{suite:?}: {observed}"));
                }
                let announcement = two.announcement_after_the_update(first)?;
                let participant = Participant::Device(two.receiver.device);
                let mark = two.world.mark();
                let Given { taken, observed } = two.give(announcement)?;
                let evidence = reported(&two.world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
                let claim = required(
                    TEST,
                    &["R-033", "R-092"],
                    "format 7.1, 7.3, 7.5",
                    "a device in the epoch after an owner key update takes the first announcement of another device, \
                     whatever its boot count and session public key were in the epoch before: it answers with an \
                     addressed session announcement to that device and reports no CPB_EVENT_COPIED_KEY_EVIDENCE",
                );
                let observed = format!("host {is_host}, {first:?}: taken {taken}, evidence {evidence}; {observed}");
                if record(&two.world, claim, &observed, taken && !evidence)? == Outcome::Failed {
                    failed.push(format!("{suite:?}: {observed}"));
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner updates the owner key, and both devices take the update; the announcements the captured
/// device makes in the new epoch do not arrive.
fn pass_to_the_next_epoch(test: &str, two: &mut Pair) -> Result<(), Failure> {
    let before = state_of(&mut two.world, two.receiver.device)?.epoch;
    let mark = two.world.mark();
    update_owner_key(&mut two.world, test, &two.group)?;
    let update = two
        .world
        .sent_since(Participant::Device(two.group.host.device), mark)
        .into_iter()
        .find(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE))
        .map(|envelope| json::hex(&envelope.bytes))
        .ok_or("the host sent no owner key update")?;
    two.captured.command(&mut two.world, &two.sender, "pass_epoch", [("update", update)])?;
    let held = hold_announcements_of(&mut two.world, &two.sender)?;
    let after = state_of(&mut two.world, two.receiver.device)?.epoch;
    let mut announced_in = Vec::new();
    for envelope in &held {
        let inner = alone(&mut two.world, &two.captured, &two.sender, envelope.bytes.clone())?;
        let message = two.captured.read(&mut two.world, &two.sender, &inner)?;
        announced_in.push(message.value.get("epoch").and_then(Value::as_number));
    }
    step(
        &two.world,
        test,
        "format 6.5, 7.1",
        "the receiver takes the owner key update, and the captured device takes it and announces a session of the \
         new epoch",
        &format!("epoch of the receiver {before}, then {after}; announced in the epochs {announced_in:?}"),
        after == before.saturating_add(1) && announced_in.contains(&Some(i128::from(after))),
    )
}

/// A host took two sessions of a captured group member, which the group owner then leaves out while it is
/// out of reach. The host begins a new session without a restart: it holds no session of that device and
/// forgets its boot count, so it answers the earlier session with one `KeyNotInGroup`, as it answers any
/// device its group state does not name (format 7.1, 7.5, 7.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_session_of_the_host_answers_a_removed_device_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::a_new_session_of_the_host_answers_a_removed_device_again";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut two = pair(TEST, suite, true)?;
        let member = two.group.captured.first().cloned().ok_or("the group has no captured member")?;
        two.world.isolated.push(Participant::Captured(two.sender.position));
        remove_member(&mut two.world, TEST, &mut two.group, &member)?;
        begin_session(TEST, &mut two)?;
        let lower = announced_again(&mut two.world, &two.captured, &two.sender, &two.earlier)?;
        let lower = alone(&mut two.world, &two.captured, &two.sender, lower)?;
        let device = two.receiver.device;
        let mark = two.world.mark();
        let _ = two.world.inject(Participant::Device(device), &two.sender.address, lower)?;
        let sent = sent_kinds(&two.world, device, mark);
        let claim = required(
            TEST,
            &[],
            "format 7.1, 7.5, 7.6",
            "a host in a new session of its own answers an announcement of a device the group owner has removed, with \
             a boot count below one it took of it in its session before, with one KeyNotInGroup",
        );
        let observed = format!("sent {sent:?}; checks {:?}", checks_since(&two.world, device, mark));
        let answers = sent == [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP];
        if record(&two.world, claim, &observed, answers)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host took two sessions of a captured group member, which the group owner then leaves out. The
/// device bootstraps again with its key, in one session of the host, and its first session announcement
/// does not arrive: given the earlier session in its place, the host discards it. The announcement that
/// was held back then opens the pipe, and the group owner names the device again (format 7.5, 8.2, 9.9).
///
/// Requirement: R-092
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_discards_a_lower_boot_count_of_a_device_that_came_back() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/remembered_boot_counts.rs::a_host_discards_a_lower_boot_count_of_a_device_that_came_back";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut two = pair(TEST, suite, true)?;
        let held = bootstrap_unannounced(TEST, &mut two)?;
        let lower = announced_again(&mut two.world, &two.captured, &two.sender, &two.earlier)?;
        let lower = alone(&mut two.world, &two.captured, &two.sender, lower)?;
        let expected = "a host that bootstraps a device again in the session in which it took sessions of that device \
                        discards an announcement of it with a lower boot count: CPB_STATUS_DISCARDED, nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &["R-092"], "format 7.5, 8.2", expected);
        if !discards(&mut two.world, claim, two.receiver.device, &two.sender.address, lower)? {
            failed.push(format!("{suite:?}: the host did not discard the earlier session"));
        }
        release(&mut two.world, TEST, &held)?;
        approve_held_devices(&mut two.world, TEST, &mut two.group)?;
        let named = is_named(&two.captured, &mut two.world, &two.sender)?;
        let paired = holds_pipe_with(&mut two.world, &two.captured, &two.sender, &two.receiver.reference)?;
        let claim = required(
            TEST,
            &[],
            "format 7.5, 9.7, 9.9",
            "the host takes the announcement of the session in which the device bootstrapped, and the device takes \
             the group state that names it again",
        );
        let observed = format!("named {named}, holds a pipe {paired}");
        if record(&two.world, claim, &observed, named && paired)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner leaves the captured device out, and it bootstraps again with a code of the host; gives
/// its session announcements, undelivered.
fn bootstrap_unannounced(test: &str, two: &mut Pair) -> Result<Vec<Envelope>, Failure> {
    let Pair { world, captured, group, sender, .. } = two;
    let member = group.captured.first().cloned().ok_or("the group has no captured member")?;
    remove_member(world, test, group, &member)?;
    let host = group.host.device;
    let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", call)?;
    let mark = world.mark();
    let request = [("code", json::hex(&issued.code)), ("proposed_name", json::hex(CAPTURED_NAME.as_bytes()))];
    captured.command(world, sender, "accept_code", request)?;
    let held = hold_announcements_of(world, sender)?;
    let participant = Participant::Device(host);
    step(
        world,
        test,
        "format 8.5, 9.9",
        "the host bootstraps the device it had in its group before and holds its admission request, and the device \
         announces its session",
        &format!("{} announcements; host: {}", held.len(), event_kinds(world, participant, mark)),
        !held.is_empty() && reported(world, participant, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD),
    )?;
    Ok(held)
}

/// A host took two sessions of a captured group member, which the group owner then leaves out while it is
/// out of reach. Given the earlier session, the host answers with nothing, not with a `KeyNotInGroup`
/// either; given the later one it answers with one `KeyNotInGroup`, as it answers any device its group state
/// does not name (format 7.5, 7.6).
///
/// Requirement: R-092
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_does_not_answer_a_removed_device_with_a_lower_boot_count() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/remembered_boot_counts.rs::a_host_does_not_answer_a_removed_device_with_a_lower_boot_count";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut two = pair(TEST, suite, true)?;
        let member = two.group.captured.first().cloned().ok_or("the group has no captured member")?;
        two.world.isolated.push(Participant::Captured(two.sender.position));
        remove_member(&mut two.world, TEST, &mut two.group, &member)?;
        let lower = announced_again(&mut two.world, &two.captured, &two.sender, &two.earlier)?;
        let lower = alone(&mut two.world, &two.captured, &two.sender, lower)?;
        let equal = announced_again(&mut two.world, &two.captured, &two.sender, &two.later)?;
        let equal = alone(&mut two.world, &two.captured, &two.sender, equal)?;
        let device = two.receiver.device;
        let expected = "a host discards an announcement of a device the group owner has removed with a lower boot count \
                        than it took of it in its own session: CPB_STATUS_DISCARDED, no KeyNotInGroup, nothing sent, \
                        stored or reported";
        let claim = discard_claim(TEST, &["R-092"], "format 7.5, 7.6", expected);
        if !discards(&mut two.world, claim, device, &two.sender.address, lower)? {
            failed.push(format!("{suite:?}: the host did not discard the earlier session, or answered it"));
        }
        let mark = two.world.mark();
        let _ = two.world.inject(Participant::Device(device), &two.sender.address, equal)?;
        let sent = sent_kinds(&two.world, device, mark);
        let claim = required(
            TEST,
            &[],
            "format 7.5, 7.6",
            "the host answers an announcement of that device with the boot count it remembers with one KeyNotInGroup",
        );
        let observed = format!("sent {sent:?}");
        let answers = sent == [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP];
        if record(&two.world, claim, &observed, answers)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host remembers the boot count of a captured group member that the group owner then leaves out. The
/// device comes back with a code of the host and a boot count below the one remembered, as after the loss of
/// its records: the messages of a bootstrapping belong to the open code, not to the sessions of the group, so
/// the host bootstraps it and holds its admission request (format 7.5, 8.2, 8.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_remembered_boot_count_does_not_stop_a_bootstrapping() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/remembered_boot_counts.rs::a_remembered_boot_count_does_not_stop_a_bootstrapping";
    /// The boot count the device goes on from: its next session is its first.
    const BEFORE_THE_FIRST_SESSION: i128 = 0;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut two = pair(TEST, suite, true)?;
        let host = Participant::Device(two.receiver.device);
        two.captured.set(&mut two.world, &two.sender, "boot_count", Value::Number(BEFORE_THE_FIRST_SESSION))?;
        let mark = two.world.mark();
        let _ = bootstrap_unannounced(TEST, &mut two)?;
        let requests = two.world.admission_requests(two.receiver.device)?.1.len();
        let evidence = reported(&two.world, host, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
        let claim = required(
            TEST,
            &[],
            "format 7.5, 8.2, 8.5",
            "the host bootstraps a device whose boot count is below the one it remembers of it and holds its \
             admission request",
        );
        let observed = format!("admission requests {requests}, copied key evidence {evidence}");
        if record(&two.world, claim, &observed, requests == 1 && !evidence)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
