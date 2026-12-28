// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host keeps its answer to the session of a group member until it opens a packet of their pipe, and sends it again
//! each time that session is announced again (format 7.2, 7.4). It does so whatever group state the line beside the
//! announcement is of, for the group member may have learned of the host from a group state the host has left since. A
//! host that becomes a group member (format 11.6) sends the answers it keeps again beside its line.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::release;
use cpb_conformance::captured::{self, Captured, CapturedDevice, owner_held_group_with_a_member};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, group_with_members, next_group_state_in_flight, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{
    FormerHost, epoch_of_owner, last_group_copy, move_host_with_copy, owner_goes_back_to, update_owner_key_in_flight,
};
use cpb_conformance::observe::{
    announcement_of, deliver_holding, devices_named, group_state_of_line, require_suites, required, supported_suites,
};
use cpb_conformance::pairs::{FIRST, Party, SECOND, TWO_DEVICES, answers_between};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, check, fail_if_any};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_FIRST_GROUP_STATE_NUMBER, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x484F_5354_5341;
/// The core group members beside a host.
const ONE_MEMBER: usize = 1;
/// How often an answer goes out on one occasion.
const ONCE: usize = 1;
/// The name of the device that becomes the host in a line.
const NEW_HOST_NAME: &[u8] = b"new host";
const ADDRESSED: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const PLAIN: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
const OWNER_KEY_UPDATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE;

/// A host and a group member: the messages between the two wait in the network until the test gives them.
struct Late {
    world: World,
    group: Group,
    host: Party,
    member: Party,
    /// What waited so far, in the order it was sent.
    kept: Vec<Envelope>,
}

impl Late {
    fn new(world: World, group: Group, member: &Member) -> Self {
        Self { world, host: Party::core(&group.host), member: Party::core(member), group, kept: Vec::new() }
    }

    /// Delivers everything but what goes between the two, which it gives: what the host sent, then what the member sent.
    fn between(&mut self) -> Result<[Vec<Envelope>; 2], Failure> {
        let (host, member) = (self.host.participant, self.member.participant);
        let held = deliver_holding(&mut self.world, |envelope| envelope.from == host || envelope.from == member)?;
        self.kept.extend(held.iter().cloned());
        Ok([host, member].map(|sender| held.iter().filter(|envelope| envelope.from == sender).cloned().collect()))
    }

    /// Gives `receiver` those of `messages` whose kind, inside the line around an announcement, is one of `kinds`.
    fn give(
        &mut self,
        receiver: Participant,
        messages: &[Envelope],
        kinds: &[cpb_message_kind],
    ) -> Result<(), Failure> {
        for envelope in messages {
            let kind = announcement_of(&envelope.bytes).map_or_else(|| message_kind(&envelope.bytes), message_kind);
            if kind.is_some_and(|kind| kinds.contains(&kind)) {
                let _ = self.world.deliver_to(envelope, receiver)?;
            }
        }
        Ok(())
    }

    /// The addressed session announcements since `mark`: those of the host to the member, and of the member to the host.
    fn answers_since(&self, mark: usize) -> [Vec<Envelope>; 2] {
        [
            answers_between(&self.world, &self.host, &self.member, mark),
            answers_between(&self.world, &self.member, &self.host, mark),
        ]
    }

    /// The `HostLine`s for the member among `messages`.
    fn host_lines_to_the_member(&mut self, messages: &[Envelope]) -> Vec<Envelope> {
        let mut host_lines = Vec::new();
        for envelope in messages {
            let is_host_line = message_kind(&envelope.bytes) == Some(HOST_LINE);
            if is_host_line && self.world.recipients(envelope).contains(&self.member.participant) {
                host_lines.push(envelope.clone());
            }
        }
        host_lines
    }

    /// How often each of the two, the host first, reported the session of the other since `mark`.
    fn told_of_keys(&self, mark: usize) -> [usize; 2] {
        [(&self.host, &self.member), (&self.member, &self.host)].map(|(own, other)| {
            let Participant::Device(device) = own.participant else { return 0 };
            let started = devices_named(&self.world, device, mark, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED);
            started.iter().filter(|(reference, _)| *reference == other.reference).count()
        })
    }
}

/// A group member begins a session with its line of an earlier group state. It takes the answer of the host and
/// answers itself, then takes the later group state from the `HostLine`: it sends the host no answer again. The host
/// sends its own answer again, alone and byte for byte, each time it hears the session announcement again, with the new
/// line and with the earlier one, and no second `HostLine`; when it takes the next group state it sends none; and once
/// it has opened a packet of the group member, a session announcement brings none either (format 7.2, 7.4).
///
/// Requirement: R-072
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_and_a_member_answer_again_only_a_session_announced_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/answers_of_hosts_sent_again.rs::a_host_and_a_member_answer_again_only_a_session_announced_again";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        answers_of_a_host_and_a_late_member(TEST, suite)?;
    }
    Ok(())
}

fn answers_of_a_host_and_a_late_member(test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let member = member_at(&group, FIRST)?;
    let mut late = Late::new(world, group, &member);
    let (host, late_member) = (late.host.participant, late.member.participant);
    next_group_state_in_flight(&mut late.world, test, &late.group)?;
    let _missed = late.between()?;
    late.kept.clear();

    let mark = late.world.mark();
    let call = late.world.start_session(member.device)?;
    step_ok(&late.world, test, "api.md 3.1, 4.3", call)?;
    let [_, announced] = late.between()?;
    late.give(host, &announced, &[PLAIN])?;
    let [of_the_host, _] = late.between()?;
    late.give(late_member, &of_the_host, &[ADDRESSED])?;
    let [_, of_the_member] = late.between()?;
    late.give(host, &of_the_member, &[ADDRESSED])?;
    let [first_of_the_host, first_of_the_member] = late.answers_since(mark);
    let counts = [first_of_the_host.len(), first_of_the_member.len()];
    step(
        &late.world,
        test,
        "format 7.2, 7.4",
        "the host and a group member of its epoch, whose line is of an earlier group state, answer each other's session \
         once",
        &format!("{suite:?}: answers of the host and of the member {counts:?}"),
        counts == [ONCE, ONCE],
    )?;

    let mark = late.world.mark();
    late.give(late_member, &of_the_host, &[HOST_LINE])?;
    let [_, with_the_new_line] = late.between()?;
    let occasions = [&with_the_new_line, &with_the_new_line, &announced];
    for announcements in occasions {
        late.give(host, announcements, &[PLAIN])?;
    }
    let [sent_by_the_host, _] = late.between()?;
    let host_lines = late.host_lines_to_the_member(&sent_by_the_host).len();
    let [again, of_the_member_again] = late.answers_since(mark);
    let same = again.iter().all(|envelope| first_of_the_host.iter().all(|first| first.bytes == envelope.bytes));
    let claim = required(
        test,
        &["R-072", "R-105"],
        "format 7.2, 7.4",
        "a group member that takes a later group state sends the host no answer again; the host, given the announcement \
         of the same session twice with the line in its group state and once with the line in an earlier one, sends its \
         answer again each time, alone and byte for byte, and no second HostLine",
    );
    let observed = format!(
        "{suite:?}: answers of the host again {}, the same bytes {same}, HostLines {host_lines}; of the member {}",
        again.len(),
        of_the_member_again.len()
    );
    let is_so = again.len() == occasions.len() && same && host_lines == 0 && of_the_member_again.is_empty();
    check(&late.world, claim, &observed, is_so)?;

    let mark = late.world.mark();
    next_group_state_in_flight(&mut late.world, test, &late.group)?;
    let _kept = late.between()?;
    let on_a_group_state = late.answers_since(mark).map(|answers| answers.len());
    let kept = std::mem::take(&mut late.kept);
    release(&mut late.world, test, &kept)?;
    transfer_goes_through(&mut late.world, test, "format 9.5", &member, &late.group.host)?;
    let mark = late.world.mark();
    next_group_state_in_flight(&mut late.world, test, &late.group)?;
    settle_network(&mut late.world, test)?;
    let in_an_open_pipe = late.answers_since(mark).map(|answers| answers.len());
    let of_the_host = state_of(&mut late.world, late.group.host.device)?;
    let of_the_member = state_of(&mut late.world, member.device)?;
    let is_together = of_the_member.ready && of_the_host.group_state_number == of_the_member.group_state_number;
    let claim = required(
        test,
        &["R-072", "R-105"],
        "format 7.2, 7.4",
        "a host that takes a later group state sends no group member an answer again, and once it has opened a packet of \
         the pipe, no session announcement in its group state brings one",
    );
    let observed = format!(
        "{suite:?}: answers of the host and the member when the host took a group state {on_a_group_state:?}, in an open \
         pipe {in_an_open_pipe:?}; the member is ready in the group state of the host {is_together}"
    );
    check(&late.world, claim, &observed, on_a_group_state == [0, 0] && in_an_open_pipe == [0, 0] && is_together)
}

/// A group member moved to the epoch by the owner key update that the former host sent before it was lost, and announces
/// its session. The new host answers it with a `HostLine`, and with an answer that arrives first: the member does not know
/// the host yet and discards it. When the `HostLine` arrives, the host has replaced the group state in it. The member
/// announces the session again with its line in the replaced group state: the host sends the same answer again, the two
/// have common keys, and the later group state comes over the pipe (format 7.2, 7.4).
///
/// Requirement: R-072
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_host_answers_again_a_member_with_an_earlier_line() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/answers_of_hosts_sent_again.rs::a_new_host_answers_again_a_member_with_an_earlier_line";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        a_member_behind_a_new_host(TEST, suite)?;
    }
    Ok(())
}

/// An owner key update made on a host that was lost before the group copy with it was saved.
struct LostUpdate {
    /// The update as the host sent it.
    message: Envelope,
    /// The last group copy before it.
    copy_before: Vec<u8>,
}

/// The group owner updates the owner key on the host, which sends the update and is lost. Nobody has heard it yet, and
/// the group owner is to make the same update on another device, from the group copy before it (format 11.6, step 2).
fn lose_the_host_after_an_update(world: &mut World, test: &str, group: &Group) -> Result<LostUpdate, Failure> {
    let (copy_before, epoch) = (last_group_copy(world, group)?, epoch_of_owner(world, group)?);
    let host = group.host.device;
    update_owner_key_in_flight(world, test, group)?;
    let is_update = |envelope: &Envelope| {
        envelope.from == Participant::Device(host) && message_kind(&envelope.bytes) == Some(OWNER_KEY_UPDATE)
    };
    let sent = world.take_in_flight();
    let message = sent.into_iter().find(is_update).ok_or("the host sent no owner key update")?;
    world.lose_power(host)?;
    world.isolated.push(Participant::Device(host));
    owner_goes_back_to(world, group, epoch)?;
    Ok(LostUpdate { message, copy_before })
}

fn a_member_behind_a_new_host(test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, TWO_DEVICES)?;
    let (member, new_host) = (member_at(&group, FIRST)?, member_at(&group, SECOND)?);
    let update = lose_the_host_after_an_update(&mut world, test, &group)?;
    let mark = world.mark();
    move_host_with_copy(&mut world, test, &mut group, &new_host, FormerHost::Stays, &update.copy_before)?;
    let mut late = Late::new(world, group, &member);
    let (host, late_member) = (late.host.participant, late.member.participant);
    // The HostLine that the new host sends by itself begins with the update that the member has taken: it is lost.
    let _lost = late.between()?;
    let call = late.world.deliver_to(&update.message, late_member)?;
    step_ok(&late.world, test, "format 6.5", call)?;
    let [_, announced] = late.between()?;
    late.give(host, &announced, &[PLAIN])?;
    let [of_the_host, _] = late.between()?;
    let first_host_line = late.host_lines_to_the_member(&of_the_host);
    next_group_state_in_flight(&mut late.world, test, &late.group)?;
    let _lost = late.between()?;

    late.give(late_member, &of_the_host, &[ADDRESSED])?;
    let [answers, _] = late.answers_since(mark);
    let told = late.told_of_keys(mark);
    step(
        &late.world,
        test,
        "format 7.2, 7.4, 7.5",
        "a new host sends a group member of its epoch that announces its session with a line in the group state before \
         a HostLine and answers it; the group member discards the answer, since it holds no line of the host yet",
        &format!("{suite:?}: HostLines {}, answers {}, keys told {told:?}", first_host_line.len(), answers.len()),
        first_host_line.len() == ONCE && answers.len() == ONCE && told == [0, 0],
    )?;

    let again_from = late.world.mark();
    late.give(late_member, &first_host_line, &[HOST_LINE])?;
    let [_, announced_again] = late.between()?;
    let of_the_member = state_of(&mut late.world, member.device)?.group_state_number;
    let of_the_new_host = state_of(&mut late.world, new_host.device)?.group_state_number;
    late.give(host, &announced_again, &[PLAIN])?;
    let [sent_again, _] = late.between()?;
    let [again, _] = late.answers_since(again_from);
    let same = again.iter().map(|envelope| &envelope.bytes).eq(answers.iter().map(|answer| &answer.bytes));
    let host_lines = late.host_lines_to_the_member(&sent_again).len();
    let claim = required(
        test,
        &["R-072", "R-105"],
        "format 7.2, 7.4",
        "a host given the announcement of the same session of a group member again, with the line in an earlier group \
         state of the epoch than its own, sends its answer again, once and byte for byte, and no second HostLine",
    );
    let observed = format!(
        "{suite:?}: the member in the group state {of_the_member}, the host in {of_the_new_host}; answers again {}, the \
         same bytes {same}, HostLines {host_lines}",
        again.len()
    );
    check(&late.world, claim, &observed, of_the_member < of_the_new_host && same && host_lines == 0)?;

    late.give(late_member, &sent_again, &[ADDRESSED])?;
    settle_network(&mut late.world, test)?;
    let told = late.told_of_keys(mark);
    let of_the_host = state_of(&mut late.world, new_host.device)?;
    let after = state_of(&mut late.world, member.device)?;
    let claim = required(
        test,
        &["R-105"],
        "format 7.2, 9.6, 9.7",
        "a group member that was given the answer of a new host again has the keys of their pipe, takes the later group \
         state over it and is ready, without a new session",
    );
    let observed = format!(
        "{suite:?}: keys told {told:?}; the member ready {}, in the group state {}, the host in {}",
        after.ready, after.group_state_number, of_the_host.group_state_number
    );
    let is_together = after.ready && after.group_state_number == of_the_host.group_state_number;
    check(&late.world, claim, &observed, told == [ONCE, ONCE] && is_together)?;
    transfer_goes_through(&mut late.world, test, "format 9.5", &member, &new_host)
}

/// A host answers the session of a group member, and the answer waits in the network. The host then learns from a
/// `HostLine` that another device is the host and goes on as a group member: it sends the answer it keeps again, byte
/// for byte, beside its line. Once the group member holds that group state too, that answer gives it the keys (format
/// 7.2, 11.6).
///
/// Requirement: R-105
/// Requirement: T-027
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_former_host_sends_its_answers_again_with_its_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/answers_of_hosts_sent_again.rs::a_former_host_sends_its_answers_again_with_its_line";
    let mut failed = Vec::new();
    for suite in captured::supported_suites(TEST, &mut failed) {
        an_answer_of_a_former_host(TEST, suite)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The device `device` as a line of a group state names it.
fn as_a_line_names(device: &CapturedDevice) -> Member {
    Member {
        device: device.position,
        key: device.key.clone(),
        reference: device.reference.clone(),
        line: 0,
        name: NEW_HOST_NAME.to_vec(),
    }
}

fn an_answer_of_a_former_host(test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner, member) = owner_held_group_with_a_member(&mut world, test, &captured, suite)?;
    let new_host = captured.add(&mut world, "new host", suite)?;
    // The new host only brings what the group owner approved on it, and hears nothing.
    world.isolated.push(Participant::Captured(new_host.position));
    update_owner_key(&mut world, test, &group)?;
    let former_host = group.host.clone();
    let mut late = Late::new(world, group, &member);
    let (host, late_member) = (late.host.participant, late.member.participant);
    let mark = late.world.mark();
    let call = late.world.start_session(member.device)?;
    step_ok(&late.world, test, "api.md 3.1, 4.3", call)?;
    let [_, announced] = late.between()?;
    late.give(host, &announced, &[PLAIN])?;
    let _waiting = late.between()?;
    let [answers, _] = late.answers_since(mark);
    let [answer] = answers.as_slice() else {
        return Err(Failure::from(format!("{test}: {suite:?}: {} answers of the host, not one", answers.len())));
    };

    let again_from = late.world.mark();
    let lines = [&as_a_line_names(&new_host), &former_host, &member];
    let full = captured.full_group_state(&mut late.world, &owner, &lines, CPB_FIRST_GROUP_STATE_NUMBER)?;
    let to_the_host = captured.host_line_of(&mut late.world, &new_host, &full, &former_host.reference, &[])?;
    late.world.inject(host, &new_host.address, to_the_host)?;
    let of_the_former_host = late.between()?;
    let after = state_of(&mut late.world, former_host.device)?;
    let [again, _] = late.answers_since(again_from);
    let same = again.iter().all(|envelope| announcement_of(&envelope.bytes) == Some(answer.bytes.as_slice()));
    let named: Vec<_> = again.iter().map(|envelope| group_state_of_line(&envelope.bytes)).collect();
    let held = (after.epoch, after.group_state_number);
    let claim = required(
        test,
        &["R-105", "T-027"],
        "format 7.2, 11.6, Appendix C",
        "a host that takes a group state of its epoch which names another host goes on as a group member and sends the \
         addressed session announcement it keeps again, once and byte for byte, beside its line in that group state",
    );
    let observed = format!(
        "{suite:?}: role {:?} in the group state {held:?}; answers again {}, the same bytes {same}, beside lines in \
         {named:?}",
        after.role,
        again.len()
    );
    let is_so = after.role == cpb_role::CPB_ROLE_MEMBER && same && named == [Some(held)];
    check(&late.world, claim, &observed, is_so)?;

    let to_the_member = captured.host_line_of(&mut late.world, &new_host, &full, &member.reference, &[])?;
    late.world.inject(late_member, &new_host.address, to_the_member)?;
    let [of_the_host, _] = of_the_former_host;
    late.give(late_member, &of_the_host, &[ADDRESSED])?;
    settle_network(&mut late.world, test)?;
    let told = late.told_of_keys(mark);
    let claim = required(
        test,
        &["R-105"],
        "format 7.2, 7.5",
        "a group member that holds the group state of a former host too takes the answer sent again: each reports the \
         session of the other once",
    );
    check(&late.world, claim, &format!("{suite:?}: the former host and the member {told:?}"), told == [ONCE, ONCE])
}
