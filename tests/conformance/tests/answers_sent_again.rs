// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Two group members come to the keys of their pipe also when they hold different group states of one epoch while they
//! answer each other's session announcements (format 7.2, 7.5). A device discards an answer beside a line in another
//! group state than its own. The device that made the answer therefore keeps it until it opens a packet of the pipe
//! and sends it again beside its new line, on two occasions, each once for each group state: when it takes a later
//! group state itself, and when the other announces its session again in the group state both hold. Between a host and
//! a group member only the second occasion exists (format 7.4).
//!
//! In every run the first device answers the session of the second, and that answer waits in the network. Each of the
//! two is a core, or a captured device beside a core.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::release;
use cpb_conformance::captured::{holds_pipe_with, steps_named, steps_since};
use cpb_conformance::group::{
    Group, event_kinds, group_with_members, next_group_state_in_flight, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json;
use cpb_conformance::observe::{
    announcement_of, deliver_holding, devices_named, group_state_of_line, own_announcement, require_suites, required,
    supported_suites,
};
use cpb_conformance::pairs::{FIRST, Pair, Party, SECOND, Sides, TWO_DEVICES, is_to, other_than};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, captured, check, fail_if_any};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x414E_5357_4552;
/// The core group members beside a host.
const ONE_MEMBER: usize = 1;
/// How often an answer goes out on one occasion in one group state.
const ONCE: usize = 1;
/// The group states the first device takes while the second stays behind.
const SEVERAL_GROUP_STATES: usize = 2;
/// The transfer a captured device opens.
const FIRST_TRANSFER: i128 = 1;
const ADDRESSED: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const PLAIN: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;

/// Which of the two takes the next group state before the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    SecondBeforeFirst,
    FirstBeforeSecond,
}

/// A message of one device to another that stays in the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The answers of the first to the session of the second.
    Answers,
    /// The packets of the host to the first, or the second.
    PacketsOfTheHost(usize),
    /// Everything the second sends the first, alone or with the others.
    OfTheSecond,
}

/// A group in which the two devices are, the first with the keys of their pipe and the second without.
struct Scene {
    pair: Pair,
    /// Where in the history each of the two began its session.
    begun: [usize; TWO_DEVICES],
    /// The answer of the first to the session of the second, which waited in the network.
    answer: Envelope,
}

/// Whether `envelope` is an answer of the first to a session of the second.
fn is_answer([first, second]: &[Party; TWO_DEVICES], envelope: &Envelope) -> bool {
    envelope.from == first.participant
        && is_to(envelope, second)
        && own_announcement(&envelope.bytes, &first.reference) == Some(ADDRESSED)
}

fn is_held(parties: &[Party; TWO_DEVICES], host: Participant, held: Held, envelope: &Envelope) -> bool {
    match held {
        Held::Answers => is_answer(parties, envelope),
        Held::PacketsOfTheHost(place) => {
            envelope.from == host
                && message_kind(&envelope.bytes) == Some(PACKET)
                && parties.get(place).is_some_and(|party| is_to(envelope, party))
        }
        Held::OfTheSecond => parties.get(SECOND).is_some_and(|second| envelope.from == second.participant),
    }
}

/// Delivers everything but the messages of `held`, which it gives.
fn deliver_but(pair: &mut Pair, held: &[Held]) -> Result<Vec<Envelope>, Failure> {
    let host = Participant::Device(pair.group.host.device);
    let parties = &pair.parties;
    deliver_holding(&mut pair.world, |envelope| held.iter().any(|kind| is_held(parties, host, *kind, envelope)))
}

impl Scene {
    /// Both devices begin a session while they hold one group state. The second hears the first and answers it; what
    /// the first answers waits in the network.
    fn new(test: &str, suite: cpb_cipher_suite, sides: Sides) -> Result<Self, Failure> {
        let mut pair = Pair::begin(SEED, test, suite, sides)?;
        let mut answers = Vec::new();
        let mut begun = [0; TWO_DEVICES];
        for place in [SECOND, FIRST] {
            if let Some(begun) = begun.get_mut(place) {
                *begun = pair.world.mark();
            }
            pair.begin_a_session(test, place)?;
            answers = deliver_but(&mut pair, &[Held::Answers])?;
        }
        let [answer] = answers.as_slice() else {
            return Err(Failure::from(format!(
                "{test}: the first device answered the session of the second {} times, not once (format 7.2)",
                answers.len()
            )));
        };
        let answer = answer.clone();
        let mut scene = Self { pair, begun, answer };
        let keys = [scene.has_keys(FIRST)?, scene.has_keys(SECOND)?];
        step(
            &scene.pair.world,
            test,
            "format 7.2, 10.2",
            "the device that has the answer of the other to its session has the keys of their pipe, and the other, whose \
             answer is still under way, has not",
            &format!("the first and the second have the keys: {keys:?}"),
            keys == [true, false],
        )?;
        Ok(scene)
    }

    /// Whether the device at `place` has the keys of the pipe with the other: a core reports it, once in the pipe.
    fn has_keys(&mut self, place: usize) -> Result<bool, Failure> {
        let (own, other) = (self.pair.party(place)?, self.pair.party(other_than(place))?);
        match (own.participant, &self.pair.captured, &own.captured) {
            (Participant::Device(_), ..) => Ok(self.times_told_of_keys(place)? > 0),
            (_, Some(captured), Some(device)) => {
                holds_pipe_with(&mut self.pair.world, captured, device, &other.reference)
            }
            _ => Err(Failure::from("a device of the pair is neither a core nor a captured device")),
        }
    }

    /// How often the device at `place`, a core, reported the session of the other in its own; a captured device tells
    /// it by a step.
    fn times_told_of_keys(&self, place: usize) -> Result<usize, Failure> {
        let (own, other) = (self.pair.party(place)?, self.pair.party(other_than(place))?);
        let begun = self.begun.get(place).copied().unwrap_or_default();
        Ok(match (own.participant, &own.captured) {
            (Participant::Device(device), _) => {
                let started = cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED;
                let named = devices_named(&self.pair.world, device, begun, started);
                named.iter().filter(|(reference, _)| *reference == other.reference).count()
            }
            (_, Some(device)) => {
                let steps = steps_named(&self.pair.world, device, begun, "pipe_ready");
                steps.iter().filter(|step| step.get("device") == Some(&json::hex(&other.reference))).count()
            }
            _ => 0,
        })
    }

    /// The group owner approves the next group state; everything but the messages of `held` arrives, which this gives.
    fn next_group_state(&mut self, test: &str, held: &[Held]) -> Result<Vec<Envelope>, Failure> {
        next_group_state_in_flight(&mut self.pair.world, test, &self.pair.group)?;
        self.deliver_but(held)
    }

    fn deliver_but(&mut self, held: &[Held]) -> Result<Vec<Envelope>, Failure> {
        deliver_but(&mut self.pair, held)
    }

    /// Gives the device at `place` those of `messages` that are for it, and nothing that follows.
    fn give(&mut self, place: usize, messages: &[Envelope]) -> Result<(), Failure> {
        let party = self.pair.party(place)?;
        for envelope in messages {
            if self.pair.world.recipients(envelope).contains(&party.participant) {
                let _ = self.pair.world.deliver_to(envelope, party.participant)?;
            }
        }
        Ok(())
    }

    /// The answers of the first among `messages`.
    fn answers_among(&self, messages: &[Envelope]) -> Vec<Envelope> {
        messages.iter().filter(|envelope| is_answer(&self.pair.parties, envelope)).cloned().collect()
    }

    /// `messages` without the answers of the first.
    fn all_but_answers(&self, messages: Vec<Envelope>) -> Vec<Envelope> {
        messages.into_iter().filter(|envelope| !is_answer(&self.pair.parties, envelope)).collect()
    }

    /// How often the device at `place` sent the other an addressed session announcement since `mark`.
    fn answers_sent(&self, place: usize, mark: usize) -> Result<usize, Failure> {
        let (own, other) = (self.pair.party(place)?, self.pair.party(other_than(place))?);
        Ok(answers_between(&self.pair.world, &own, &other, mark).len())
    }

    /// The second is given `answer`, made beside a line in a group state it does not hold: it discards it and still
    /// has no keys.
    fn second_discards(&mut self, test: &str, answer: &Envelope) -> Result<(), Failure> {
        let mark = self.pair.world.mark();
        self.give(SECOND, std::slice::from_ref(answer))?;
        let second = self.pair.party(SECOND)?;
        let named = match (second.participant, &second.captured) {
            (_, Some(device)) => {
                !steps_named(&self.pair.world, device, mark, "announcement_of_another_state").is_empty()
            }
            (participant, None) => {
                let logs = self.pair.world.logs_since(participant, mark);
                logs.iter().any(|log| log.check == cpb_check::CPB_CHECK_GROUP_STATE_NUMBER)
            }
        };
        let has_keys = self.has_keys(SECOND)?;
        step(
            &self.pair.world,
            test,
            "format 7.5",
            "a group member discards an announcement beside a line in another group state than its own, naming \
             CPB_CHECK_GROUP_STATE_NUMBER, and has no keys of the pipe",
            &format!("discarded so {named}; has the keys {has_keys}"),
            named && !has_keys,
        )
    }

    /// Checks that `sent` is one answer: the first one byte for byte, beside the line of the first in the group state it
    /// holds.
    fn is_the_answer_again(&mut self, test: &str, occasion: &str, sent: &[Envelope]) -> Result<(), Failure> {
        let held = self.pair.group_state(FIRST)?;
        let first_answer = announcement_of(&self.answer.bytes);
        let same = sent.iter().all(|envelope| announcement_of(&envelope.bytes) == first_answer);
        let lines: Vec<_> = sent.iter().map(|envelope| group_state_of_line(&envelope.bytes)).collect();
        let claim = required(
            test,
            &["R-105"],
            "format 7.2, 7.5",
            "a device sends the addressed session announcement it keeps again, once and byte for byte, beside its line in \
             the group state it holds, when it has taken a later group state of its epoch and when the other announces \
             the same session again in that group state",
        );
        let observed = format!(
            "{occasion}: sent {} times, the same bytes {same}, beside lines in the group states {lines:?}, held {held:?}",
            sent.len()
        );
        check(&self.pair.world, claim, &observed, sent.len() == ONCE && same && lines == [Some(held)])
    }

    /// The answer is given to the second: it has the keys, which it reports once, also when the answer comes again.
    /// Then each takes a transfer of the other, all in the sessions the two began with.
    fn come_together(&mut self, test: &str, answer: &Envelope, held: &[Envelope]) -> Result<(), Failure> {
        for _ in 0..TWO_DEVICES {
            self.give(SECOND, std::slice::from_ref(answer))?;
        }
        release(&mut self.pair.world, test, held)?;
        let told = [self.times_told_of_keys(FIRST)?, self.times_told_of_keys(SECOND)?];
        let opened = [
            self.pair.opens_a_transfer(test, FIRST, FIRST_TRANSFER)?,
            self.pair.opens_a_transfer(test, SECOND, FIRST_TRANSFER)?,
        ];
        let mut kinds = Vec::new();
        for (party, begun) in self.pair.parties.iter().zip(self.begun) {
            kinds.push(match &party.captured {
                Some(device) => steps_since(&self.pair.world, device, begun),
                None => event_kinds(&self.pair.world, party.participant, begun),
            });
        }
        let claim = required(
            test,
            &["R-105"],
            "format 7.2, 7.5, 9.5",
            "two group members that were given an answer again have the keys of their pipe, each reports the session of \
             the other once, and each takes the setup packet of the other, without a new session",
        );
        let observed = format!("reported {told:?} times, setup packets taken {opened:?}; {}", kinds.join(" | "));
        check(&self.pair.world, claim, &observed, told == [ONCE, ONCE] && opened == [true, true])
    }

    /// The last message of `kind`, inside the line around it, that the second sent in the group state it holds.
    fn last_of_the_second(&mut self, kind: cpb_message_kind) -> Result<Envelope, Failure> {
        let held = self.pair.group_state(SECOND)?;
        let second = self.pair.party(SECOND)?;
        let is_wanted = |envelope: &&Envelope| {
            envelope.from == second.participant
                && own_announcement(&envelope.bytes, &second.reference) == Some(kind)
                && group_state_of_line(&envelope.bytes) == Some(held)
        };
        let last = self.pair.world.seen.iter().rev().find(is_wanted).cloned();
        last.ok_or_else(|| Failure::from(format!("the second device sent no {kind:?} in its group state {held:?}")))
    }
}

/// The addressed session announcements of its own that `sender` sent `receiver` since `mark`.
fn answers_between(world: &World, sender: &Party, receiver: &Party, mark: usize) -> Vec<Envelope> {
    let is_wanted = |envelope: &&Envelope| {
        is_to(envelope, receiver) && own_announcement(&envelope.bytes, &sender.reference) == Some(ADDRESSED)
    };
    world.sent_since(sender.participant, mark).into_iter().filter(is_wanted).cloned().collect()
}

/// The two take the next group state in `order`, and come to the keys of their pipe.
fn take_a_group_state_in(test: &str, suite: cpb_cipher_suite, sides: Sides, order: Order) -> Result<(), Failure> {
    let mut scene = Scene::new(test, suite, sides)?;
    let old = scene.answer.clone();
    let (again, held) = match order {
        Order::SecondBeforeFirst => {
            let waiting = scene.next_group_state(test, &[Held::Answers, Held::PacketsOfTheHost(FIRST)])?;
            scene.second_discards(test, &old)?;
            scene.give(FIRST, &waiting)?;
            // Nothing of the second arrives yet: the first does not hold its line in this group state.
            let held = scene.deliver_but(&[Held::Answers, Held::OfTheSecond])?;
            (scene.answers_among(&held), held)
        }
        Order::FirstBeforeSecond => {
            let waiting = scene.next_group_state(test, &[Held::Answers, Held::PacketsOfTheHost(SECOND)])?;
            let early = scene.answers_among(&waiting);
            scene.is_the_answer_again(test, &format!("{suite:?}, {sides:?}, a group state taken"), &early)?;
            for answer in &early {
                scene.second_discards(test, answer)?;
            }
            scene.give(SECOND, &scene.all_but_answers(waiting))?;
            let held = scene.deliver_but(&[Held::Answers])?;
            scene.second_discards(test, &old)?;
            (scene.answers_among(&held), held)
        }
    };
    scene.is_the_answer_again(test, &format!("{suite:?}, {sides:?}, {order:?}"), &again)?;
    let answer = again.first().cloned().ok_or("no answer was sent again")?;
    scene.come_together(test, &answer, &held)
}

/// The second takes the next group state and discards the answer of the first, which then takes that group state and
/// sends its answer again. It does so before it holds the line of the second in that group state (format 7.2, 7.5).
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_answer_goes_out_again_when_its_sender_takes_a_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/answers_sent_again.rs::an_answer_goes_out_again_when_its_sender_takes_a_group_state";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        take_a_group_state_in(TEST, suite, Sides::BothCores, Order::SecondBeforeFirst)?;
    }
    Ok(())
}

/// The first takes the next group state and sends its answer again to the second, which does not hold it yet and
/// discards the answer. When the second has taken it and announces its session, the first answers with the same bytes
/// once more (format 7.2, 7.5).
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_answer_goes_out_again_when_the_other_takes_a_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/answers_sent_again.rs::an_answer_goes_out_again_when_the_other_takes_a_group_state";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        take_a_group_state_in(TEST, suite, Sides::BothCores, Order::FirstBeforeSecond)?;
    }
    Ok(())
}

/// The same between a core and a captured device, in either place and order.
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_and_a_captured_device_come_to_common_keys() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/answers_sent_again.rs::a_core_and_a_captured_device_come_to_common_keys";
    let mut failed = Vec::new();
    for suite in captured::supported_suites(TEST, &mut failed) {
        for sides in [Sides::FirstCaptured, Sides::SecondCaptured] {
            for order in [Order::SecondBeforeFirst, Order::FirstBeforeSecond] {
                take_a_group_state_in(TEST, suite, sides, order)?;
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The first takes several group states while the second stays behind: its answer goes out once in each. When the second
/// has taken the last of them, it goes out once more, and neither a repeated session announcement nor an answer of the
/// second brings it again: answers do not answer each other (format 7.2).
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_answer_goes_out_once_for_each_occasion_in_a_group_state() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/answers_sent_again.rs::an_answer_goes_out_once_for_each_occasion_in_a_group_state";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut scene = Scene::new(TEST, suite, Sides::BothCores)?;
        let mut waiting = Vec::new();
        for _ in 0..SEVERAL_GROUP_STATES {
            let held = [Held::Answers, Held::PacketsOfTheHost(SECOND), Held::OfTheSecond];
            let held = scene.next_group_state(TEST, &held)?;
            let answers = scene.answers_among(&held);
            scene.is_the_answer_again(TEST, &format!("{suite:?}, a group state taken"), &answers)?;
            waiting.extend(scene.all_but_answers(held));
        }
        scene.give(SECOND, &waiting)?;
        let held = scene.deliver_but(&[Held::Answers])?;
        let again = scene.answers_among(&held);
        scene.is_the_answer_again(TEST, &format!("{suite:?}, the session announced again"), &again)?;
        let mark = scene.pair.world.mark();
        for kind in [PLAIN, ADDRESSED, PLAIN] {
            let message = scene.last_of_the_second(kind)?;
            scene.give(FIRST, &[message])?;
            let _ = scene.deliver_but(&[Held::Answers])?;
        }
        let more = scene.answers_sent(FIRST, mark)?;
        let claim = required(
            TEST,
            &["R-105"],
            "format 7.2",
            "a device sends an answer again at most once for each occasion in one group state: a session announcement of              the other that comes once more there brings nothing, nor does an addressed one",
        );
        let observed =
            format!("{suite:?}: given both announcements of the other again, the device answered {more} times");
        check(&scene.pair.world, claim, &observed, more == 0)?;
        let answer = again.first().cloned().ok_or("no answer was sent again")?;
        scene.come_together(TEST, &answer, &[])?;
    }
    Ok(())
}

/// Once a device has opened a packet of a pipe it keeps its answer no longer: the next group state and the session
/// announcements in it bring no addressed session announcement of either side (format 7.2, 7.5).
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_answer_goes_out_again_in_an_open_pipe() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/answers_sent_again.rs::no_answer_goes_out_again_in_an_open_pipe";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut scene = Scene::new(TEST, suite, Sides::BothCores)?;
        let answer = scene.answer.clone();
        scene.come_together(TEST, &answer, &[])?;
        let mark = scene.pair.world.mark();
        let _ = scene.next_group_state(TEST, &[])?;
        let sent = [scene.answers_sent(FIRST, mark)?, scene.answers_sent(SECOND, mark)?];
        let states = [scene.pair.group_state(FIRST)?, scene.pair.group_state(SECOND)?];
        let claim = required(
            TEST,
            &["R-105"],
            "format 7.2",
            "a device that has opened a packet of a pipe keeps no addressed session announcement of it and sends none              again in the next group state",
        );
        let observed = format!("{suite:?}: sent {sent:?}, in the group states {states:?}");
        check(&scene.pair.world, claim, &observed, sent == [0, 0] && states[FIRST] == states[SECOND])?;
    }
    Ok(())
}

/// A host and a group member that missed a group state, in a new session of the group member: the messages between the
/// two wait in the network until the test gives them.
struct Late {
    world: World,
    group: Group,
    host: Party,
    member: Party,
    /// What waited so far, in the order it was sent.
    kept: Vec<Envelope>,
}

impl Late {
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
}

/// A group member begins a session with its line of an earlier group state. It takes the answer of the host and
/// answers itself, then takes the later group state from the `HostLine`: it sends the host no answer again. When the
/// host hears its session announcement with the new line, it sends its own answer again, once, alone and byte for byte;
/// when the host takes the next group state it sends none; and once it has opened a packet of the group member, a
/// session announcement in that group state brings none either (format 7.2, 7.4).
///
/// Requirement: R-072
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_and_a_member_answer_again_only_a_session_announced_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/answers_sent_again.rs::a_host_and_a_member_answer_again_only_a_session_announced_again";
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
    let mut late =
        Late { world, host: Party::core(&group.host), member: Party::core(&member), group, kept: Vec::new() };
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
    late.give(late_member, &of_the_host, &[cpb_message_kind::CPB_MESSAGE_HOST_LINE])?;
    let [_, with_the_new_line] = late.between()?;
    for _ in 0..TWO_DEVICES {
        late.give(host, &with_the_new_line, &[PLAIN])?;
    }
    let [again, of_the_member_again] = late.answers_since(mark);
    let same = again.iter().map(|envelope| &envelope.bytes).eq(first_of_the_host.iter().map(|first| &first.bytes));
    let claim = required(
        test,
        &["R-072", "R-105"],
        "format 7.2, 7.4",
        "a group member that takes a later group state sends the host no answer again; the host, given the announcement \
         of the same session with the line in its group state, twice, sends its answer again once, alone and byte for \
         byte",
    );
    let observed = format!(
        "{suite:?}: answers of the host again {}, the same bytes {same}; of the member {}",
        again.len(),
        of_the_member_again.len()
    );
    check(&late.world, claim, &observed, again.len() == ONCE && same && of_the_member_again.is_empty())?;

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
