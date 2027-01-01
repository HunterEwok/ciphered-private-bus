// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How two devices stand to each other, and how that changes. A `Standing` is that of a directed pair, a first device
//! that may send transfers to a second: whose group state is the later one, who holds the current session of whom, who
//! shows the permission, and how far the answer of the first one, its addressed session announcement (format 7.2),
//! came. No epoch, group state number or boot count is in it, only how those of the two compare, so that a run does not
//! count as new because it is long. It holds nothing but what the interface and the network show: what they do not is
//! `Unknown`.
//!
//! The model has the same as relations of its own (`own_answer`, `other_answer`, `had_keys`, `answer_due` in
//! `models/bus/bus.pyv`): each says of two devices and their sessions what one of them made, took or is still due.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_record_kind};

use super::steps::{Act, Look, Message, Step, Steps};

/// Whose group state is the later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupStates {
    /// One of the two holds none yet.
    Missing,
    /// Both hold the same.
    Equal,
    /// That of the first device, in the same epoch.
    FirstAhead,
    /// That of the second device, in the same epoch.
    SecondAhead,
    /// The two are of different epochs.
    OtherEpochs,
}

/// Of which of the two devices something is so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// Of neither.
    Neither,
    /// Of the first.
    First,
    /// Of the second.
    Second,
    /// Of both.
    Both,
}

impl Side {
    const fn of(first: bool, second: bool) -> Self {
        match (first, second) {
            (false, false) => Self::Neither,
            (true, false) => Self::First,
            (false, true) => Self::Second,
            (true, true) => Self::Both,
        }
    }
}

/// Whether the first device sent an answer to the current session of the second in its own current one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Answer {
    /// The two sessions began before the pair was looked at, or the session an answer was for does not show.
    #[default]
    Unknown,
    /// It sent none.
    None,
    /// It sent one.
    Sent,
}

/// How a first device stands to a second one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Standing {
    /// Whose group state is the later one.
    pub group_states: GroupStates,
    /// Which of the two is the host in its own group state.
    pub host: Side,
    /// Which of the two holds the current session of the other.
    pub sessions: Side,
    /// Which of the two shows that the first may send transfers to the second.
    pub permission: Side,
    /// Whether the first answered the session of the second.
    pub answer: Answer,
    /// Such an answer is under way.
    pub is_under_way: bool,
    /// The second device refused such an answer.
    pub is_refused: bool,
    /// The first device took a packet of a transfer from the second in these sessions.
    pub has_taken: bool,
}

impl fmt::Display for Standing {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            text,
            "{:?}/{:?}/{:?}/{:?}/{:?}{}{}{}",
            self.group_states,
            self.host,
            self.sessions,
            self.permission,
            self.answer,
            if self.is_under_way { "+UnderWay" } else { "" },
            if self.is_refused { "+Refused" } else { "" },
            if self.has_taken { "/Taken" } else { "" }
        )
    }
}

/// What changed how two devices stand, or was given by one of them to the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// One of the two was given a message of this kind, which came from the other or from someone else.
    Given {
        /// Who was given it.
        to: Side,
        /// The number of the kind.
        kind: u32,
        /// Whether it is a message of the other of the two.
        is_of_the_other: bool,
        /// Whether the device took it.
        is_taken: bool,
    },
    /// The network lost a message of one of the two.
    Lost {
        /// Whose.
        from: Side,
        /// The number of the kind.
        kind: u32,
    },
    /// One of the two lost its power.
    PowerLost(Side),
    /// The application of one of the two called a function.
    Called(Side, &'static str),
    /// A store request of one of the two for a record of this kind was answered.
    Stored {
        /// Whose.
        of: Side,
        /// The number of the kind of the record.
        kind: u32,
        /// Whether the record was written or deleted.
        written: bool,
    },
    /// None of these.
    Other,
}

impl fmt::Display for Cause {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Given { to, kind, is_of_the_other, is_taken } => {
                let whose = if *is_of_the_other { "of the other" } else { "of a third" };
                let outcome = if *is_taken { "takes" } else { "refuses" };
                write!(text, "{to:?} {outcome} {:?} {whose}", cpb_message_kind(*kind))
            }
            Self::Lost { from, kind } => write!(text, "{:?} of {from:?} is lost", cpb_message_kind(*kind)),
            Self::PowerLost(side) => write!(text, "{side:?} loses its power"),
            Self::Called(side, function) => write!(text, "{side:?} calls {function}"),
            Self::Stored { of, kind, written } => {
                let outcome = if *written { "stores" } else { "fails to store" };
                write!(text, "{of:?} {outcome} {:?}", cpb_record_kind(*kind))
            }
            Self::Other => text.write_str("something else"),
        }
    }
}

/// How two devices stood, what happened, and how they stand; none for a pair of which one has no power, has stopped
/// or is in no group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Transition {
    /// How they stood.
    pub before: Option<Standing>,
    /// What happened.
    pub cause: Cause,
    /// How they stand.
    pub after: Option<Standing>,
}

/// What stands for a pair of which one device takes no part.
const NO_PAIR: &str = "-";

impl fmt::Display for Transition {
    fn fmt(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        let told = |standing: Option<Standing>| standing.map_or_else(|| NO_PAIR.to_owned(), |one| one.to_string());
        write!(text, "{} > {} > {}", told(self.before), self.cause, told(self.after))
    }
}

/// The standings and the transitions of a run, each with how often it came about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// The standings that a pair came to.
    pub standings: BTreeMap<Standing, u64>,
    /// The transitions.
    pub transitions: BTreeMap<Transition, u64>,
}

/// What the two sessions of a pair went through.
#[derive(Clone, Debug, Default)]
struct Past {
    /// The boot counts of the two sessions; none before the pair was looked at.
    sessions: Option<(u32, u32)>,
    answer: Answer,
    /// The messages that hold the answer, copies by the network among them.
    answers: BTreeSet<u64>,
    is_refused: bool,
    has_taken: bool,
}

/// Follows every pair of core devices.
#[derive(Debug, Default)]
pub(super) struct Pairs {
    pasts: BTreeMap<(usize, usize), Past>,
    standings: BTreeMap<(usize, usize), Standing>,
}

fn group_states(first: &Look, second: &Look) -> GroupStates {
    let ((first_epoch, first_number), (second_epoch, second_number)) = (first.group_state, second.group_state);
    if first_number == 0 || second_number == 0 {
        GroupStates::Missing
    } else if first_epoch != second_epoch {
        GroupStates::OtherEpochs
    } else if first_number == second_number {
        GroupStates::Equal
    } else if first_number > second_number {
        GroupStates::FirstAhead
    } else {
        GroupStates::SecondAhead
    }
}

fn holds_the_session(holder: &Look, of: &Look) -> bool {
    of.boot_count != 0 && holder.peers.get(&of.reference).is_some_and(|peer| peer.boot_count == of.boot_count)
}

impl Pairs {
    /// How the pairs stand at the beginning: nobody knows what their sessions went through.
    pub(super) fn begin(world: &World, steps: &Steps) -> Self {
        let mut pairs = Self::default();
        for pair in pairs_among(steps) {
            pairs.look_back(steps, pair, &Step::default(), world, true);
            if let Some(standing) = pairs.standing(world, steps, pair) {
                pairs.standings.insert(pair, standing);
            }
        }
        pairs
    }

    /// Follows a step; gives the transitions it made.
    pub(super) fn after_step(&mut self, world: &World, steps: &Steps, step: &Step, reach: &mut Reach) {
        let mut pairs = pairs_among(steps);
        pairs.extend(self.standings.keys().copied());
        for pair in pairs {
            self.look_back(steps, pair, step, world, false);
            let before = self.standings.get(&pair).copied();
            let after = self.standing(world, steps, pair);
            let causes = || step.acts.iter().filter_map(|act| cause_for(steps, pair, act));
            let given = causes().find(|cause| matches!(cause, Cause::Given { is_of_the_other: true, .. }));
            if before != after || given.is_some() {
                let cause = given.or_else(|| causes().next()).unwrap_or(Cause::Other);
                let times = reach.transitions.entry(Transition { before, cause, after }).or_default();
                *times = times.saturating_add(1);
            }
            if before == after {
                continue;
            }
            match after {
                Some(standing) => {
                    self.standings.insert(pair, standing);
                    let times = reach.standings.entry(standing).or_default();
                    *times = times.saturating_add(1);
                }
                None => {
                    self.standings.remove(&pair);
                }
            }
        }
    }

    /// Brings what the sessions of a pair went through up to the end of `step`.
    fn look_back(&mut self, steps: &Steps, pair: (usize, usize), step: &Step, world: &World, is_first: bool) {
        let (Some(first), Some(second)) = (steps.look(pair.0), steps.look(pair.1)) else {
            self.pasts.remove(&pair);
            return;
        };
        let sessions = Some((first.boot_count, second.boot_count));
        let past = self.pasts.entry(pair).or_default();
        if past.sessions != sessions {
            let answer = if is_first { Answer::Unknown } else { Answer::None };
            *past = Past { sessions, answer, ..Past::default() };
        }
        for act in &step.acts {
            match act {
                Act::Sent { from, id } if *from == pair.0 => {
                    let is_an_answer =
                        |message: &Message| message.is_an_answer && message.to == Some(second.reference.clone());
                    if !steps.messages.get(id).is_some_and(is_an_answer) {
                        continue;
                    }
                    if holds_the_session(first, second) {
                        past.answer = Answer::Sent;
                        past.answers.insert(*id);
                    } else if !first.peers.contains_key(&second.reference) && past.answer == Answer::None {
                        past.answer = Answer::Unknown;
                    }
                }
                Act::Given { to, id, is_taken: false } if *to == pair.1 && past.answers.contains(id) => {
                    past.is_refused = true;
                }
                _ => {}
            }
        }
        for (copy, copied) in &step.copies {
            if past.answers.contains(copied) {
                past.answers.insert(*copy);
            }
        }
        past.has_taken |=
            world.history.get(step.from..).filter(|_| !is_first).unwrap_or_default().iter().any(|entry| {
                let Happening::Event(event) = &entry.happening else { return false };
                let is_of_a_packet =
                    [cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED]
                        .contains(&event.kind);
                let is_of_the_second =
                    matches!(&event.detail, EventDetail::Transfer { peer, .. } if *peer == second.reference);
                entry.participant == Participant::Device(pair.0) && is_of_a_packet && is_of_the_second
            });
    }

    fn standing(&self, world: &World, steps: &Steps, pair: (usize, usize)) -> Option<Standing> {
        let (first, second) = (steps.look(pair.0)?, steps.look(pair.1)?);
        let past = self.pasts.get(&pair)?;
        let may_send = first.peers.get(&second.reference).is_some_and(|peer| peer.may_send_to);
        let may_receive = second.peers.get(&first.reference).is_some_and(|peer| peer.may_receive_from);
        Some(Standing {
            group_states: group_states(first, second),
            host: Side::of(first.is_host(), second.is_host()),
            sessions: Side::of(holds_the_session(first, second), holds_the_session(second, first)),
            permission: Side::of(may_send, may_receive),
            answer: past.answer,
            is_under_way: !past.answers.is_empty()
                && world.network.in_flight().any(|envelope| past.answers.contains(&envelope.id)),
            is_refused: past.is_refused,
            has_taken: past.has_taken,
        })
    }
}

/// The directed pairs of the devices that take part in a group. A device and its copy have one key and are none.
fn pairs_among(steps: &Steps) -> BTreeSet<(usize, usize)> {
    let devices = 0..steps.looks.len();
    let taking_part: Vec<(usize, &Look)> =
        devices.filter_map(|device| steps.look(device).map(|look| (device, look))).collect();
    let with_the_others = |(first, look): &(usize, &Look)| {
        let is_another = |(second, other): &&(usize, &Look)| second != first && other.reference != look.reference;
        let first = *first;
        taking_part.iter().filter(is_another).map(move |(second, _)| (first, *second)).collect::<Vec<_>>()
    };
    taking_part.iter().flat_map(with_the_others).collect()
}

/// What `act` is to a pair; none if it happened to neither of the two.
fn cause_for(steps: &Steps, pair: (usize, usize), act: &Act) -> Option<Cause> {
    let side = |device: usize| {
        if device == pair.0 { Some(Side::First) } else { (device == pair.1).then_some(Side::Second) }
    };
    match act {
        Act::Given { to, id, is_taken } => {
            let to_side = side(*to)?;
            let message = steps.messages.get(id);
            let is_of_the_other =
                message.and_then(|message| message.from).is_some_and(|from| from != *to && side(from).is_some());
            let kind = message.map_or(0, |message| message.kind);
            Some(Cause::Given { to: to_side, kind, is_of_the_other, is_taken: *is_taken })
        }
        Act::Lost { id } => {
            let message = steps.messages.get(id)?;
            Some(Cause::Lost { from: side(message.from?)?, kind: message.kind })
        }
        Act::PowerLost { device } => Some(Cause::PowerLost(side(*device)?)),
        Act::Called { device, function, .. } => Some(Cause::Called(side(*device)?, function)),
        Act::Stored { device, kind, written } => {
            Some(Cause::Stored { of: side(*device)?, kind: *kind, written: *written })
        }
        Act::Sent { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cpb_simulator::World;
    use cpb_sys::{cpb_message_kind, cpb_role};

    use super::super::steps::{Act, Look, Message, PeerLook, Step, Steps};
    use super::{Answer, Cause, GroupStates, Pairs, Reach, Side, Standing};

    const SEED: u64 = 1;
    const FIRST: usize = 0;
    const SECOND: usize = 1;
    const FIRST_KEY: &[u8] = b"first";
    const SECOND_KEY: &[u8] = b"second";
    const EPOCH: u16 = 7;
    const NUMBER: u32 = 40;
    const LATER: u32 = 41;
    const SESSION: u32 = 100;
    const LATER_SESSION: u32 = 103;
    const ANSWER: u64 = 9;
    const COPY: u64 = 10;

    fn look(key: &[u8], role: cpb_role, group_state: (u16, u32), (peer, held): (&[u8], u32)) -> Look {
        let peer_look = PeerLook { boot_count: held, may_send_to: true, may_receive_from: false, has_a_name: true };
        Look {
            reference: key.to_vec(),
            role,
            boot_count: SESSION,
            group_state,
            host: None,
            peers: BTreeMap::from([(peer.to_vec(), peer_look)]),
        }
    }

    /// A host and a group member; only the member holds the session of the other.
    fn a_host_and_a_member() -> Steps {
        let host = look(FIRST_KEY, cpb_role::CPB_ROLE_HOST, (EPOCH, LATER), (SECOND_KEY, 0));
        let member = look(SECOND_KEY, cpb_role::CPB_ROLE_MEMBER, (EPOCH, NUMBER), (FIRST_KEY, SESSION));
        let mut steps = Steps::default();
        steps.looks = vec![Some(host), Some(member)];
        steps
    }

    fn an_answer() -> Message {
        Message {
            kind: cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT.0,
            from: Some(SECOND),
            sender: Some(SECOND_KEY.to_vec()),
            to: Some(FIRST_KEY.to_vec()),
            is_an_answer: true,
        }
    }

    fn acts(acts: impl IntoIterator<Item = Act>) -> Step {
        Step { acts: acts.into_iter().collect(), ..Step::default() }
    }

    fn standing_of(pairs: &Pairs, pair: (usize, usize)) -> Option<Standing> {
        pairs.standings.get(&pair).copied()
    }

    #[test]
    fn a_pair_is_told_by_how_its_numbers_compare_and_not_by_the_numbers() {
        let world = World::new(SEED);
        let steps = a_host_and_a_member();
        let pairs = Pairs::begin(&world, &steps);
        let expected = Standing {
            group_states: GroupStates::FirstAhead,
            host: Side::First,
            sessions: Side::Second,
            permission: Side::First,
            answer: Answer::Unknown,
            is_under_way: false,
            is_refused: false,
            has_taken: false,
        };
        assert_eq!(standing_of(&pairs, (FIRST, SECOND)), Some(expected));
        let told = expected.to_string();
        assert!(!told.contains(|letter: char| letter.is_ascii_digit()), "{told}");
        // The same group, later in its life.
        let mut later = a_host_and_a_member();
        for look in later.looks.iter_mut().flatten() {
            look.group_state = (look.group_state.0, look.group_state.1 + LATER);
        }
        assert_eq!(standing_of(&Pairs::begin(&world, &later), (FIRST, SECOND)), Some(expected));
    }

    #[test]
    fn an_answer_is_followed_until_a_session_of_the_two_is_a_new_one() {
        let world = World::new(SEED);
        let (mut steps, mut reach) = (a_host_and_a_member(), Reach::default());
        let mut pairs = Pairs::begin(&world, &steps);
        let answers = |pairs: &Pairs| standing_of(pairs, (SECOND, FIRST)).map(|one| (one.answer, one.is_refused));
        assert_eq!(answers(&pairs), Some((Answer::Unknown, false)));
        steps.messages.insert(ANSWER, an_answer());
        pairs.after_step(&world, &steps, &acts([Act::Sent { from: SECOND, id: ANSWER }]), &mut reach);
        assert_eq!(answers(&pairs), Some((Answer::Sent, false)));
        // The network copies it, and the other device refuses the copy.
        steps.messages.insert(COPY, an_answer());
        let copied = Step { copies: vec![(COPY, ANSWER)], ..Step::default() };
        pairs.after_step(&world, &steps, &copied, &mut reach);
        let refusal = acts([Act::Given { to: FIRST, id: COPY, is_taken: false }]);
        pairs.after_step(&world, &steps, &refusal, &mut reach);
        assert_eq!(answers(&pairs), Some((Answer::Sent, true)));
        for look in steps.looks.iter_mut().flatten().take(1) {
            look.boot_count = LATER_SESSION;
        }
        pairs.after_step(&world, &steps, &acts([Act::PowerLost { device: FIRST }]), &mut reach);
        assert_eq!(answers(&pairs), Some((Answer::None, false)));
        let told: Vec<String> = reach.transitions.keys().map(|transition| transition.cause.to_string()).collect();
        for cause in [
            "First refuses CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT of the other",
            "Second refuses CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT of the other",
            "First loses its power",
            "Second loses its power",
        ] {
            assert!(told.iter().any(|one| one == cause), "{cause} is not among {told:?}");
        }
    }

    #[test]
    fn a_message_of_the_other_that_changes_nothing_is_a_transition_and_one_of_a_third_is_none() {
        let world = World::new(SEED);
        let (mut steps, mut reach) = (a_host_and_a_member(), Reach::default());
        let mut pairs = Pairs::begin(&world, &steps);
        let kind = cpb_message_kind::CPB_MESSAGE_PACKET.0;
        steps.messages.insert(ANSWER, Message { kind, from: None, is_an_answer: false, ..an_answer() });
        let given = acts([Act::Given { to: FIRST, id: ANSWER, is_taken: true }]);
        pairs.after_step(&world, &steps, &given, &mut reach);
        assert_eq!(reach, Reach::default());
        steps.messages.insert(ANSWER, Message { kind, is_an_answer: false, ..an_answer() });
        pairs.after_step(&world, &steps, &given, &mut reach);
        assert_eq!(reach.standings, BTreeMap::new());
        let causes: Vec<Cause> = reach.transitions.keys().map(|transition| transition.cause).collect();
        let to = |to| Cause::Given { to, kind, is_of_the_other: true, is_taken: true };
        assert_eq!(causes.len(), 2);
        assert!(causes.contains(&to(Side::First)) && causes.contains(&to(Side::Second)), "{causes:?}");
        assert!(reach.transitions.keys().all(|transition| transition.before == transition.after));
    }

    #[test]
    fn a_device_that_stops_leaves_its_pairs() {
        let world = World::new(SEED);
        let (mut steps, mut reach) = (a_host_and_a_member(), Reach::default());
        let mut pairs = Pairs::begin(&world, &steps);
        for look in steps.looks.iter_mut().flatten().skip(1) {
            look.role = cpb_role::CPB_ROLE_STOPPED;
        }
        pairs.after_step(&world, &steps, &Step::default(), &mut reach);
        assert_eq!(pairs.standings, BTreeMap::new());
        assert!(reach.transitions.keys().all(|transition| transition.after.is_none()));
        assert!(reach.transitions.keys().all(|transition| transition.to_string().ends_with("something else > -")));
        assert_eq!(reach.transitions.len(), 2);
    }
}
