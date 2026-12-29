// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A few events of a whole group come in every order: a host and two group members go through one act
//! (`cpb_conformance::course`), once for each order of its deliveries, of its store confirmations, of one power loss
//! of any device and of one group state that the group owner approves beside the act
//! (`cpb_conformance::event_orders`). A run leaves the plain course at one event, any of them, and then so many
//! events in a row come in any order; orders that differ only in events which change nothing for each other are one.
//!
//! The act comes about each time: at once where every device was given the messages of each other one in the order
//! they were sent and none lost its power, and else after new sessions or after every device started again, since a
//! message that comes before the one it follows is a lost one (format 7.1). Then every two devices that are to have
//! common keys have them, in the sessions that the run left, and at rest every device holds the records of its state.
//!
//! How many events come in any order is said for each act: as many as let its tests take about half a minute, so
//! that an act with few messages has a longer row. `CPB_EVENTS_IN_ANY_ORDER` gives every act another number: one
//! event more is three to five times the runs. A run follows from the number and the share of the test alone, so that a
//! finding comes again when its test is run again.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeMap;

use cpb_conformance::course::{Act, Course, Scene};
use cpb_conformance::event_orders::{Depth, Orders, Told};
use cpb_conformance::found::{Findings, without_history};
use cpb_conformance::full_load::check_common_keys;
use cpb_conformance::fuzz;
use cpb_conformance::group::Group;
use cpb_conformance::schedules::tell_the_run;
use cpb_conformance::waiting::{Share, Ways};
use cpb_conformance::{Claim, Failure, Strength, life_cycle_suite, record};
use cpb_simulator::World;
use cpb_simulator::results::Outcome;

const SECTION: &str = "format 6.6, 6.7, 7.1, 7.6, 9.5, 11.2 to 11.6; api.md 5.2";
/// The seed of every run: only the order of the events makes one differ from another.
const SEED: u64 = 0x4F52_4445_5253;
/// Group members besides the host when the act begins.
const MEMBERS: usize = 2;
/// The variable that says how many events come in any order, in place of the number of the act.
const EVENTS_VARIABLE: &str = "CPB_EVENTS_IN_ANY_ORDER";
/// More runs than a test takes at any depth that ends in a day: a group whose events do not end.
const MOST_RUNS: usize = 5_000_000;

/// One test.
#[derive(Clone, Copy, Debug)]
struct Case {
    test: &'static str,
    scene: Scene,
    /// How many events come in any order.
    events: usize,
    /// Its share of the runs.
    share: Share,
}

/// How many runs there were.
#[derive(Clone, Copy, Debug, Default)]
struct Counted {
    judged: usize,
    /// Those that broke off, the same as others.
    repeated: usize,
}

impl Case {
    fn depth(self) -> Result<Depth, Failure> {
        let events = match std::env::var(EVENTS_VARIABLE) {
            Ok(text) => text.parse().map_err(|error| format!("{EVENTS_VARIABLE} is {text:?}: {error}"))?,
            Err(_) => self.events,
        };
        // A later group state ends every suspension (api.md A.2), so that this act does not come about beside one.
        Ok(Depth { events, power_losses: 1, has_a_change: self.scene.act != Act::Suspension })
    }

    /// Goes through every order of the share.
    fn go(self) -> Result<(), Failure> {
        let depth = self.depth()?;
        let mut ways = Ways::fewer_than(MOST_RUNS, self.share);
        let (mut findings, mut counted) = (Findings::default(), Counted::default());
        loop {
            ways = self.go_one_way(ways, depth, &mut findings, &mut counted)?;
            if !ways.go_on()? {
                break;
            }
        }
        fuzz::note(&format!("{}: {depth:?}, {counted:?}", self.test));
        findings.fail_if_any(self.test, SEED)
    }

    /// Plays the act with the events in the next order of `ways`, and gives the ways that go on after it.
    fn go_one_way(
        self,
        ways: Ways,
        depth: Depth,
        findings: &mut Findings,
        counted: &mut Counted,
    ) -> Result<Ways, Failure> {
        let mut world = World::new(SEED);
        let mut course = Course::begin(&mut world, self.test, life_cycle_suite(), MEMBERS, self.scene)?;
        let mark = world.mark();
        let orders = Orders::new(ways, depth, course.group.clone());
        orders.arrange(&mut world);
        let performed = course.perform(&mut world, self.test, self.scene.act);
        let (Told { events, is_repeated }, ways) = orders.told(&mut world);
        if is_repeated {
            counted.repeated = counted.repeated.saturating_add(1);
            world.leave_out_the_ending();
            return Ok(ways);
        }
        counted.judged = counted.judged.saturating_add(1);
        let ended = performed.and_then(|_| {
            check_common_keys(&mut world, self.test)?;
            Ok(world.end()?)
        });
        let observed = ended.err().map(|failure| without_history(&failure));
        let is_well = observed.is_none();
        let observed = observed.unwrap_or_else(|| "it came about".to_owned());
        let events = format!("{EVENTS_VARIABLE}={}: {events}: ", depth.events);
        let claim = Claim {
            test: self.test,
            requirements: &[],
            section: SECTION,
            expected: "in whatever order the messages arrive, the records are stored and a device loses its power, the \
                       act comes about, two ready devices that heard each other have common keys, and at rest every device \
                       holds the records of its state",
            strength: Strength::Required,
        };
        if record(&world, claim, &format!("{events}{observed}"), is_well)? == Outcome::Failed {
            world.leave_out_the_ending();
            if findings.add(&self.scene.to_string(), &events, &observed) {
                findings.tell_more(&self.account(&mut world, &course.group, mark)?);
            }
        }
        Ok(ways)
    }

    /// What happened in a run that failed.
    fn account(self, world: &mut World, group: &Group, mark: usize) -> Result<String, Failure> {
        let mut devices = Vec::new();
        for (device, _) in cpb_conformance::schedules::devices(group) {
            devices.push((device, world.key_reference_of(device)?));
        }
        tell_the_run(world, self.test, &devices, &[(mark, format!("{:?}", self.scene.act))])
    }
}

macro_rules! cases {
    ($($name:ident: [$($before:ident)?] $act:ident, $events:literal, $number:literal of $shares:literal;)+) => {
        const CASES: &[Case] = &[$(cases!(@case $name, [$($before)?], $act, $events, $number, $shares)),+];
        $(
            #[test]
            #[ignore = "needs an implementation of include/cpb.h"]
            fn $name() -> Result<(), Failure> {
                cases!(@case $name, [$($before)?], $act, $events, $number, $shares).go()
            }
        )+
    };
    (@case $name:ident, [$($before:ident)?], $act:ident, $events:literal, $number:literal, $shares:literal) => {
        Case {
            test: concat!("tests/conformance/tests/orders_of_events.rs::", stringify!($name)),
            scene: Scene { before: &[$(Act::$before)?], act: Act::$act },
            events: $events,
            share: Share { number: $number - 1, shares: $shares },
        }
    };
}

// The act, after the one in brackets, and how many events come in any order.
cases! {
    orders_of_a_suspension: [] Suspension, 3, 1 of 1;
    orders_of_the_end_of_a_suspension: [Suspension] EndOfSuspension, 3, 1 of 1;
    orders_of_a_transfer: [] Transfer, 3, 1 of 1;
    orders_of_a_removal: [] Removal, 3, 1 of 1;
    orders_of_a_closure_1: [] Closure, 3, 1 of 2;
    orders_of_a_closure_2: [] Closure, 3, 2 of 2;
    orders_of_a_group_state_1: [] NextGroupState, 3, 1 of 4;
    orders_of_a_group_state_2: [] NextGroupState, 3, 2 of 4;
    orders_of_a_group_state_3: [] NextGroupState, 3, 3 of 4;
    orders_of_a_group_state_4: [] NextGroupState, 3, 4 of 4;
    orders_of_new_sessions_1: [] NewSessions, 2, 1 of 2;
    orders_of_new_sessions_2: [] NewSessions, 2, 2 of 2;
    orders_of_an_owner_key_update_1: [] OwnerKeyUpdate, 2, 1 of 3;
    orders_of_an_owner_key_update_2: [] OwnerKeyUpdate, 2, 2 of 3;
    orders_of_an_owner_key_update_3: [] OwnerKeyUpdate, 2, 3 of 3;
    orders_of_a_new_host_1: [] NewHost, 2, 1 of 4;
    orders_of_a_new_host_2: [] NewHost, 2, 2 of 4;
    orders_of_a_new_host_3: [] NewHost, 2, 3 of 4;
    orders_of_a_new_host_4: [] NewHost, 2, 4 of 4;
    orders_of_an_admission_1: [] Admission, 2, 1 of 4;
    orders_of_an_admission_2: [] Admission, 2, 2 of 4;
    orders_of_an_admission_3: [] Admission, 2, 3 of 4;
    orders_of_an_admission_4: [] Admission, 2, 4 of 4;
}

/// Every share of the runs of an act has a test, and all of them have the same depth.
#[test]
fn every_share_of_every_act_has_a_test() {
    let mut shares: BTreeMap<Scene, Vec<Share>> = BTreeMap::new();
    let mut depths: BTreeMap<Scene, usize> = BTreeMap::new();
    for Case { scene, events, share, .. } in CASES {
        shares.entry(*scene).or_default().push(*share);
        assert_eq!(depths.entry(*scene).or_insert(*events), events, "{scene}");
    }
    for (scene, listed) in shares {
        let every: Vec<Share> = (0..listed.len()).map(|number| Share { number, shares: listed.len() }).collect();
        assert_eq!(listed, every, "{scene}");
    }
}
