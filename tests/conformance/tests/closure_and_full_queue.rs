// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host takes the group closure while its application has left events in the core (format 6.6; api.md 5.3, 7.1,
//! 10). With room for one event more it reports `CPB_EVENT_GROUP_CLOSED` and is a host after the closure at once; with
//! no room left it stays the host until the application has taken the events, and then it is one too. No event of
//! those that waited is lost, and the closure is reported once.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{hosted_group_with, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::group_closure;
use cpb_conformance::observe::required;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x434C_4F53_4546_554C;
/// How many outputs the core of the host holds.
const PLACES: u32 = 6;
/// How long each bootstrapping code is valid, in seconds.
const VALID_SECONDS: u32 = 600;
/// The transport address the group closure comes from.
const OWNER_ADDRESS: &[u8] = b"group owner";
const CODE_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED;
const GROUP_CLOSED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_CLOSED;

/// When the events come that the application leaves in the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filled {
    /// Before the group closure comes.
    Before,
    /// While the record of the group closure waits for its confirmation.
    Meanwhile,
}

/// The host closes a code for each place that is to be taken: each gives an event, which stays in the core.
fn fill(world: &mut World, test: &str, host: usize, codes: &[u32]) -> Result<(), Failure> {
    world.devices.get_mut(host).ok_or("no such device")?.leaves_events = true;
    for code in codes {
        let call = world.revoke_bootstrapping_code(host, *code)?;
        step_ok(world, test, "api.md 7.2", call)?;
    }
    Ok(())
}

/// Events take every place for outputs of the host but some, and it takes the group closure: with one place left it
/// closes at once, and with none only when the application has taken the events.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_closes_as_soon_as_it_has_room_to_report_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/closure_and_full_queue.rs::a_host_closes_as_soon_as_it_has_room_to_report_it";
    let mut failed = Vec::new();
    for (filled, left) in [Filled::Before, Filled::Meanwhile].into_iter().flat_map(|filled| [(filled, 0), (filled, 1)])
    {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(life_cycle_suite());
        config.limits.max_queued_outputs = PLACES;
        config.limits.max_bootstrapping_codes = PLACES;
        let group = hosted_group_with(&mut world, TEST, config)?;
        let (host, participant) = (group.host.device, Participant::Device(group.host.device));
        let closure = group_closure(&mut world, TEST, &group)?;
        let mut codes = Vec::new();
        for _ in left..PLACES {
            let (call, issued) = world.issue_bootstrapping_code(host, VALID_SECONDS, None)?;
            step_ok(&world, TEST, "api.md 7.2", call)?;
            codes.push(issued.code_id);
        }
        let mark = world.mark();
        if filled == Filled::Before {
            fill(&mut world, TEST, host, &codes)?;
        }
        world.stores_held.push(host);
        let call = world.inject(participant, OWNER_ADDRESS, closure)?;
        step_ok(&world, TEST, "api.md 4.1, 8.4", call)?;
        let asked = world.stores_asked_since(participant, mark);
        step(
            &world,
            TEST,
            "format 6.6, api.md 5.2",
            "a host that takes the group closure asks to store it, whether or not it has room to report it",
            &format!("{filled:?}, {left} places left: asked to store {asked:?}"),
            asked.iter().any(|(name, _)| name.kind == cpb_record_kind::CPB_RECORD_GROUP_CLOSURE.0),
        )?;
        if filled == Filled::Meanwhile {
            fill(&mut world, TEST, host, &codes)?;
        }
        world.stores_held.clear();
        world.answer_held_stores(host)?;
        let full = state_of(&mut world, host)?.role;
        world.devices.get_mut(host).ok_or("no such device")?.leaves_events = false;
        world.settle(participant)?;
        settle_network(&mut world, TEST)?;
        let emptied = state_of(&mut world, host)?.role;
        let events: Vec<_> = world.events_since(participant, mark).iter().map(|event| event.kind).collect();
        let count = |kind| events.iter().filter(|event| **event == kind).count();
        let is_right = |closed| if closed { cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE } else { cpb_role::CPB_ROLE_HOST };
        let observed = format!(
            "{filled:?}, {left} places left: role {full:?}, once the events are taken {emptied:?}; events {events:?} for \
             {} codes",
            codes.len()
        );
        let held = full == is_right(left > 0)
            && emptied == is_right(true)
            && count(CODE_CLOSED) == codes.len()
            && count(GROUP_CLOSED) == 1;
        let claim = required(
            TEST,
            &[],
            "format 3.5, 6.6; api.md 5.3, 7.1, 10, A.2",
            "a host whose stored group closure waits for room to report it is still the host; with room for one event it \
             is CPB_ROLE_HOST_AFTER_CLOSURE at once, with none once the application has taken the events; it reports \
             every event before it, and CPB_EVENT_GROUP_CLOSED once",
        );
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
