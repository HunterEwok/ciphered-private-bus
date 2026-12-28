// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every run that built a group ends with a rest, in which each device holds the records of its state and
//! no other and takes its full load (`cpb_conformance::at_rest`). Here the rest is asked for in a group that
//! nothing disturbed, and it has to reach every device: otherwise the ending of another test, which shows no
//! fault, might have looked at nothing.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::at_rest::rest;
use cpb_conformance::full_load::{Load, check_full_load};
use cpb_conformance::group::{begin_member_sessions, group_with_members, step};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::{Failure, life_cycle_suite};
use cpb_simulator::World;
use cpb_simulator::device::DEFAULT_MAX_BOOTSTRAPPING_CODES;

const SEED: u64 = 0x5245_5354;
/// Group members besides the host.
const MEMBERS: usize = 2;
const DEVICES: usize = MEMBERS + 1;
/// From each device to each other.
const WAYS: usize = DEVICES * MEMBERS;
/// How often the group rests in one session: what one rest leaves behind shows in the next.
const RESTS: usize = 3;

/// At rest the host and both group members hold the records of their states, each takes as many transfers as
/// it has places for, the host opens as many codes as it has places for, and new sessions reach everyone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_quiet_group_holds_its_records_and_takes_its_full_load() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/at_rest.rs::a_quiet_group_holds_its_records_and_takes_its_full_load";
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        reaches_everyone(&mut world, TEST)?;
    }
    Ok(())
}

/// The same group rests again and again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_rests_again_and_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/at_rest.rs::a_group_rests_again_and_again";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    for _ in 0..RESTS {
        reaches_everyone(&mut world, TEST)?;
    }
    Ok(())
}

/// The records and the full load of a whole group are looked at.
fn reaches_everyone(world: &mut World, test: &str) -> Result<(), Failure> {
    let devices = rest(world, test, "in a quiet group")?;
    let load = check_full_load(world, test)?;
    let codes = usize::try_from(DEFAULT_MAX_BOOTSTRAPPING_CODES).unwrap_or(usize::MAX);
    let whole = Load { ways: WAYS, receivers: DEVICES, codes, sessions: MEMBERS, receivers_anew: DEVICES };
    step(
        world,
        test,
        "goals 3, 4; format 7.5, 8.1, 9.5; api.md 10",
        "in a quiet group every device is ready, holds the session of the host, may take transfers and has every place \
         free",
        &format!("the records of {devices} devices of {DEVICES}; {load:?}, of {whole:?}"),
        devices == DEVICES && load == whole,
    )
}
