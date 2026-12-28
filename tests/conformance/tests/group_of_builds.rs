// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group whose devices have different builds of the library (`cpb_conformance::builds`): a host with every part of the
//! interface, and group members with the library of `CPB_MEMBER_LIBRARIES`, such as one that hosts no group or one that
//! is built for little flash. Which parts a build has changes neither the bytes the devices exchange nor what a device
//! does (api.md 2.7), so that the group goes through everything a group of equal devices does. Without the variable
//! every device has the linked library.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::at_rest::rest;
use cpb_conformance::builds::{can_host, share_out};
use cpb_conformance::course::{Act, Course, Scene};
use cpb_conformance::full_load::check_full_load;
use cpb_conformance::observe::supported_suites;
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::World;
use cpb_sys::Library;

const SEED: u64 = 0x4255_494C;
/// A sender and a receiver besides the host, also when there is no further library.
const LEAST_MEMBERS: usize = 2;
/// In the second cycle the group members have changed places.
const CYCLES: usize = 2;

/// Admissions, sessions, transfers, group states, suspensions, an owner key update, a new host where a build can be one,
/// removals and the closure, in every cipher suite; after each cycle every device takes its full load.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_of_different_builds_goes_through_every_act() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/group_of_builds.rs::a_group_of_different_builds_goes_through_every_act";
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        share_out(&mut world, suite)?;
        let libraries = world.libraries.clone();
        let members = libraries.len().max(LEAST_MEMBERS);
        let mut course = Course::begin(&mut world, TEST, suite, members, Scene::A_NEW_GROUP)?;
        for act in std::iter::repeat_n(Act::CYCLE, CYCLES).flatten() {
            let leaving = course.group.members.first().map(|member| member.device).filter(|_| act == Act::Removal);
            course.prepare(&mut world, TEST, act)?;
            if course.has_what_it_takes(act) {
                course.perform(&mut world, TEST, act)?;
            }
            if let Some(device) = leaving {
                world.lose_power(device)?;
                rest(&mut world, TEST, "after a removal")?;
                check_full_load(&mut world, TEST)?;
            }
        }
        course.prepare(&mut world, TEST, Act::Closure)?;
        course.perform(&mut world, TEST, Act::Closure)?;
        let has_a_device = |library: &Library| {
            world.devices.iter().any(|device| device.config.library.unwrap_or(Library::LINKED) == *library)
        };
        let hosting = (0..world.devices.len()).filter(|device| can_host(&world, *device)).count();
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 2.7; format 6 to 9 and 11",
            expected: "devices with every library given form one group that goes through each act",
            strength: Strength::Required,
        };
        let observed = format!(
            "suite 0x{:04X}: {} libraries, {} devices, of which {hosting} have a build that can host",
            suite.0,
            libraries.len(),
            world.devices.len()
        );
        check(&world, claim, &observed, libraries.iter().all(has_a_device))?;
    }
    Ok(())
}
