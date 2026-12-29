// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new device whose power failed during its bootstrapping begins it again with the same bootstrapping code (format
//! 8.1, 8.2; api.md 7.2). Its new session has a higher boot count, by which the host tells it from a repeated
//! announcement: whatever it had sent before, the host answers it, and it gets into the group. The code stays its
//! own: another device that begins with it once the first one has answered gets nothing.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    CODE_VALID_SECONDS, admit_held_devices, hosted_group, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::observe::{first_of_kind, relay, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x4245_4749_4E5F;
/// The display names that the two new devices propose.
const FIRST_NAME: &[u8] = b"new device";
const OTHER_NAME: &[u8] = b"another device";

const BOOTSTRAPPED: cpb_event_kind = cpb_event_kind::CPB_EVENT_BOOTSTRAPPED;

/// Which side issued the bootstrapping code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IssuedBy {
    TheHost,
    TheNewDevice,
}

/// How far the bootstrapping had come when the power of the new device failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reached {
    /// The host answered its announcement, and the answer did not arrive.
    HostAnswered,
    /// It answered the host, and that answer did not arrive.
    DeviceAnswered,
    /// Its answer arrived, and the bootstrap packet of the host did not.
    HostTookTheAnswer,
    /// The bootstrap packet arrived, and none of the records it gave was written.
    NothingStored,
}

const REACHED: [Reached; 4] =
    [Reached::HostAnswered, Reached::DeviceAnswered, Reached::HostTookTheAnswer, Reached::NothingStored];

impl Reached {
    /// Whether the host took an answer of the new device: from then on the code is its own (format 8.2).
    const fn has_bound_the_code(self) -> bool {
        matches!(self, Self::HostTookTheAnswer | Self::NothingStored)
    }
}

/// Gives `to` the message of `kind` that is in flight; what else is in flight is lost.
fn hand_over(world: &mut World, kind: cpb_message_kind, to: usize) -> Result<(), Failure> {
    let given: Envelope =
        first_of_kind(world.take_in_flight(), kind).ok_or_else(|| format!("no {kind:?} in flight"))?;
    let _ = world.inject(Participant::Device(to), &given.from_address, given.bytes)?;
    Ok(())
}

/// The new device begins with `code` and comes as far as `reached`; then its power fails and what is in flight is
/// lost.
fn break_off(
    world: &mut World,
    test: &str,
    (host, device): (usize, usize),
    code: &[u8],
    reached: Reached,
) -> Result<(), Failure> {
    let call = world.start_bootstrapping(device, code, FIRST_NAME)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    let _ = relay(world, device, host)?;
    if reached != Reached::HostAnswered {
        hand_over(world, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT, device)?;
    }
    if reached.has_bound_the_code() {
        hand_over(world, cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT, host)?;
    }
    if reached == Reached::NothingStored {
        world.stores_held.push(device);
        hand_over(world, cpb_message_kind::CPB_MESSAGE_PACKET, device)?;
        let waits = world.devices.get(device).is_some_and(|holder| !holder.store.pending().is_empty());
        step(
            world,
            test,
            "format 9.9, C.3; api.md 5.2",
            "a new device that takes the bootstrap packet asks to write what the packet gave it",
            &format!("it asks to write a record: {waits}"),
            waits,
        )?;
    }
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.stores_held.retain(|held| *held != device);
    let _ = world.take_in_flight();
    Ok(())
}

/// Whether `device`, which begins with `code`, is bootstrapped; the network settles.
fn is_bootstrapped_with(
    world: &mut World,
    test: &str,
    device: usize,
    code: &[u8],
    name: &[u8],
) -> Result<bool, Failure> {
    let mark = world.mark();
    let call = world.start_bootstrapping(device, code, name)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    settle_network(world, test)?;
    Ok(reported_kind(world, device, mark, BOOTSTRAPPED))
}

/// One run: how it went, and whether it went as the text says.
fn begins_again(
    test: &str,
    suite: cpb_cipher_suite,
    issued_by: IssuedBy,
    reached: Reached,
) -> Result<(World, String, bool), Failure> {
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, test, suite)?;
    let host = group.host.device;
    let device = new_device(&mut world, test, "new device", suite)?;
    let code = match issued_by {
        IssuedBy::TheHost => {
            let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            issued.code
        }
        IssuedBy::TheNewDevice => {
            let (call, code) = world.issue_device_bootstrapping_code(device)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            let (call, _) = world.accept_bootstrapping_code(host, CODE_VALID_SECONDS, &code)?;
            step_ok(&world, test, "api.md 7.2", call)?;
            code
        }
    };
    break_off(&mut world, test, (host, device), &code, reached)?;
    // Before the answer of the first device the code belongs to nobody yet; one that a new device issued names it.
    let other = if issued_by == IssuedBy::TheHost && reached.has_bound_the_code() {
        let other = new_device(&mut world, test, "another device", suite)?;
        Some((other, is_bootstrapped_with(&mut world, test, other, &code, OTHER_NAME)?))
    } else {
        None
    };
    let call = world.start_device(device, Start::default())?;
    step_ok(&world, test, "api.md 3.1", call)?;
    let boot_count = state_of(&mut world, device)?.boot_count;
    let is_bootstrapped = is_bootstrapped_with(&mut world, test, device, &code, FIRST_NAME)?;
    let admitted = if is_bootstrapped { admit_held_devices(&mut world, test, &mut group)?.len() } else { 0 };
    let state = state_of(&mut world, device)?;
    let is_member = state.role == cpb_role::CPB_ROLE_MEMBER && state.ready;
    let other_got_in = match other {
        Some((other, got_in)) => got_in || state_of(&mut world, other)?.role != cpb_role::CPB_ROLE_OUTSIDE,
        None => false,
    };
    let observed = format!(
        "{suite:?}, code issued by {issued_by:?}, the power failed at {reached:?}: boot count {boot_count}, \
         bootstrapped {is_bootstrapped}, {admitted} devices admitted, role {:?}, ready {}; another device came: {}, \
         was bootstrapped: {other_got_in}",
        state.role,
        state.ready,
        other.is_some()
    );
    Ok((world, observed, is_bootstrapped && is_member && admitted == 1 && !other_got_in))
}

/// The power of a new device fails at each step of its bootstrapping, also once it has answered the host. It starts
/// again and begins with the same code: the host answers it, and the group owner admits it. Another device that
/// begins with the code after the answer of the first gets no answer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_that_lost_its_power_begins_again_with_its_code() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_devices_begin_again.rs::a_new_device_that_lost_its_power_begins_again_with_its_code";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let claim = required(
        TEST,
        &[],
        "format 8.1, 8.2, C.3; api.md 7.2",
        "a new device whose power failed during its bootstrapping, before what makes it a device of the group was \
         stored, starts again and is bootstrapped with the same code under its higher boot count; the group owner \
         admits it and it is a group member; another device that begins with the code once the first one has answered \
         is not bootstrapped",
    );
    let mut failed = Vec::new();
    for suite in suites {
        for (issued_by, reached) in
            [IssuedBy::TheHost, IssuedBy::TheNewDevice].iter().flat_map(|side| REACHED.map(|reached| (*side, reached)))
        {
            let (world, observed, held) = begins_again(TEST, suite, issued_by, reached)?;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
