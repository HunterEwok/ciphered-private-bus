// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new device whose bootstrapping broke off while it wrote what the bootstrap packet gave it: every record
//! but that of the Group is written, so the device belongs to no group (api.md 5.2). What is left of that
//! bootstrapping keeps it from nothing: the group owner creates a group on it (api.md 8.2) or makes it the
//! host with a group copy (api.md 8.5), and it starts again from its records at every point of the way.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, HOST_NAME, Member, approve_first_state, hosted_group, new_device, settle_network,
    state_of, step, step_ok,
};
use cpb_conformance::manage::{
    FormerHost, GROUP_COPY_PART, approve_on_new_host, last_group_copy, recovery_keys, update_owner_key_on,
};
use cpb_conformance::observe::{confirm_all_but, confirm_first, confirm_the_others, names_kind, required};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Call, Start, World};
use cpb_sys::{cpb_record_kind, cpb_role};

/// The seed of every run in this file.
const SEED: u64 = 0x4252_4f4b_454e_4f46;
/// More writes than creating a group or taking a group copy asks of a device.
const MOST_WRITES: usize = 32;
/// The display name the new device proposes, and has in the group whose host it becomes.
const PROPOSED_NAME: &[u8] = b"new device";
/// `StorePolicy::failure_one_in` under which every write fails, and that under which none does.
const EVERY_WRITE: u64 = 1;
const NO_WRITE: u64 = 0;

const GROUP: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP;
const SHOWN_GROUP_STATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE;
const WITHOUT_GROUP_STATE: cpb_role = cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE;

/// How the record of the Group was not written in the bootstrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Broken {
    /// The power failed before it.
    PowerLost,
    /// The write failed, and the device started again.
    WriteFailed,
}

/// What the group owner then does on the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    /// Creates a group of its own.
    Creation,
    /// Makes it the host of the group whose host bootstrapped it, with the group copy of it.
    CopyOfTheGroup,
    /// Makes it the host of another group, with the group copy of that one.
    CopyOfAnother,
}

/// When the power fails after that command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fails {
    /// With this many writes and deletions confirmed, the next ones left as the second member says.
    After(usize, AfterPowerLoss),
    /// With everything done but what the device asks of the record of the group state it was shown.
    BeforeTheShownGroupStateIsDeleted,
}

/// One run.
#[derive(Clone, Copy, Debug)]
struct Run {
    broken: Broken,
    then: Then,
    fails: Fails,
}

/// A new device whose bootstrapping broke off, and the group the group owner is to host on it.
struct Ready {
    world: World,
    device: usize,
    /// The group, whose host the device is to become or, in a group created on it, is from the first.
    group: Group,
    /// Whether the device had asked for another write or deletion when the power failed.
    asked: bool,
}

/// A new device takes the bootstrap packet and writes all it asks to but the record of the Group; it starts
/// again and is a device outside a group.
fn broken_off(test: &str, broken: Broken, then: Then) -> Result<Ready, Failure> {
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, "new device", suite)?;
    let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(&world, test, "api.md 7.2, format 8.1", call)?;
    world.store_policy.hold = true;
    let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
    step_ok(&world, test, "api.md 7.2, format 8.2", call)?;
    let asked = confirm_all_but(&mut world, device, GROUP)?;
    step(
        &world,
        test,
        "api.md 5.2, A.3; format 9.9",
        "a new device that takes the bootstrap packet asks to write the record of the Group",
        &format!("asked: {asked}"),
        asked,
    )?;
    if broken == Broken::WriteFailed {
        world.store_policy.failure_one_in = EVERY_WRITE;
        world.answer_picked_stores(device, |pending| names_kind(pending, GROUP))?;
        world.store_policy.failure_one_in = NO_WRITE;
    }
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.store_policy.hold = false;
    confirm_the_others(&mut world, device)?;
    let call = world.start_device(device, Start::default())?;
    step_ok(&world, test, "api.md 3.1, 5.2", call)?;
    settle_network(&mut world, test)?;
    let role = state_of(&mut world, device)?.role;
    step(
        &world,
        test,
        "api.md 5.2, 5.3, A.3",
        "a new device whose record of the Group was not written starts again as a device outside a group",
        &format!("role {role:?}"),
        role == cpb_role::CPB_ROLE_OUTSIDE,
    )?;
    let group = match then {
        Then::Creation => own_group(&mut world, device)?,
        Then::CopyOfTheGroup => group,
        Then::CopyOfAnother => hosted_group(&mut world, test, suite)?,
    };
    Ok(Ready { world, device, group, asked: false })
}

/// The group that its owner is about to create on `device`.
fn own_group(world: &mut World, device: usize) -> Result<Group, Failure> {
    let suite = life_cycle_suite();
    let owner = world.add_owner("owner of the group of the device", suite);
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    let host = Member { device, key, reference, line: 0, name: HOST_NAME.to_vec() };
    Ok(Group { suite, owner, store: None, host, members: Vec::new(), captured: Vec::new(), captured_host: None })
}

/// The command with which the device begins to become the host.
fn command(ready: &mut Ready, then: Then) -> Result<Call, Failure> {
    let Ready { world, device, group, .. } = ready;
    if then == Then::Creation {
        let keys = (world.confirming_key(group.owner, 0)?, world.confirming_key(group.owner, 1)?);
        return Ok(world.create_group(*device, group.suite, &keys.0, &keys.1)?);
    }
    let copy = last_group_copy(world, group)?;
    let (recovery_key, _) = recovery_keys(world, group)?;
    Ok(world.take_group_copy(*device, &copy, GROUP_COPY_PART, &recovery_key)?)
}

/// The device starts from its records as api.md 3.1 says: a host without a group state begins no session and
/// is told the time. Gives the role it then shows.
fn started_again(world: &mut World, test: &str, device: usize) -> Result<cpb_role, Failure> {
    let call = world.prepare_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1, 5.2, 5.3", call)?;
    let call = if state_of(world, device)?.role == WITHOUT_GROUP_STATE {
        world.tell_time(device, world.now)?
    } else {
        world.start_session(device)?
    };
    step_ok(world, test, "api.md 3.1, 5.2, 5.3", call)?;
    settle_network(world, test)?;
    Ok(state_of(world, device)?.role)
}

/// The device becomes the host by the steps that follow the command, and starts again as that host.
fn becomes_the_host(ready: &mut Ready, test: &str, then: Then) -> Result<cpb_role, Failure> {
    let Ready { world, device, group, .. } = ready;
    if then == Then::Creation {
        approve_first_state(world, test, group)?;
    } else {
        update_owner_key_on(world, test, group, *device)?;
        let (key, reference) = (world.device_key(*device)?, world.key_reference_of(*device)?);
        let new_host = Member { device: *device, key, reference, line: 0, name: PROPOSED_NAME.to_vec() };
        approve_on_new_host(world, test, group, &new_host, FormerHost::Stays)?;
        settle_network(world, test)?;
    }
    restart(world, test, *device)?;
    Ok(state_of(world, *device)?.role)
}

/// What came of a run.
struct Came {
    /// The role after the power failed.
    role: cpb_role,
    /// The role after the way to the host was gone to its end, and a restart.
    at_the_end: cpb_role,
}

/// The device gets the command, loses its power as `run` says and starts again; if it then holds no group, or
/// shows itself as a bootstrapped device with the group copy it took, it gets the command again, and goes on to
/// be the host.
fn goes_on(ready: &mut Ready, test: &str, run: Run) -> Result<Came, Failure> {
    ready.world.store_policy.hold = true;
    let call = command(ready, run.then)?;
    step_ok(&ready.world, test, "api.md 8.2, 8.5", call)?;
    let (world, device) = (&mut ready.world, ready.device);
    let (asked, left) = match run.fails {
        Fails::After(count, left) => (confirm_first(world, device, count)?, left),
        Fails::BeforeTheShownGroupStateIsDeleted => {
            (confirm_all_but(world, device, SHOWN_GROUP_STATE)?, AfterPowerLoss::Old)
        }
    };
    ready.asked = asked;
    world.lose_power_choosing(device, |_| left)?;
    world.store_policy.hold = false;
    confirm_the_others(world, device)?;
    let role = started_again(world, test, device)?;
    if role != WITHOUT_GROUP_STATE {
        let call = command(ready, run.then)?;
        step_ok(&ready.world, test, "api.md 8.2, 8.5", call)?;
        settle_network(&mut ready.world, test)?;
        restart(&mut ready.world, test, ready.device)?;
    }
    let at_the_end = becomes_the_host(ready, test, run.then)?;
    Ok(Came { role, at_the_end })
}

/// Whether the role the device shows after the power failed is one its records can give: a host without a
/// group state once every write is confirmed. Before that it may still be outside a group, and with a group
/// copy a bootstrapped device: that keeps its role with a copy beside it (api.md 8.5).
fn is_possible(run: Run, role: cpb_role, asked: bool) -> bool {
    role == WITHOUT_GROUP_STATE
        || (asked
            && (role == cpb_role::CPB_ROLE_OUTSIDE
                || (role == cpb_role::CPB_ROLE_NEW_DEVICE && run.then != Then::Creation)))
}

/// Records what came of a run; gives whether the power had a write to fail at, and the text if it failed.
fn judged(test: &str, run: Run) -> Result<(bool, Option<String>), Failure> {
    let mut ready = broken_off(test, run.broken, run.then)?;
    let came = goes_on(&mut ready, test, run);
    let expected = "a new device whose bootstrapping broke off before the record of the Group was written takes \
                    cpb_core_create_group and cpb_core_take_group_copy as any new device; whatever was confirmed of \
                    what it then asks to write and to delete when its power fails, it starts again with CPB_STATUS_OK, \
                    a host without a group state once all of it is, and takes the first group state approved on it as \
                    the host";
    let asked = ready.asked;
    let (told, held) = match came {
        Ok(came) => (
            format!("role after the start {:?}, at the end {:?}", came.role, came.at_the_end),
            is_possible(run, came.role, asked) && came.at_the_end == cpb_role::CPB_ROLE_HOST,
        ),
        Err(failure) => (format!("{failure:?}"), false),
    };
    let observed = format!("{run:?}: another write or deletion waited {asked}; {told}");
    let claim = required(test, &[], "api.md 3.1, 5.2, 5.3, 8.2, 8.5, A.3; format 11.2, 11.6", expected);
    Ok((asked, (record(&ready.world, claim, &observed, held)? == Outcome::Failed).then_some(observed)))
}

/// The bootstrapping of a new device breaks off with every record written but that of the Group. The group
/// owner then creates a group on it, or gives it a group copy; the power fails after each of the writes and
/// deletions it asks for, after all of them, and before what is left of the bootstrapping is deleted. It starts
/// from its records each time and becomes the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapping_that_broke_off_keeps_no_device_from_hosting() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/interrupted_bootstrapping.rs::a_bootstrapping_that_broke_off_keeps_no_device_from_hosting";
    let mut failed = Vec::new();
    for broken in [Broken::PowerLost, Broken::WriteFailed] {
        for then in [Then::Creation, Then::CopyOfTheGroup, Then::CopyOfAnother] {
            for left in [AfterPowerLoss::Old, AfterPowerLoss::New] {
                for count in 0..MOST_WRITES {
                    let (asked, text) = judged(TEST, Run { broken, then, fails: Fails::After(count, left) })?;
                    failed.extend(text);
                    if !asked {
                        break;
                    }
                }
            }
            let fails = Fails::BeforeTheShownGroupStateIsDeleted;
            failed.extend(judged(TEST, Run { broken, then, fails })?.1);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
