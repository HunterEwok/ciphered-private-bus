// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How many owner key updates a device makes with no group state between them (format 13.3). Counted from the
//! group state that the device holds in full, a host makes one fewer than it keeps, so that a device that becomes
//! the host with its last group copy has room for the update of its own (format 11.6). One more gives
//! `CPB_STATUS_CAPACITY` and changes nothing until the group owner approves a group state of the epoch reached.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    Group, Member, event_kinds, hosted_group_with, new_device_with, next_group_state, settle_network, state_of, step,
};
use cpb_conformance::manage::{
    FormerHost, approve_on_new_host, give_group_copy, recovery_keys, saved_group_copy, update_owner_key_on,
};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::states::snapshot;
use cpb_conformance::{Failure, check};
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4B45_5054_5550_4454;
/// The owner key updates that the devices of a run keep: the fewest a host can be made with, and one more.
const LIMITS: [u32; 2] = [2, 3];
/// The update of a device that becomes the host with a group copy, for which every other device leaves room.
const OF_A_NEW_HOST: u32 = 1;
/// The display name of the device that becomes the host.
const NEW_HOST_NAME: &[u8] = b"new host";

/// A group whose devices all have the same limits.
struct Run {
    world: World,
    group: Group,
    config: DeviceConfig,
}

impl Run {
    fn begin(test: &str, limit: u32) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(run_suite(test)?);
        config.limits.kept_owner_key_updates = limit;
        let group = hosted_group_with(&mut world, test, config.clone())?;
        Ok(Self { world, group, config })
    }

    /// The owner key updates a host of this run makes with no group state between them.
    const fn made_by_a_host(&self) -> u32 {
        self.config.limits.kept_owner_key_updates.saturating_sub(OF_A_NEW_HOST)
    }

    /// A new device takes the group copy that `device` gave last and is a host without a group state in the epoch
    /// of `device`; gives its position.
    fn copy_is_taken(&mut self, test: &str, device: usize, after: &str) -> Result<usize, Failure> {
        let copy = saved_group_copy(&self.world, device)?;
        let taker = new_device_with(&mut self.world, test, "taker of the group copy", self.config.clone())?;
        give_group_copy(&mut self.world, test, &self.group, taker, &copy)?;
        settle_network(&mut self.world, test)?;
        let epoch = state_of(&mut self.world, device)?.epoch;
        let state = state_of(&mut self.world, taker)?;
        step(
            &self.world,
            test,
            "format 11.5, 13.3; api.md 8.5",
            "a new device takes the group copy of a device with the same limits, made after each owner key update and \
             each approval, and is a host without a group state in the epoch of the copy",
            &format!(
                "keeps {}, after {after}: role {:?}, epoch {} of {epoch}",
                self.config.limits.kept_owner_key_updates, state.role, state.epoch
            ),
            state.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE && state.epoch == epoch,
        )?;
        Ok(taker)
    }

    /// The group owner updates the owner key on `device` `count` times with no group state between, and once more,
    /// which is refused.
    fn updates_until_refused(&mut self, test: &str, device: usize, count: u32) -> Result<(), Failure> {
        for number in 1..=count {
            update_owner_key_on(&mut self.world, test, &self.group, device)?;
            settle_network(&mut self.world, test)?;
            let taker = self.copy_is_taken(test, device, &format!("owner key update {number} in a row"))?;
            self.world.lose_power(taker)?;
        }
        self.one_more_is_refused(test, device, &format!("after {count} on it"))
    }

    fn one_more_is_refused(&mut self, test: &str, device: usize, when: &str) -> Result<(), Failure> {
        let (next, after_next) = recovery_keys(&mut self.world, &self.group)?;
        let participant = Participant::Device(device);
        let copy = saved_group_copy(&self.world, device).ok();
        let before = snapshot(&mut self.world, device)?;
        let mark = self.world.mark();
        let call = self.world.update_owner_key(device, &next, &after_next)?;
        let after = snapshot(&mut self.world, device)?;
        let world = &self.world;
        let sent = world.sent_since(participant, mark).len();
        let asked = world.signature_requests_since(participant, mark).len();
        let is_same = before == after && saved_group_copy(world, device).ok() == copy;
        let is_quiet = world.events_since(participant, mark).is_empty() && sent == 0 && asked == 0;
        check(
            world,
            required(
                test,
                &[],
                "format 13.3; api.md A.1, cpb_core_update_owner_key",
                "after the group state the device holds in full, an owner key update past those the device keeps, on a \
                 device that has made none since it took a group copy, or past one fewer, on any other device, gives \
                 CPB_STATUS_CAPACITY: no signature asked for, nothing written or sent, no event, the snapshot, the \
                 records and the group copy unchanged",
            ),
            &format!(
                "keeps {}, one more on device {device} {when}: {:?}; signatures asked for {asked}; sent {sent}; \
                 events: {}; snapshot, records and group copy unchanged: {is_same}",
                self.config.limits.kept_owner_key_updates,
                call.status,
                event_kinds(world, participant, mark)
            ),
            call.status == cpb_status::CPB_STATUS_CAPACITY && is_same && is_quiet,
        )
    }

    /// The device at `device`, outside the group, as the member it is to be.
    fn as_member(&mut self, device: usize) -> Result<Member, Failure> {
        let (key, reference) = (self.world.device_key(device)?, self.world.key_reference_of(device)?);
        Ok(Member { device, key, reference, line: 0, name: NEW_HOST_NAME.to_vec() })
    }

    /// The group owner approves a group state on `new_host`, which is then the host of the group.
    fn becomes_the_host(&mut self, test: &str, new_host: usize) -> Result<(), Failure> {
        let member = self.as_member(new_host)?;
        approve_on_new_host(&mut self.world, test, &mut self.group, &member, FormerHost::Stays)?;
        settle_network(&mut self.world, test)?;
        let state = state_of(&mut self.world, new_host)?;
        step(
            &self.world,
            test,
            "format 11.6, 13.3",
            "the device on which the group owner approves a group state of the epoch reached is the host",
            &format!("role {:?}, epoch {}", state.role, state.epoch),
            state.role == cpb_role::CPB_ROLE_HOST,
        )
    }
}

/// A host makes one owner key update fewer in a row than it keeps; the next is refused and changes nothing. Once
/// the group owner has approved a group state of the epoch reached it makes as many again. A new device takes the
/// group copy after each of them. One that becomes the host with the copy of a group state alone makes as many as
/// the host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn owner_key_updates_in_a_row_leave_room_for_one_on_a_new_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/updates_in_a_row.rs::owner_key_updates_in_a_row_leave_room_for_one_on_a_new_host";
    for limit in LIMITS {
        let mut run = Run::begin(TEST, limit)?;
        let host = run.group.host.device;
        let count = run.made_by_a_host();
        run.updates_until_refused(TEST, host, count)?;
        next_group_state(&mut run.world, TEST, &run.group)?;
        run.updates_until_refused(TEST, host, count)?;
        next_group_state(&mut run.world, TEST, &run.group)?;

        let new_host = run.copy_is_taken(TEST, host, "the approval of a group state")?;
        run.updates_until_refused(TEST, new_host, count)?;
        run.becomes_the_host(TEST, new_host)?;
        run.updates_until_refused(TEST, new_host, count)?;
    }
    Ok(())
}

/// A host is lost after as many owner key updates in a row as it makes. A new device takes its last group copy,
/// makes the update of its own, for which the host left room, also after a restart, and no other, before and after
/// another restart; with a group state approved on it, it is the host and makes as many as the lost one.
///
/// The group copy it gives before that group state has as many updates as a device keeps: another new device takes
/// it, but makes no update.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_whose_host_is_lost_after_its_last_update_gets_a_new_one() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/updates_in_a_row.rs::a_group_whose_host_is_lost_after_its_last_update_gets_a_new_one";
    for limit in LIMITS {
        let mut run = Run::begin(TEST, limit)?;
        let host = run.group.host.device;
        let count = run.made_by_a_host();
        run.updates_until_refused(TEST, host, count)?;
        let new_host = run.copy_is_taken(TEST, host, "the last owner key update of the host")?;
        run.world.lose_power(host)?;

        restart(&mut run.world, TEST, new_host)?;
        update_owner_key_on(&mut run.world, TEST, &run.group, new_host)?;
        settle_network(&mut run.world, TEST)?;
        run.one_more_is_refused(TEST, new_host, "after the update of its own")?;
        restart(&mut run.world, TEST, new_host)?;
        run.one_more_is_refused(TEST, new_host, "after the update of its own and a restart")?;

        let another = run.copy_is_taken(TEST, new_host, "the update on the new host")?;
        run.one_more_is_refused(TEST, another, "with a group copy that has as many updates as it keeps")?;
        run.world.lose_power(another)?;

        run.becomes_the_host(TEST, new_host)?;
        run.updates_until_refused(TEST, new_host, count)?;
    }
    Ok(())
}
