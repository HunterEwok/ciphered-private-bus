// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How many owner key updates a device makes with no group state between them (format 13.3): as many as it
//! keeps, and always the first one. One more gives `CPB_STATUS_CAPACITY` and changes nothing until the group
//! owner approves a group state of the epoch reached, so that every group copy the device makes is one that a
//! device of the same limits takes (format 11.5).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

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
/// The owner key updates that the devices of a run keep.
const LIMITS: [u32; 3] = [0, 1, 2];
/// The owner key updates that every device makes after a group state, whatever it keeps.
const ALWAYS_MADE: u32 = 1;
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

    /// The owner key updates a device of this run makes with no group state between them.
    fn made_in_a_row(&self) -> u32 {
        self.config.limits.kept_owner_key_updates.max(ALWAYS_MADE)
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

    /// The group owner updates the owner key on `device` as many times as it makes in a row, and once more: the
    /// last one is refused.
    fn updates_up_to_the_limit(&mut self, test: &str, device: usize) -> Result<(), Failure> {
        for number in 1..=self.made_in_a_row() {
            update_owner_key_on(&mut self.world, test, &self.group, device)?;
            settle_network(&mut self.world, test)?;
            let taker = self.copy_is_taken(test, device, &format!("owner key update {number} in a row"))?;
            self.world.lose_power(taker)?;
        }
        self.one_more_is_refused(test, device)
    }

    fn one_more_is_refused(&mut self, test: &str, device: usize) -> Result<(), Failure> {
        let (next, after_next) = recovery_keys(&mut self.world, &self.group)?;
        let participant = Participant::Device(device);
        let copy = saved_group_copy(&self.world, device)?;
        let before = snapshot(&mut self.world, device)?;
        let mark = self.world.mark();
        let call = self.world.update_owner_key(device, &next, &after_next)?;
        let after = snapshot(&mut self.world, device)?;
        let world = &self.world;
        let sent = world.sent_since(participant, mark).len();
        let asked = world.signature_requests_since(participant, mark).len();
        let is_same = before == after && saved_group_copy(world, device)? == copy;
        let is_quiet = world.events_since(participant, mark).is_empty() && sent == 0 && asked == 0;
        check(
            world,
            required(
                test,
                &[],
                "format 13.3; api.md A.1, cpb_core_update_owner_key",
                "an owner key update that is not the first after the group state the device holds in full, and one more \
                 after it than the device keeps, gives CPB_STATUS_CAPACITY: no signature asked for, nothing written or \
                 sent, no event, the snapshot, the records and the group copy unchanged",
            ),
            &format!(
                "keeps {}, update {} in a row on device {device}: {:?}; signatures asked for {asked}; sent {sent}; \
                 events: {}; snapshot, records and group copy unchanged: {is_same}",
                self.config.limits.kept_owner_key_updates,
                self.made_in_a_row().saturating_add(1),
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
}

/// Devices that keep no owner key update, one or two. The host makes as many in a row as it keeps, and one if it
/// keeps none; the next is refused and changes nothing. Once the group owner has approved a group state of the
/// epoch reached the host makes them again. A new device takes the group copy after each step, and the one that
/// becomes the host with it goes by the same rule.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn owner_key_updates_in_a_row_end_where_no_copy_would_be_taken() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/updates_in_a_row.rs::owner_key_updates_in_a_row_end_where_no_copy_would_be_taken";
    const AFTER_AN_APPROVAL: &str = "the approval of a group state";
    for limit in LIMITS {
        let mut run = Run::begin(TEST, limit)?;
        let host = run.group.host.device;
        run.updates_up_to_the_limit(TEST, host)?;
        next_group_state(&mut run.world, TEST, &run.group)?;
        let taker = run.copy_is_taken(TEST, host, AFTER_AN_APPROVAL)?;
        run.world.lose_power(taker)?;
        run.updates_up_to_the_limit(TEST, host)?;
        next_group_state(&mut run.world, TEST, &run.group)?;

        let new_host = run.copy_is_taken(TEST, host, AFTER_AN_APPROVAL)?;
        run.updates_up_to_the_limit(TEST, new_host)?;
        let member = run.as_member(new_host)?;
        approve_on_new_host(&mut run.world, TEST, &mut run.group, &member, FormerHost::Stays)?;
        settle_network(&mut run.world, TEST)?;
        let taker = run.copy_is_taken(TEST, new_host, AFTER_AN_APPROVAL)?;
        run.world.lose_power(taker)?;
        update_owner_key_on(&mut run.world, TEST, &run.group, new_host)?;
        settle_network(&mut run.world, TEST)?;
        let state = state_of(&mut run.world, new_host)?;
        step(
            &run.world,
            TEST,
            "format 11.6, 13.3",
            "the new host, whose group state of the epoch reached the group owner has approved, makes the next owner \
             key update",
            &format!("keeps {limit}: role {:?}, epoch {}", state.role, state.epoch),
            state.role == cpb_role::CPB_ROLE_HOST,
        )?;
    }
    Ok(())
}
