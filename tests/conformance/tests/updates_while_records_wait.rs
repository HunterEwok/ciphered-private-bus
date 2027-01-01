// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A device that took a change of its group records it before the change is in force, and holds no second one
//! meanwhile: an owner key update that comes before that is discarded with `CPB_CHECK_CAPACITY` and changes nothing
//! (format 6.5; api.md A.5). Once the records are written, the device takes the same update. The records are written
//! one at a time, and a run of its own gives the update after each number of them.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, OwnerKeys, owner_held_group_with_a_member};
use cpb_conformance::group::{settle_network, state_of, step, step_ok};
use cpb_conformance::json::Value;
use cpb_conformance::manage::{Change, approve_in_flight, update_owner_key_in_flight};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::states::{discard_claim, done_in_place_of_a_discard};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5550_4441_5445_5741;
/// The address that owner key updates come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The display name of the group in the group state that the device takes.
const TAKEN_NAME: &[u8] = b"taken group";
/// More messages than a change of a group of two gives rise to.
const MOST_MESSAGES: usize = 1000;
/// The records that a host writes of what is approved on it before it takes that.
const BEFORE_IT_TAKES: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_APPROVED_CHANGE, cpb_record_kind::CPB_RECORD_GROUP_COPY];

/// The change whose records wait, and who took it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// The host: an owner key update from the network.
    UpdateByTheHost,
    /// A group member: the same.
    UpdateByAMember,
    /// The host: an owner key update that was approved on it.
    ApprovedUpdate,
    /// The host: a group state that was approved on it.
    ApprovedState,
    /// A group member: that group state from the host.
    StateByAMember,
}

impl Taken {
    const ALL: [Self; 5] =
        [Self::UpdateByTheHost, Self::UpdateByAMember, Self::ApprovedUpdate, Self::ApprovedState, Self::StateByAMember];

    /// Whether the change is an owner key update, after which an update of the Group before it is another one.
    const fn is_an_update(self) -> bool {
        matches!(self, Self::UpdateByTheHost | Self::UpdateByAMember | Self::ApprovedUpdate)
    }

    const fn is_by_a_member(self) -> bool {
        matches!(self, Self::UpdateByAMember | Self::StateByAMember)
    }
}

/// The owner key update that comes meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coming {
    /// Of the Group in which the owner keys stand after the change.
    Next,
    /// Another one of the Group before the change.
    Rival,
}

/// A device that took a change, whose records wait.
struct Recording {
    world: World,
    captured: Captured,
    owner: OwnerKeys,
    device: usize,
    /// The epoch and the group state number before the change.
    before: (u16, u32),
    /// An owner key update of the Group before the change, other than one that is the change.
    rival: Vec<u8>,
}

impl Recording {
    fn new(test: &str, suite: cpb_cipher_suite, taken: Taken) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner, member) = owner_held_group_with_a_member(&mut world, test, &captured, suite)?;
        settle_network(&mut world, test)?;
        let device = if taken.is_by_a_member() { member.device } else { group.host.device };
        let mut recording = Self { world, captured, owner, device, before: (0, 0), rival: Vec::new() };
        recording.before = recording.shown()?;
        recording.rival = recording.update(false)?;
        recording.world.stores_held.push(device);
        match taken {
            Taken::UpdateByTheHost | Taken::UpdateByAMember => {
                let update = recording.update(true)?;
                let call = recording.world.inject(Participant::Device(device), OWNER_ADDRESS, update)?;
                step_ok(&recording.world, test, "format 6.5", call)?;
            }
            Taken::ApprovedUpdate => update_owner_key_in_flight(&mut recording.world, test, &group)?,
            Taken::ApprovedState | Taken::StateByAMember => {
                approve_in_flight(&mut recording.world, test, &group, &[Change::GroupName(TAKEN_NAME)])?;
            }
        }
        if taken == Taken::StateByAMember {
            let _ = recording.world.run_messages(MOST_MESSAGES)?;
        }
        while recording.waiting()?.first().is_some_and(|(_, kind)| BEFORE_IT_TAKES.contains(kind)) {
            recording.writes_one()?;
        }
        Ok(recording)
    }

    /// The owner key update of the Group that the key store holds; with `advances` it then holds the next one.
    fn update(&self, advances: bool) -> Result<Vec<u8>, Failure> {
        self.captured.owner_message(&self.owner, "owner_key_update", [("advance", Value::Bool(advances))])
    }

    fn shown(&mut self) -> Result<(u16, u32), Failure> {
        let state = state_of(&mut self.world, self.device)?;
        Ok((state.epoch, state.group_state_number))
    }

    /// The store requests that wait, oldest first, each with the kind of its record.
    fn waiting(&self) -> Result<Vec<(u32, cpb_record_kind)>, Failure> {
        let store = &self.world.devices.get(self.device).ok_or("no such device")?.store;
        Ok(store.pending().iter().map(|request| (request.store_id, cpb_record_kind(request.name.kind))).collect())
    }

    /// The oldest of them is carried out.
    fn writes_one(&mut self) -> Result<(), Failure> {
        let oldest = self.waiting()?.first().ok_or("the device asks to store nothing")?.0;
        Ok(self.world.answer_picked_stores(self.device, |request| request.store_id == oldest)?)
    }
}

/// The host or a group member took an owner key update or a group state, and writes its records one after another. As
/// long as the change is not in force, it discards every other owner key update, one of the Group that the change leads
/// to or one of the Group before it, and changes nothing. With every record written it takes the one that follows,
/// unless the change is an update that was approved on the host: that one leads to keys of its own.
///
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_takes_no_update_while_it_records_a_change() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/updates_while_records_wait.rs::a_device_takes_no_update_while_it_records_a_change";
    let suite = run_suite(TEST)?;
    let mut failed = Vec::new();
    for taken in Taken::ALL {
        for coming in [Coming::Next, Coming::Rival] {
            if coming == Coming::Rival && !taken.is_an_update() {
                continue;
            }
            let mut given = 0;
            while let Some(wrong) = given_after(TEST, (suite, taken, coming), given)? {
                failed.extend(wrong);
                given += 1;
            }
            step(
                &World::new(SEED),
                TEST,
                "format 6.5; api.md 5.2",
                "a device that took a change of its group shows it only once records of it are written",
                &format!("{suite:?}, {taken:?}: updates given before that {given}"),
                given > 0,
            )?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Gives the device an owner key update after `written` records of the change, and what was wrong; none if the change
/// is in force by then.
fn given_after(
    test: &str,
    (suite, taken, coming): (cpb_cipher_suite, Taken, Coming),
    written: usize,
) -> Result<Option<Vec<String>>, Failure> {
    let mut recording = Recording::new(test, suite, taken)?;
    for _ in 0..written {
        recording.writes_one()?;
    }
    if recording.shown()? != recording.before {
        return Ok(None);
    }
    let what = format!("{suite:?}, {taken:?}, {coming:?}, given after {written} records");
    let update = if coming == Coming::Next { recording.update(false)? } else { recording.rival.clone() };
    let (device, waiting) = (recording.device, recording.waiting()?);
    let claim = discard_claim(
        test,
        &["R-016"],
        "format 3.3, 6.5; api.md A.5",
        "a device that still records a change of its group discards another owner key update: CPB_STATUS_DISCARDED, the \
         log names CPB_CHECK_CAPACITY, nothing sent, stored or reported",
    );
    let world = &mut recording.world;
    let message = (OWNER_ADDRESS, update.clone());
    let mut wrong = Vec::new();
    if let Some(done) = done_in_place_of_a_discard(world, claim, device, message, cpb_check::CPB_CHECK_CAPACITY)? {
        wrong.push(format!("{what}, {waiting:?} wait: {done}"));
    }
    world.stores_held.clear();
    world.answer_held_stores(device)?;
    settle_network(world, test)?;
    if taken == Taken::ApprovedUpdate || coming == Coming::Rival {
        return Ok(Some(wrong));
    }
    let epoch = state_of(world, device)?.epoch;
    let call = world.inject(Participant::Device(device), OWNER_ADDRESS, update)?;
    settle_network(world, test)?;
    let after = state_of(world, device)?.epoch;
    let observed = format!("{what}, and again with all written: {:?}; epoch {epoch} then {after}", call.status);
    let held = call.status == cpb_status::CPB_STATUS_OK && after == epoch.saturating_add(1);
    let claim = required(
        test,
        &["R-016"],
        "format 6.5; api.md 4.1, 5.2",
        "once the records of the change are written, the device takes the owner key update it discarded before: \
         CPB_STATUS_OK, and it is in the next epoch",
    );
    if record(world, claim, &observed, held)? == Outcome::Failed {
        wrong.push(observed);
    }
    Ok(Some(wrong))
}
