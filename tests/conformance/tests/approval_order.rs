// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The order in which the host takes what the group owner approved on it (format 11.3, 11.4; api.md
//! 8.3, 8.4), for the first group state of a group, a later group state and an owner key update:
//! meanwhile the device begins nothing else, and wherever the power fails it either has nothing of
//! the approval or gives the same group copy again and goes on from there.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::core_commands::{Arguments, Command, Refusal, refuses};
use cpb_conformance::group::{
    Group, created_group, draft_first_state, event_kinds, group_with_members, settle_network, state_of, step_ok,
};
use cpb_conformance::manage::{approve_draft, owner_moved, recovery_keys};
use cpb_conformance::observe::{asked_to_write, reported_kind, required};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::Call;
use cpb_simulator::owner::OwnerAnswer;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4150_5052_4f56_414c;
/// The display name the group owner gives the group in the draft it approves.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// The group members beside the host.
const MEMBERS: usize = 1;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;

/// What the group owner approves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Approved {
    /// The first group state, on a host without a group state.
    FirstGroupState,
    /// A later group state.
    NextGroupState,
    /// An owner key update.
    OwnerKeyUpdate,
}

impl Approved {
    const ALL: [Self; 3] = [Self::FirstGroupState, Self::NextGroupState, Self::OwnerKeyUpdate];

    /// The event with which the device tells the application that it took it.
    const fn event(self) -> cpb_event_kind {
        match self {
            Self::FirstGroupState | Self::NextGroupState => cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
            Self::OwnerKeyUpdate => cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
        }
    }
}

/// How far an approval got: what the device asks for and waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The owner signature.
    Signature,
    /// The write of what was approved.
    ApprovedChange,
    /// The write of the group copy.
    GroupCopy,
}

impl Stage {
    const ALL: [Self; 3] = [Self::Signature, Self::ApprovedChange, Self::GroupCopy];
}

/// Where the group stands: the epoch and the group state number a device shows.
type Place = (u16, u32);

/// A device on which the group owner approves something, and what was before.
struct Scene {
    world: World,
    group: Group,
    device: usize,
    approved: Approved,
    before: Place,
    role_before: cpb_role,
}

fn place_of(world: &mut World, device: usize) -> Result<Place, Failure> {
    let state = state_of(world, device)?;
    Ok((state.epoch, state.group_state_number))
}

impl Scene {
    fn new(test: &str, approved: Approved) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let suite = life_cycle_suite();
        let group = match approved {
            Approved::FirstGroupState => created_group(&mut world, test, suite)?,
            Approved::NextGroupState | Approved::OwnerKeyUpdate => {
                group_with_members(&mut world, test, suite, MEMBERS)?
            }
        };
        let device = group.host.device;
        let before = place_of(&mut world, device)?;
        let role_before = state_of(&mut world, device)?.role;
        Ok(Self { world, group, device, approved, before, role_before })
    }

    /// The group owner approves; it signs, and the application confirms writes, at once or, with
    /// `hold`, when the test says.
    fn approve(&mut self, test: &str, hold: bool) -> Result<Call, Failure> {
        let Self { world, group, device, approved, .. } = self;
        match approved {
            Approved::FirstGroupState => draft_first_state(world, test, *device)?,
            Approved::NextGroupState => {
                let call = world.draft_begin(*device)?;
                step_ok(world, test, "api.md 8.3", call)?;
                let call = world.draft_set_group_name(*device, NEW_GROUP_NAME)?;
                step_ok(world, test, "api.md 8.3", call)?;
            }
            Approved::OwnerKeyUpdate => {}
        }
        let owner = world.owners.get_mut(group.owner).ok_or("the group has no owner")?;
        owner.answer = if hold { OwnerAnswer::Hold } else { OwnerAnswer::Sign };
        world.store_policy.hold = hold;
        let (next, after_next) = recovery_keys(world, group)?;
        Ok(match approved {
            Approved::FirstGroupState | Approved::NextGroupState => approve_draft(world, group, *device)?,
            Approved::OwnerKeyUpdate => world.update_owner_key(*device, &next, &after_next)?,
        })
    }

    /// Brings an approval begun with `hold` from the stage before to `stage`.
    fn advance_to(&mut self, stage: Stage) -> Result<(), Failure> {
        match stage {
            Stage::Signature => {}
            Stage::ApprovedChange => {
                while !self.world.held_signatures.is_empty() {
                    let (asker, request) = self.world.held_signatures.remove(0);
                    self.world.sign_held(asker, &request)?;
                }
            }
            Stage::GroupCopy => {
                self.world.answer_picked_stores(self.device, |pending| pending.name.kind == APPROVED_CHANGE.0)?;
            }
        }
        Ok(())
    }

    /// What the device asks for at `stage` and only then: the owner signature, the approved change,
    /// the group copy.
    fn asks_as(&self, stage: Stage) -> bool {
        let asks = [
            !self.world.held_signatures.is_empty(),
            asked_to_write(&self.world, self.device, APPROVED_CHANGE).is_some(),
            asked_to_write(&self.world, self.device, GROUP_COPY).is_some(),
        ];
        asks == Stage::ALL.map(|each| each == stage)
    }

    /// Whether the device and the group member stand where they stood before the approval, and the
    /// device reported no taking since `mark`.
    fn nothing_taken(&mut self, mark: usize) -> Result<bool, Failure> {
        let mut places = vec![place_of(&mut self.world, self.device)?];
        for member in self.group.members.clone() {
            places.push(place_of(&mut self.world, member.device)?);
        }
        Ok(places.iter().all(|place| *place == self.before)
            && !reported_kind(&self.world, self.device, mark, self.approved.event()))
    }

    /// Whether the device took what was approved, as the host, and brought the group member to it: a group
    /// state has the number after the one before, also when an approval of that number was lost.
    fn taken(&mut self) -> Result<bool, Failure> {
        let state = state_of(&mut self.world, self.device)?;
        let place = (state.epoch, state.group_state_number);
        let moved = match self.approved {
            Approved::FirstGroupState | Approved::NextGroupState => {
                place == (self.before.0, self.before.1.saturating_add(1))
            }
            Approved::OwnerKeyUpdate => place.0 == self.before.0.saturating_add(1),
        };
        let mut followed = true;
        for member in self.group.members.clone() {
            followed &= place_of(&mut self.world, member.device)? == place;
        }
        Ok(moved && followed && state.role == cpb_role::CPB_ROLE_HOST)
    }

    /// Starts the device, whose role was `role` when the power failed, again from the records it has,
    /// with the write of a group copy left unconfirmed; tells it the time, as a host without a group
    /// state needs it.
    fn start_again(&mut self, test: &str, role: cpb_role) -> Result<(), Failure> {
        self.world.held_signatures.clear();
        self.world.store_policy.hold = false;
        self.world.owners.get_mut(self.group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Sign;
        self.world.left_unconfirmed = vec![(self.device, GROUP_COPY)];
        // A host without a group state begins no session until it takes one (api.md 8.3).
        let call = if role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE {
            self.world.prepare_device(self.device, Start::default())?
        } else {
            self.world.start_device(self.device, Start::default())?
        };
        step_ok(&self.world, test, "api.md 3.1, 8.3", call)?;
        let now = self.world.now;
        let call = self.world.tell_time(self.device, now)?;
        step_ok(&self.world, test, "api.md 4.2, 8.3", call)?;
        settle_network(&mut self.world, test)
    }
}

/// While something the group owner approved is not yet taken, the device begins no draft, no owner
/// key update and no group closure: each gives `CPB_STATUS_WRONG_STATE` and changes nothing, while the
/// owner signature is asked for, while what was approved is being stored and while the group copy is
/// being saved. In each the device asks for that alone, sends nothing and takes nothing; then it
/// takes what was approved, and a draft begins again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn nothing_else_begins_until_the_approved_change_is_taken() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/approval_order.rs::nothing_else_begins_until_the_approved_change_is_taken";
    const REFUSED: [Command; 3] = [Command::DraftBegin, Command::UpdateOwnerKey, Command::SignGroupClosure];
    let mut failed = Vec::new();
    for approved in Approved::ALL {
        let mut scene = Scene::new(TEST, approved)?;
        let (recovery_key, new_recovery_key) = recovery_keys(&mut scene.world, &scene.group)?;
        let given = Arguments { recovery_key, new_recovery_key, ..Arguments::of_no_device(scene.group.suite) };
        let mark = scene.world.mark();
        let call = scene.approve(TEST, true)?;
        step_ok(&scene.world, TEST, "api.md 8.3, 8.4", call)?;
        for stage in Stage::ALL {
            scene.advance_to(stage)?;
            let (asks, nothing_taken) = (scene.asks_as(stage), scene.nothing_taken(mark)?);
            let sent = scene.world.sent_since(Participant::Device(scene.device), mark).len();
            let expected = "the device asks for the owner signature, then to store CPB_RECORD_APPROVED_CHANGE, then \
                            to store CPB_RECORD_GROUP_COPY, each only once the one before is given or confirmed; until \
                            the last is confirmed it sends nothing and takes nothing of what was approved";
            let observed = format!(
                "{approved:?}, {stage:?}: asks for it alone {asks}; sent {sent}; nothing taken {nothing_taken}"
            );
            let held = asks && sent == 0 && nothing_taken;
            let claim = required(TEST, &[], "format 11.3, 11.4; api.md 8.3, 8.4", expected);
            if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
            for command in REFUSED {
                let expected = format!(
                    "{approved:?}, {stage:?}: {} returns CPB_STATUS_WRONG_STATE and changes nothing",
                    command.function()
                );
                let claim = required(TEST, &[], "format 11.3, 11.4; api.md 8.3, 8.4", &expected);
                let refusal = Refusal::Status(cpb_status::CPB_STATUS_WRONG_STATE);
                if !refuses(&mut scene.world, claim, scene.device, command, &given, refusal)? {
                    failed.push(format!("{expected}: it did not"));
                }
            }
        }
        scene.world.store_policy.hold = false;
        scene.world.answer_held_stores(scene.device)?;
        settle_network(&mut scene.world, TEST)?;
        let taken = scene.taken()?;
        let draft = scene.world.draft_begin(scene.device)?.status;
        let expected = "once the group copy is saved the device takes what was approved and brings its group member to \
                        it; cpb_core_draft_begin then returns CPB_STATUS_OK";
        let observed = format!("{approved:?}: taken {taken}; cpb_core_draft_begin {draft:?}");
        let held = taken && draft == cpb_status::CPB_STATUS_OK;
        let claim = required(TEST, &[], "format 11.3, 11.4; api.md 8.3, 8.4", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Where the power fails, and what became of the write that waited then.
const CUTS: [(Stage, AfterPowerLoss); 5] = [
    (Stage::Signature, AfterPowerLoss::Old),
    (Stage::ApprovedChange, AfterPowerLoss::Old),
    (Stage::ApprovedChange, AfterPowerLoss::New),
    (Stage::GroupCopy, AfterPowerLoss::Old),
    (Stage::GroupCopy, AfterPowerLoss::New),
];

/// The power fails before what was approved is stored: the device started again has nothing of it, no
/// draft either; the group owner approves again, a group state under the same number, and it is taken.
fn left_nothing(scene: &mut Scene, test: &str, mark: usize) -> Result<(bool, String), Failure> {
    let copy_asked = asked_to_write(&scene.world, scene.device, GROUP_COPY).is_some();
    let as_before = scene.nothing_taken(mark)? && state_of(&mut scene.world, scene.device)?.role == scene.role_before;
    let draft_lost = scene.approved == Approved::OwnerKeyUpdate
        || approve_draft(&mut scene.world, &scene.group, scene.device)?.status == cpb_status::CPB_STATUS_WRONG_STATE;
    scene.world.left_unconfirmed.clear();
    let again = scene.approve(test, false)?;
    settle_network(&mut scene.world, test)?;
    let taken = scene.taken()?;
    let observed = format!(
        "group copy asked for {copy_asked}; as before {as_before}; no draft {draft_lost}; approved again {:?}, taken \
         {taken}",
        again.status
    );
    Ok((!copy_asked && as_before && draft_lost && again.is_ok() && taken, observed))
}

/// The power fails once what was approved is stored: the device started again asks to store the group
/// copy, the bytes of `first` if it had asked for it before, begins no draft and takes nothing until it
/// is saved; then it takes what was approved.
fn goes_on(scene: &mut Scene, test: &str, mark: usize, first: Option<&Vec<u8>>) -> Result<(bool, String), Failure> {
    let copy = asked_to_write(&scene.world, scene.device, GROUP_COPY);
    let same_copy = copy.is_some() && first.is_none_or(|first| copy.as_ref() == Some(first));
    let waits = scene.nothing_taken(mark)?;
    let draft = scene.world.draft_begin(scene.device)?.status;
    scene.world.left_unconfirmed.clear();
    scene.world.answer_held_stores(scene.device)?;
    settle_network(&mut scene.world, test)?;
    let taken = scene.taken()?;
    let observed = format!(
        "group copy asked for {}, the same {same_copy}; nothing taken before it was saved {waits}; \
         cpb_core_draft_begin {draft:?}; taken {taken}",
        copy.is_some()
    );
    Ok((same_copy && waits && draft == cpb_status::CPB_STATUS_WRONG_STATE && taken, observed))
}

/// The power fails at each step of an approval, the write that waited lost or made. Before the
/// approved change is stored nothing is left of the approval: no draft, no group copy, the group as it
/// was. From then on the device started again asks to store the same group copy, takes nothing before
/// it is saved, and then takes what was approved. Started once more it asks for no group copy.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_approval_goes_on_from_what_was_stored_when_the_power_failed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/approval_order.rs::an_approval_goes_on_from_what_was_stored_when_the_power_failed";
    let mut failed = Vec::new();
    for (approved, (cut, left)) in Approved::ALL.into_iter().flat_map(|approved| CUTS.map(|cut| (approved, cut))) {
        let mut scene = Scene::new(TEST, approved)?;
        let mark = scene.world.mark();
        let call = scene.approve(TEST, true)?;
        step_ok(&scene.world, TEST, "api.md 8.3, 8.4", call)?;
        for stage in Stage::ALL {
            scene.advance_to(stage)?;
            if stage == cut {
                break;
            }
        }
        let reached = scene.asks_as(cut);
        let first = asked_to_write(&scene.world, scene.device, GROUP_COPY);
        scene.world.lose_power_choosing(scene.device, |_| left)?;
        let role = scene.role_before;
        scene.start_again(TEST, role)?;
        let stored = cut == Stage::GroupCopy || (cut == Stage::ApprovedChange && left == AfterPowerLoss::New);
        let (held, seen) = if stored {
            goes_on(&mut scene, TEST, mark, first.as_ref())?
        } else {
            left_nothing(&mut scene, TEST, mark)?
        };
        if approved == Approved::OwnerKeyUpdate {
            let (_, after_next) = recovery_keys(&mut scene.world, &scene.group)?;
            owner_moved(&mut scene.world, &scene.group, &after_next)?;
        }
        let mark = scene.world.mark();
        let role = state_of(&mut scene.world, scene.device)?.role;
        scene.world.lose_power_choosing(scene.device, |_| AfterPowerLoss::Old)?;
        scene.start_again(TEST, role)?;
        let settled = asked_to_write(&scene.world, scene.device, GROUP_COPY).is_none()
            && !reported_kind(&scene.world, scene.device, mark, approved.event())
            && scene.taken()?;
        let expected = if stored {
            "after a power loss once CPB_RECORD_APPROVED_CHANGE is stored the device asks to store the same group \
             copy again; until it is confirmed it takes nothing and cpb_core_draft_begin returns \
             CPB_STATUS_WRONG_STATE; then it takes what was approved; started once more it asks for no group copy"
        } else {
            "a power loss before CPB_RECORD_APPROVED_CHANGE is stored leaves nothing: no group copy asked for, the \
             group as it was, and cpb_core_approve_draft returns CPB_STATUS_WRONG_STATE for want of a draft; approved \
             again, it is taken; started once more the device asks for no group copy"
        };
        let observed = format!(
            "{approved:?}, the power fails at {cut:?} (reached {reached}), the write {left:?}: {seen}; settled at the \
             next start {settled}; events: {}",
            event_kinds(&scene.world, Participant::Device(scene.device), mark)
        );
        let claim = required(TEST, &[], "format 11.3, 11.4; api.md 8.3, 8.4", expected);
        if record(&scene.world, claim, &observed, reached && held && settled)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
