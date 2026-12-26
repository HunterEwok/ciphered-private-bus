// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The owner key with which the group owner approves a draft (goals, goal 10 and Assumptions, 1; format
//! 6.1, 6.10, 11.3; api.md 8.3): the first approval of an epoch takes a new key and has the confirming key of
//! the Group confirm it, each later one takes that key alone, and a loss of power between the two signatures
//! of a first approval leaves nothing behind.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{restart, update_owner_key};
use cpb_conformance::core_commands::{Arguments, Command, Refusal, refuses};
use cpb_conformance::group::{
    Group, created_group, draft_first_state, hosted_group, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{
    approve_draft, epoch_of_owner, give_group_copy, last_group_copy, owner_key, update_owner_key_on,
};
use cpb_conformance::observe::{asks_to_store, holds_record, require_suites, required, supported_suites};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::owner::OwnerAnswer;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_cipher_suite, cpb_core_state, cpb_record_kind, cpb_role,
    cpb_signing_key, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4150_505f_4b45_5953;
/// The display name of a new device that becomes the host.
const NEW_HOST_NAME: &[u8] = b"new host";
/// How far after the epochs of a test the epoch is whose owner key stands for a key the group owner has used
/// for nothing.
const FAR_EPOCH: u16 = 9;

const CONFIRMING: cpb_signing_key = cpb_signing_key::CPB_SIGNING_KEY_CONFIRMING;
const OWNER: cpb_signing_key = cpb_signing_key::CPB_SIGNING_KEY_OWNER;
const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;

/// How the epoch began whose first group state the group owner approves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Begun {
    /// The group was created on the device.
    ByCreation,
    /// The owner key was updated on the host.
    OnTheHost,
    /// The owner key was updated on a new device that took a group copy.
    OnANewDevice,
}

/// A device in an epoch in which nothing is approved yet.
struct Scene {
    world: World,
    group: Group,
    device: usize,
    begun: Begun,
}

impl Scene {
    const ALL: [Begun; 3] = [Begun::ByCreation, Begun::OnTheHost, Begun::OnANewDevice];

    fn new(test: &str, suite: cpb_cipher_suite, begun: Begun) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = if begun == Begun::ByCreation {
            created_group(&mut world, test, suite)?
        } else {
            hosted_group(&mut world, test, suite)?
        };
        let device = match begun {
            Begun::ByCreation => group.host.device,
            Begun::OnTheHost => {
                update_owner_key(&mut world, test, &group)?;
                group.host.device
            }
            Begun::OnANewDevice => {
                let device = new_device(&mut world, test, "new host", suite)?;
                let copy = last_group_copy(&world, &group)?;
                give_group_copy(&mut world, test, &group, device, &copy)?;
                update_owner_key_on(&mut world, test, &group, device)?;
                settle_network(&mut world, test)?;
                device
            }
        };
        Ok(Self { world, group, device, begun })
    }

    /// The group owner makes the draft of the first group state of the epoch on the device.
    fn draft(&mut self, test: &str) -> Result<(), Failure> {
        let Self { world, device, begun, .. } = self;
        if *begun == Begun::ByCreation {
            return draft_first_state(world, test, *device);
        }
        let call = world.draft_begin(*device)?;
        step_ok(world, test, "api.md 8.3", call)?;
        if *begun == Begun::OnANewDevice {
            let (added, _) = world.draft_add_member(*device, None, NEW_HOST_NAME)?;
            step_ok(world, test, "api.md 8.5", added)?;
        }
        Ok(())
    }

    fn state(&mut self) -> Result<cpb_core_state, Failure> {
        state_of(&mut self.world, self.device)
    }

    /// The confirming key and the recovery key of the epoch, and the owner key of the epoch before if there is
    /// one.
    fn keys_in_use(&mut self) -> Result<Vec<(&'static str, Vec<u8>)>, Failure> {
        let (owner, epoch) = (self.group.owner, epoch_of_owner(&self.world, &self.group)?);
        let mut keys = vec![
            ("the confirming key of the epoch", self.world.confirming_key(owner, epoch)?),
            ("the recovery key of the epoch", self.world.confirming_key(owner, epoch.saturating_add(1))?),
        ];
        if let Some(before) = epoch.checked_sub(1) {
            keys.push(("the owner key of the epoch before", self.world.owner_key(owner, before)?));
        }
        Ok(keys)
    }

    /// The group owner approves the draft with the owner key of the epoch and signs what the device asks for.
    /// Gives which keys the device asked, with whether each is the one of its name, and what it then shows.
    fn approve(&mut self, test: &str) -> Result<(Vec<(cpb_signing_key, bool)>, cpb_core_state), Failure> {
        let (owner, epoch) = (self.group.owner, epoch_of_owner(&self.world, &self.group)?);
        let confirming_key = self.world.confirming_key(owner, epoch)?;
        let key_of_the_epoch = owner_key(&mut self.world, &self.group)?;
        let mark = self.world.mark();
        let call = approve_draft(&mut self.world, &self.group, self.device)?;
        step_ok(&self.world, test, "api.md 8.3, format 11.3", call)?;
        settle_network(&mut self.world, test)?;
        let asked = self.world.keys_asked_to_sign_since(Participant::Device(self.device), mark);
        let asked = asked.into_iter().filter(|(signing_key, _)| [CONFIRMING, OWNER].contains(signing_key));
        let asked = asked
            .map(|(signing_key, public_key)| {
                let expected = if signing_key == CONFIRMING { &confirming_key } else { &key_of_the_epoch };
                (signing_key, public_key == expected.as_slice())
            })
            .collect();
        Ok((asked, self.state()?))
    }

    /// Whether the device refuses to approve the draft with `key`, which `what` names, and says that the owner
    /// key is wrong.
    fn refuses_the_key(&mut self, test: &str, when: &str, (what, key): (&str, Vec<u8>)) -> Result<bool, Failure> {
        let given = Arguments { owner_key: key, ..Arguments::of_no_device(self.group.suite) };
        let expected = format!(
            "{when}, cpb_core_approve_draft with {what} returns CPB_STATUS_INVALID_ARGUMENT, asks for no signature \
             and changes nothing; the log names CPB_CHECK_OWNER_KEY"
        );
        let claim = required(test, &[], "format 6.1, 11.3; api.md 8.3, A.5", &expected);
        let refusal = Refusal::Status(cpb_status::CPB_STATUS_INVALID_ARGUMENT);
        let mark = self.world.mark();
        let refused = refuses(&mut self.world, claim, self.device, Command::ApproveDraft, &given, refusal)?;
        let logs = self.world.logs_since(Participant::Device(self.device), mark);
        let checks: Vec<cpb_check> = logs.iter().map(|log| log.check).collect();
        let named = checks.contains(&cpb_check::CPB_CHECK_OWNER_KEY);
        record(&self.world, claim, &format!("{:?}, {what}: checks {checks:?}", self.group.suite), named)?;
        Ok(refused && named)
    }
}

/// The first approval of an epoch, of a group just created, on the host after an owner key update and on a new
/// device that is to become the host, takes neither the confirming key of the epoch nor the recovery key nor
/// the owner key of the epoch before as the owner key: the draft stays. With a new key the device asks the
/// confirming key for one signature and then the owner key for one, and takes the first group state.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_approval_of_an_epoch_takes_only_a_new_owner_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/approval_keys.rs::the_first_approval_of_an_epoch_takes_only_a_new_owner_key";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, begun) in suites.into_iter().flat_map(|suite| Scene::ALL.map(|begun| (suite, begun))) {
        let mut scene = Scene::new(TEST, suite, begun)?;
        scene.draft(TEST)?;
        for (what, key) in scene.keys_in_use()? {
            if !scene.refuses_the_key(TEST, "in the first approval of an epoch", (what, key))? {
                failed.push(format!("{suite:?}, {begun:?}: an approval with {what} was not refused"));
            }
        }
        let (asked, state) = scene.approve(TEST)?;
        let expected = "the first approval of an epoch asks the confirming key and then the owner key for one signature \
                        each, and the device is the host in the first group state of the epoch";
        let observed = format!(
            "{suite:?}, {begun:?}: asked (key, the one of its name) {asked:?}; role {:?}, group state {}",
            state.role, state.group_state_number
        );
        let held = asked == [(CONFIRMING, true), (OWNER, true)]
            && state.role == cpb_role::CPB_ROLE_HOST
            && state.group_state_number == CPB_FIRST_GROUP_STATE_NUMBER;
        let claim = required(TEST, &[], "format 6.10, 11.3; api.md 8.3", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Each later approval of an epoch takes the owner key of the group state the host holds, also after a restart:
/// a new key, the confirming key, the recovery key and the owner key of the epoch before it refuses, and the
/// draft stays. With the owner key of the epoch it asks for the signature of that key alone.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_later_approval_takes_only_the_owner_key_of_the_epoch() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/approval_keys.rs::a_later_approval_takes_only_the_owner_key_of_the_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, begun) in suites.into_iter().flat_map(|suite| Scene::ALL.map(|begun| (suite, begun))) {
        let mut scene = Scene::new(TEST, suite, begun)?;
        scene.draft(TEST)?;
        let (_, first) = scene.approve(TEST)?;
        for (restarted, when) in [(false, "in a later approval"), (true, "in a later approval after a restart")] {
            if restarted {
                restart(&mut scene.world, TEST, scene.device)?;
            }
            let call = scene.world.draft_begin(scene.device)?;
            step_ok(&scene.world, TEST, "api.md 8.3", call)?;
            let another = scene.world.owner_key(scene.group.owner, FAR_EPOCH)?;
            let mut others = scene.keys_in_use()?;
            others.push(("a new key", another));
            for (what, key) in others {
                if !scene.refuses_the_key(TEST, when, (what, key))? {
                    failed.push(format!("{suite:?}, {begun:?}, {when}: an approval with {what} was not refused"));
                }
            }
            let before = scene.state()?.group_state_number;
            let (asked, state) = scene.approve(TEST)?;
            let expected = "a later approval of the epoch asks the owner key for one signature and no other key of the \
                            group owner, and the device takes the group state under the next number";
            let observed = format!(
                "{suite:?}, {begun:?}, {when}: asked (key, the one of its name) {asked:?}; group state {before} then {}",
                state.group_state_number
            );
            let held = asked == [(OWNER, true)]
                && state.epoch == first.epoch
                && state.group_state_number == before.saturating_add(1);
            let claim = required(TEST, &[], "format 6.10, 11.3; api.md 8.3", expected);
            if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner has signed the owner key confirmation of a first approval and not yet the group state when
/// the power fails: the device started again has nothing of the approval, no draft, no record of it, no group
/// copy to save. The group owner makes the draft again and approves it with the same owner key: the device asks
/// for both signatures once more and takes the first group state of the epoch.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_power_loss_between_the_two_signatures_leaves_nothing() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/approval_keys.rs::a_power_loss_between_the_two_signatures_leaves_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, begun) in suites.into_iter().flat_map(|suite| Scene::ALL.map(|begun| (suite, begun))) {
        let mut scene = Scene::new(TEST, suite, begun)?;
        let before = scene.state()?;
        scene.draft(TEST)?;
        signs_the_confirmation_alone(&mut scene, TEST)?;
        restart(&mut scene.world, TEST, scene.device)?;

        let after = scene.state()?;
        let no_draft = approve_draft(&mut scene.world, &scene.group, scene.device)?.status;
        let stored = holds_record(&scene.world, scene.device, APPROVED_CHANGE);
        let copy_asked = asks_to_store(&scene.world, scene.device, GROUP_COPY);
        let shown = |state: &cpb_core_state| (state.role, state.epoch, state.group_state_number);
        let as_before = shown(&before) == shown(&after);
        scene.draft(TEST)?;
        let (asked, taken) = scene.approve(TEST)?;
        let expected = "after a power loss between the signature of the owner key confirmation and that of the group \
                        state the device is as before the approval: no draft (cpb_core_approve_draft returns \
                        CPB_STATUS_WRONG_STATE), no CPB_RECORD_APPROVED_CHANGE, no group copy asked for; approved \
                        again, it asks for both signatures again and takes the first group state of the epoch";
        let observed = format!(
            "{suite:?}, {begun:?}: as before {as_before}; without a draft {no_draft:?}; record held {stored}; group copy \
             asked for {copy_asked}; approved again, asked {asked:?}; role {:?}, group state {}",
            taken.role, taken.group_state_number
        );
        let nothing_left = as_before && no_draft == cpb_status::CPB_STATUS_WRONG_STATE && !stored && !copy_asked;
        let held = nothing_left
            && asked == [(CONFIRMING, true), (OWNER, true)]
            && taken.role == cpb_role::CPB_ROLE_HOST
            && taken.group_state_number == CPB_FIRST_GROUP_STATE_NUMBER;
        let claim = required(TEST, &[], "format 11.3; api.md 5.4, 8.3", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves the draft on the device of `scene` and signs the confirmation of the owner key,
/// which the device asks for first and alone; the request for the owner signature, which follows, stays
/// unanswered.
fn signs_the_confirmation_alone(scene: &mut Scene, test: &str) -> Result<(), Failure> {
    let Scene { world, group, device, .. } = scene;
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Hold;
    let call = approve_draft(world, group, *device)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)?;
    let first: Vec<cpb_signing_key> = world.held_signatures.iter().map(|(_, request)| request.signing_key).collect();
    if first == [CONFIRMING] {
        let (asker, request) = world.held_signatures.remove(0);
        world.sign_held(asker, &request)?;
    }
    let second: Vec<cpb_signing_key> = world.held_signatures.iter().map(|(_, request)| request.signing_key).collect();
    world.held_signatures.clear();
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.answer = OwnerAnswer::Sign;
    step(
        world,
        test,
        "format 11.3; api.md 8.3",
        "the first approval of an epoch asks the confirming key for a signature alone and, once it is given, the owner \
         key",
        &format!("asked {first:?}, then {second:?}"),
        first == [CONFIRMING] && second == [OWNER],
    )
}
