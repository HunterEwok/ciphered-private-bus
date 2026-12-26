// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The owner key of an epoch and its confirmation (goals, Assumptions, 1, Outside the Bus and Residual
//! risk; format 6.1, 6.10, 7.4, 9.7, 11.5): a device takes a group state only if the confirming key of its
//! Group confirmed the owner key that signed it, and in one epoch only under one owner key. A thief of the
//! owner key of an epoch, or of the confirming key, misleads a device in that epoch and no further than the
//! next owner key update. The key store of the captured devices signs as the group owner and as the thief.
//! `tests/model.toml` names the runs of the models each test plays.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    CONFIRMING, CURRENT, Captured, CapturedDevice, FRESH, OwnerKeys, PREVIOUS, RECOVERY, bootstrap_with_captured_code,
    bytes_of, flip, owner_held_group_of_a_captured_host, owner_held_group_with_a_member, supported_suites,
};
use cpb_conformance::catalog::{restart, update_owner_key};
use cpb_conformance::group::{
    Group, Member, approve_held_devices, event_kinds, new_device, next_group_state, reported, settle_network, state_of,
    step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{Change, approve, approve_draft, give_group_copy};
use cpb_conformance::observe::{asks_to_store, reported_kind, required, sent_kinds, suite_of_equal_lengths};
use cpb_conformance::states::{DeviceState, discard_claim, discards_naming, discards_naming_one_of, expect_state};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_role, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4f4b_434f_4e46_4952;
/// An epoch no group of these tests reaches.
const ANOTHER_EPOCH: i128 = 7;
/// The display name of the adversary's device in the group states it approves.
const THIEF_NAME: &[u8] = b"device of the adversary";
/// The name a new device proposes.
const NEW_DEVICE_NAME: &[u8] = b"new device";
/// The display name of the group in the group state the group owner approves after a thief's.
const NEW_GROUP_NAME: &[u8] = b"renamed group";

const OWNER_KEY: cpb_check = cpb_check::CPB_CHECK_OWNER_KEY;
const SIGNATURE: &[cpb_check] = &[cpb_check::CPB_CHECK_SIGNATURE];
/// The text names no check: the log names any.
const ANY: &[cpb_check] = &[];

/// A member of the request for a group state (`owner_full_group_state` of `tools/cpb_device/server.py`).
type Field = (&'static str, Value);

/// The owner key confirmation of a group state made with `fields`, the arguments of
/// `Owner.owner_key_confirmation` of `tools/cpb_device/owner.py`.
fn confirmed_with(fields: impl IntoIterator<Item = Field>) -> Field {
    ("confirmation", json::object(fields))
}

/// The key named `key`, as the argument `name` takes it.
fn key(name: &'static str, key: &str) -> Field {
    (name, Value::Text(key.to_owned()))
}

/// A group whose owner keys stand in a key store, with a core host and a core group member, and a captured
/// device outside the group, which brings what the adversary makes.
struct Scene {
    world: World,
    captured: Captured,
    group: Group,
    owner: OwnerKeys,
    member: Member,
    bearer: CapturedDevice,
}

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner, member) = owner_held_group_with_a_member(&mut world, test, &captured, suite)?;
        let bearer = captured.add(&mut world, "bearer", suite)?;
        // It only brings what the test gives, and hears nothing.
        world.isolated.push(Participant::Captured(bearer.position));
        Ok(Self { world, captured, group, owner, member, bearer })
    }

    /// The device of the adversary, as a line of a group state names it.
    fn thief(&self) -> Member {
        as_member(&self.bearer, THIEF_NAME)
    }

    /// The `HostLine` for `receiver` of the group state `number` with `lines`, the first the host's, made with
    /// `fields`. The oracle learns nothing of the group state.
    fn host_line(
        &mut self,
        receiver: &Member,
        lines: &[&Member],
        number: u32,
        fields: Vec<Field>,
    ) -> Result<Vec<u8>, Failure> {
        let full = self.captured.full_group_state_with(&self.owner, lines, number, fields)?;
        self.captured.host_line_of(&mut self.world, &self.bearer, &full, &receiver.reference, &[])
    }

    /// As `host_line`, of a group state that `receiver` is to take: the oracle learns that whoever holds the
    /// keys of the group owner approved it.
    fn host_line_to_take(
        &mut self,
        receiver: &Member,
        lines: &[&Member],
        number: u32,
        fields: Vec<Field>,
    ) -> Result<Vec<u8>, Failure> {
        self.captured.owner_signed(&mut self.world, &self.owner, number)?;
        self.host_line(receiver, lines, number, fields)
    }

    /// Gives `receiver` a `HostLine` from the address of the bearer.
    fn bring(&mut self, receiver: usize, host_line: Vec<u8>) -> Result<(), Failure> {
        self.world.inject(Participant::Device(receiver), &self.bearer.address, host_line)?;
        Ok(())
    }

    /// Whether the member moves by the update of the owner key alone: it is in the next epoch and holds no
    /// group state of it, since the host has none yet.
    fn moves_by_the_update_alone(&mut self, test: &str) -> Result<(), Failure> {
        let before = state_of(&mut self.world, self.member.device)?;
        update_owner_key(&mut self.world, test, &self.group)?;
        let after = state_of(&mut self.world, self.member.device)?;
        step(
            &self.world,
            test,
            "format 6.5, 11.4",
            "a group member that takes the owner key update alone is in the next epoch with the group state it holds",
            &format!(
                "epoch {} then {}, group state {} then {}",
                before.epoch, after.epoch, before.group_state_number, after.group_state_number
            ),
            after.epoch == before.epoch.saturating_add(1) && after.group_state_number == before.group_state_number,
        )
    }
}

/// A captured device as a line of a group state names it.
fn as_member(device: &CapturedDevice, name: &[u8]) -> Member {
    Member {
        device: device.position,
        key: device.key.clone(),
        reference: device.reference.clone(),
        line: 0,
        name: name.to_vec(),
    }
}

/// A core device as a line of a group state names it.
fn core_as_member(world: &mut World, device: usize, name: &[u8]) -> Result<Member, Failure> {
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok(Member { device, key, reference, line: 0, name: name.to_vec() })
}

/// A group state whose owner key nothing confirms as the text says, or that another key signed.
struct Unconfirmed {
    what: String,
    fields: Vec<Field>,
    checks: &'static [cpb_check],
}

/// The epoch `epoch` as a change of the Group in a confirmation.
fn of_epoch(name: &'static str, epoch: i128) -> Field {
    (name, json::object([("group", json::object([("epoch", Value::Number(epoch))]))]))
}

/// Every such group state in a group of `suite` in `epoch`. Each has the owner key of the epoch, and all else
/// in it is right.
fn unconfirmed(suite: cpb_cipher_suite, epoch: u16) -> Vec<Unconfirmed> {
    let mut others = vec![
        (RECOVERY, "the recovery key"),
        (FRESH, "a key the group owner named nowhere"),
        (CONFIRMING, "the confirming key"),
        (CURRENT, "the owner key it confirms"),
    ];
    if epoch > 0 {
        others.push((PREVIOUS, "the owner key of the epoch before"));
    }
    let mut cases = Vec::new();
    for (other, name) in others {
        if other != CONFIRMING {
            cases.push(Unconfirmed {
                what: format!("with a confirmation signed with {name}"),
                fields: vec![confirmed_with([key("signing", other)])],
                checks: SIGNATURE,
            });
        }
        if other != CURRENT {
            cases.push(Unconfirmed {
                what: format!("with the right confirmation, itself signed with {name}"),
                fields: vec![key("signing", other)],
                checks: SIGNATURE,
            });
        }
    }
    cases.push(Unconfirmed {
        what: "with a confirmation whose signature is broken".to_owned(),
        fields: vec![confirmed_with([("signed_changes", json::object([("confirming_signature", flip())]))])],
        checks: SIGNATURE,
    });
    cases.push(Unconfirmed {
        what: "with a confirmation of the Group of another epoch".to_owned(),
        fields: vec![confirmed_with([of_epoch("changes", ANOTHER_EPOCH)])],
        checks: ANY,
    });
    let put_back = [of_epoch("changes", ANOTHER_EPOCH), of_epoch("signed_changes", i128::from(epoch))];
    cases.push(Unconfirmed {
        what: "with a confirmation signed for the Group of another epoch".to_owned(),
        fields: vec![confirmed_with(put_back)],
        checks: SIGNATURE,
    });
    let other_group = json::object([("group", json::object([("recovery_key_hash", flip())]))]);
    cases.push(Unconfirmed {
        what: "with a confirmation of a Group with another recovery key".to_owned(),
        fields: vec![confirmed_with([("changes", other_group)])],
        checks: ANY,
    });
    // In a suite whose lengths differ the group state would not be whole, so another check would refuse it.
    if let Some(other) = suite_of_equal_lengths(suite) {
        let named = json::object([("cipher_suite", Value::Number(i128::from(other.0)))]);
        cases.push(Unconfirmed {
            what: "with a confirmation that names another cipher suite".to_owned(),
            fields: vec![confirmed_with([("changes", named)])],
            checks: ANY,
        });
    }
    cases
}

/// A group member that holds the owner key of the epoch, and one that moved by an owner key update alone and
/// holds none, discard a `HostLine` whose group state has a confirmation that the confirming key of the epoch
/// did not sign for their Group, and one signed with another key than the one confirmed, the recovery key, the
/// confirming key and the owner key of the epoch before with them. The group state under the owner key the
/// confirming key confirmed they take.
///
/// Requirement: R-095
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_is_taken_only_under_a_confirmed_owner_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_confirmations.rs::a_group_state_is_taken_only_under_a_confirmed_owner_key";
    let mut failed = Vec::new();
    for (suite, updated) in both_ways(TEST, &mut failed) {
        let mut scene = Scene::new(TEST, suite)?;
        if updated {
            scene.moves_by_the_update_alone(TEST)?;
        }
        let member = scene.member.clone();
        let host = scene.group.host.clone();
        let held = state_of(&mut scene.world, member.device)?;
        let number = if updated { CPB_FIRST_GROUP_STATE_NUMBER } else { held.group_state_number.saturating_add(1) };
        for Unconfirmed { what, fields, checks } in unconfirmed(suite, held.epoch) {
            let line = scene.host_line(&member, &[&host, &member], number, fields)?;
            let expected = format!(
                "a group member discards a HostLine whose group state is {what}: CPB_STATUS_DISCARDED, the log names \
                 one of {checks:?} (any if none is given), nothing sent, stored or reported"
            );
            let claim = discard_claim(TEST, &[], "format 6.1, 6.10, 7.4", &expected);
            let from = scene.bearer.address.clone();
            if !discards_naming_one_of(&mut scene.world, claim, member.device, &from, line, checks)? {
                failed.push(format!("{suite:?}, epoch {}: a group state {what} was not discarded", held.epoch));
            }
        }
        let line = scene.host_line_to_take(&member, &[&host, &member], number, Vec::new())?;
        let mark = scene.world.mark();
        scene.bring(member.device, line)?;
        let after = state_of(&mut scene.world, member.device)?;
        let taken = reported_kind(&scene.world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        step(
            &scene.world,
            TEST,
            "format 7.4",
            "the group member takes the same group state under the owner key that the confirming key confirmed",
            &format!("epoch {}, group state {}, accepted {taken}", after.epoch, after.group_state_number),
            taken && (after.epoch, after.group_state_number) == (held.epoch, number),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Each cipher suite the library supports, in the first epoch and after an owner key update.
fn both_ways(test: &str, failed: &mut Vec<String>) -> Vec<(cpb_cipher_suite, bool)> {
    supported_suites(test, failed).into_iter().flat_map(|suite| [false, true].map(|updated| (suite, updated))).collect()
}

/// The arguments with which a thief of the confirming key confirms an owner key of its own.
fn second_owner_key() -> Vec<Field> {
    vec![confirmed_with([key("confirmed", FRESH)])]
}

/// Gives the member of `scene`, whose host stays, group states of its epoch under a second owner key that the
/// confirming key confirmed: under the number it holds, under the next one and one that removes it. Notes in
/// `failed` those it did not discard for the owner key.
fn refuses_a_second_owner_key(
    scene: &mut Scene,
    test: &str,
    when: &str,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let (member, host) = (scene.member.clone(), scene.group.host.clone());
    let held = state_of(&mut scene.world, member.device)?.group_state_number;
    let next = held.saturating_add(1);
    let cases: [(&str, Vec<&Member>, u32); 3] = [
        ("under the number it holds", vec![&host, &member], held),
        ("under the next number", vec![&host, &member], next),
        ("that shows it absent", vec![&host], next),
    ];
    for (what, lines, number) in cases {
        let line = scene.host_line(&member, &lines, number, second_owner_key())?;
        let expected = format!(
            "{when}, a group member discards a HostLine with a group state of its epoch {what}, right in itself, under \
             a second owner key that the confirming key confirmed: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_OWNER_KEY, nothing sent, stored or reported"
        );
        let claim = discard_claim(test, &["R-095"], "axiom 5; format 6.1, 7.4; api.md A.5", &expected);
        let from = scene.bearer.address.clone();
        if !discards_naming(&mut scene.world, claim, member.device, &from, line, OWNER_KEY)? {
            failed.push(format!("{:?}, {when}: a group state {what} was not discarded", scene.group.suite));
        }
    }
    Ok(())
}

/// A group member that holds a group state of the epoch takes none under a second owner key, though the
/// confirming key confirmed that one too: neither a later group state nor its removal, also after a restart,
/// in the first epoch and after an owner key update. The next group state under the owner key of the epoch it
/// takes, and its removal under that key it takes too.
///
/// Requirement: R-095
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_nothing_under_a_second_owner_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_confirmations.rs::a_member_takes_nothing_under_a_second_owner_key";
    let mut failed = Vec::new();
    for (suite, updated) in both_ways(TEST, &mut failed) {
        let mut scene = Scene::new(TEST, suite)?;
        if updated {
            scene.moves_by_the_update_alone(TEST)?;
            approve(&mut scene.world, TEST, &scene.group, &[])?;
        }
        refuses_a_second_owner_key(&mut scene, TEST, "in the session that took it", &mut failed)?;
        let device = scene.member.device;
        restart(&mut scene.world, TEST, device)?;
        refuses_a_second_owner_key(&mut scene, TEST, "after a restart", &mut failed)?;

        let held = state_of(&mut scene.world, device)?.group_state_number;
        next_group_state(&mut scene.world, TEST, &scene.group)?;
        expect_state(&mut scene.world, TEST, device, DeviceState::Member)?;
        let next = state_of(&mut scene.world, device)?.group_state_number;
        let (member, host) = (scene.member.clone(), scene.group.host.clone());
        let line = scene.host_line_to_take(&member, &[&host], next.saturating_add(1), Vec::new())?;
        scene.bring(device, line)?;
        let after = state_of(&mut scene.world, device)?;
        step(
            &scene.world,
            TEST,
            "format 7.4, 7.6",
            "the group member takes the next group state under the owner key of its epoch, and is removed by one \
             under that key that shows it absent",
            &format!("group state {held} then {next}; then role {:?}, stop reason {:?}", after.role, after.stop_reason),
            next == held.saturating_add(1)
                && after.role == cpb_role::CPB_ROLE_STOPPED
                && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group with a captured host, whose owner keys stand in a key store.
struct CapturedHost {
    world: World,
    captured: Captured,
    group: Group,
    host: CapturedDevice,
    owner: OwnerKeys,
}

/// The host of `scene` brings the device `receiver`, of which `who` tells, the group state after the one it
/// was shown last, with `lines`, under a second owner key: in a group state update packet and in a `HostLine`.
/// Notes in `failed` each the device did not discard for the owner key.
fn refuses_what_its_host_brings(
    scene: &mut CapturedHost,
    test: &str,
    (receiver, who): (&Member, &str),
    lines: &[&Member],
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let CapturedHost { world, captured, group, host, owner } = scene;
    let hosted = captured.command(world, host, "state", [])?;
    let hosted = hosted.get("group_state_number").and_then(Value::as_number).ok_or("the host shows no group state")?;
    let next = u32::try_from(hosted).map_err(|_| "a group state number out of its range")?.saturating_add(1);
    let full = captured.full_group_state_with(owner, lines, next, second_owner_key())?;
    let request = [
        ("full_group_state", json::hex(&full)),
        ("peer", json::hex(&receiver.reference)),
        ("held_number", Value::Number(hosted)),
    ];
    let (update, _) = captured.quietly(world, host, "update_of", request)?;
    let update = bytes_of(&update, "packet")?;
    let host_line = captured.host_line_of(world, host, &full, &receiver.reference, &[])?;
    for (carrier, bytes) in [("group state update packet", update), ("HostLine", host_line)] {
        let expected = format!(
            "{who} discards a {carrier} of its host with a group state of its epoch under a second owner key that the \
             confirming key confirmed: CPB_STATUS_DISCARDED, the log names CPB_CHECK_OWNER_KEY, nothing sent, stored \
             or reported"
        );
        let claim = discard_claim(test, &["R-095"], "axiom 5; format 6.1, 7.4, 9.7; api.md A.5", &expected);
        if !discards_naming(world, claim, receiver.device, &host.address, bytes, OWNER_KEY)? {
            failed.push(format!("{:?}: {who} did not discard a {carrier} under a second owner key", group.suite));
        }
    }
    Ok(())
}

/// A device that its host bootstrapped was shown a group state of the epoch and holds its owner key: it takes
/// no group state under a second owner key that the confirming key confirmed, neither in a group state update
/// packet of its host nor in a `HostLine`, though each names it. Nor does it once it is a group member, also
/// if the group state shows it absent. What the host brings under the owner key of the epoch it takes.
///
/// Requirement: R-095
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_takes_nothing_under_a_second_owner_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_confirmations.rs::a_bootstrapped_device_takes_nothing_under_a_second_owner_key";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host, owner) = owner_held_group_of_a_captured_host(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, NEW_DEVICE_NAME)?;
        let device = core_as_member(&mut world, device, NEW_DEVICE_NAME)?;
        let mut scene = CapturedHost { world, captured, group, host, owner };
        let its_host = scene.group.host.clone();
        let both = [&its_host, &device];
        refuses_what_its_host_brings(&mut scene, TEST, (&device, "a bootstrapped device"), &both, &mut failed)?;
        expect_state(&mut scene.world, TEST, device.device, DeviceState::Bootstrapped)?;

        approve_held_devices(&mut scene.world, TEST, &mut scene.group)?;
        expect_state(&mut scene.world, TEST, device.device, DeviceState::Member)?;
        refuses_what_its_host_brings(&mut scene, TEST, (&device, "a group member"), &both, &mut failed)?;
        let without = [&its_host];
        let who = "a group member that the group state shows absent";
        refuses_what_its_host_brings(&mut scene, TEST, (&device, who), &without, &mut failed)?;
        expect_state(&mut scene.world, TEST, device.device, DeviceState::Member)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves the first group state of the epoch on the host of `scene`, and the group copy of
/// it stays unsaved: the host does not take it yet.
fn approves_without_a_saved_copy(scene: &mut Scene, test: &str) -> Result<(), Failure> {
    const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
    let Scene { world, group, .. } = scene;
    let host = group.host.device;
    world.left_unconfirmed.push((host, GROUP_COPY));
    let call = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.3", call)?;
    let call = approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)?;
    settle_network(world, test)?;
    let asks = asks_to_store(world, host, GROUP_COPY);
    let state = state_of(world, host)?;
    step(
        world,
        test,
        "format 11.3; api.md 8.3",
        "until the group copy is saved the host waits with the group state approved on it",
        &format!("asks to store the group copy {asks}; role {:?}, epoch {}", state.role, state.epoch),
        asks && state.role == cpb_role::CPB_ROLE_HOST,
    )
}

/// How the group owner went on in the epoch that the owner key update on the host began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnTheHost {
    /// Nothing is approved in it: the host has no owner key of the epoch.
    NothingApproved,
    /// The first group state is approved and not yet taken: the host has the owner key.
    Approved,
    /// The same, and the power failed since.
    ApprovedBeforeALossOfPower,
}

/// A host that began an epoch and holds no group state of it takes the first one that names another host from a
/// `HostLine` and is then the former host. Once the group owner has approved a group state of the epoch on it,
/// it takes one only under the owner key of that approval, also after a loss of power, and discards one under
/// a second owner key that the confirming key confirmed; before, it has no owner key of the epoch and takes
/// that one too.
///
/// Requirement: R-095
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_approved_under_an_owner_key_takes_nothing_under_another() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_confirmations.rs::a_host_that_approved_under_an_owner_key_takes_nothing_under_another";
    const STAGES: [OnTheHost; 3] =
        [OnTheHost::NothingApproved, OnTheHost::Approved, OnTheHost::ApprovedBeforeALossOfPower];
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    for (suite, stage) in suites.into_iter().flat_map(|suite| STAGES.map(|stage| (suite, stage))) {
        let mut scene = Scene::new(TEST, suite)?;
        scene.moves_by_the_update_alone(TEST)?;
        let (thief, host, member) = (scene.thief(), scene.group.host.clone(), scene.member.clone());
        let lines = [&thief, &host, &member];
        let approved = stage != OnTheHost::NothingApproved;
        if approved {
            approves_without_a_saved_copy(&mut scene, TEST)?;
            if stage == OnTheHost::ApprovedBeforeALossOfPower {
                restart(&mut scene.world, TEST, host.device)?;
            }
            let line = scene.host_line(&host, &lines, CPB_FIRST_GROUP_STATE_NUMBER, second_owner_key())?;
            let expected = "a host on which the first group state of the epoch is approved discards a HostLine with a \
                            group state of that epoch that names another host under a second owner key that the \
                            confirming key confirmed: CPB_STATUS_DISCARDED, the log names CPB_CHECK_OWNER_KEY, nothing \
                            sent, stored or reported";
            let claim = discard_claim(TEST, &["R-095"], "axiom 5; format 6.1, 7.4, 11.6; api.md A.5", expected);
            let from = scene.bearer.address.clone();
            if !discards_naming(&mut scene.world, claim, host.device, &from, line, OWNER_KEY)? {
                failed.push(format!("{suite:?}, {stage:?}: a group state under a second owner key was not discarded"));
            }
        }
        let fields = if approved { Vec::new() } else { second_owner_key() };
        let line = scene.host_line_to_take(&host, &lines, CPB_FIRST_GROUP_STATE_NUMBER, fields)?;
        let mark = scene.world.mark();
        scene.bring(host.device, line)?;
        let world = &mut scene.world;
        world.left_unconfirmed.clear();
        world.answer_held_stores(host.device)?;
        settle_network(world, TEST)?;
        let after = state_of(world, host.device)?;
        let told = reported_kind(world, host.device, mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
        let expected = "a host that holds no group state of its epoch takes a HostLine whose group state names another \
                        host, under the owner key of the epoch if it has one, and is then the former host: it reports \
                        CPB_EVENT_HOST_LOST and is a group member in that group state";
        let observed = format!(
            "{suite:?}, {stage:?}: role {:?}, epoch {}, group state {}; CPB_EVENT_HOST_LOST {told}",
            after.role, after.epoch, after.group_state_number
        );
        let held =
            told && after.role == cpb_role::CPB_ROLE_MEMBER && after.group_state_number == CPB_FIRST_GROUP_STATE_NUMBER;
        let claim = required(TEST, &["R-095"], "format 6.1, 7.4, 11.6", expected);
        if record(world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// With which key of the group owner a group state that the group owner did not approve is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stolen {
    /// The owner key of the epoch, which signs a later group state.
    OwnerKey,
    /// The confirming key of the epoch, which confirms an owner key of the thief to a group member that holds
    /// none of the epoch yet.
    ConfirmingKey,
    /// The owner key of the epoch before, which the group owner confirmed again for this epoch.
    OwnerKeyUsedAgain,
}

impl Stolen {
    const ALL: [Self; 3] = [Self::OwnerKey, Self::ConfirmingKey, Self::OwnerKeyUsedAgain];

    /// The runs of the bus model the test plays with it: the thief's group state, and the cure.
    const fn runs(self) -> [&'static str; 2] {
        match self {
            Self::OwnerKey => {
                ["thief_of_the_owner_key_approves_a_group_state", "owner_key_update_cures_a_stolen_owner_key"]
            }
            Self::ConfirmingKey => [
                "thief_of_the_confirming_key_gives_a_device_its_own_owner_key",
                "owner_key_update_cures_a_stolen_confirming_key",
            ],
            Self::OwnerKeyUsedAgain => {
                ["owner_key_used_again_is_not_cured_by_an_update", "owner_key_update_cures_a_stolen_owner_key"]
            }
        }
    }

    /// The arguments with which the thief makes the group state.
    fn fields(self) -> Vec<Field> {
        match self {
            Self::OwnerKey => Vec::new(),
            Self::ConfirmingKey => second_owner_key(),
            Self::OwnerKeyUsedAgain => vec![confirmed_with([key("confirmed", PREVIOUS)])],
        }
    }
}

/// The member of `scene` takes the group state of the thief from a `HostLine`: a later one of the epoch from a
/// thief of the owner key, whose host stays, and otherwise the first of the epoch it moved to by the update
/// alone, whose host is the device of the thief. Gives what was observed and whether it holds.
fn takes_the_state_of_the_thief(scene: &mut Scene, test: &str, stolen: Stolen) -> Result<(String, bool), Failure> {
    let (thief, host, member) = (scene.thief(), scene.group.host.clone(), scene.member.clone());
    let (lines, number) = if stolen == Stolen::OwnerKey {
        let held = state_of(&mut scene.world, member.device)?.group_state_number;
        (vec![&host, &member], held.saturating_add(1))
    } else {
        scene.moves_by_the_update_alone(test)?;
        (vec![&thief, &host, &member], CPB_FIRST_GROUP_STATE_NUMBER)
    };
    let epoch = state_of(&mut scene.world, member.device)?.epoch;
    let line = scene.host_line_to_take(&member, &lines, number, stolen.fields())?;
    let mark = scene.world.mark();
    scene.bring(member.device, line)?;
    let after = state_of(&mut scene.world, member.device)?;
    let accepted = reported_kind(&scene.world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    let observed = format!(
        "{:?}, {stolen:?}: epoch {}, group state {} (made: {number}), accepted {accepted}",
        scene.group.suite, after.epoch, after.group_state_number
    );
    Ok((observed, accepted && (after.epoch, after.group_state_number) == (epoch, number)))
}

/// A thief of the owner key of an epoch approves a group state of it, a thief of the confirming key confirms
/// an owner key of its own to a group member that moved to the epoch by the update alone, and a stolen owner
/// key that the group owner confirms again serves its thief in the next epoch too: each time the group member
/// takes the group state. After the next owner key update, whose keys are not stolen, it follows the host of
/// the group owner again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_next_owner_key_update_cures_a_stolen_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_confirmations.rs::the_next_owner_key_update_cures_a_stolen_key";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    for (suite, stolen) in suites.into_iter().flat_map(|suite| Stolen::ALL.map(|stolen| (suite, stolen))) {
        let mut scene = Scene::new(TEST, suite)?;
        let [theft, cure] = stolen.runs();
        let (observed, held) = takes_the_state_of_the_thief(&mut scene, TEST, stolen)?;
        let section = format!("models/bus/bus_traces.pyv.part, run {theft}; goals, Residual risk; format 6.1, 7.4");
        let expected = "a group member takes a group state of its epoch that a thief of the key of the group owner \
                        made: CPB_EVENT_GROUP_STATE_ACCEPTED";
        if record(&scene.world, required(TEST, &[], &section, expected), &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }

        let (host, member) = (scene.group.host.device, scene.member.device);
        update_owner_key(&mut scene.world, TEST, &scene.group)?;
        approve(&mut scene.world, TEST, &scene.group, &[Change::GroupName(NEW_GROUP_NAME)])?;
        let hosted = state_of(&mut scene.world, host)?;
        let after = state_of(&mut scene.world, member)?;
        let section = format!("models/bus/bus_traces.pyv.part, run {cure}; goals, Assumptions; format 6.5, 11.4");
        let expected = "after the next owner key update and a group state approved in the epoch it begins, the group \
                        member is ready in the group state of the host of the group owner";
        let observed = format!(
            "{suite:?}, {stolen:?}: host epoch {}, group state {}; group member role {:?}, ready {}, epoch {}, group \
             state {}",
            hosted.epoch, hosted.group_state_number, after.role, after.ready, after.epoch, after.group_state_number
        );
        let held = after.role == cpb_role::CPB_ROLE_MEMBER
            && after.ready
            && (after.epoch, after.group_state_number) == (hosted.epoch, hosted.group_state_number);
        if record(&scene.world, required(TEST, &[], &section, expected), &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member takes a group copy whose group state is of the epoch it holds and under another owner key
/// that the confirming key confirmed: the copy is checked by its signatures. It replaces neither the group
/// state the member holds nor the owner key: the member still takes no group state under that key from the
/// network.
///
/// Requirement: R-096
/// Requirement: R-095
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_copy_under_another_owner_key_is_taken_beside_the_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_confirmations.rs::a_group_copy_under_another_owner_key_is_taken_beside_the_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut scene = Scene::new(TEST, suite)?;
        let (host, member) = (scene.group.host.clone(), scene.member.clone());
        let before = state_of(&mut scene.world, member.device)?;
        let later = before.group_state_number.saturating_add(1);
        let full = scene.captured.full_group_state_with(&scene.owner, &[&host, &member], later, second_owner_key())?;
        let copy = scene.captured.group_copy_with(&scene.owner, &full, &[])?;
        give_group_copy(&mut scene.world, TEST, &scene.group, member.device, &copy)?;
        let after = state_of(&mut scene.world, member.device)?;
        let expected = "a group member takes a group copy whose group state is of the epoch it holds under another \
                        owner key that the confirming key confirmed, and keeps its role and its group state";
        let observed = format!(
            "{suite:?}: role {:?}, epoch {}, group state {} then {}",
            after.role, after.epoch, before.group_state_number, after.group_state_number
        );
        let held = (after.role, after.epoch, after.group_state_number)
            == (cpb_role::CPB_ROLE_MEMBER, before.epoch, before.group_state_number);
        let claim = required(TEST, &["R-096"], "format 11.5", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
        refuses_a_second_owner_key(&mut scene, TEST, "after a group copy under another owner key", &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How many messages of `kind` a device sent since `mark`.
fn times_sent(world: &World, device: usize, mark: usize, kind: cpb_message_kind) -> usize {
    sent_kinds(world, device, mark).into_iter().filter(|sent| *sent == kind).count()
}

/// The checks the log of a device names since `mark`.
fn checks_logged(world: &World, device: usize, mark: usize) -> Vec<cpb_check> {
    world.logs_since(Participant::Device(device), mark).iter().map(|log| log.check).collect()
}

/// The host checks the group state in an `AnnouncementWithState` by its signatures and does not compare its
/// owner key with that of the epoch: a group member that holds a group state of a thief of the confirming key,
/// and that the group state of the host does not name, gets a `HostLine` once it announces itself. The group
/// member has the owner key of the thief and discards it. The host answers a key once in each of its sessions,
/// so nothing the group member sent before reaches it, and it begins a new session first.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_a_group_state_shown_under_another_owner_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_confirmations.rs::a_host_answers_a_group_state_shown_under_another_owner_key";
    const SHOWN: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE;
    const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
    const NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut scene = Scene::new(TEST, suite)?;
        let (host, member) = (scene.group.host.clone(), scene.member.clone());
        let (observed, held) = takes_the_state_of_the_thief(&mut scene, TEST, Stolen::ConfirmingKey)?;
        step(&scene.world, TEST, "format 7.4", "the group member takes the group state of the thief", &observed, held)?;
        let participant = Participant::Device(member.device);
        scene.world.isolated.push(participant);
        let _ = scene.world.take_in_flight();
        approve(&mut scene.world, TEST, &scene.group, &[Change::Remove(&member.reference)])?;
        let call = scene.world.start_session(host.device)?;
        step_ok(&scene.world, TEST, "api.md 3.1", call)?;
        settle_network(&mut scene.world, TEST)?;
        scene.world.isolated.retain(|isolated| *isolated != participant);
        let mark = scene.world.mark();
        let call = scene.world.start_session(member.device)?;
        step_ok(&scene.world, TEST, "api.md 3.1", call)?;
        settle_network(&mut scene.world, TEST)?;
        let shown = times_sent(&scene.world, member.device, mark, SHOWN);
        let told = times_sent(&scene.world, host.device, mark, NOT_IN_GROUP);
        let answers = times_sent(&scene.world, host.device, mark, HOST_LINE);
        let logged = |device| checks_logged(&scene.world, device, mark);
        let (by_member, by_host) = (logged(member.device), logged(host.device));
        let removed = reported(&scene.world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
        let state = state_of(&mut scene.world, member.device)?;
        let expected = "the host answers an AnnouncementWithState whose group state the confirming key of the epoch \
                        covers, whatever its owner key, with one HostLine; a device that holds another owner key of \
                        the epoch discards that HostLine and stays a group member";
        let observed = format!(
            "{suite:?}: KeyNotInGroup {told}, AnnouncementWithState {shown}, HostLine {answers}; group member role {:?}, \
             stopped {removed}; events: {}; checks logged by the group member {by_member:?}, by the host {by_host:?}",
            state.role,
            event_kinds(&scene.world, participant, mark)
        );
        let held = (told, shown, answers) == (1, 1, 1) && !removed && state.role == cpb_role::CPB_ROLE_MEMBER;
        let claim = required(TEST, &["R-095"], "format 6.1, 7.4, 7.6", expected);
        if record(&scene.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
