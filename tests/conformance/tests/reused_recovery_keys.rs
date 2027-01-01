// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The recovery key of an epoch is another key than its confirming key: a device takes no Group whose
//! `recovery_key_hash` names its own `confirming_key`, whatever message brings it (format 6.5). A key store of the
//! captured devices signs with the right keys what leads to such a Group: the owner key update that reveals a key and
//! names it again, group states and recovery key proofs of that Group; captured hosts bound to it issue codes
//! and answer new devices. No device starts from a record of such a Group either (api.md 3.1). What the group owner
//! approves on a device is in `owner_signatures.rs`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, OwnerKeys, bootstrap_with_captured_code, bytes_of, owner_held_group_of_a_captured_host,
    owner_held_group_with_a_member, supported_suites,
};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_suites, skip_without_short_code, update_owner_key,
};
use cpb_conformance::group::{
    admit_held_devices, begin_member_sessions, bootstrap_with_host_code, epochs_accepted, epochs_changed_to,
    event_kinds, new_device, next_group_state, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::GROUP_COPY_PART;
use cpb_conformance::observe::required;
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{GivenCopy, discard_claim, discards_naming, message_kind, refuses_group_copy, snapshot};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_event_kind,
    cpb_message_kind, cpb_record_kind, cpb_role, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_5553_4544_4b59;
/// The address that owner key updates come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// The name a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// What the log names for a Group whose recovery key is its confirming key.
const RECOVERY_KEY: cpb_check = cpb_check::CPB_CHECK_RECOVERY_KEY;

/// An owner key update of the Group the key store holds, which stays in its epoch; with `advances` it then holds the
/// Group of the next one.
fn update(captured: &Captured, owner: &OwnerKeys, advances: bool) -> Result<Vec<u8>, Failure> {
    captured.owner_message(owner, "owner_key_update", [("advance", Value::Bool(advances))])
}

/// The owner key update that names the key it reveals as the recovery key after it, right in every other thing. The
/// key store then holds the Group it leads to, whose recovery key is its confirming key.
fn update_that_reuses_its_key(captured: &Captured, owner: &OwnerKeys) -> Result<Vec<u8>, Failure> {
    let revealed = captured.recovery_key(owner)?;
    let fields = [("after", json::hex(&revealed)), ("advance", Value::Bool(true))];
    captured.owner_message(owner, "owner_key_update", fields)
}

/// Gives a device `update` alone and lets the devices finish; the device moves to the epoch after its own.
fn follows(world: &mut World, test: &str, device: usize, update: Vec<u8>) -> Result<(), Failure> {
    let before = state_of(world, device)?.epoch;
    let participant = Participant::Device(device);
    let mark = world.mark();
    world.inject(participant, OWNER_ADDRESS, update)?;
    settle_network(world, test)?;
    let epochs = epochs_changed_to(world, participant, mark);
    step(
        world,
        test,
        "format 6.5; api.md A.2",
        "the device takes the owner key update of the same Group that names another recovery key: \
         CPB_EVENT_EPOCH_CHANGED with the next epoch",
        &format!("epoch before {before}; epochs changed to {epochs:?}"),
        epochs == [before.saturating_add(1)],
    )
}

/// A group member and the host take no owner key update that names the key it reveals as the recovery key after it,
/// alone or in a `HostLine` with the first group state of the epoch it leads to: they discard the message, naming
/// `CPB_CHECK_RECOVERY_KEY`, and stay in their epoch. An update of the same Group with another recovery key they take.
///
/// Requirement: F-047
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_follows_no_update_that_names_the_revealed_key_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::a_device_follows_no_update_that_names_the_revealed_key_again";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, suite)?;
        let bearer = captured.add(&mut world, "bearer", suite)?;
        let honest = update(&captured, &owner, false)?;
        let reusing = update_that_reuses_its_key(&captured, &owner)?;
        let lines = [&group.host, &member];
        let first = captured.full_group_state(&mut world, &owner, &lines, CPB_FIRST_GROUP_STATE_NUMBER)?;
        for (who, receiver) in [("a group member", &member), ("the host", &group.host)] {
            let line = captured.host_line_of(&mut world, &bearer, &first, &receiver.reference, &[&reusing])?;
            for (what, bytes) in [("an owner key update", reusing.clone()), ("a HostLine with an update", line)] {
                let expected = format!(
                    "{who} discards {what} that names the key it reveals as the recovery key after it: \
                     CPB_STATUS_DISCARDED, the log names CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported"
                );
                let claim = discard_claim(TEST, &["F-047", "R-016"], "format 6.5, 7.4; api.md A.5", &expected);
                if !discards_naming(&mut world, claim, receiver.device, &bearer.address, bytes, RECOVERY_KEY)? {
                    failed.push(format!("{suite:?}: {who} did not discard {what} that names its key again"));
                }
            }
        }
        follows(&mut world, TEST, member.device, honest.clone())?;
        follows(&mut world, TEST, group.host.device, honest)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device takes nothing of a `HostLine` whose second owner key update names the key it reveals again, though
/// the first is right: it stays in the epoch before both. It takes the first on its own, then discards the second
/// on its own too, and takes another second one.
///
/// Requirement: F-047
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_later_update_that_names_its_key_again_spoils_the_host_line() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::a_later_update_that_names_its_key_again_spoils_the_host_line";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, suite)?;
    let bearer = captured.add(&mut world, "bearer", suite)?;
    let right = update(&captured, &owner, true)?;
    let other_second = update(&captured, &owner, false)?;
    let reusing = update_that_reuses_its_key(&captured, &owner)?;
    let lines = [&group.host, &member];
    let first = captured.full_group_state(&mut world, &owner, &lines, CPB_FIRST_GROUP_STATE_NUMBER)?;
    let mut failed = Vec::new();
    let receivers = [("a group member", &member), ("the host", &group.host)];
    for (who, receiver) in receivers {
        let line = captured.host_line_of(&mut world, &bearer, &first, &receiver.reference, &[&right, &reusing])?;
        let expected = format!(
            "{who} discards a HostLine whose second owner key update names the key it reveals as the recovery key \
             after it, and takes nothing of the first either: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported"
        );
        let claim = discard_claim(TEST, &["F-047", "R-016"], "format 6.5, 7.4; api.md A.5", &expected);
        if !discards_naming(&mut world, claim, receiver.device, &bearer.address, line, RECOVERY_KEY)? {
            failed.push(format!("{who} did not discard the whole HostLine"));
        }
    }
    for (_, receiver) in receivers {
        follows(&mut world, TEST, receiver.device, right.clone())?;
    }
    for (who, receiver) in receivers {
        let expected = format!(
            "in the epoch the first update leads to, {who} discards the second, which names the key it reveals \
             again: CPB_STATUS_DISCARDED, the log names CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported"
        );
        let claim = discard_claim(TEST, &["F-047", "R-016"], "format 6.5; api.md A.5", &expected);
        let bytes = reusing.clone();
        if !discards_naming(&mut world, claim, receiver.device, OWNER_ADDRESS, bytes, RECOVERY_KEY)? {
            failed.push(format!("{who} did not discard the second update alone"));
        }
    }
    for (_, receiver) in receivers {
        follows(&mut world, TEST, receiver.device, other_second.clone())?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member discards a group state update packet of its host with an owner key update that names the key it
/// reveals again and the first group state of the epoch it leads to, and stays in its epoch. The packet made the
/// same way with an update that names another key takes it to the next epoch.
///
/// Requirement: F-047
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_packet_does_not_lead_to_a_group_that_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/reused_recovery_keys.rs::an_update_packet_does_not_lead_to_a_group_that_reuses_its_key";
    let mut failed = Vec::new();
    for is_reused in [true, false] {
        let suite = life_cycle_suite();
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host, owner) = owner_held_group_of_a_captured_host(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "member", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"member")?;
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = member_at(&group, 0)?;
        let held = state_of(&mut world, device)?;
        let link =
            if is_reused { update_that_reuses_its_key(&captured, &owner)? } else { update(&captured, &owner, true)? };
        let lines = [&group.host, &member];
        let first = captured.full_group_state(&mut world, &owner, &lines, CPB_FIRST_GROUP_STATE_NUMBER)?;
        let request = [
            ("full_group_state", json::hex(&first)),
            ("peer", json::hex(&member.reference)),
            ("held_number", Value::Number(i128::from(held.group_state_number))),
            ("updates", Value::Array(vec![json::hex(&link)])),
        ];
        let (sealed, _) = captured.quietly(&mut world, &host, "update_of", request)?;
        let packet = bytes_of(&sealed, "packet")?;
        if is_reused {
            let expected = "a group member discards a group state update packet whose owner key update names the key \
                            it reveals as the recovery key after it: CPB_STATUS_DISCARDED, the log names \
                            CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported";
            let claim = discard_claim(TEST, &["F-047", "R-054"], "format 6.5, 7.4, 9.7; api.md A.5", expected);
            if !discards_naming(&mut world, claim, device, &host.address, packet, RECOVERY_KEY)? {
                failed.push("an update packet that leads to a Group that reuses its key was not discarded".to_owned());
            }
            continue;
        }
        let participant = Participant::Device(device);
        let mark = world.mark();
        world.inject(participant, &host.address, packet)?;
        let changed = epochs_changed_to(&world, participant, mark);
        let accepted = epochs_accepted(&world, participant, mark);
        step(
            &world,
            TEST,
            "format 9.7; api.md A.2",
            "the group member takes the packet with an owner key update that names another recovery key: one \
             CPB_EVENT_GROUP_STATE_ACCEPTED with the next epoch and no CPB_EVENT_EPOCH_CHANGED",
            &format!("epoch before {}; accepted in epochs {accepted:?}; epochs changed to {changed:?}", held.epoch),
            accepted == [held.epoch.saturating_add(1)] && changed.is_empty(),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Neither a group member nor a new device takes a group copy that leads to a Group whose recovery key is its
/// confirming key: with a group state of the epoch before and the owner key update that leads there, with a group
/// state of that epoch and the update, and, on a new device, with that group state alone. The proof in each is
/// signed with the key that the hash names. The right copy of the group they take after them.
///
/// Requirement: F-047
/// Requirement: R-078
/// Requirement: T-119
/// Requirement: T-122
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_group_copy_leads_to_a_group_that_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::no_group_copy_leads_to_a_group_that_reuses_its_key";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, suite)?;
    let outside = new_device(&mut world, TEST, "new device", suite)?;
    settle_network(&mut world, TEST)?;
    let lines = [&group.host, &member];
    let later = state_of(&mut world, member.device)?.group_state_number.saturating_add(1);
    let before = captured.full_group_state(&mut world, &owner, &lines, later)?;
    let recovery_key = captured.recovery_key(&owner)?;
    let right = GivenCopy { bytes: captured.group_copy_with(&owner, &before, &[])?, recovery_key };
    let reusing = update_that_reuses_its_key(&captured, &owner)?;
    let within = captured.full_group_state(&mut world, &owner, &lines, CPB_FIRST_GROUP_STATE_NUMBER)?;
    let recovery_key = captured.recovery_key(&owner)?;
    let wrong = |full: &[u8], links: &[&[u8]]| -> Result<GivenCopy, Failure> {
        Ok(GivenCopy { bytes: captured.group_copy_with(&owner, full, links)?, recovery_key: recovery_key.clone() })
    };
    let followed = ("a group state and the update that follows it", wrong(&before, &[&reusing])?);
    let led = ("the update and the group state after it", wrong(&within, &[&reusing])?);
    let alone = ("a group state of the epoch the update led to", wrong(&within, &[])?);
    let mut failed = Vec::new();
    for (who, device, copies) in [
        ("a group member", member.device, vec![&followed, &led]),
        ("a new device", outside, vec![&followed, &led, &alone]),
    ] {
        for (what, copy) in copies {
            let expected = format!(
                "{who} takes nothing of a group copy with {what}, whose latest Group names its confirming key as its \
                 recovery key: cpb_core_take_group_copy returns CPB_STATUS_DISCARDED, the log names \
                 CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported"
            );
            let rows = ["F-047", "R-078", "T-119", "T-122"];
            let claim = discard_claim(TEST, &rows, "format 6.5, 11.5, C.3; api.md 8.5, A.5", &expected);
            if !refuses_group_copy(&mut world, claim, device, copy, &[RECOVERY_KEY])? {
                failed.push(format!("{who} did not refuse a group copy with {what}"));
            }
        }
    }
    let mut taken = Vec::new();
    for device in [member.device, outside] {
        let call = world.take_group_copy(device, &right.bytes, GROUP_COPY_PART, &right.recovery_key)?;
        settle_network(&mut world, TEST)?;
        taken.push((call.status, state_of(&mut world, device)?.role));
    }
    let ok = cpb_status::CPB_STATUS_OK;
    step(
        &world,
        TEST,
        "format 11.5; api.md 8.5",
        "both take the right group copy of the epoch before: the group member keeps its role, and the new device is a \
         host without a group state",
        &format!("(status, role) {taken:?}"),
        taken == [(ok, cpb_role::CPB_ROLE_MEMBER), (ok, cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE)],
    )?;
    fail_if_any(TEST, SEED, &failed)
}

/// The record of its Group that `device` holds.
fn group_record(world: &World, device: usize) -> Result<(RecordName, Record), Failure> {
    let holder = world.devices.get(device).ok_or("no such device")?;
    let found = holder.store.records().find(|(name, _)| name.kind == cpb_record_kind::CPB_RECORD_GROUP.0);
    let (name, record) = found.ok_or("the device holds no record of its Group")?;
    Ok((*name, record.clone()))
}

/// The device loses its power and starts with `record` in its place among its others: the role it then shows, or the
/// first status that refused a record or the start.
fn starts_with(
    world: &mut World,
    device: usize,
    (name, record): (RecordName, Record),
    role: cpb_role,
) -> Result<Result<cpb_role, cpb_status>, Failure> {
    world.lose_power(device)?;
    world.devices.get_mut(device).ok_or("no such device")?.store.put(name, record);
    let mut call = world.prepare_device(device, Start::default())?;
    if call.is_ok() {
        // A host without a group state begins no session: it is told the time (api.md 8.3).
        call = match role {
            cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE => world.tell_time(device, world.now)?,
            _ => world.start_session(device)?,
        };
    }
    if !call.is_ok() {
        // The core goes no further (api.md A.1), so the run ends without the device.
        let _ = world.wipe_device(device)?;
        return Ok(Err(call.status));
    }
    Ok(Ok(state_of(world, device)?.role))
}

/// How the devices came into the epoch whose Group they hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Came {
    /// Each took the owner key update from the network.
    ByTheNetwork,
    /// The update was approved on the host, which waits for the first group state.
    ByTheHost,
    /// The same, and the host and the group member hold that group state.
    WithAGroupState,
}

/// The host, a group member and, where the update comes from the network, a bootstrapped device follow an owner key
/// update. Each starts again with its records as they are, and then with the recovery key hash of the epoch before in
/// the record of its Group: that hash names the key that the update revealed, which is the confirming key of the
/// Group. With that record none starts.
///
/// Requirement: F-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_device_starts_from_a_group_that_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::no_device_starts_from_a_group_that_reuses_its_key";
    let mut failed = Vec::new();
    let ways = [Came::ByTheNetwork, Came::ByTheHost, Came::WithAGroupState];
    for (suite, came) in
        supported_suites(TEST, &mut failed).into_iter().flat_map(|suite| ways.map(|came| (suite, came)))
    {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, suite)?;
        let mut devices = vec![("the host", group.host.device), ("a group member", member.device)];
        let revealed = bytes_of(&captured.owner_group(&owner)?, "recovery_key_hash")?;
        if came == Came::ByTheNetwork {
            let bootstrapped = new_device(&mut world, TEST, "bootstrapped device", suite)?;
            bootstrap_with_host_code(&mut world, TEST, &group, bootstrapped, PROPOSED_NAME)?;
            devices.push(("a bootstrapped device", bootstrapped));
            let honest = update(&captured, &owner, true)?;
            for (_, device) in &devices {
                follows(&mut world, TEST, *device, honest.clone())?;
            }
        } else {
            update_owner_key(&mut world, TEST, &group)?;
        }
        if came == Came::WithAGroupState {
            next_group_state(&mut world, TEST, &group)?;
        }
        let named = bytes_of(&captured.owner_group(&owner)?, "recovery_key_hash")?;
        for (who, device) in devices {
            let (name, right) = group_record(&world, device)?;
            let at = right.bytes.windows(named.len()).position(|part| part == named);
            let mut reusing = right.clone();
            at.and_then(|at| reusing.bytes.get_mut(at..at.saturating_add(named.len())))
                .ok_or("the record of the Group does not hold its recovery key hash")?
                .copy_from_slice(&revealed);
            let role = state_of(&mut world, device)?.role;
            let as_it_was = starts_with(&mut world, device, (name, right), role)?;
            settle_network(&mut world, TEST)?;
            let with_its_key = starts_with(&mut world, device, (name, reusing), role)?;
            let observed = format!(
                "{suite:?}, {came:?}, {who}, {role:?}: {as_it_was:?} with its records \
                 as they were, {with_its_key:?} with the other hash"
            );
            let held = as_it_was == Ok(role) && with_its_key == Err(cpb_status::CPB_STATUS_INVALID_RECORD);
            let claim = required(
                TEST,
                &["F-047"],
                "format 6.5; api.md 3.1, 5.2, A.4",
                "a device starts in its role with the records it stored; with a Group whose recovery key hash names its \
                 confirming key, cpb_core_load_record, cpb_core_start_session or cpb_core_handle_timeout returns \
                 CPB_STATUS_INVALID_RECORD",
            );
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Two captured hosts of one suite: one of a right group, and one bound to a Group whose recovery key is its
/// confirming key.
struct Hosts {
    world: World,
    captured: Captured,
    right: CapturedDevice,
    reusing: CapturedDevice,
}

impl Hosts {
    fn new(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (_, right, _) = owner_held_group_of_a_captured_host(&mut world, test, &captured, suite)?;
        let owner = captured.new_owner(&world, "owner that reuses a key", suite)?;
        update_that_reuses_its_key(&captured, &owner)?;
        let reusing = captured.add(&mut world, "host of a reused key", suite)?;
        let group = captured.owner_group(&owner)?;
        captured.command(&mut world, &reusing, "bind_group", [("group", group)])?;
        captured.command(&mut world, &reusing, "start_session", [])?;
        settle_network(&mut world, test)?;
        Ok(Self { world, captured, right, reusing })
    }

    /// The message of `kind` with which `host` answers `announcement`, without putting it in flight.
    fn answer(
        &mut self,
        host: &CapturedDevice,
        announcement: &(Vec<u8>, Vec<u8>),
        kind: cpb_message_kind,
    ) -> Result<Vec<u8>, Failure> {
        let (from_address, bytes) = announcement;
        let given = [("from_address", json::hex(from_address)), ("bytes", json::hex(bytes))];
        let (_, sent) = self.captured.quietly(&mut self.world, host, "receive", given)?;
        sent.into_iter()
            .find(|bytes| message_kind(bytes) == Some(kind))
            .ok_or_else(|| Failure::from(format!("{} did not answer with {kind:?}", host.name)))
    }

    /// The new device `device` has sent an announcement of the kind `asked`, which both hosts answer with a message
    /// of the kind `answered`: it discards that of the host that reuses a key, and bootstraps with the other. Gives
    /// whether it discarded the first.
    fn bootstraps_with_the_right_one(
        &mut self,
        test: &str,
        device: usize,
        (asked, answered): (cpb_message_kind, cpb_message_kind),
    ) -> Result<bool, Failure> {
        let announcement = self
            .world
            .take_in_flight()
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(asked))
            .map(|envelope| (envelope.from_address, envelope.bytes))
            .ok_or("the new device announced nothing")?;
        let (right, reusing) = (self.right.clone(), self.reusing.clone());
        let answer = self.answer(&reusing, &announcement, answered)?;
        let expected = format!(
            "a new device discards a message of kind {answered:?}, right in its signature and for its session, whose Group \
             names its confirming key as its recovery key: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_RECOVERY_KEY, nothing sent, stored or reported"
        );
        let claim = discard_claim(test, &["F-047"], "format 6.5, 8.3, 8.6; api.md A.5", &expected);
        let discarded = discards_naming(&mut self.world, claim, device, &reusing.address, answer, RECOVERY_KEY)?;
        let answer = self.answer(&right, &announcement, answered)?;
        let participant = Participant::Device(device);
        let mark = self.world.mark();
        self.world.inject(participant, &right.address, answer)?;
        settle_network(&mut self.world, test)?;
        step(
            &self.world,
            test,
            "format 8.3, 8.4, 8.6, 9.9",
            "the new device then bootstraps with the host of a right Group: CPB_EVENT_BOOTSTRAPPED",
            &event_kinds(&self.world, participant, mark),
            reported(&self.world, participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED),
        )?;
        Ok(discarded)
    }
}

/// A new device does not begin with a bootstrapping code whose Group names its confirming key as its recovery key:
/// `cpb_core_start_bootstrapping` returns `CPB_STATUS_INVALID_ARGUMENT`, the log names `CPB_CHECK_RECOVERY_KEY`,
/// and the device sends and changes nothing. With the code of a right Group it is then bootstrapped.
///
/// Requirement: F-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_refuses_the_code_of_a_group_that_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::a_new_device_refuses_the_code_of_a_group_that_reuses_its_key";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut hosts = Hosts::new(TEST, suite)?;
        let device = new_device(&mut hosts.world, TEST, "new device", suite)?;
        settle_network(&mut hosts.world, TEST)?;
        let issued = hosts.captured.command(&mut hosts.world, &hosts.reusing, "issue_code", [])?;
        let code = bytes_of(&issued, "code")?;
        let before = snapshot(&mut hosts.world, device)?;
        let mark = hosts.world.mark();
        let call = hosts.world.start_bootstrapping(device, &code, PROPOSED_NAME)?;
        let participant = Participant::Device(device);
        let quiet = snapshot(&mut hosts.world, device)? == before
            && hosts.world.sent_since(participant, mark).is_empty()
            && hosts.world.events_since(participant, mark).is_empty();
        let checks: Vec<cpb_check> = hosts.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let expected = "cpb_core_start_bootstrapping refuses a bootstrapping code whose Group names its confirming key \
                        as its recovery key: CPB_STATUS_INVALID_ARGUMENT, the log names CPB_CHECK_RECOVERY_KEY, \
                        nothing sent, stored or reported";
        let observed = format!("{suite:?}: {:?}, checks {checks:?}, nothing changed or sent {quiet}", call.status);
        let held = call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT && quiet && checks.contains(&RECOVERY_KEY);
        let claim = required(TEST, &["F-047"], "format 6.5; api.md A.1, 7.2, A.5", expected);
        if record(&hosts.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
        bootstrap_with_captured_code(&mut hosts.world, TEST, &hosts.captured, &hosts.right, device, PROPOSED_NAME)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device that announces itself with a code of its own learns the Group from the bootstrap host announcement:
/// it discards one whose Group names its confirming key as its recovery key, and bootstraps with the host of a right
/// Group that holds the same code.
///
/// Requirement: F-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_takes_no_host_whose_group_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::a_new_device_takes_no_host_whose_group_reuses_its_key";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut hosts = Hosts::new(TEST, suite)?;
        let device = new_device(&mut hosts.world, TEST, "new device", suite)?;
        settle_network(&mut hosts.world, TEST)?;
        let (call, code) = hosts.world.issue_device_bootstrapping_code(device)?;
        step_ok(&hosts.world, TEST, "api.md 7.2", call)?;
        for host in [&hosts.right, &hosts.reusing] {
            hosts.captured.command(&mut hosts.world, host, "take_device_code", [("code", json::hex(&code))])?;
        }
        let call = hosts.world.start_bootstrapping(device, &code, PROPOSED_NAME)?;
        step_ok(&hosts.world, TEST, "api.md 7.2, format 8.2", call)?;
        let kinds = (
            cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT,
        );
        if !hosts.bootstraps_with_the_right_one(TEST, device, kinds)? {
            failed.push(format!("{suite:?}: a bootstrap host announcement of a reused key was not discarded"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// As the test above, of a new device with a short bootstrapping code whose digits a person typed on both hosts.
///
/// Requirement: F-047
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_short_code_leads_to_no_group_that_reuses_its_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/reused_recovery_keys.rs::a_short_code_leads_to_no_group_that_reuses_its_key";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let mut failed = Vec::new();
    for suite in suites {
        let mut hosts = Hosts::new(TEST, suite)?;
        let device = new_device(&mut hosts.world, TEST, "new device", suite)?;
        settle_network(&mut hosts.world, TEST)?;
        let (call, digits) = hosts.world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(&hosts.world, TEST, "api.md 7.3, format 8.6", call)?;
        for host in [&hosts.right, &hosts.reusing] {
            let typed = [("digits", json::hex(digits.as_bytes()))];
            hosts.captured.command(&mut hosts.world, host, "enter_short_code", typed)?;
        }
        let call = hosts.world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(&hosts.world, TEST, "api.md 7.3, format 8.6", call)?;
        let kinds = (
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
            cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
        );
        if !hosts.bootstraps_with_the_right_one(TEST, device, kinds)? {
            failed.push(format!("{suite:?}: a short code host announcement of a reused key was not discarded"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
