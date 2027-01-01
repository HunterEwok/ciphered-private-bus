// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The owner key update and the group closure on the host (format 6.5, 6.6, 11.4; api.md 8.4): which
//! keys sign the update and what begins with it, that a device takes an update made on it only in the
//! order of its approval, that making the closure closes nothing, and that taking it drops what the
//! group owner approved and the host had not taken.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, OwnerKeys, flip, owner_held_group};
use cpb_conformance::catalog::{rename_group, restart};
use cpb_conformance::group::{
    Group, epochs_changed_to, event_kinds, group_with_members, next_group_state, settle_network, state_of, step_ok,
};
use cpb_conformance::json;
use cpb_conformance::manage::{
    Change, approve_in_flight, group_closure, owner_moved, recovery_keys, update_owner_key_in_flight,
};
use cpb_conformance::observe::{
    CERTIFICATE, asked_to_write, group_states_taken, names_kind, require_suites, required, sent_kinds, supported_suites,
};
use cpb_conformance::runs::{RUN_TRANSFER_LENGTH, member_at, open_run_transfer, transfer_goes_through};
use cpb_conformance::states::{DeviceState, Subject, discards, discards_naming, message_kind, reach, snapshot};
use cpb_conformance::{Failure, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_role, cpb_signing_key, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4e45_5854_4f57_4e52;
/// The display names of the group in group states approved later.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// A transport address no device of the world has.
const FOREIGN_ADDRESS: &[u8] = b"foreign address";
/// The group members beside the host.
const MEMBERS: usize = 1;
/// The epochs of the owner keys the tests name: the group owner makes the group in the first.
const NEXT_EPOCH: u16 = 1;
const EPOCH_AFTER_NEXT: u16 = 2;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const OWNER_KEY_UPDATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE;
const GROUP_CLOSURE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE;

/// The owner key update made on the host asks for two signatures, each of a key kept apart: of the
/// recovery key for the update, which reveals it, and of the new recovery key for its proof. The
/// host then takes the update, reports the next epoch once and sends the update in the clear to all
/// devices, once. The first approval in the new epoch asks the key the update revealed to confirm the
/// owner key of the epoch, then that owner key to sign the group state, which has the first number of its
/// epoch.
///
/// Requirement: T-128
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_owner_key_update_asks_two_keys_and_begins_an_epoch() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::an_owner_key_update_asks_two_keys_and_begins_an_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        // A group state beyond the first, so that the number of the next epoch begins anew.
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        let next = world.confirming_key(group.owner, NEXT_EPOCH)?;
        let after_next = world.confirming_key(group.owner, EPOCH_AFTER_NEXT)?;
        let before = state_of(&mut world, host)?;
        let mark = world.mark();
        update_owner_key_in_flight(&mut world, TEST, &group)?;
        let mut asked = world.keys_asked_to_sign_since(participant, mark);
        let mut wanted = [
            (cpb_signing_key::CPB_SIGNING_KEY_RECOVERY, next.as_slice()),
            (cpb_signing_key::CPB_SIGNING_KEY_RECOVERY, after_next.as_slice()),
        ];
        asked.sort_by_key(|(_, key)| *key);
        wanted.sort_by_key(|(_, key)| *key);
        let both_asked = asked == wanted;
        let requests = asked.len();
        let updates: Vec<bool> = world
            .sent_since(participant, mark)
            .iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(OWNER_KEY_UPDATE))
            .map(|envelope| envelope.destination == Destination::AllDevices)
            .collect();
        settle_network(&mut world, TEST)?;
        let epochs = epochs_changed_to(&world, participant, mark);
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        let owner_key = world.owner_key(group.owner, NEXT_EPOCH)?;
        let confirmed_then_signed = world.keys_asked_to_sign_since(participant, mark)
            == [
                (cpb_signing_key::CPB_SIGNING_KEY_CONFIRMING, next.as_slice()),
                (cpb_signing_key::CPB_SIGNING_KEY_OWNER, owner_key.as_slice()),
            ];
        let numbers: Vec<u32> = group_states_taken(&world, host, mark).iter().map(|(number, _)| *number).collect();
        let expected = "cpb_core_update_owner_key asks CPB_SIGNING_KEY_RECOVERY for two signatures, of the \
                        recovery key and of the new recovery key; the host reports CPB_EVENT_EPOCH_CHANGED to the next \
                        epoch once and sends one owner key update, to all devices; for the next group state it asks \
                        CPB_SIGNING_KEY_CONFIRMING, the key the update revealed, then CPB_SIGNING_KEY_OWNER, the \
                        owner key given, and the state has the number CPB_FIRST_GROUP_STATE_NUMBER";
        let observed = format!(
            "{suite:?}: {requests} signature requests, of the two keys {both_asked}; epoch {} then {epochs:?}; owner \
             key updates sent, to all devices {updates:?}; the owner key confirmed with the revealed key and the group \
             state signed with it {confirmed_then_signed}, numbers {numbers:?} after {}",
            before.epoch, before.group_state_number
        );
        let held = both_asked
            && epochs == [NEXT_EPOCH]
            && updates == [true]
            && confirmed_then_signed
            && numbers == [CPB_FIRST_GROUP_STATE_NUMBER];
        let claim = required(TEST, &["T-128"], "format 6.1, 6.5, 6.9, 11.1, 11.4; api.md 5.4, 8.4", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What a device waits for when the network brings it the update being made on it.
#[derive(Clone, Copy, Debug)]
enum Waiting {
    /// The write of the approved update.
    ApprovedChange,
    /// The group copy.
    GroupCopy,
    /// The group copy, asked for again after a restart.
    GroupCopyAfterRestart,
}

impl Waiting {
    const ALL: [Self; 3] = [Self::ApprovedChange, Self::GroupCopy, Self::GroupCopyAfterRestart];
}

/// The signature of the update that the network brings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signature {
    Right,
    Broken,
}

/// The group owner has approved an owner key update on the host, and the same update comes from the
/// network before the group copy is saved: the host discards it and takes the update in the order of its
/// approval, once the copy is saved, and stays the host (format 11.4).
///
/// Requirement: R-075
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_being_made_is_not_taken_from_the_network() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::an_update_being_made_is_not_taken_from_the_network";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, waiting) in suites.into_iter().flat_map(|suite| Waiting::ALL.map(|waiting| (suite, waiting))) {
        if let Some(observed) = update_from_the_network(TEST, suite, (waiting, Signature::Right))? {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// As above, and the update from the network has every field of the approved one but its signature, which does not
/// verify: the host discards it for its signature.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_being_made_is_refused_under_a_wrong_signature() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::an_update_being_made_is_refused_under_a_wrong_signature";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, waiting) in suites.into_iter().flat_map(|suite| Waiting::ALL.map(|waiting| (suite, waiting))) {
        if let Some(observed) = update_from_the_network(TEST, suite, (waiting, Signature::Broken))? {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One case of the two tests above; gives what was observed if it failed.
fn update_from_the_network(
    test: &str,
    suite: cpb_cipher_suite,
    (waiting, signature): (Waiting, Signature),
) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner) = owner_held_group(&mut world, test, &captured, suite)?;
    let host = group.host.device;
    let (next, after_next) = recovery_keys(&mut world, &group)?;
    let broken =
        (signature == Signature::Broken).then(|| ("signed_changes", json::object([("owner_signature", flip())])));
    let arguments = [("after", json::hex(&after_next))].into_iter().chain(broken);
    let update = captured.owner_message(&owner, "owner_key_update", arguments)?;
    let before = state_of(&mut world, host)?;
    let mark = world.mark();
    world.store_policy.hold = true;
    let call = world.update_owner_key(host, &next, &after_next)?;
    step_ok(&world, test, "api.md 8.4", call)?;
    if matches!(waiting, Waiting::GroupCopy | Waiting::GroupCopyAfterRestart) {
        world.answer_picked_stores(host, |pending| names_kind(pending, APPROVED_CHANGE))?;
    }
    if matches!(waiting, Waiting::GroupCopyAfterRestart) {
        world.lose_power_choosing(host, |_| AfterPowerLoss::Old)?;
        world.store_policy.hold = false;
        world.left_unconfirmed.push((host, GROUP_COPY));
        let call = world.start_device(host, Start::default())?;
        step_ok(&world, test, "api.md 3.1", call)?;
        settle_network(&mut world, test)?;
    }
    let awaited = match waiting {
        Waiting::ApprovedChange => APPROVED_CHANGE,
        Waiting::GroupCopy | Waiting::GroupCopyAfterRestart => GROUP_COPY,
    };
    let waits = asked_to_write(&world, host, awaited).is_some();
    let discarded = match signature {
        Signature::Right => {
            let expected = "the host discards the owner key update being made on it when it comes from the network \
                            before the group copy is saved, and changes nothing";
            let claim = required(test, &["R-075"], "format 11.4", expected);
            discards(&mut world, claim, host, FOREIGN_ADDRESS, update)?
        }
        Signature::Broken => {
            let expected = "the host discards the owner key update being made on it, given with a signature that does \
                            not verify, with CPB_CHECK_SIGNATURE, and changes nothing";
            let claim = required(test, &[], "format 6.5, 11.4; api.md A.5", expected);
            discards_naming(&mut world, claim, host, FOREIGN_ADDRESS, update, cpb_check::CPB_CHECK_SIGNATURE)?
        }
    };
    world.store_policy.hold = false;
    world.left_unconfirmed.clear();
    world.answer_held_stores(host)?;
    settle_network(&mut world, test)?;
    owner_moved(&mut world, &group, &after_next)?;
    let after = state_of(&mut world, host)?;
    let epochs = epochs_changed_to(&world, Participant::Device(host), mark);
    let sent = sent_kinds(&world, host, mark).iter().filter(|kind| **kind == OWNER_KEY_UPDATE).count();
    let observed = format!(
        "{suite:?}, waiting for {waiting:?} (reached {waits}): the update, its signature {signature:?}, from the network discarded {discarded}; then \
         epochs {epochs:?} after {}, role {:?}, owner key updates sent {sent}",
        before.epoch, after.role
    );
    let expected = "once the group copy is saved the host takes the update made on it: CPB_EVENT_EPOCH_CHANGED to the \
                    next epoch once, one owner key update sent, and its role stays CPB_ROLE_HOST";
    let taken = epochs == [before.epoch.saturating_add(1)] && after.role == cpb_role::CPB_ROLE_HOST && sent == 1;
    let claim = required(test, &["R-075"], "format 11.4; api.md 8.4", expected);
    let outcome = record(&world, claim, &observed, waits && discarded && taken)?;
    Ok((outcome == Outcome::Failed).then_some(observed))
}

/// The group owner signs the group closure on the device of `subject`: it gives the message to the
/// application and does nothing else. Gives the closure.
fn makes_the_closure_alone(world: &mut World, test: &str, subject: &Subject) -> Result<Vec<u8>, Failure> {
    let participant = Participant::Device(subject.device);
    let before = snapshot(world, subject.device)?;
    let mark = world.mark();
    let closure = group_closure(world, test, &subject.group)?;
    let (sent, events) = (sent_kinds(world, subject.device, mark), event_kinds(world, participant, mark));
    let same = snapshot(world, subject.device)? == before;
    let silent = world.events_since(participant, mark).is_empty();
    let observed = format!(
        "in the state {}: messages sent {sent:?}; events: {events}; state and records unchanged {same}",
        subject.state.name()
    );
    let expected = "cpb_core_sign_group_closure gives the finished message to the application; the core sends nothing, \
                    reports nothing, stores nothing and shows the state it had";
    let claim = required(test, &["R-069", "T-129"], "format 6.6, C.3; api.md 8.4", expected);
    check(world, claim, &observed, sent.is_empty() && silent && same)?;
    Ok(closure)
}

/// Making the group closure closes nothing: the host, with a group state certificate or without, and a device that has only created the group, gives
/// it to the application, sends it to nobody, keeps no record of it and shows the state it had. The host
/// goes on as the host, also after a restart, and does not give the closure again; it takes the closure
/// when that message is delivered to it (format 6.6; api.md 8.4).
///
/// Requirement: R-069
/// Requirement: T-129
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_that_makes_the_group_closure_stays_the_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::the_host_that_makes_the_group_closure_stays_the_host";
    for state in [DeviceState::HostWithoutGroupState, DeviceState::HostWithoutCertificate] {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, state, life_cycle_suite())?;
        makes_the_closure_alone(&mut world, TEST, &subject)?;
    }
    let mut world = World::new(SEED);
    let subject = reach(&mut world, TEST, DeviceState::Host, life_cycle_suite())?;
    let closure = makes_the_closure_alone(&mut world, TEST, &subject)?;
    let group = subject.group;
    let host = group.host.device;
    let given = world.given_to_application.len();
    let mark = world.mark();
    rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
    let goes_on = !group_states_taken(&world, host, mark).is_empty();
    world.lose_power(host)?;
    let call = world.start_device(host, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let role = state_of(&mut world, host)?.role;
    let given_again = world.given_to_application.len() - given;
    let call = world.inject(Participant::Device(host), FOREIGN_ADDRESS, closure)?;
    settle_network(&mut world, TEST)?;
    let role_after = state_of(&mut world, host)?.role;
    let claim = required(
        TEST,
        &["R-069"],
        "format 6.6; api.md 8.4",
        "after it made the group closure the host takes a next group state, and after a restart it is the host and \
         gives the closure no second time; when the closure is delivered to it, it takes it: \
         CPB_ROLE_HOST_AFTER_CLOSURE",
    );
    let observed = format!(
        "next group state taken {goes_on}; after a restart role {role:?}, closures given {given_again}; closure \
         delivered {:?}, role {role_after:?}",
        call.status
    );
    let held = goes_on
        && role == cpb_role::CPB_ROLE_HOST
        && given_again == 0
        && call.status == cpb_status::CPB_STATUS_OK
        && role_after == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE;
    check(&world, claim, &observed, held)
}

/// The host holds a group state, or an owner key update, that the group owner approved and whose group
/// copy is not saved yet, and takes the group closure, signed in advance: it drops what was approved.
/// It never takes it, neither then nor after a restart, and asks for no group copy again (format 11.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_group_closure_drops_what_was_approved_and_not_taken() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::the_group_closure_drops_what_was_approved_and_not_taken";
    let mut failed = Vec::new();
    for update in [false, true] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), MEMBERS)?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        let closure = group_closure(&mut world, TEST, &group)?;
        let before = state_of(&mut world, host)?;
        world.left_unconfirmed.push((host, GROUP_COPY));
        let mark = world.mark();
        if update {
            update_owner_key_in_flight(&mut world, TEST, &group)?;
        } else {
            approve_in_flight(&mut world, TEST, &group, &[Change::GroupName(NEW_GROUP_NAME)])?;
        }
        let waits = asked_to_write(&world, host, GROUP_COPY).is_some();
        world.send_from_owner(group.owner, closure)?;
        settle_network(&mut world, TEST)?;
        let closed = state_of(&mut world, host)?;
        let reported_once = world
            .events_since(participant, mark)
            .iter()
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_GROUP_CLOSED)
            .count()
            == 1;
        world.lose_power_choosing(host, |_| AfterPowerLoss::Old)?;
        let call = world.start_device(host, Start::default())?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let now = world.now;
        let call = world.tell_time(host, now)?;
        step_ok(&world, TEST, "api.md 4.2", call)?;
        settle_network(&mut world, TEST)?;
        let asked_again = asked_to_write(&world, host, GROUP_COPY).is_some();
        let after = state_of(&mut world, host)?;
        let taken = !group_states_taken(&world, host, mark).is_empty()
            || !epochs_changed_to(&world, participant, mark).is_empty()
            || (after.epoch, after.group_state_number) != (before.epoch, before.group_state_number);
        let closed_role = cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE;
        let what = if update { "an owner key update" } else { "a group state" };
        let observed = format!(
            "{what} approved, its group copy waiting {waits}; after the closure role {:?}, CPB_EVENT_GROUP_CLOSED once \
             {reported_once}; after a restart role {:?}, group copy asked for {asked_again}, taken {taken}",
            closed.role, after.role
        );
        let expected = "the host takes the group closure of its epoch while the group copy of what was approved is not \
                        saved: CPB_ROLE_HOST_AFTER_CLOSURE, also after a restart; it asks for no group copy again and \
                        never takes what was approved";
        let held =
            waits && closed.role == closed_role && after.role == closed_role && reported_once && !asked_again && !taken;
        let claim = required(TEST, &[], "format 6.6, 11.3; api.md 8.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// After an owner key update made on it the host stays the host and holds the group state of the epoch
/// before. It certifies that group state again, under the next host number, stores the group state
/// certificate and is ready, also after a restart (run `host_goes_on_after_its_own_owner_key_update`); it
/// opens no transfer to a group member that passed into the new epoch too, until it holds a group state of
/// that epoch (format 6.7, 9.5, 11.4; api.md 4, 8.4).
///
/// Requirement: T-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_host_certifies_the_group_state_it_holds_after_its_update() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owner_key_and_closure.rs::the_host_certifies_the_group_state_it_holds_after_its_update";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let member = member_at(&group, 0)?;
        let host = group.host.device;
        let before = state_of(&mut world, host)?;
        update_owner_key_in_flight(&mut world, TEST, &group)?;
        settle_network(&mut world, TEST)?;
        world.left_unconfirmed.push((host, CERTIFICATE));
        let call = world.certify_group_state(host)?;
        let certified = asked_to_write(&world, host, CERTIFICATE).is_some();
        world.left_unconfirmed.clear();
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, host)?;
        let (opened, _) = open_run_transfer(&mut world, &group.host, &member, RUN_TRANSFER_LENGTH)?;
        restart(&mut world, TEST, host)?;
        let again = state_of(&mut world, host)?;
        let shown = [&after, &again].map(|state| (state.role, state.ready, state.epoch, state.group_state_number));
        let wanted = (cpb_role::CPB_ROLE_HOST, true, before.epoch.saturating_add(1), before.group_state_number);
        let expected = "the host that updated the owner key takes cpb_core_certify_group_state: CPB_STATUS_OK, it asks to \
                        write the group state certificate and is the host, ready, in the new epoch with the group state \
                        of the epoch before, also after a restart; cpb_core_open_transfer to a group member gives \
                        CPB_STATUS_NOT_READY";
        let section = "models/bus/bus_traces.pyv.part, run host_goes_on_after_its_own_owner_key_update; format 6.7, 9.5, \
                       11.4, C.3; api.md 4, 8.4";
        let observed = format!(
            "{:?}, asked to write {certified}; open_transfer {opened:?}; (role, ready, epoch, group state) {shown:?}",
            call.status
        );
        let held = call.is_ok() && certified && opened == cpb_status::CPB_STATUS_NOT_READY && shown == [wanted; 2];
        if record(&world, required(TEST, &["T-106"], section, expected), &observed, held)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        next_group_state(&mut world, TEST, &group)?;
        let section = "format 11.3, 11.4, 9.5";
        transfer_goes_through(&mut world, TEST, section, &group.host, &member)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Where the owner key update comes from that the host takes after the group closure was begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateMade {
    /// On another device, and it reaches the host from the network.
    Elsewhere,
    /// On the host itself.
    OnTheHost,
}

/// What became of the request for the signature of the closure before the update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosureRequest {
    /// The application has not taken it out of the core.
    LeftInTheCore,
    /// The application took it, and the group owner has not signed.
    NotSigned,
}

/// The cases of a closure begun and left behind. The host cannot take an update made on it while the application
/// takes no signature request.
const CLOSURES_LEFT_BEHIND: [(UpdateMade, ClosureRequest); 3] = [
    (UpdateMade::Elsewhere, ClosureRequest::LeftInTheCore),
    (UpdateMade::Elsewhere, ClosureRequest::NotSigned),
    (UpdateMade::OnTheHost, ClosureRequest::NotSigned),
];

/// How often `device` asked since `mark` to sign a group closure.
fn closures_to_sign(world: &World, device: usize, mark: usize) -> usize {
    world
        .history
        .iter()
        .skip(mark)
        .filter(|entry| entry.participant == Participant::Device(device))
        .filter(|entry| {
            matches!(entry.happening, Happening::SignatureRequest { message_kind, .. } if message_kind == GROUP_CLOSURE)
        })
        .count()
}

/// The group owner moves to the next epoch, by an update made as `made` says; gives the status of its last call.
fn host_takes_the_update(
    world: &mut World,
    test: &str,
    captured: &Captured,
    (group, owner): (&Group, &OwnerKeys),
    made: UpdateMade,
) -> Result<cpb_status, Failure> {
    let host = group.host.device;
    let (next, after_next) = recovery_keys(world, group)?;
    let call = match made {
        UpdateMade::Elsewhere => {
            let update = captured.owner_message(owner, "owner_key_update", [("after", json::hex(&after_next))])?;
            world.inject(Participant::Device(host), FOREIGN_ADDRESS, update)?
        }
        UpdateMade::OnTheHost => world.update_owner_key(host, &next, &after_next)?,
    };
    step_ok(world, test, "format 6.5, api.md 8.4", call)?;
    settle_network(world, test)?;
    owner_moved(world, group, &after_next)?;
    Ok(call.status)
}

/// The group owner begins the group closure on the host, which then takes an owner key update before the closure is
/// signed: a closure of the epoch it left is of no use any more, and the host asks for no signature of one, neither
/// at once nor when it is told the time, begins a session or starts again (format 6.6; api.md 5.4, 8.4).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_signature_is_asked_for_a_closure_of_an_epoch_left_behind() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/owner_key_and_closure.rs::no_signature_is_asked_for_a_closure_of_an_epoch_left_behind";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, (made, request)) in suites.into_iter().flat_map(|suite| CLOSURES_LEFT_BEHIND.map(|case| (suite, case)))
    {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let host = group.host.device;
        if request == ClosureRequest::LeftInTheCore {
            world.devices.get_mut(host).ok_or("no such device")?.leaves_signature_requests = true;
        } else {
            captured.sign_all_but(&mut world, GROUP_CLOSURE);
        }
        let begun = world.mark();
        let (recovery_key, _) = recovery_keys(&mut world, &group)?;
        let call = world.sign_group_closure(host, &recovery_key)?;
        step_ok(&world, TEST, "api.md 8.4, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        let asked_before = closures_to_sign(&world, host, begun);
        let update = host_takes_the_update(&mut world, TEST, &captured, (&group, &owner), made)?;
        let epoch = state_of(&mut world, host)?.epoch;
        let moved = world.mark();
        world.devices.get_mut(host).ok_or("no such device")?.leaves_signature_requests = false;
        world.settle(Participant::Device(host))?;
        let call = world.tell_time(host, world.now)?;
        step_ok(&world, TEST, "api.md 4.2", call)?;
        settle_network(&mut world, TEST)?;
        let call = world.start_session(host)?;
        settle_network(&mut world, TEST)?;
        restart(&mut world, TEST, host)?;
        let asked_after = closures_to_sign(&world, host, moved);
        let observed = format!(
            "{suite:?}, update made {made:?}, request {request:?} (asked {asked_before} times before): update \
             {update:?}, epoch {epoch}, new session {:?}; signatures of a closure asked for afterwards {asked_after}",
            call.status
        );
        let is_begun = asked_before == usize::from(request == ClosureRequest::NotSigned);
        let held = is_begun && epoch == NEXT_EPOCH && asked_after == 0;
        let claim = required(
            TEST,
            &[],
            "format 6.6; api.md 5.4, 8.4",
            "a host that takes an owner key update after cpb_core_sign_group_closure, before the closure is signed, \
             asks for no signature of a closure of the epoch it left, nor when it is told the time, begins a session \
             or starts again",
        );
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
