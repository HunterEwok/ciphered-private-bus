// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Keys held outside the library (api.md 5.4): each signature request names the key that signs; the
//! recovery key signs the owner key update; a request the application cancels gives a log record
//! of `CPB_STATUS_SIGNATURE_CANCELLED`, and the message that waited for it is never sent.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, device_with_held_key, owner_held_group};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, HOST_NAME, Member, admit_held_devices, approve_first_state, bootstrap_with_host_code,
    hosted_group, new_device, settle_network, state_of, step_ok,
};
use cpb_conformance::manage::approve_draft;
use cpb_conformance::observe::{holds_record, required};
use cpb_conformance::runs::{RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::SignatureRequest;
use cpb_simulator::world::HoldingSigner;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_signing_key, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4845_4c44_4b45_5953;
/// The display name the new device proposes.
const PROPOSED_NAME: &[u8] = b"held key device";
/// The display name the group owner gives the group while its signatures are held.
const HELD_GROUP_NAME: &[u8] = b"held group";

/// The signature requests of `participant` the signer holds.
fn held_of(world: &World, participant: Participant) -> Vec<SignatureRequest> {
    world
        .held_signatures
        .iter()
        .filter(|(asker, _)| *asker == participant)
        .map(|(_, request)| request.clone())
        .collect()
}

/// Cancels `request` of `participant` and gives what followed: the status of the cancel call,
/// whether a log record of `CPB_STATUS_SIGNATURE_CANCELLED` came, and the messages sent since `sent_from`.
fn cancel(
    world: &mut World,
    participant: Participant,
    request: &SignatureRequest,
    sent_from: usize,
) -> Result<(Option<cpb_status>, bool, usize), Failure> {
    let mark = world.mark();
    world.cancel_signature(participant, request.request_id)?;
    let status = world
        .calls_since(participant, mark)
        .into_iter()
        .find(|call| call.function.ends_with("cancel_signature_request"))
        .map(|call| call.status);
    let logged = world
        .logs_since(participant, mark)
        .iter()
        .any(|record| record.status == cpb_status::CPB_STATUS_SIGNATURE_CANCELLED);
    Ok((status, logged, world.sent_since(participant, sent_from).len()))
}

/// A new device whose device key is held outside the library begins bootstrapping with a host
/// code: it asks the device key to sign. The application cancels the request:
/// `cpb_core_cancel_signature_request` returns `CPB_STATUS_OK`, the core logs
/// `CPB_STATUS_SIGNATURE_CANCELLED`, and sends nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_cancelled_signature_of_the_device_key_sends_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/held_keys.rs::a_cancelled_signature_of_the_device_key_sends_nothing";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let group = hosted_group(&mut world, TEST, suite)?;
    let (device, _) = device_with_held_key(&mut world, TEST, &captured, "held key device", suite)?;
    world.signer = Box::new(HoldingSigner);
    let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(&world, TEST, "api.md 7.2", issued)?;
    let participant = Participant::Device(device);
    let mark = world.mark();
    let began = world.start_bootstrapping(device, &code.code, PROPOSED_NAME)?;
    let held = held_of(&world, participant);
    let request = held.first().cloned().ok_or("the device asked for no signature")?;
    let (cancelled, logged, sent) = cancel(&mut world, participant, &request, mark)?;
    let started = began.status == cpb_status::CPB_STATUS_OK;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.4, A.1, A.4",
            "cpb_core_start_bootstrapping returns CPB_STATUS_OK and the device asks CPB_SIGNING_KEY_DEVICE to sign; cpb_core_cancel_signature_request returns \
             CPB_STATUS_OK, the core logs CPB_STATUS_SIGNATURE_CANCELLED and sends nothing",
        ),
        &format!(
            "start bootstrapping {:?}; requests {:?}; cancel {cancelled:?}; logged {logged}; messages sent {sent}",
            began.status,
            held.iter().map(|request| request.signing_key).collect::<Vec<_>>()
        ),
        started
            && request.signing_key == cpb_signing_key::CPB_SIGNING_KEY_DEVICE
            && cancelled == Some(cpb_status::CPB_STATUS_OK)
            && logged
            && sent == 0,
    )
}

/// The group owner approves a group state on the host: the core asks the owner key to sign. The
/// application cancels the request: `cpb_core_cancel_signature_request` returns `CPB_STATUS_OK`, the
/// core logs `CPB_STATUS_SIGNATURE_CANCELLED` and sends nothing. Then the group owner moves the group
/// to the recovery key: the recovery key is asked to sign the owner key update.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_owner_keys_sign_on_request_and_a_cancel_sends_nothing() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/held_keys.rs::the_owner_keys_sign_on_request_and_a_cancel_sends_nothing";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
    let host = group.host.device;
    let participant = Participant::Device(host);
    world.signer = Box::new(HoldingSigner);
    let mark = world.mark();
    let call = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3, A.1", call)?;
    let call = world.draft_set_group_name(host, HELD_GROUP_NAME)?;
    step_ok(&world, TEST, "api.md 8.3, A.1", call)?;
    let approved = approve_draft(&mut world, &group, host)?;
    let held = held_of(&world, participant);
    let request = held.first().cloned().ok_or("the host asked for no signature")?;
    let (cancelled, logged, sent) = cancel(&mut world, participant, &request, mark)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.4, 8, A.1, A.4",
            "cpb_core_approve_draft returns CPB_STATUS_OK and the core asks CPB_SIGNING_KEY_OWNER to sign the group \
             state; cpb_core_cancel_signature_request returns CPB_STATUS_OK, the core logs \
             CPB_STATUS_SIGNATURE_CANCELLED and sends nothing",
        ),
        &format!(
            "approve {:?}; requests {:?}; cancel {cancelled:?}; logged {logged}; messages sent {sent}",
            approved.status,
            held.iter().map(|request| request.signing_key).collect::<Vec<_>>()
        ),
        approved.status == cpb_status::CPB_STATUS_OK
            && request.signing_key == cpb_signing_key::CPB_SIGNING_KEY_OWNER
            && cancelled == Some(cpb_status::CPB_STATUS_OK)
            && logged
            && sent == 0,
    )?;
    world.held_signatures.clear();
    let (next, after_next) = (captured.recovery_key(&owner)?, captured.new_recovery_key(&owner)?);
    let updated = world.update_owner_key(host, &next, &after_next)?;
    let keys: Vec<cpb_signing_key> = held_of(&world, participant).iter().map(|request| request.signing_key).collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.4, 8.4; format 6.5, 11.4",
            "with the public recovery key and the public key of the one after it, cpb_core_update_owner_key returns \
             CPB_STATUS_OK and the core asks CPB_SIGNING_KEY_RECOVERY to sign the owner key update",
        ),
        &format!("update {:?}; keys asked {keys:?}", updated.status),
        updated.status == cpb_status::CPB_STATUS_OK && keys.contains(&cpb_signing_key::CPB_SIGNING_KEY_RECOVERY),
    )
}

/// A group member whose device key is held outside the library keeps the public key in a record: its power fails,
/// and from its records it starts again as the same device, without another call that names the key. That call
/// returns `CPB_STATUS_WRONG_STATE`. Its session is announced with a signature it asks for, and it is ready.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_member_whose_key_is_held_outside_starts_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/held_keys.rs::a_group_member_whose_key_is_held_outside_starts_again";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = hosted_group(&mut world, TEST, suite)?;
    let (device, holder) = device_with_held_key(&mut world, TEST, &captured, "held key device", suite)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    let is_kept = holds_record(&world, device, cpb_record_kind::CPB_RECORD_DEVICE_KEY);
    world.lose_power(device)?;
    let prepared = world.prepare_device(device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1, 5.2", prepared)?;
    let named = world.set_external_device_key(device, suite, &holder.key)?.status;
    let started = world.start_session(device)?.status;
    settle_network(&mut world, TEST)?;
    let is_same = world.device_key(device)? == holder.key;
    let is_ready = state_of(&mut world, device)?.ready;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.1, 5.2, 5.4, A.3, A.4",
            "a group member with an external device key keeps CPB_RECORD_DEVICE_KEY; given its records back it refuses \
             cpb_core_set_external_device_key with CPB_STATUS_WRONG_STATE, cpb_core_start_session returns \
             CPB_STATUS_OK, and the device has the same key and becomes ready with the signatures it asks for",
        ),
        &format!(
            "record of the key {is_kept}; the key named again {named:?}, the start {started:?}, the same key {is_same}, \
             ready {is_ready}"
        ),
        is_kept
            && named == cpb_status::CPB_STATUS_WRONG_STATE
            && started == cpb_status::CPB_STATUS_OK
            && is_same
            && is_ready,
    )
}

/// A group of one group member, whose host has its device key outside the library.
fn group_of_a_host_with_a_held_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<Group, Failure> {
    let (device, holder) = device_with_held_key(world, test, captured, "host", suite)?;
    let owner = world.add_owner("group owner", suite);
    let (confirming_key, recovery_key) = (world.confirming_key(owner, 0)?, world.confirming_key(owner, 1)?);
    let call = world.create_group(device, suite, &confirming_key, &recovery_key)?;
    step_ok(world, test, "api.md 8.2, format 11.2", call)?;
    settle_network(world, test)?;
    let reference = world.key_reference_of(device)?;
    let host = Member { device, key: holder.key, reference, line: 0, name: HOST_NAME.to_vec() };
    let mut group =
        Group { suite, owner, store: None, host, members: Vec::new(), captured: Vec::new(), captured_host: None };
    approve_first_state(world, test, &group)?;
    let member = new_device(world, test, "member", suite)?;
    bootstrap_with_host_code(world, test, &group, member, PROPOSED_NAME)?;
    admit_held_devices(world, test, &mut group)?;
    Ok(group)
}

/// A host whose device key is held outside the library begins a session: until the signature of its announcement is
/// there the session has not started, and the host is not ready. The application cancels the request: the host stays
/// so until `cpb_core_start_session`, and is ready once that session started.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_is_ready_once_its_announcement_is_signed() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/held_keys.rs::a_host_is_ready_once_its_announcement_is_signed";
    const STARTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SESSION_STARTED;
    const READY: cpb_event_kind = cpb_event_kind::CPB_EVENT_READY;
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let group = group_of_a_host_with_a_held_key(&mut world, TEST, &captured, suite)?;
    let (host, member) = (group.host.clone(), member_at(&group, 0)?);
    let participant = Participant::Device(host.device);
    let told = |world: &World, mark| -> Vec<cpb_event_kind> {
        let events = world.events_since(participant, mark);
        events.iter().map(|event| event.kind).filter(|kind| [STARTED, READY].contains(kind)).collect()
    };
    let usual_signer = std::mem::replace(&mut world.signer, Box::new(HoldingSigner));
    let mark = world.mark();
    let call = world.start_session(host.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let request = held_of(&world, participant).first().cloned().ok_or("the host asked for no signature")?;
    let waits = state_of(&mut world, host.device)?.ready;
    let (while_it_waits, _) = open_run_transfer(&mut world, &host, &member, RUN_TRANSFER_LENGTH)?;
    let (cancelled, _, sent) = cancel(&mut world, participant, &request, mark)?;
    let after = state_of(&mut world, host.device)?.ready;
    let (once_cancelled, _) = open_run_transfer(&mut world, &host, &member, RUN_TRANSFER_LENGTH)?;
    let unsigned = told(&world, mark);

    world.signer = usual_signer;
    let mark = world.mark();
    let call = world.start_session(host.device)?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    settle_network(&mut world, TEST)?;
    let is_ready = state_of(&mut world, host.device)?.ready;
    let signed = told(&world, mark);
    let not_ready = cpb_status::CPB_STATUS_NOT_READY;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.1, 4.3, 5.4, A.2",
            "a host whose announcement waits for the signature of its device key, or for which the signature was \
             cancelled, is not ready and not told so, sends nothing and gives CPB_STATUS_NOT_READY for a transfer; in \
             the next session it is told that the session started and then that it is ready",
        ),
        &format!(
            "while it waits ready {waits}, cpb_core_open_transfer {while_it_waits:?}; cancel {cancelled:?}, then ready \
             {after}, cpb_core_open_transfer {once_cancelled:?}, messages sent {sent}, events {unsigned:?}; in the next \
             session ready {is_ready}, events {signed:?}"
        ),
        !waits
            && !after
            && [while_it_waits, once_cancelled] == [not_ready; 2]
            && cancelled == Some(cpb_status::CPB_STATUS_OK)
            && sent == 0
            && unsigned.is_empty()
            && is_ready
            && signed == [STARTED, READY],
    )
}
