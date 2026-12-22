// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Keys held outside the library (api.md 5.4): each signature request names the key that signs; the
//! next owner key signs the owner key update; a request the application cancels gives a log record
//! of `CPB_STATUS_SIGNATURE_CANCELLED`, and the message that waited for it is never sent.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, device_with_held_key, owner_held_group};
use cpb_conformance::group::{CODE_VALID_SECONDS, hosted_group, step_ok};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::SignatureRequest;
use cpb_simulator::world::HoldingSigner;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_draft_kind, cpb_signing_key, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4845_4c44_4b45_5953;
/// The display name the new device proposes.
const PROPOSED_NAME: &[u8] = b"held key device";
/// The display name of the group the tool proposes while its signatures are held.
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
            "api.md 5.4, A.1, A.5",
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

/// A tool whose owner keys are held outside the library approves a group state: it asks the owner
/// key to sign. The application cancels the request: `cpb_tool_cancel_signature_request` returns
/// `CPB_STATUS_OK`, the tool logs `CPB_STATUS_SIGNATURE_CANCELLED` and sends nothing. Then it moves
/// the group to the next owner key: the next owner key is asked to sign the owner key update.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_owner_keys_sign_on_request_and_a_cancel_sends_nothing() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/held_keys.rs::the_owner_keys_sign_on_request_and_a_cancel_sends_nothing";
    let suite = run_suite(TEST)?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
    let tool = Participant::Tool(group.tool);
    world.signer = Box::new(HoldingSigner);
    let mark = world.mark();
    let call = world.draft_begin(group.tool, cpb_draft_kind::CPB_DRAFT_NEXT)?;
    step_ok(&world, TEST, "api.md 8, A.1", call)?;
    let call = world.draft_set_group_name(group.tool, HELD_GROUP_NAME)?;
    step_ok(&world, TEST, "api.md 8, A.1", call)?;
    let approved = world.approve_draft(group.tool)?;
    let held = held_of(&world, tool);
    let request = held.first().cloned().ok_or("the tool asked for no signature")?;
    let (cancelled, logged, sent) = cancel(&mut world, tool, &request, mark)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.4, 8, A.4, A.5",
            "cpb_tool_approve_draft returns CPB_STATUS_OK and the tool asks CPB_SIGNING_KEY_OWNER to sign the group \
             state; cpb_tool_cancel_signature_request returns \
             CPB_STATUS_OK, the tool logs CPB_STATUS_SIGNATURE_CANCELLED and sends nothing",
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
    let after_next = captured.new_owner_key(&owner)?;
    let call = world.set_external_next_owner_key(group.tool, &after_next)?;
    step_ok(&world, TEST, "api.md 5.4, 8", call)?;
    let updated = world.update_owner_key(group.tool)?;
    let keys: Vec<cpb_signing_key> = held_of(&world, tool).iter().map(|request| request.signing_key).collect();
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.4, 8; format 6.5",
            "with the public key of the owner key after the next one given, cpb_tool_update_owner_key returns \
             CPB_STATUS_OK and the tool asks CPB_SIGNING_KEY_NEXT_OWNER to sign the owner key \
             update",
        ),
        &format!("update {:?}; keys asked {keys:?}", updated.status),
        updated.status == cpb_status::CPB_STATUS_OK && keys.contains(&cpb_signing_key::CPB_SIGNING_KEY_NEXT_OWNER),
    )
}
