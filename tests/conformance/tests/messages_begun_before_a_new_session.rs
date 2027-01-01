// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host owes the group or the application outlives the session in which it came up (api.md 2.6, 5.1, 8.4). An
//! owner key update made on the host is the only way for the others into the next epoch: once the host is in it, the
//! update goes to every device, also when the host lost its power before it gave the message, or began a new session
//! after it gave the first part of it. The group closure that the group owner signed goes to the application whole in
//! the same way.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{Group, hosted_group_with, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::{recovery_keys, update_owner_key_in_flight};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4245_4755_4E5F_4D53;
/// Fewer bytes than an owner key update or a group closure has in any suite, and more than a message header.
const SHORT_PART: u32 = 48;

/// Whether the message that begins with `bytes` is of `kind`.
fn is_of_kind(bytes: &[u8], kind: cpb_message_kind) -> bool {
    message_kind(bytes) == Some(kind)
}

/// The owner key updates that the host sent every device since `mark`.
fn updates_sent(world: &World, host: usize, mark: usize) -> usize {
    let sent = world.sent_since(Participant::Device(host), mark).into_iter();
    sent.filter(|envelope| {
        envelope.destination == Destination::AllDevices
            && is_of_kind(&envelope.bytes, cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)
    })
    .count()
}

/// The host of a group that lends messages in short parts.
fn host_of_short_parts(world: &mut World, test: &str, suite: cpb_cipher_suite) -> Result<Group, Failure> {
    let mut config = DeviceConfig::new(suite);
    config.limits.max_message_part = SHORT_PART;
    let group = hosted_group_with(world, test, config)?;
    settle_network(world, test)?;
    Ok(group)
}

/// An owner key update was made on the host, whose every record is written and confirmed; the application has polled
/// no message since the last of them, the Group of the new epoch.
fn host_with_an_update_to_send(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    let before = state_of(world, host)?.epoch;
    world.stores_held.push(host);
    update_owner_key_in_flight(world, test, group)?;
    let waiting_group = |world: &World| {
        let pending = world.devices.get(host).map(|device| device.store.pending().to_vec()).unwrap_or_default();
        pending.first().map(|request| (request.store_id, request.name.kind == cpb_record_kind::CPB_RECORD_GROUP.0))
    };
    while let Some((oldest, false)) = waiting_group(world) {
        world.answer_picked_stores(host, |request| request.store_id == oldest)?;
    }
    let is_group_next = waiting_group(world).is_some();
    world.unpolled.push(Participant::Device(host));
    world.answer_held_stores(host)?;
    world.stores_held.clear();
    world.answer_stores_alone(host)?;
    let now = state_of(world, host)?;
    step(
        world,
        test,
        "api.md 8.4, format 11.4",
        "the host is in the next epoch once the record of its Group is written",
        &format!("CPB_RECORD_GROUP last: {is_group_next}; {:?} in epoch {}, {before} before", now.role, now.epoch),
        is_group_next && now.role == cpb_role::CPB_ROLE_HOST && now.epoch > before,
    )
}

/// The host loses its power when every record of an owner key update is written and the message is not given yet.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_sends_its_owner_key_update_after_a_restart() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/messages_begun_before_a_new_session.rs::\
                        a_host_sends_its_owner_key_update_after_a_restart";
    let mut world = World::new(SEED);
    let group = hosted_group_with(&mut world, TEST, DeviceConfig::new(run_suite(TEST)?))?;
    settle_network(&mut world, TEST)?;
    let host = group.host.device;
    let begun = world.mark();
    host_with_an_update_to_send(&mut world, TEST, &group)?;
    let sent_before = updates_sent(&world, host, begun);
    step(
        &world,
        TEST,
        "api.md 5.1",
        "the application has taken no owner key update from the host yet",
        &format!("owner key updates sent: {sent_before}"),
        sent_before == 0,
    )?;
    world.unpolled.clear();
    world.lose_power(host)?;
    let mark = world.mark();
    let call = world.start_device(host, Start::default())?;
    settle_network(&mut world, TEST)?;
    let sent = updates_sent(&world, host, mark);
    let observed = format!("{} returned {:?}; owner key updates sent every device: {sent}", call.function, call.status);
    let held = call.status == cpb_status::CPB_STATUS_OK && sent > 0;
    let claim = required(
        TEST,
        &[],
        "api.md 5.1, 8.4; format 11.4",
        "a host that lost its power after every record of an owner key update made on it was written, and before the \
         message was polled, sends the owner key update to every device after it starts again",
    );
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &(!held).then_some(observed).into_iter().collect::<Vec<_>>())
}

/// The application has the first part of the message, and the host begins a new session.
fn a_first_part_is_given(world: &mut World, test: &str, host: usize, kind: cpb_message_kind) -> Result<(), Failure> {
    let is_given = world.send_until_a_first_part(host, |bytes| is_of_kind(bytes, kind))?;
    let length = world.devices.get(host).map_or(0, |device| device.sent_in_part().len());
    step(
        world,
        test,
        "api.md 2.6",
        "a message longer than max_message_part is lent in parts",
        &format!("{kind:?}: a first part given: {is_given}, of {length} bytes"),
        is_given,
    )?;
    world.unpolled.clear();
    let call = world.start_session(host)?;
    step_ok(world, test, "api.md 3.1", call)
}

/// The host gives the first part of its owner key update, and the application begins a new session then.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_owner_key_update_begun_before_a_new_session_goes_out_whole() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/messages_begun_before_a_new_session.rs::\
                        an_owner_key_update_begun_before_a_new_session_goes_out_whole";
    let mut world = World::new(SEED);
    let group = host_of_short_parts(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let begun = world.mark();
    host_with_an_update_to_send(&mut world, TEST, &group)?;
    a_first_part_is_given(&mut world, TEST, host, cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)?;
    settle_network(&mut world, TEST)?;
    let sent = updates_sent(&world, host, begun);
    let observed = format!("whole owner key updates sent every device: {sent}");
    let claim = required(
        TEST,
        &[],
        "api.md 2.6, 5.1, 8.4",
        "a host that begins a new session after it gave the first part of an owner key update gives the rest of the \
         message, or the message again from its first byte",
    );
    record(&world, claim, &observed, sent > 0)?;
    fail_if_any(TEST, SEED, &(sent == 0).then_some(observed).into_iter().collect::<Vec<_>>())
}

/// The host gives the application the first part of a group closure, and the application begins a new session then.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_closure_begun_before_a_new_session_is_given_whole() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/messages_begun_before_a_new_session.rs::\
                        a_group_closure_begun_before_a_new_session_is_given_whole";
    const KIND: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE;
    let mut world = World::new(SEED);
    let group = host_of_short_parts(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let (recovery_key, _) = recovery_keys(&mut world, &group)?;
    let given = world.given_to_application.len();
    world.unpolled.push(Participant::Device(host));
    let call = world.sign_group_closure(host, &recovery_key)?;
    step_ok(&world, TEST, "api.md 8.4", call)?;
    world.answer_signatures_alone(host)?;
    a_first_part_is_given(&mut world, TEST, host, KIND)?;
    settle_network(&mut world, TEST)?;
    let whole = world.given_to_application.iter().skip(given).filter(|(_, bytes)| is_of_kind(bytes, KIND)).count();
    let observed = format!("whole group closures given to the application: {whole}");
    let claim = required(
        TEST,
        &[],
        "api.md 2.6, 5.1, 8.4",
        "a host that begins a new session after it gave the application the first part of a group closure gives the \
         rest of the message, or the message again from its first byte",
    );
    record(&world, claim, &observed, whole > 0)?;
    fail_if_any(TEST, SEED, &(whole == 0).then_some(observed).into_iter().collect::<Vec<_>>())
}
