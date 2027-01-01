// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A host is given the session announcement of a device that neither its group state nor an admission request names,
//! in an epoch whose owner key updates it no longer holds, or in one it has no group state of yet, where the boot
//! count the host remembers comes first (format 7.5, 7.6, 13.3, C.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::{alone, announced, announced_again, held_boot_count};
use cpb_conformance::captured::{Captured, bootstrap_captured, supported_suites};
use cpb_conformance::catalog::{remove_member, update_owner_key};
use cpb_conformance::group::{
    admit_held_devices, bootstrap_with_host_code, hosted_group, hosted_group_with, new_device, next_group_state,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{required, sent_by_device, sent_kinds};
use cpb_conformance::states::{discard_claim, done_in_place_of_a_discard};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x5354_5241_4E47_4552;
/// The display name of the device that is a stranger to the host at the end.
const NAME: &str = "stranger";
/// The sessions of the device that the host takes in the new epoch.
const SESSIONS: usize = 2;
/// The fewest owner key updates that a device with the part of a host may keep.
const FEWEST_KEPT_UPDATES: u32 = 2;
/// After so many the host holds the Group of its first epoch, and not the update from it.
const UPDATES_BEYOND_THE_KEPT: u32 = FEWEST_KEPT_UPDATES + 1;

/// The host holds the admission request of a new device. The group owner updates the owner key, and no group state of
/// the new epoch is approved yet. In it the host takes two sessions of the device; then the group owner refuses the
/// device, which the host from then on does not know. Given the earlier session again, the host discards it for its
/// boot count; given the later one, for its epoch, of which it has no group state to prove an absence with. It answers
/// neither.
///
/// Requirement: T-115
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_lower_boot_count_comes_before_an_epoch_without_a_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements_of_strangers.rs::a_lower_boot_count_comes_before_an_epoch_without_a_group_state";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = bootstrap_captured(&mut world, TEST, &captured, &group, NAME)?;
        update_owner_key(&mut world, TEST, &group)?;
        let update = sent_by_device(&world, host, cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE).pop();
        let update = update.ok_or("the host sent no owner key update")?.bytes;
        captured.command(
            &mut world,
            &device,
            "take_from_owner",
            [("messages", Value::Array(vec![json::hex(&update)]))],
        )?;
        let mut sessions = Vec::new();
        for _ in 0..SESSIONS {
            let mark = world.mark();
            captured.command(&mut world, &device, "start_session", [])?;
            settle_network(&mut world, TEST)?;
            sessions.push(announced(&mut world, &captured, &device, mark)?);
        }
        let remembered = held_boot_count(&mut world, host, &device.reference)?;
        let number_of = |name| sessions.iter().filter_map(|session| session.get(name)?.as_number()).collect::<Vec<_>>();
        let (boot_counts, epochs) = (number_of("boot_count"), number_of("epoch"));
        let state = state_of(&mut world, host)?;
        let requests = world.admission_requests(host)?.1;
        for request in &requests {
            let call = world.drop_admission_request(host, &request.code_number)?;
            step_ok(&world, TEST, "api.md 8.3", call)?;
        }
        step(
            &world,
            TEST,
            "format 7.5, 8.5; api.md 8.3",
            "the host takes two sessions of the bootstrapped device in the new epoch, and holds the later one until the \
             group owner refuses the device",
            &format!(
                "boot counts announced {boot_counts:?} in the epochs {epochs:?} of {}, held {remembered:?}, {} admission \
                 requests",
                state.epoch,
                requests.len()
            ),
            remembered.map(i128::from) == boot_counts.last().copied()
                && boot_counts.is_sorted()
                && epochs == [i128::from(state.epoch); SESSIONS]
                && requests.len() == 1,
        )?;
        let cases = [("lower", cpb_check::CPB_CHECK_SESSION), ("remembered", cpb_check::CPB_CHECK_EPOCH)];
        for (session, (name, expected_check)) in sessions.iter().zip(cases) {
            let again = announced_again(&mut world, &captured, &device, session)?;
            let again = alone(&mut world, &captured, &device, again)?;
            let expected = "a host without a group state of its epoch discards the announcement of a device it does not \
                            know: one with a lower boot count than it remembers with CPB_CHECK_SESSION, another with \
                            CPB_CHECK_EPOCH; it sends nothing";
            let claim = discard_claim(TEST, &["T-115"], "format 7.5, 7.6, C.3", expected);
            if let Some(done) =
                done_in_place_of_a_discard(&mut world, claim, host, (&device.address, again), expected_check)?
            {
                failed.push(format!("{suite:?}, the {name} boot count, {expected_check:?} expected: {done}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host keeps two owner key updates and more Groups. The group owner removes a group member that is out of reach,
/// and updates the owner key. The removed device announces itself in its epoch: the host answers with a `KeyNotInGroup`
/// as long as it holds the update from that epoch, and with nothing once it holds only later ones.
///
/// Requirement: T-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_device_of_an_epoch_before_the_kept_updates_gets_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements_of_strangers.rs::a_removed_device_of_an_epoch_before_the_kept_updates_gets_nothing";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for updates in 0..=UPDATES_BEYOND_THE_KEPT {
            if let Some(observed) = announced_after(TEST, suite, updates)? {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One run of `a_removed_device_of_an_epoch_before_the_kept_updates_gets_nothing`, with `updates` owner key updates
/// after the removal; gives what was observed if it is not as it says.
fn announced_after(test: &str, suite: cpb_cipher_suite, updates: u32) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(suite);
    config.limits.kept_owner_key_updates = FEWEST_KEPT_UPDATES;
    config.limits.max_hosted_epochs = UPDATES_BEYOND_THE_KEPT;
    let mut group = hosted_group_with(&mut world, test, config)?;
    let (host, device) = (group.host.device, new_device(&mut world, test, NAME, suite)?);
    bootstrap_with_host_code(&mut world, test, &group, device, NAME.as_bytes())?;
    admit_held_devices(&mut world, test, &mut group)?;
    let removed = group.members.first().cloned().ok_or("the group has no member")?;
    let participant = Participant::Device(device);
    world.isolated.push(participant);
    remove_member(&mut world, test, &mut group, &removed)?;
    for _ in 0..updates {
        update_owner_key(&mut world, test, &group)?;
        next_group_state(&mut world, test, &group)?;
    }
    let call = world.start_session(device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    let epoch = state_of(&mut world, device)?.epoch;
    let sent = world.take_in_flight();
    let announcement = sent
        .into_iter()
        .rfind(|envelope| envelope.from == participant && envelope.destination == Destination::AllDevices)
        .ok_or("the removed device announced no session")?;
    if updates > FEWEST_KEPT_UPDATES {
        let expected = "a host that holds the Group of an epoch, and not every owner key update from it on, discards \
                        the announcement of a device of that epoch that its group state does not name, with \
                        CPB_CHECK_EPOCH, and sends no KeyNotInGroup";
        let claim = discard_claim(test, &["T-018"], "format 7.6, 13.3", expected);
        let message = (announcement.from_address.as_slice(), announcement.bytes);
        let done = done_in_place_of_a_discard(&mut world, claim, host, message, cpb_check::CPB_CHECK_EPOCH)?;
        return Ok(done.map(|done| format!("{updates} updates after epoch {epoch}: {done}")));
    }
    let mark = world.mark();
    let _ = world.inject(Participant::Device(host), &announcement.from_address, announcement.bytes)?;
    let sent = sent_kinds(&world, host, mark);
    let observed = format!("{updates} updates after epoch {epoch}: the host sent {sent:?}");
    let claim = required(
        test,
        &["T-018"],
        "format 7.6, 13.3",
        "a host that holds every owner key update from the epoch of the announcement on answers a device that its group \
         state does not name with one KeyNotInGroup",
    );
    let is_answered = sent == [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP];
    Ok((record(&world, claim, &observed, is_answered)? == Outcome::Failed).then_some(observed))
}
