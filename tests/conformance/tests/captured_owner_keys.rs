// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Owner key updates and group closures that the attacker delivers in the clear, as anyone may: the
//! group owner's key store of the captured devices' process signs each otherwise than the format
//! says, and the core host discards it; the honest ones move the host to the next epoch and close
//! the group (format 6.5, 6.6). Once the host has moved, it takes nothing of the epoch it left: not
//! its group closure, nor a packet of a captured group member still in it.
//! `tests/model.toml` names the variants of the keys model each test checks.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, OwnerKeys, flip, join, owner_held_group, sealed, supported_suites,
};
use cpb_conformance::group::{Group, epochs_changed_to, event_kinds, reported, settle_network, state_of, step};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::required;
use cpb_conformance::states::{discard_claim, discards, discards_naming};
use cpb_conformance::{Failure, SUITES, fail_if_any, record, supports};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind};

/// One owner key update: the host moves one epoch on.
const ONE_EPOCH: u16 = 1;
/// Two links of the chain: the host moves two epochs on.
const TWO_EPOCHS: u16 = 2;

/// The seed of every run in this file.
const SEED: u64 = 0x004f_574e_4552_4b45;
/// The transport address the owner messages come from: anyone may deliver them.
const OWNER_ADDRESS: &[u8] = b"owner";
/// Which key an update reveals or a closure names (`tools/cpb_device/owner.py`): the owner key of the
/// epoch.
const CURRENT_KEY: &str = "current";
/// The confirming key in the Group itself.
const CONFIRMING_KEY: &str = "confirming";
/// A new key that the Group does not name by its hash.
const FRESH_KEY: &str = "fresh";
/// The field of an owner key update made by the key store that names the key it reveals.
const REVEALED: &str = "revealed";
/// The field of a group closure made by the key store that names the closing key.
const CLOSING: &str = "closing";
/// The epoch an update names in place of the epoch of the Group the host holds.
const ANOTHER_EPOCH: i128 = 1;
/// The transfer the captured member opens before the host moves, and the one it tries after.
const TRANSFER_BEFORE_THE_MOVE: i128 = 1;
/// See `TRANSFER_BEFORE_THE_MOVE`.
const TRANSFER_AFTER_THE_MOVE: i128 = 2;

/// An owner key update the key store makes with `fields` (`owner_key_update` of
/// `tools/cpb_device/server.py`).
fn key_update<'a>(
    captured: &Captured,
    owner: &OwnerKeys,
    fields: impl IntoIterator<Item = (&'a str, Value)>,
) -> Result<Vec<u8>, Failure> {
    captured.owner_message(owner, "owner_key_update", fields)
}

/// A group closure the key store makes with `fields` (`owner_closure`).
fn closure<'a>(
    captured: &Captured,
    owner: &OwnerKeys,
    fields: impl IntoIterator<Item = (&'a str, Value)>,
) -> Result<Vec<u8>, Failure> {
    captured.owner_message(owner, "owner_closure", fields)
}

/// A cipher suite other than `suite` for an update of a group of another suite: one the library
/// implements, so that it reads the whole update, where there is one (format 4.11).
fn other_suite(suite: cpb_cipher_suite) -> Result<cpb_cipher_suite, Failure> {
    let others = || SUITES.iter().copied().filter(move |other| *other != suite);
    Ok(others().find(|other| supports(*other).0).or_else(|| others().next()).ok_or("the text names one suite only")?)
}

/// A cipher suite other than `suite` for the recovery key alone: one whose owner keys have the
/// length of those of `suite`, where the text has one, so that the update reads to its end
/// (format 4.2, 6.5).
const fn suite_named_by_the_next_key(suite: cpb_cipher_suite) -> cpb_cipher_suite {
    match suite {
        cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256 => {
            cpb_cipher_suite::CPB_CIPHER_SUITE_SM2_SM4GCM_SM3
        }
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING => {
            cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384
        }
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384 => {
            cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING
        }
        _ => cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256,
    }
}

/// The host takes an owner key update only when its Group is the one the host holds, its suite is
/// the suite of the group, the key it reveals is the one the Group names by its hash and that key
/// signs it over all of it; it takes a chain of updates only link by link; it takes the group closure
/// only of its epoch, named by its hash and signed with the key it reveals (format 6.5, 6.6). A
/// captured group member that stays in the epoch the host left gets nothing from it.
///
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_takes_only_updates_and_closures_the_recovery_key_signs() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_owner_keys.rs::host_takes_only_updates_and_closures_the_recovery_key_signs";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let member = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        let opened = setup_opened(&mut world, &captured, &member, &group, TRANSFER_BEFORE_THE_MOVE)?;
        step(
            &world,
            TEST,
            "format 9.5; api.md A.2",
            "the host takes a setup packet of the captured group member: CPB_EVENT_TRANSFER_OPENED",
            &event_kinds(&world, Participant::Device(group.host.device), 0),
            opened,
        )?;
        let closure_of_the_first_epoch = closure(&captured, &owner, [])?;
        refused_updates(&mut world, TEST, &captured, &owner, &group, suite, &mut failed)?;
        let honest = key_update(&captured, &owner, [("advance", Value::Bool(true))])?;
        let (moved, observed) = moves(&mut world, TEST, &group, [honest.clone()], ONE_EPOCH)?;
        step(
            &world,
            TEST,
            "format 6.5; api.md A.2",
            "the host takes the owner key update the recovery key signs: CPB_EVENT_EPOCH_CHANGED, naming the epoch \
             after the one it held",
            &observed,
            moved,
        )?;
        let expected = "a host that moved to the next epoch discards the owner key update it took again, the group \
                        closure of the epoch it left and a setup packet of a group member still in that epoch: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 6.6, 7.1", expected);
        let host = group.host.device;
        if !discards(&mut world, claim, host, OWNER_ADDRESS, honest)? {
            failed.push(format!("{suite:?}: the owner key update the host took was taken again"));
        }
        if !discards(&mut world, claim, host, OWNER_ADDRESS, closure_of_the_first_epoch)? {
            failed.push(format!("{suite:?}: the closure of the epoch the host left was taken"));
        }
        let changes = json::object([("transfer_number", Value::Number(TRANSFER_AFTER_THE_MOVE))]);
        let setup = Content::honest("SetupPacketContent", changes);
        let packet = sealed(&mut world, &captured, &member, &group.host.reference, setup)?;
        if !discards(&mut world, claim, host, &member.address, packet)? {
            failed.push(format!("{suite:?}: a setup packet of the epoch the host left was taken"));
        }
        refused_chain(&mut world, TEST, &captured, &owner, &group)?;
        refused_closures(&mut world, TEST, &captured, &owner, &group, &mut failed)?;
        let mark = world.mark();
        world.inject(Participant::Device(host), OWNER_ADDRESS, closure(&captured, &owner, [])?)?;
        settle_network(&mut world, TEST)?;
        step(
            &world,
            TEST,
            "format 6.6; api.md A.2",
            "the former host, a group member since it took the owner key update from the network, takes the group \
             closure of its epoch: CPB_EVENT_STOPPED",
            &event_kinds(&world, Participant::Device(host), mark),
            reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_STOPPED),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// An owner key update names another cipher suite only inside its `confirming_key`, and all else holds:
/// the Group of the epoch before names that very key by its hash, and the key signs the update. The
/// host discards it and stays in its epoch (format 6.5:
/// `confirming_key.cipher_suite` MUST equal `cipher_suite`).
///
/// Requirement: F-012
/// Requirement: R-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_discards_an_update_whose_recovery_key_names_another_suite() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_owner_keys.rs::host_discards_an_update_whose_recovery_key_names_another_suite";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, owner) = owner_held_group(&mut world, TEST, &captured, suite)?;
        let next_suite = Value::Number(i128::from(suite_named_by_the_next_key(suite).0));
        let naming = key_update(&captured, &owner, [("advance", Value::Bool(true)), ("next_suite", next_suite)])?;
        let (moved, observed) = moves(&mut world, TEST, &group, [naming], ONE_EPOCH)?;
        step(
            &world,
            TEST,
            "format 6.5; api.md A.2",
            "the host takes an owner key update, whose recovery_key_hash it cannot open: CPB_EVENT_EPOCH_CHANGED",
            &observed,
            moved,
        )?;
        let update = key_update(&captured, &owner, [])?;
        let expected = "a host discards an owner key update whose confirming_key names a cipher suite other than \
                        that of the update, though its Group names that key by its hash and the key signs it: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &[], "format 6.5", expected);
        let named = cpb_check::CPB_CHECK_CIPHER_SUITE;
        if !discards_naming(&mut world, claim, group.host.device, OWNER_ADDRESS, update, named)? {
            failed.push(format!("{suite:?}: an update whose recovery key names another suite was taken"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The case of `refused_updates` whose discard must name `CPB_CHECK_CIPHER_SUITE`.
const ANOTHER_CIPHER_SUITE: &str = "another cipher suite";

/// The case of `refused_updates` whose discard must name `CPB_CHECK_SIGNATURE`: every field is that of
/// the honest update but the signature, which covers the Group of another epoch with the same owner
/// key and recovery key hash.
const SIGNED_FOR_ANOTHER_EPOCH: &str = "the Group of the host, signed for the same owner keys in another epoch";

/// As `SIGNED_FOR_ANOTHER_EPOCH`, with the other Group in the signature content alone (format 3.4).
const OTHER_EPOCH_IN_CONTEXT: &str =
    "the Group of the host, signed with that of another epoch in the signature content";

/// Gives the host owner key updates that differ from the honest one only in what a check of
/// format 6.5 covers; it must discard each.
fn refused_updates(
    world: &mut World,
    test: &str,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
    suite: cpb_cipher_suite,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let held_epoch = i128::from(state_of(world, group.host.device)?.epoch);
    let of_epoch = |epoch| json::object([("group", json::object([("epoch", Value::Number(epoch))]))]);
    let cases = [
        (
            "an owner signature that does not verify",
            vec![("signed_changes", json::object([("owner_signature", flip())]))],
        ),
        (
            "a recovery key hash changed after the signature",
            vec![("signed_changes", json::object([("recovery_key_hash", flip())]))],
        ),
        ("a Group of another epoch, signed as it is", vec![("changes", of_epoch(ANOTHER_EPOCH))]),
        (
            SIGNED_FOR_ANOTHER_EPOCH,
            vec![("changes", of_epoch(ANOTHER_EPOCH)), ("signed_changes", of_epoch(held_epoch))],
        ),
        (OTHER_EPOCH_IN_CONTEXT, vec![("context", json::object([("epoch", Value::Number(ANOTHER_EPOCH))]))]),
        (
            "the owner key of the epoch in place of the recovery key",
            vec![(REVEALED, Value::Text(CURRENT_KEY.to_owned()))],
        ),
        (
            "the confirming key of the Group in place of the recovery key",
            vec![(REVEALED, Value::Text(CONFIRMING_KEY.to_owned()))],
        ),
        ("a key the Group does not name", vec![(REVEALED, Value::Text(FRESH_KEY.to_owned()))]),
        (ANOTHER_CIPHER_SUITE, vec![("foreign_suite", Value::Number(i128::from(other_suite(suite)?.0)))]),
    ];
    let expected = "a host discards an owner key update that is not signed with the recovery key over all of \
                    it, names another Group, or reveals a key its Group does not name: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 6.5", expected);
    let named_expected = "a host discards an owner key update of another cipher suite, right in every field, under \
                          CPB_CHECK_CIPHER_SUITE, and one that names its Group while the signature is of the same \
                          owner keys in another epoch under CPB_CHECK_SIGNATURE: CPB_STATUS_DISCARDED, nothing \
                          sent, stored or reported";
    let named_claim = discard_claim(test, &[], "format 6.5", named_expected);
    let host = group.host.device;
    for (what, fields) in cases {
        let reveals_another_key = fields.iter().any(|(name, _)| *name == REVEALED);
        let update = key_update(captured, owner, fields)?;
        let mark = world.mark();
        let named_check = match what {
            ANOTHER_CIPHER_SUITE => Some(cpb_check::CPB_CHECK_CIPHER_SUITE),
            SIGNED_FOR_ANOTHER_EPOCH | OTHER_EPOCH_IN_CONTEXT => Some(cpb_check::CPB_CHECK_SIGNATURE),
            _ => None,
        };
        let discarded = match named_check {
            Some(name) => discards_naming(world, named_claim, host, OWNER_ADDRESS, update, name)?,
            None => discards(world, claim, host, OWNER_ADDRESS, update)?,
        };
        if !discarded {
            failed
                .push(format!("{suite:?}: an owner key update with {what} was taken or discarded under another check"));
        }
        if reveals_another_key && !names_recovery_key(world, test, group, "format 6.5", what, mark)? {
            failed.push(format!("{suite:?}: an owner key update with {what} was discarded under another check"));
        }
    }
    Ok(())
}

/// Makes two further links of the chain and gives the host the second alone, which it must discard
/// (format 6.5: each link's Group is the one the link before it reached); then both in order, which
/// move it two epochs on.
fn refused_chain(
    world: &mut World,
    test: &str,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
) -> Result<(), Failure> {
    let first = key_update(captured, owner, [("advance", Value::Bool(true))])?;
    let second = key_update(captured, owner, [("advance", Value::Bool(true))])?;
    let expected = "a host discards an owner key update whose Group is not the one it holds, though the link \
                    before it would lead there: CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 6.5", expected);
    let gap = discards(world, claim, group.host.device, OWNER_ADDRESS, second.clone())?;
    let (moved, observed) = moves(world, test, group, [first, second], TWO_EPOCHS)?;
    step(
        world,
        test,
        "format 6.5; api.md A.2",
        "the host takes the two links in order: CPB_EVENT_EPOCH_CHANGED twice, naming the next epoch and the one \
         after it",
        &format!("second link alone discarded: {gap}; {observed}"),
        gap && moved,
    )?;
    Ok(())
}

/// Gives the host group closures of its epoch that differ from the honest one only in what a check
/// of format 6.6 covers; it must discard each.
fn refused_closures(
    world: &mut World,
    test: &str,
    captured: &Captured,
    owner: &OwnerKeys,
    group: &Group,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let epoch = i128::from(state_of(world, group.host.device)?.epoch);
    let signed_epoch = json::object([("group", json::object([("epoch", Value::Number(epoch.saturating_add(1)))]))]);
    let held_epoch = json::object([("group", json::object([("epoch", Value::Number(epoch))]))]);
    let cases: [(&str, Vec<(&str, Value)>); 6] = [
        (
            "an owner signature that does not verify",
            vec![("signed_changes", json::object([("owner_signature", flip())]))],
        ),
        (
            "the Group and the closing key of the current epoch put after the signature into the closure of the \
             epoch before",
            vec![("of_previous_epoch", Value::Bool(true))],
        ),
        (
            "the recovery key of its Group signing another epoch, the epoch of its Group put back after the \
             signature",
            vec![("changes", signed_epoch), ("signed_changes", held_epoch)],
        ),
        ("the owner key of the epoch as the closing key", vec![(CLOSING, Value::Text(CURRENT_KEY.to_owned()))]),
        ("the confirming key of the Group as the closing key", vec![(CLOSING, Value::Text(CONFIRMING_KEY.to_owned()))]),
        ("a closing key the Group does not name", vec![(CLOSING, Value::Text(FRESH_KEY.to_owned()))]),
    ];
    let expected = "a host discards a group closure that is not signed with the recovery key of its Group over \
                    all of it, the epoch of the Group included, or whose closing key its Group does not name: \
                    CPB_STATUS_DISCARDED, nothing sent, stored or reported";
    let claim = discard_claim(test, &[], "format 6.6, 3.4", expected);
    for (what, fields) in cases {
        let names_another_key = fields.iter().any(|(name, _)| *name == CLOSING);
        let message = closure(captured, owner, fields)?;
        let mark = world.mark();
        if !discards(world, claim, group.host.device, OWNER_ADDRESS, message)? {
            failed.push(format!("{:?}: a group closure with {what} was taken", group.suite));
        }
        if names_another_key && !names_recovery_key(world, test, group, "format 6.6", what, mark)? {
            failed.push(format!("{:?}: a group closure with {what} was discarded under another check", group.suite));
        }
    }
    Ok(())
}

/// Gives the host `updates` one after another; gives whether the `CPB_EVENT_EPOCH_CHANGED` events
/// it reported name, in order, the `steps` epochs after the one it held before, with the epochs they
/// name and the events it reported, for a result line.
fn moves(
    world: &mut World,
    test: &str,
    group: &Group,
    updates: impl IntoIterator<Item = Vec<u8>>,
    steps: u16,
) -> Result<(bool, String), Failure> {
    let host = Participant::Device(group.host.device);
    let before = state_of(world, group.host.device)?.epoch;
    let mark = world.mark();
    for update in updates {
        world.inject(host, OWNER_ADDRESS, update)?;
        settle_network(world, test)?;
    }
    let epochs = epochs_changed_to(world, host, mark);
    let expected: Vec<u16> = (1..=steps).map(|step| before.saturating_add(step)).collect();
    let observed =
        format!("epoch before {before}; epochs changed to {epochs:?}; events: {}", event_kinds(world, host, mark));
    Ok((epochs == expected, observed))
}

/// The captured member seals to the host a setup packet under `transfer` and gives it; gives
/// whether the host reported the transfer opened.
fn setup_opened(
    world: &mut World,
    captured: &Captured,
    member: &CapturedDevice,
    group: &Group,
    transfer: i128,
) -> Result<bool, Failure> {
    let changes = json::object([("transfer_number", Value::Number(transfer))]);
    let packet =
        sealed(world, captured, member, &group.host.reference, Content::honest("SetupPacketContent", changes))?;
    let host = Participant::Device(group.host.device);
    let mark = world.mark();
    world.inject(host, &member.address, packet)?;
    Ok(reported(world, host, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED))
}

/// Whether the host named `CPB_CHECK_RECOVERY_KEY` for the message it discarded since `mark`, a
/// signed owner message whose key is not the recovery key of its Group, though that key signs it;
/// records the claim.
fn names_recovery_key(
    world: &World,
    test: &str,
    group: &Group,
    section: &str,
    what: &str,
    mark: usize,
) -> Result<bool, Failure> {
    let checks: Vec<cpb_check> =
        world.logs_since(Participant::Device(group.host.device), mark).iter().map(|log| log.check).collect();
    let held = checks.contains(&cpb_check::CPB_CHECK_RECOVERY_KEY);
    let claim = required(
        test,
        &[],
        section,
        "a host discards an owner message signed with a key whose hash is not the recovery key hash of its Group \
         naming CPB_CHECK_RECOVERY_KEY",
    );
    record(world, claim, &format!("{:?}, {what}: checks named {checks:?}", group.suite), held)?;
    Ok(held)
}
