// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the group owner signed is checked again when a device starts from its records (format 6.1, 6.4, 6.5, 11.3; api.md 5.2, A.3):
//! the full group state, and what was approved and not yet taken, each with its signature, and the group state that
//! was approved with its number too, which is above that of the full group state or is that of the same group state.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, CapturedDevice, bytes_of};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{Group, group_with_members, next_group_state, settle_network};
use cpb_conformance::json::Value;
use cpb_conformance::manage::{
    Change, approve_in_flight, give_group_copy, last_group_copy, update_owner_key_in_flight, update_owner_key_on,
};
use cpb_conformance::observe::{require_suites, required, supported_suites};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Operation, Record, RecordName};
use cpb_simulator::{Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5349_474E_4544_5245;
/// The group members beside the host.
const ONE_MEMBER: usize = 1;
/// The bit of a signature that is flipped, in its last byte.
const SIGNATURE_BIT: u8 = 1;
/// The display name of the group in the group state that waits.
const WAITING_NAME: &[u8] = b"waiting group";
const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const FULL_GROUP_STATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const INVALID_RECORD: cpb_status = cpb_status::CPB_STATUS_INVALID_RECORD;

/// The record that a device starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    /// A host: the group state that was approved on it and that it has not taken.
    ApprovedState,
    /// A host: the same, where the group state is the first of an epoch and the full group state is of the one before,
    /// under a higher number.
    ApprovedStateOfANewEpoch,
    /// A host: the owner key update that was approved on it and that it has not taken.
    ApprovedUpdate,
    /// A host: a group state approved on it that it took, after which it took another.
    EarlierState,
    /// A host: the group state approved on it that it took last.
    SameState,
    /// A host: its full group state.
    FullStateOfAHost,
    /// A host without a group state: the full group state of the group copy it began from.
    FullStateOfANewHost,
    /// A group member: the full group state of the group copy it took.
    FullStateOfAMember,
}

impl Holds {
    const ALL: [Self; 8] = [
        Self::ApprovedState,
        Self::ApprovedStateOfANewEpoch,
        Self::ApprovedUpdate,
        Self::EarlierState,
        Self::SameState,
        Self::FullStateOfAHost,
        Self::FullStateOfANewHost,
        Self::FullStateOfAMember,
    ];

    const fn kind(self) -> cpb_record_kind {
        match self {
            Self::FullStateOfAHost | Self::FullStateOfANewHost | Self::FullStateOfAMember => FULL_GROUP_STATE,
            _ => APPROVED_CHANGE,
        }
    }

    /// Whether the record is wrong in the place where it stands, with every signature right.
    const fn is_wrong_there(self) -> bool {
        matches!(self, Self::EarlierState)
    }

    /// The role of the device that starts with right records.
    const fn role(self) -> cpb_role {
        match self {
            Self::FullStateOfANewHost => cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE,
            Self::FullStateOfAMember => cpb_role::CPB_ROLE_MEMBER,
            _ => cpb_role::CPB_ROLE_HOST,
        }
    }
}

/// A device without power, its record that is checked, and the owner signature in it.
struct Off {
    world: World,
    device: usize,
    name: RecordName,
    record: Record,
    signature: Vec<u8>,
}

/// The record of `kind` that `device` holds.
fn record_of(world: &World, device: usize, kind: cpb_record_kind) -> Result<(RecordName, Record), Failure> {
    let holder = world.devices.get(device).ok_or("no such device")?;
    let found = holder.store.records().find(|(name, _)| name.kind == kind.0);
    let (name, record) = found.ok_or_else(|| format!("the device holds no record {kind:?}"))?;
    Ok((*name, record.clone()))
}

/// The owner signature of the full group state in the group copy `copy`, or that of its last owner key update.
fn owner_signature_in(
    world: &mut World,
    (captured, reader): (&Captured, &CapturedDevice),
    copy: &[u8],
    of_the_update: bool,
) -> Result<Vec<u8>, Failure> {
    let read = captured.read(world, reader, copy)?.value;
    let signed = if of_the_update {
        read.get("owner_key_updates").and_then(Value::as_array).and_then(<[Value]>::last)
    } else {
        read.get("full_group_state").and_then(|full| full.get("group_state"))
    };
    Ok(bytes_of(signed.ok_or("the group copy lacks what the group owner signed")?, "owner_signature")?)
}

/// The group copy that the host of `group` asks to store.
fn group_copy_asked_for(world: &World, group: &Group) -> Result<Vec<u8>, Failure> {
    let holder = world.devices.get(group.host.device).ok_or("no such device")?;
    let asked = holder.store.pending().iter().find(|pending| pending.name.kind == GROUP_COPY.0);
    match asked.map(|pending| &pending.operation) {
        Some(Operation::Write(copy)) => Ok(copy.bytes.clone()),
        _ => Err(Failure::from("the host asks to store no group copy")),
    }
}

/// Brings a device to hold what `holds` says, and takes its power.
fn off_with(test: &str, suite: cpb_cipher_suite, holds: Holds) -> Result<Off, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let reader = captured.add(&mut world, "reader", suite)?;
    let group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let host = group.host.device;
    let member = group.members.first().ok_or("the group has no member")?.device;
    let renamed = [Change::GroupName(WAITING_NAME)];
    let mut device = host;
    let mut taken = None;
    let copy = match holds {
        Holds::ApprovedState | Holds::ApprovedStateOfANewEpoch | Holds::EarlierState | Holds::SameState => {
            if holds == Holds::ApprovedStateOfANewEpoch {
                update_owner_key(&mut world, test, &group)?;
            }
            world.stores_held.push(host);
            approve_in_flight(&mut world, test, &group, &renamed)?;
            world.answer_picked_stores(host, |pending| pending.name.kind == APPROVED_CHANGE.0)?;
            group_copy_asked_for(&world, &group)?
        }
        Holds::ApprovedUpdate => {
            world.stores_held.push(host);
            update_owner_key_in_flight(&mut world, test, &group)?;
            world.answer_picked_stores(host, |pending| pending.name.kind == APPROVED_CHANGE.0)?;
            group_copy_asked_for(&world, &group)?
        }
        Holds::FullStateOfAHost => last_group_copy(&world, &group)?,
        Holds::FullStateOfANewHost | Holds::FullStateOfAMember => {
            device = member;
            let copy = last_group_copy(&world, &group)?;
            give_group_copy(&mut world, test, &group, member, &copy)?;
            if holds == Holds::FullStateOfANewHost {
                update_owner_key_on(&mut world, test, &group, member)?;
            }
            settle_network(&mut world, test)?;
            copy
        }
    };
    let signature = owner_signature_in(&mut world, (&captured, &reader), &copy, holds == Holds::ApprovedUpdate)?;
    if matches!(holds, Holds::EarlierState | Holds::SameState) {
        taken = Some(record_of(&world, host, APPROVED_CHANGE)?);
        world.stores_held.clear();
        world.answer_held_stores(host)?;
        settle_network(&mut world, test)?;
        if holds == Holds::EarlierState {
            next_group_state(&mut world, test, &group)?;
            settle_network(&mut world, test)?;
        }
    }
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    world.stores_held.clear();
    let (name, record) = taken.map_or_else(|| record_of(&world, device, holds.kind()), Ok)?;
    Ok(Off { world, device, name, record, signature })
}

/// The device starts with the record `record` in its place among the others: the role it then shows, or the first status
/// that refused a record or the start.
fn starts_with(off: &mut Off, holds: Holds, record: Record) -> Result<Result<cpb_role, cpb_status>, String> {
    let Off { world, device, name, .. } = off;
    world.devices.get_mut(*device).ok_or("no such device")?.store.put(*name, record);
    let mut call = world.prepare_device(*device, Start::default())?;
    if call.is_ok() {
        // A host without a group state begins no session: it is told the time (api.md 8.3).
        call = match holds.role() {
            cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE => world.tell_time(*device, world.now)?,
            _ => world.start_session(*device)?,
        };
    }
    if !call.is_ok() {
        // The core goes no further (api.md A.1), so the run ends without the device.
        let _ = world.wipe_device(*device)?;
        return Ok(Err(call.status));
    }
    Ok(Ok(world.devices.get_mut(*device).ok_or("no such device")?.state()?.role))
}

/// `record` with the last byte of `signature` changed wherever it holds it; none if it does not hold it.
fn with_a_broken_signature(record: &Record, signature: &[u8]) -> Option<Record> {
    let mut broken = record.clone();
    let places: Vec<usize> = record
        .bytes
        .windows(signature.len())
        .enumerate()
        .filter(|(_, part)| *part == signature)
        .map(|(at, _)| at)
        .collect();
    for at in &places {
        let last = at.checked_add(signature.len())?.checked_sub(1)?;
        *broken.bytes.get_mut(last)? ^= SIGNATURE_BIT;
    }
    (!places.is_empty()).then_some(broken)
}

/// A device starts from its records with what the group owner signed as it was, and the start goes well, but for a
/// group state approved before the one it holds; it starts with a signature that does not verify, and refuses the
/// record or the start.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_starts_only_with_what_the_group_owner_signed() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/signed_records.rs::a_device_starts_only_with_what_the_group_owner_signed";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, holds) in suites.into_iter().flat_map(|suite| Holds::ALL.map(|holds| (suite, holds))) {
        for is_broken in [false, true] {
            let mut off = off_with(TEST, suite, holds)?;
            let given = if is_broken {
                with_a_broken_signature(&off.record, &off.signature)
                    .ok_or("the record does not hold the owner signature as the format writes it")?
            } else {
                off.record.clone()
            };
            let started = starts_with(&mut off, holds, given);
            let observed = format!("{suite:?}, {holds:?}, its signature broken {is_broken}: {started:?}");
            let is_right = !is_broken && !holds.is_wrong_there();
            let held = started == Ok(if is_right { Ok(holds.role()) } else { Err(INVALID_RECORD) });
            let claim = required(
                TEST,
                &[],
                "format 6.1, 6.4, 6.5, 11.3; api.md 5.2, A.3, A.4",
                "cpb_core_load_record or cpb_core_start_session returns CPB_STATUS_INVALID_RECORD for a full group \\
                 state, or an approved group state or owner key update, whose owner signature does not verify, and for \\
                 an approved group state with a lower number than the full group state; the same records without that \\
                 start the device in the role it had",
            );
            if record(&off.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
