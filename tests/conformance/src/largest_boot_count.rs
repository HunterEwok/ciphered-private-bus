// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A device in the last session its boot count leaves it (format 13.2). No run starts so many sessions, so
//! the record of the boot count comes from another device, which raised its own to a value near the largest one
//! (format 7.3); a device that starts from that record reaches the largest boot count by its own starts.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_record_kind};

use crate::Failure;
use crate::captured::{Captured, CapturedDevice, bytes_of, device_with_held_key};
use crate::group::{
    admit_held_devices, bootstrap_with_host_code, hosted_group, settle_network, state_of, step, step_ok,
};
use crate::json::Value;

/// The seed of the run in which the record is made.
const RECORD_SEED: u64 = 0x424F_4F54_5F43;
/// How many sessions a device whose boot count comes near the largest one may still start: enough to
/// bootstrap, to be admitted and to start one more.
const STARTS_LEFT: u32 = 8;
/// The index of a record of a kind that has one record.
const ONLY_RECORD_INDEX: u32 = 0;

/// A record of the boot count, `STARTS_LEFT` below the largest one, under its name. A device whose key a
/// captured device holds too takes an announcement of its own key under that boot count and so keeps it
/// (format 7.3); the run in which it does so ends here.
///
/// # Errors
///
/// A step did not give what the text says, or the captured devices failed.
pub fn record_near_the_largest_boot_count(
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(RecordName, Record), Failure> {
    let mut world = World::new(RECORD_SEED);
    let world = &mut world;
    let captured = Captured::attach(world)?;
    let mut group = hosted_group(world, test, suite)?;
    let (raised, holder) = device_with_held_key(world, test, &captured, "raised device", suite)?;
    bootstrap_with_host_code(world, test, &group, raised, b"raised device")?;
    admit_held_devices(world, test, &mut group)?;
    let binding = captured.group_of(world, &group)?;
    captured.command(world, &holder, "bind_group", [("group", binding)])?;
    let near_the_largest = u32::MAX.saturating_sub(STARTS_LEFT);
    let before = near_the_largest.saturating_sub(1);
    captured.set(world, &holder, "boot_count", Value::Number(i128::from(before)))?;
    let (_, sent) = captured.quietly(world, &holder, "start_session", [])?;
    let announcement = sent.into_iter().next().ok_or("the key holder announced no session")?;
    let participant = Participant::Device(raised);
    let mark = world.mark();
    world.inject(participant, &holder.address, announcement)?;
    settle_network(world, test)?;
    let counts = announced_boot_counts(world, &captured, &holder, participant, mark)?;
    step(
        world,
        test,
        "format 7.3",
        "a device that takes an announcement of its own key under a higher boot count raises its own to it and \
         announces its session with it",
        &format!("announced boot counts {counts:?}"),
        counts.contains(&near_the_largest),
    )?;
    let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: ONLY_RECORD_INDEX };
    let device = world.devices.get(raised).ok_or("no such device")?;
    let kept = device.store.get(name).cloned().ok_or("the device keeps no boot count")?;
    Ok((name, kept))
}

/// As `record_near_the_largest_boot_count`, made once for each cipher suite and kept for the later calls.
///
/// # Errors
///
/// As `record_near_the_largest_boot_count`.
pub fn kept_record_near_the_largest_boot_count(
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(RecordName, Record), Failure> {
    static KEPT: Mutex<BTreeMap<u32, (RecordName, Record)>> = Mutex::new(BTreeMap::new());
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(record) = kept.get(&suite.0) {
        return Ok(record.clone());
    }
    let record = record_near_the_largest_boot_count(test, suite)?;
    kept.insert(suite.0, record.clone());
    drop(kept);
    Ok(record)
}

/// The device, which holds no group yet, starts again from its own records with `boot_count` in place of that of
/// its boot count.
///
/// # Errors
///
/// The start did not return `CPB_STATUS_OK`.
pub fn start_near_the_largest_boot_count(
    world: &mut World,
    test: &str,
    device: usize,
    boot_count: (RecordName, Record),
) -> Result<(), Failure> {
    let (name, record) = boot_count;
    world.lose_power(device)?;
    world.devices.get_mut(device).ok_or("no such device")?.store.put(name, record);
    let call = world.start_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1, 5.2", call)
}

/// The device, which started near the largest boot count, begins sessions until its boot count is the largest one.
/// Gives the mark before the last of them.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn reach_the_largest_boot_count(world: &mut World, test: &str, device: usize) -> Result<usize, Failure> {
    let mut mark = world.mark();
    for _ in 0..STARTS_LEFT {
        if state_of(world, device)?.boot_count == u32::MAX {
            break;
        }
        mark = world.mark();
        let call = world.start_session(device)?;
        step_ok(world, test, "api.md 3.1, 4.3", call)?;
        settle_network(world, test)?;
    }
    Ok(mark)
}

/// The boot counts of the session announcements a device sent since `mark`, alone or with a line
/// around them, as the second reader of the format reads them.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn announced_boot_counts(
    world: &mut World,
    captured: &Captured,
    reader: &CapturedDevice,
    participant: Participant,
    mark: usize,
) -> Result<Vec<u32>, Failure> {
    let sent: Vec<Vec<u8>> =
        world.sent_since(participant, mark).iter().map(|envelope| envelope.bytes.clone()).collect();
    let mut counts = Vec::new();
    for bytes in sent {
        let mut message = captured.read(world, reader, &bytes)?;
        if message.type_name == "AnnouncementWithLine" {
            let inner = bytes_of(&message.value, "announcement")?;
            message = captured.read(world, reader, &inner)?;
        }
        if message.type_name == "SessionAnnouncement" || message.type_name == "AddressedSessionAnnouncement" {
            let count = message
                .value
                .get("boot_count")
                .and_then(Value::as_number)
                .ok_or("an announcement without a boot count")?;
            counts.push(u32::try_from(count).map_err(|_| "a boot count beyond its field")?);
        }
    }
    Ok(counts)
}
