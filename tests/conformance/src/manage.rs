// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the group owner does with a group once it exists (format 11, api.md 8): approves a next
//! group state, updates the owner key, closes the group, and moves the host to another device by a
//! group copy. A core host does it through the functions of `include/cpb.h`; a captured host is
//! given what the group owner of `tools/cpb_device/owner.py` approves.

use std::collections::BTreeSet;

use cpb_simulator::owner::GivenUpdate;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::world::Happening;
use cpb_simulator::{Call, Participant, World};
use cpb_sys::{cpb_record_kind, cpb_role, cpb_status};

use crate::Failure;
use crate::captured::{Captured, CapturedDevice, OwnerKeys};
use crate::group::{Group, Member, SETTLE_STEPS, settle_network, state_of, step, step_ok};
use crate::json::{self, Value};

/// The index of the group copy (api.md A.3).
pub const GROUP_COPY_INDEX: u32 = 0;
/// The bytes a group copy is given in at a time: smaller than any group copy, so that it goes in
/// parts, as api.md 8.5 has a long message given.
pub const GROUP_COPY_PART: usize = 1000;

/// The owner keys of a group in a key store of the captured devices' process, and that process: a
/// test can then sign as the group owner what no core asked for.
#[derive(Clone, Debug)]
pub struct KeyStore {
    /// The process.
    pub captured: Captured,
    /// The key store in it.
    pub keys: OwnerKeys,
}

/// A change the group owner makes in the draft of the next group state. Devices are named by their
/// key references.
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// The display name of the group.
    GroupName(&'a [u8]),
    /// The application data hash.
    ApplicationDataHash(&'a [u8]),
    /// The greatest session lifetime, in seconds.
    SessionLifetime(u32),
    /// The device leaves the group.
    Remove(&'a [u8]),
    /// Whether one device may send transfers to another.
    Permission {
        /// The one.
        sender: &'a [u8],
        /// The other.
        receiver: &'a [u8],
        /// Whether it may.
        allowed: bool,
    },
}

/// The group owner approves the next group state of `group` with `changes` (api.md 8.3, format 11.3);
/// what the host sends stays in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn approve_in_flight(world: &mut World, test: &str, group: &Group, changes: &[Change<'_>]) -> Result<(), Failure> {
    if group.captured_host.is_some() {
        return approve_on_captured_host(world, group, draft_changes(changes));
    }
    let host = group.host.device;
    let call = world.draft_begin(host)?;
    step_ok(world, test, "api.md 8.3", call)?;
    apply(world, test, host, changes)?;
    let call = approve_draft(world, group, host)?;
    step_ok(world, test, "api.md 8.3, format 11.3", call)
}

/// As `approve_in_flight`, and the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn approve(world: &mut World, test: &str, group: &Group, changes: &[Change<'_>]) -> Result<(), Failure> {
    approve_in_flight(world, test, group, changes)?;
    settle_network(world, test)
}

/// Makes `changes` in the draft the core at `host` holds.
fn apply(world: &mut World, test: &str, host: usize, changes: &[Change<'_>]) -> Result<(), Failure> {
    /// The receivers of a permission that names one device.
    const ONE_RECEIVER: u16 = 1;
    for change in changes {
        let call = match *change {
            Change::GroupName(name) => world.draft_set_group_name(host, name)?,
            Change::ApplicationDataHash(hash) => world.draft_set_application_data_hash(host, hash)?,
            Change::SessionLifetime(seconds) => world.draft_set_session_lifetime(host, seconds)?,
            Change::Remove(device) => world.draft_remove_member(host, device)?,
            Change::Permission { sender, receiver, allowed } => {
                let (found, sender_line) = world.draft_find_member(host, sender)?;
                step_ok(world, test, "api.md 8.3", found)?;
                let (found, receiver_line) = world.draft_find_member(host, receiver)?;
                step_ok(world, test, "api.md 8.3", found)?;
                world.draft_set_permissions(host, sender_line, receiver_line, ONE_RECEIVER, allowed)?
            }
        };
        step_ok(world, test, "api.md 8.3", call)?;
    }
    Ok(())
}

/// Bytes inside the changes that the captured devices' process takes.
fn hex_change(bytes: &[u8]) -> Value {
    json::object([("hex", json::hex(bytes))])
}

/// `changes` as `Owner.next_group_state` of `tools/cpb_device/owner.py` takes them.
#[must_use]
pub fn draft_changes(changes: &[Change<'_>]) -> Vec<(&'static str, Value)> {
    let mut members = Vec::new();
    let (mut removed, mut permissions) = (Vec::new(), Vec::new());
    for change in changes {
        match *change {
            Change::GroupName(name) => members.push(("group_name", hex_change(name))),
            Change::ApplicationDataHash(hash) => members.push(("application_data_hash", hex_change(hash))),
            Change::SessionLifetime(seconds) => {
                members.push(("session_lifetime", Value::Number(i128::from(seconds))));
            }
            Change::Remove(device) => removed.push(hex_change(device)),
            Change::Permission { sender, receiver, allowed } => permissions.push(json::object([
                ("sender", hex_change(sender)),
                ("receiver", hex_change(receiver)),
                ("allowed", Value::Bool(allowed)),
            ])),
        }
    }
    members.push(("removed", Value::Array(removed)));
    members.push(("permissions", Value::Array(permissions)));
    members
}

/// The changes that add devices with their keys and display names, and let every group member send to
/// every other.
#[must_use]
pub fn admission_changes(added: &[(Vec<u8>, Vec<u8>)]) -> Vec<(&'static str, Value)> {
    let lines =
        added.iter().map(|(key, name)| json::object([("key", hex_change(key)), ("name", hex_change(name))])).collect();
    vec![("added", Value::Array(lines)), ("link_all", Value::Bool(true))]
}

/// Gives the captured host of `group` the next group state with `changes`, signed by the group owner;
/// what it sends stays in flight.
///
/// # Errors
///
/// The group has no captured host, or the process failed.
pub fn approve_on_captured_host(
    world: &mut World,
    group: &Group,
    changes: Vec<(&'static str, Value)>,
) -> Result<(), Failure> {
    let (Some(host), Some(store)) = (&group.captured_host, &group.store) else {
        return Err(Failure::from("the group has no captured host with a key store"));
    };
    let from = [("holder", Value::Text(host.name.clone())), ("changes", json::object(changes))];
    let state = store.captured.next_group_state(world, &store.keys, from)?;
    store.captured.command(world, host, "take_from_owner", [("messages", Value::Array(vec![json::hex(&state)]))])?;
    Ok(())
}

/// The call that takes an owner key update.
const UPDATES_THE_OWNER_KEY: &str = "cpb_core_update_owner_key";

/// What became of an owner key update that a core took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    /// The core has not stored it yet.
    Waits,
    /// It is stored as the approved change, and the core goes on with it, also after a restart.
    IsStored,
    /// The device lost its power before that, and knows nothing of it.
    IsLost,
}

/// What became of `given`, by the history of its device.
fn fate_of(world: &World, given: &GivenUpdate) -> Fate {
    let mut asked = BTreeSet::new();
    let mut fate = Fate::Waits;
    // The application holds it, though the core was told that the write failed: a restart gives it back.
    let mut is_held = false;
    let entries = world.history.get(given.place..).unwrap_or_default();
    for entry in entries.iter().filter(|entry| entry.participant == Participant::Device(given.device)) {
        match &entry.happening {
            Happening::StoreAfterPowerLoss { store_id, left } => {
                if *left == AfterPowerLoss::New && asked.contains(store_id) {
                    return Fate::IsStored;
                }
            }
            _ if fate == Fate::IsLost => return fate,
            Happening::PowerLost if is_held => return Fate::IsStored,
            Happening::PowerLost => fate = Fate::IsLost,
            Happening::CarriedOutYetFailed { store_id } => is_held |= asked.contains(store_id),
            Happening::StoreAsked { store_id, name, record: Some(_) }
                if name.kind == cpb_record_kind::CPB_RECORD_APPROVED_CHANGE.0 =>
            {
                asked.insert(*store_id);
            }
            Happening::Stored { store_id, written } if asked.remove(store_id) && *written => return Fate::IsStored,
            _ => {}
        }
    }
    fate
}

/// The owner key update of the group owner that a core has stored, of which the group owner has not heard yet.
fn stored_update<'world>(world: &'world World, group: &Group) -> Option<&'world GivenUpdate> {
    world.updates_given.get(&group.owner).filter(|given| fate_of(world, given) == Fate::IsStored)
}

/// The core that took the last owner key update of the group owner and has neither stored it nor lost it. The group
/// owner signs one owner key update of an epoch, never two different ones (goals, Assumptions, 1): before it makes
/// another device the host with a new update, this device has to finish the one it took. One that stopped never will.
///
/// # Errors
///
/// The snapshot of the device could not be read.
pub fn waits_with_an_update(world: &mut World, group: &Group) -> Result<Option<usize>, Failure> {
    let waiting = world.updates_given.get(&group.owner).filter(|given| fate_of(world, given) == Fate::Waits);
    let Some(device) = waiting.map(|given| given.device) else { return Ok(None) };
    let has_stopped = state_of(world, device)?.role == cpb_role::CPB_ROLE_STOPPED;
    Ok((!has_stopped).then_some(device))
}

/// The group owner hears of the owner key update it gave last: once the core has stored it, the group owner is in the
/// next epoch.
///
/// # Errors
///
/// The group owner does not exist, or the process of its key store failed.
pub fn owner_hears(world: &mut World, group: &Group) -> Result<(), Failure> {
    let Some(stored) = stored_update(world, group).cloned() else { return Ok(()) };
    world.updates_given.remove(&group.owner);
    owner_follows(world, group, &stored.after)
}

/// The group owner is in the next epoch, whose owner key update named the public key `after`.
fn owner_follows(world: &mut World, group: &Group, after: &[u8]) -> Result<(), Failure> {
    if let Some(store) = &group.store {
        return store.captured.owner_follows(&store.keys, after);
    }
    let owner = world.owners.get_mut(group.owner).ok_or("the group has no owner")?;
    owner.epoch = owner.epoch.saturating_add(1);
    Ok(())
}

/// The epoch the group owner last moved the group to: that of an owner key update once the core has stored it.
///
/// # Errors
///
/// The group owner does not exist, or the process of its key store failed.
pub fn epoch_of_owner(world: &World, group: &Group) -> Result<u16, Failure> {
    let epoch = match &group.store {
        Some(store) => store.captured.owner_epoch(&store.keys)?,
        None => world.owners.get(group.owner).ok_or("the group has no owner")?.epoch,
    };
    Ok(epoch.saturating_add(u16::from(stored_update(world, group).is_some())))
}

/// The public owner key of the current epoch, which signs its group states (api.md 8.3, format 6.10).
///
/// # Errors
///
/// The key cannot be made.
pub fn owner_key(world: &mut World, group: &Group) -> Result<Vec<u8>, Failure> {
    owner_hears(world, group)?;
    if let Some(store) = &group.store {
        return store.captured.owner_key(&store.keys);
    }
    let epoch = epoch_of_owner(world, group)?;
    Ok(world.owner_key(group.owner, epoch)?)
}

/// The group owner approves the draft of the core at `device` with the owner key of the epoch that core is
/// in (api.md 8.3, format 11.3): a host that is out of reach, or whose owner key update was called for without
/// `owner_moved`, may be in another epoch than the one the group owner goes on from.
///
/// The group owner approves again once the random seed of the startup is written (`once_its_seed_is_written`).
///
/// # Errors
///
/// The device or the key does not exist, or the device broke a rule of the interface.
pub fn approve_draft(world: &mut World, group: &Group, device: usize) -> Result<Call, Failure> {
    let (call, ()) =
        once_its_seed_is_written(world, device, |world| Ok((approve_draft_once(world, group, device)?, ())))?;
    Ok(call)
}

/// Whether the core at `device` has had its random seed written since it started.
fn has_its_seed_written(world: &World, device: usize) -> bool {
    let mut asked = BTreeSet::new();
    let mut is_written = false;
    for entry in world.history.iter().filter(|entry| entry.participant == Participant::Device(device)) {
        match &entry.happening {
            Happening::PowerLost => {
                asked.clear();
                is_written = false;
            }
            Happening::StoreAsked { store_id, name, record: Some(_) }
                if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 =>
            {
                asked.insert(*store_id);
            }
            Happening::Stored { store_id, written: true } => is_written |= asked.contains(store_id),
            _ => {}
        }
    }
    is_written
}

/// What `call` gives on the core at `device`, a call that may need a random value, and what came with it. A core whose random seed is not written
/// since it started returns `CPB_STATUS_SEED_NOT_STORED` and asks for the write: a host without a group state begins no
/// session at its start and needs no seed before, and the write for the session of another may have failed. The
/// application calls again once the record is written (api.md 2.5, 5.2, A.4).
///
/// # Errors
///
/// As `call`, or the device broke a rule of the interface.
pub fn once_its_seed_is_written<Given>(
    world: &mut World,
    device: usize,
    mut call: impl FnMut(&mut World) -> Result<(Call, Given), Failure>,
) -> Result<(Call, Given), Failure> {
    let lacks_its_seed = !has_its_seed_written(world, device);
    let first = call(world)?;
    if !lacks_its_seed || first.0.status != cpb_status::CPB_STATUS_SEED_NOT_STORED {
        return Ok(first);
    }
    if world.event_order.is_some() {
        // The seed is stored in its turn among the events.
        world.run_messages(SETTLE_STEPS)?;
    }
    if world.stores_held.contains(&device) {
        // The application is slow, and carries out what waits before it goes on.
        world.stores_held.retain(|held| *held != device);
        world.answer_held_stores(device)?;
        world.stores_held.push(device);
    }
    if has_its_seed_written(world, device) { call(world) } else { Ok(first) }
}

/// As `approve_draft`, whatever the first call returns.
///
/// # Errors
///
/// The device or the key does not exist, or the device broke a rule of the interface.
pub fn approve_draft_once(world: &mut World, group: &Group, device: usize) -> Result<Call, Failure> {
    let owner_key = if group.store.is_some() {
        owner_key(world, group)?
    } else {
        let epoch = state_of(world, device)?.epoch;
        world.owner_key(group.owner, epoch)?
    };
    Ok(world.approve_draft(device, &owner_key)?)
}

/// The public recovery key of the current epoch and a public key for after it, which an owner key
/// update takes (api.md 8.4). While the core has not stored the update made with them, they are the same again, and
/// so is the update.
///
/// # Errors
///
/// The keys cannot be made.
pub fn recovery_keys(world: &mut World, group: &Group) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    /// How far after the confirming key of an epoch the recovery key stands, and the key after it.
    const NEXT: u16 = 1;
    const AFTER_NEXT: u16 = 2;
    owner_hears(world, group)?;
    if let Some(store) = &group.store {
        let given = world.updates_given.get(&group.owner).map(|given| given.after.clone());
        let after = given.map_or_else(|| store.captured.new_recovery_key(&store.keys), Ok)?;
        return Ok((store.captured.recovery_key(&store.keys)?, after));
    }
    let epoch = epoch_of_owner(world, group)?;
    Ok((
        world.confirming_key(group.owner, epoch.saturating_add(NEXT))?,
        world.confirming_key(group.owner, epoch.saturating_add(AFTER_NEXT))?,
    ))
}

/// Notes that a core took, with the last such call, the owner key update that named the public key `after` as the key
/// after the one it revealed: the group owner is in the next epoch once the core has stored the update. If no core took
/// one, the update was made elsewhere, and the group owner is in the next epoch at once.
///
/// # Errors
///
/// The group owner does not exist, or the process of its key store failed.
pub fn owner_moved(world: &mut World, group: &Group, after: &[u8]) -> Result<(), Failure> {
    let took =
        world.history.iter().enumerate().rev().find_map(|(place, entry)| match (&entry.happening, entry.participant) {
            (Happening::Call(call), Participant::Device(device))
                if call.function == UPDATES_THE_OWNER_KEY && call.is_ok() =>
            {
                Some((device, place))
            }
            _ => None,
        });
    let Some((device, place)) = took else { return owner_follows(world, group, after) };
    world.updates_given.insert(group.owner, GivenUpdate { device, place, after: after.to_vec() });
    owner_hears(world, group)
}

/// The group owner goes on from the epoch `epoch` again, that of an older group copy: `recovery_keys` then
/// gives the public recovery key of that epoch and the same new recovery key as before, so the update made
/// with them is the same owner key update (format 11.6, step 2).
///
/// # Errors
///
/// The owner keys of `group` stand in a key store, which does not go back, or the group owner does not exist.
pub fn owner_goes_back_to(world: &mut World, group: &Group, epoch: u16) -> Result<(), Failure> {
    if group.store.is_some() {
        return Err(Failure::from("a key store does not go back to an earlier epoch"));
    }
    world.updates_given.remove(&group.owner);
    world.owners.get_mut(group.owner).ok_or("the group has no owner")?.epoch = epoch;
    Ok(())
}

/// The group owner updates the owner key on the host of `group` (api.md 8.4, format 11.4); what the
/// host sends stays in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn update_owner_key_in_flight(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    if let (Some(host), Some(store)) = (&group.captured_host, &group.store) {
        world.updates_given.remove(&group.owner);
        let update = store.captured.owner_message(&store.keys, "owner_key_update", [("advance", Value::Bool(true))])?;
        let messages = Value::Array(vec![json::hex(&update)]);
        store.captured.command(world, host, "take_from_owner", [("messages", messages)])?;
        return Ok(());
    }
    update_owner_key_on(world, test, group, group.host.device)
}

/// The group owner updates the owner key on the core at `device`, the host or a device that is to
/// become the host (api.md 8.4, format 11.4, 11.6); what it sends stays in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn update_owner_key_on(world: &mut World, test: &str, group: &Group, device: usize) -> Result<(), Failure> {
    let (next, after) = recovery_keys(world, group)?;
    let call = world.update_owner_key(device, &next, &after)?;
    step_ok(world, test, "api.md 8.4, format 11.4", call)?;
    owner_moved(world, group, &after)
}

/// The group closure of the current epoch, which the group owner signs on the host of `group` (api.md
/// 8.4, format 6.6), not given to any device yet.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn group_closure(world: &mut World, test: &str, group: &Group) -> Result<Vec<u8>, Failure> {
    if let (Some(_), Some(store)) = (&group.captured_host, &group.store) {
        return store.captured.owner_message(&store.keys, "owner_closure", []);
    }
    let host = group.host.device;
    let (next, _) = recovery_keys(world, group)?;
    let before = world.given_to_application.len();
    let call = world.sign_group_closure(host, &next)?;
    step_ok(world, test, "api.md 8.4, format 6.6", call)?;
    let given = world.given_to_application.get(before..).unwrap_or_default().to_vec();
    step(
        world,
        test,
        "api.md 8.4",
        "cpb_core_sign_group_closure gives the application one finished message, to CPB_DESTINATION_APPLICATION",
        &format!(
            "messages given to the application: {:?}",
            given.iter().map(|(_, bytes)| bytes.len()).collect::<Vec<_>>()
        ),
        matches!(given.as_slice(), [(device, _)] if *device == host),
    )?;
    given.into_iter().next().map(|(_, closure)| closure).ok_or_else(|| Failure::from("no group closure"))
}

/// The group owner closes `group`: the group closure is made on the host and given to every device
/// (api.md 8.4, format 6.6); it stays in flight.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn close_group_in_flight(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let closure = group_closure(world, test, group)?;
    Ok(world.send_from_owner(group.owner, closure)?)
}

/// As `close_group_in_flight`, and the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn close_group(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    close_group_in_flight(world, test, group)?;
    settle_network(world, test)
}

/// The group copy the application of the host of `group` saved last (format 11.5).
///
/// # Errors
///
/// A core host gave none, or the captured devices' process failed.
pub fn last_group_copy(world: &World, group: &Group) -> Result<Vec<u8>, Failure> {
    if let (Some(host), Some(store)) = (&group.captured_host, &group.store) {
        return store.captured.group_copy_of(&store.keys, host);
    }
    saved_group_copy(world, group.host.device)
}

/// The group copy the application of the core at `device` saved last (format 11.5).
///
/// # Errors
///
/// The core gave none.
pub fn saved_group_copy(world: &World, device: usize) -> Result<Vec<u8>, Failure> {
    let host = world.devices.get(device).ok_or("no such device")?;
    let copy = host.store.group_copy(GROUP_COPY_INDEX).ok_or("the application of the device holds no group copy")?;
    Ok(copy.bytes.clone())
}

/// Gives the core at `device` a group copy with the public recovery key, in parts (api.md 8.5).
///
/// # Errors
///
/// The device broke a rule of the interface or did not take the copy.
pub fn give_group_copy(
    world: &mut World,
    test: &str,
    group: &Group,
    device: usize,
    copy: &[u8],
) -> Result<(), Failure> {
    let (next, _) = recovery_keys(world, group)?;
    let call = world.take_group_copy(device, copy, GROUP_COPY_PART, &next)?;
    step_ok(world, test, "api.md 8.5, format 11.5", call)
}

/// What becomes of the host before when the group owner moves the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormerHost {
    /// It stays a group member.
    Stays,
    /// The group owner removes it.
    Removed,
}

/// The group owner moves the host of `group` to the core `new_host` with the group copy the
/// application saved last (format 11.6): the device takes the copy, the owner key is updated on it,
/// and the group owner approves a group state on it. What it sends stays in flight;
/// the former host learns of it from the network. `group` then has the new host.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn move_host_in_flight(
    world: &mut World,
    test: &str,
    group: &mut Group,
    new_host: &Member,
    former: FormerHost,
) -> Result<(), Failure> {
    let copy = last_group_copy(world, group)?;
    move_host_with_copy(world, test, group, new_host, former, &copy)
}

/// As `move_host_in_flight`, with the group copy `copy`.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn move_host_with_copy(
    world: &mut World,
    test: &str,
    group: &mut Group,
    new_host: &Member,
    former: FormerHost,
    copy: &[u8],
) -> Result<(), Failure> {
    give_group_copy(world, test, group, new_host.device, copy)?;
    update_owner_key_on(world, test, group, new_host.device)?;
    approve_on_new_host(world, test, group, new_host, former)
}

/// The group owner approves a group state on the core `new_host`, on which the owner key has been updated
/// from a group copy (format 11.6, step 3). What it sends stays in flight; `group` then has the new host.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn approve_on_new_host(
    world: &mut World,
    test: &str,
    group: &mut Group,
    new_host: &Member,
    former: FormerHost,
) -> Result<(), Failure> {
    let device = new_host.device;
    let role = state_of(world, device)?.role;
    step(
        world,
        test,
        "api.md 8.5, format 11.6",
        "a device that took a group copy is a host without a group state once the owner key is updated on it",
        &format!("role {role:?}"),
        role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE,
    )?;
    let call = world.draft_begin(device)?;
    step_ok(world, test, "api.md 8.5", call)?;
    if !is_named(group, new_host) {
        let (added, _) = world.draft_add_member(device, None, &new_host.name)?;
        step_ok(world, test, "api.md 8.5", added)?;
    }
    if former == FormerHost::Removed {
        apply(world, test, device, &[Change::Remove(&group.host.reference)])?;
    }
    renumber(world, test, device, group, former)?;
    let (found, host_line) = world.draft_find_member(device, &new_host.reference)?;
    step_ok(world, test, "api.md 8.5", found)?;
    let call = approve_draft(world, group, device)?;
    step_ok(world, test, "api.md 8.5, format 11.3, 11.6", call)?;
    take_over(group, Member { line: host_line, ..new_host.clone() }, former);
    Ok(())
}

/// As `move_host_in_flight`, and the network settles.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn move_host(
    world: &mut World,
    test: &str,
    group: &mut Group,
    new_host: &Member,
    former: FormerHost,
) -> Result<(), Failure> {
    move_host_in_flight(world, test, group, new_host, former)?;
    settle_network(world, test)
}

/// The group owner moves the host of `group` to the captured group member `new_host` with the group
/// copy the application saved last: gives it an owner key update and the first group state of the new
/// epoch, which names it as host and removes the former one if `former` says so, as an approval on it
/// would (format 11.6). What it sends stays in
/// flight. `group`, whose owner keys stand in a key store, then has the new host.
///
/// # Errors
///
/// The group has no key store or does not name the device, the process failed, or a core still waits with another owner
/// key update of the epoch (`waits_with_an_update`).
pub fn move_host_to_captured_in_flight(
    world: &mut World,
    group: &mut Group,
    new_host: &CapturedDevice,
    former: FormerHost,
) -> Result<(), Failure> {
    owner_hears(world, group)?;
    if let Some(device) = waits_with_an_update(world, group)? {
        return Err(Failure::from(format!(
            "the group owner gave device {device} another owner key update of the epoch"
        )));
    }
    world.updates_given.remove(&group.owner);
    let copy = last_group_copy(world, group)?;
    let store = group.store.clone().ok_or("the group has no key store")?;
    let member = group.captured.iter().find(|member| member.reference == new_host.reference).cloned();
    let member = member.ok_or("the group does not name the new host")?;
    let update = store.captured.owner_message(&store.keys, "owner_key_update", [("advance", Value::Bool(true))])?;
    let removed = match former {
        FormerHost::Stays => Vec::new(),
        FormerHost::Removed => vec![hex_change(&group.host.reference)],
    };
    let changes = json::object([("host", hex_change(&new_host.reference)), ("removed", Value::Array(removed))]);
    let state =
        store.captured.next_group_state(world, &store.keys, [("copy", json::hex(&copy)), ("changes", changes)])?;
    let messages = Value::Array(vec![json::hex(&update), json::hex(&state)]);
    store.captured.command(world, new_host, "take_from_owner", [("messages", messages), ("copy", json::hex(&copy))])?;
    group.captured.retain(|device| device.reference != member.reference);
    take_over(group, member, former);
    group.captured_host = Some(new_host.clone());
    Ok(())
}

/// As `move_host_to_captured_in_flight`, and the network settles.
///
/// # Errors
///
/// As `move_host_to_captured_in_flight`.
pub fn move_host_to_captured(
    world: &mut World,
    test: &str,
    group: &mut Group,
    new_host: &CapturedDevice,
    former: FormerHost,
) -> Result<(), Failure> {
    move_host_to_captured_in_flight(world, group, new_host, former)?;
    settle_network(world, test)
}

/// Whether the group state of `group` names the core `device`.
fn is_named(group: &Group, device: &Member) -> bool {
    group.members.iter().any(|member| member.reference == device.reference)
}

/// Reads the lines of the group members of `group` in the draft the core at `device` holds.
fn renumber(
    world: &mut World,
    test: &str,
    device: usize,
    group: &mut Group,
    former: FormerHost,
) -> Result<(), Failure> {
    let host = (former == FormerHost::Stays).then_some(&mut group.host);
    for member in group.members.iter_mut().chain(&mut group.captured).chain(host) {
        let (found, line) = world.draft_find_member(device, &member.reference)?;
        step_ok(world, test, "api.md 8.5", found)?;
        member.line = line;
    }
    Ok(())
}

/// Puts `new_host` in the place of the host of `group`.
fn take_over(group: &mut Group, new_host: Member, former: FormerHost) {
    group.members.retain(|member| member.reference != new_host.reference);
    let before = std::mem::replace(&mut group.host, new_host);
    let was_captured = group.captured_host.take().is_some();
    if former == FormerHost::Stays {
        if was_captured { &mut group.captured } else { &mut group.members }.push(before);
    }
}

/// The participant that hosts `group`.
#[must_use]
pub fn host_of(group: &Group) -> Participant {
    if group.captured_host.is_some() {
        Participant::Captured(group.host.device)
    } else {
        Participant::Device(group.host.device)
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, RecordMark};

    use super::{AfterPowerLoss, Fate, GivenUpdate, Happening, Participant, World, cpb_record_kind, fate_of};

    #[test]
    fn an_update_is_the_owners_once_it_is_stored() {
        const DEVICE: usize = 0;
        const STORE: u32 = 1;
        let ask = |kind: cpb_record_kind| Happening::StoreAsked {
            store_id: STORE,
            name: RecordName { kind: kind.0, index: 0 },
            record: Some(RecordMark { length: 0, hash: 0 }),
        };
        let change = || ask(cpb_record_kind::CPB_RECORD_APPROVED_CHANGE);
        let answered = |written| Happening::Stored { store_id: STORE, written };
        let held = || Happening::CarriedOutYetFailed { store_id: STORE };
        let left = |left| Happening::StoreAfterPowerLoss { store_id: STORE, left };
        for (happenings, fate) in [
            (vec![], Fate::Waits),
            (vec![change()], Fate::Waits),
            (vec![change(), answered(true)], Fate::IsStored),
            (vec![change(), answered(false)], Fate::Waits),
            (vec![change(), answered(false), change(), answered(true)], Fate::IsStored),
            (vec![ask(cpb_record_kind::CPB_RECORD_OWN_LINE), answered(true)], Fate::Waits),
            (vec![change(), Happening::PowerLost, left(AfterPowerLoss::New)], Fate::IsStored),
            (vec![change(), Happening::PowerLost, left(AfterPowerLoss::Old)], Fate::IsLost),
            (vec![Happening::PowerLost, change(), answered(true)], Fate::IsLost),
            (vec![change(), held(), answered(false)], Fate::Waits),
            (vec![change(), held(), answered(false), Happening::PowerLost], Fate::IsStored),
            (vec![change(), answered(true), Happening::PowerLost], Fate::IsStored),
        ] {
            let mut world = World::new(0);
            world.history = happenings
                .iter()
                .cloned()
                .map(|happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening })
                .collect();
            let given = GivenUpdate { device: DEVICE, place: 0, after: Vec::new() };
            assert_eq!(fate_of(&world, &given), fate, "{happenings:?}");
        }
    }
}
