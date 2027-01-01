// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the fuzzers of schedules share: the steps that the devices of a group and its owner take in them,
//! the calls judged from the history, and the group after its schedule, which works again.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::device::Call;
use cpb_simulator::interface::EventDetail;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::Happening;
use cpb_simulator::{Choices, Faults, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

use crate::account::{NamedDevice, account};
use crate::builds::can_host;
use crate::group::{Group, begin_member_sessions, event_kinds, reported, settle_network, state_of, step, step_ok};
use crate::manage::{
    Change, FormerHost, GROUP_COPY_PART, approve, approve_draft, approve_on_new_host, last_group_copy, recovery_keys,
    update_owner_key_on,
};
use crate::observe::{holds_record, suite_lengths};
use crate::owed::reason_of_a_stop;
use crate::refused_session::{had_no_place_left, is_refused_session};
use crate::{Claim, Failure, Strength, record};

/// The bytes of an `epoch` (format 5).
const EPOCH_LENGTH: usize = 2;
/// The payload of each data packet.
const PAYLOAD: &[u8] = b"schedule";
/// The number of the first data packet (format 9.5).
const FIRST_DATA_PACKET: u32 = 1;
/// The display names a next group state gives the group, in turn.
const GROUP_NAMES: [&[u8]; 2] = [b"schedule, even state", b"schedule, odd state"];
/// A suspension step suspends one time in this many and cancels a suspension otherwise.
const SUSPEND_ONE_IN: u64 = 2;
/// The data packets of a transfer of a schedule.
const TRANSFER_LENGTH: u32 = 2;
/// The application protocol of these transfers.
const TRANSFER_PROTOCOL: u16 = 7;
/// The display name in the group state that the group owner approves after a schedule that left the epoch
/// without one.
const FIRST_NAME_OF_THE_EPOCH: &[u8] = b"schedule, new epoch";
/// The kinds of record that a former host deletes before it takes a group copy.
const KEPT_AS_HOST: [cpb_record_kind; 8] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
];
/// How often a former host is started again before it has to take a group copy: once for the deletions that
/// failed before, and once more for one that fails in that startup.
const MOST_RESTARTS_BEFORE_A_COPY: usize = 2;

/// The epoch of the latest Group of a group copy: that of the recovery key proof that ends the copy, in
/// which the Group ends with its epoch and the hash of the recovery key, before the signature (format 5,
/// 6.9, 11.5). None if the copy is shorter.
#[must_use]
pub fn epoch_of_copy(copy: &[u8], suite: cpb_cipher_suite) -> Option<u16> {
    let lengths = suite_lengths(suite)?;
    let signature = usize::try_from(lengths.owner_signature).ok()?;
    let hash = usize::try_from(lengths.hash).ok()?;
    let end = copy.len().checked_sub(signature)?.checked_sub(hash)?;
    let epoch = copy.get(end.checked_sub(EPOCH_LENGTH)?..end)?;
    Some(u16::from_be_bytes(epoch.try_into().ok()?))
}

/// A device opens a transfer to another and, if it could, sends its data packets.
///
/// # Errors
///
/// The device broke a rule of the interface.
pub fn send_a_transfer(world: &mut World, device: usize, receiver: &[u8]) -> Result<(), String> {
    let (call, transfer) = world.open_transfer(device, receiver, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    if call.is_ok() {
        for packet in FIRST_DATA_PACKET..=TRANSFER_LENGTH {
            world.send_data(device, receiver, transfer, packet, packet == TRANSFER_LENGTH, PAYLOAD)?;
        }
    }
    Ok(())
}

/// A device opens a transfer to another and, if it could, sends its first data packet: the transfer goes on. Whether
/// the device could.
///
/// # Errors
///
/// The device broke a rule of the interface.
pub fn begin_a_transfer(world: &mut World, device: usize, receiver: &[u8]) -> Result<bool, String> {
    let (call, transfer) = world.open_transfer(device, receiver, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    if call.is_ok() {
        world.send_data(device, receiver, transfer, FIRST_DATA_PACKET, false, PAYLOAD)?;
    }
    Ok(call.is_ok())
}

/// The host suspends a group member or cancels its suspension.
///
/// # Errors
///
/// The host broke a rule of the interface.
pub fn suspend_or_cancel(
    world: &mut World,
    random: &mut dyn Choices,
    host: usize,
    member: &[u8],
) -> Result<(), String> {
    if random.chance(1, SUSPEND_ONE_IN) {
        world.suspend_member(host, member)?;
    } else {
        world.cancel_suspension(host, member)?;
    }
    Ok(())
}

/// The group owner approves a next group state on the device `host` of `group`, with a display name of the group that is the turn
/// of `round`; the statuses of the calls are judged from the history.
///
/// # Errors
///
/// The host broke a rule of the interface, or the owner key of the epoch cannot be made.
pub fn approve_next_name(world: &mut World, group: &Group, host: usize, round: u64) -> Result<(), Failure> {
    let turn = round % u64::try_from(GROUP_NAMES.len()).unwrap_or(1);
    let name = GROUP_NAMES.get(usize::try_from(turn).unwrap_or(0)).copied().unwrap_or_default();
    world.draft_begin(host)?;
    world.draft_set_group_name(host, name)?;
    approve_draft(world, group, host)?;
    Ok(())
}

/// One of `count` things, at random.
pub fn pick(random: &mut dyn Choices, count: usize) -> usize {
    usize::try_from(random.below(u64::try_from(count).unwrap_or(1))).unwrap_or(0)
}

/// The devices of the group: the host first.
#[must_use]
pub fn devices(group: &Group) -> Vec<(usize, Vec<u8>)> {
    std::iter::once(&group.host).chain(&group.members).map(|member| (member.device, member.reference.clone())).collect()
}

/// Whether a device has power.
#[must_use]
pub fn powered(world: &World, device: usize) -> bool {
    world.devices.get(device).is_some_and(cpb_simulator::Device::is_powered)
}

/// Whether the application of `device` holds a record that only a host keeps, or a device with a group copy
/// (format 11.6; api.md A.3).
fn holds_what_a_host_holds(world: &World, device: usize) -> bool {
    KEPT_AS_HOST.iter().any(|kind| holds_record(world, device, *kind))
}

/// The group owner gives the group member `device` the group copy saved last with the public recovery
/// key; gives whether the device took it. It does so unless its library hosts no group, or it still holds
/// itself the host: a former host that has not yet learned of the new one (api.md 8.5). A former host that has
/// not deleted all it held as host may refuse the copy too; it finishes that after a restart (format 11.6), so
/// it is started again and given the copy once more.
///
/// # Errors
///
/// The device took the copy or refused it otherwise than the text says, or there is no copy.
pub fn give_last_copy(world: &mut World, group: &Group, device: usize) -> Result<bool, Failure> {
    if !can_host(world, device) {
        return Ok(false);
    }
    let role = state_of(world, device)?.role;
    let copy = last_group_copy(world, group)?;
    let (next, _) = recovery_keys(world, group)?;
    let mut status = cpb_status::CPB_STATUS_OK;
    for _ in 0..=MOST_RESTARTS_BEFORE_A_COPY {
        let still_deletes = role == cpb_role::CPB_ROLE_MEMBER && holds_what_a_host_holds(world, device);
        status = world.take_group_copy(device, &copy, GROUP_COPY_PART, &next)?.status;
        if !still_deletes || status != cpb_status::CPB_STATUS_WRONG_STATE {
            break;
        }
        world.lose_power(device)?;
        let started = world.start_device(device, Start::default())?;
        if !started.is_ok() {
            let error = format!(
                "device {device}, a former host that has not deleted all it held as host, did not start again \
                 (format 11.6): {} returned {:?}",
                started.function, started.status
            );
            return Err(Failure::from(error));
        }
        world.observe()?;
    }
    let wanted =
        if role == cpb_role::CPB_ROLE_HOST { cpb_status::CPB_STATUS_WRONG_STATE } else { cpb_status::CPB_STATUS_OK };
    if status != wanted {
        let error = format!(
            "the group copy saved last, given to device {device} with the role {role:?}: \
             cpb_core_take_group_copy returned {status:?}, not {wanted:?} (api.md 8.5)"
        );
        return Err(Failure::from(error));
    }
    Ok(status == cpb_status::CPB_STATUS_OK)
}

/// The group owner makes the group member `device` the host with the group copy saved last (format
/// 11.6), if the device takes the copy.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn make_host(world: &mut World, test: &str, group: &mut Group, device: usize) -> Result<(), Failure> {
    let member = group.members.iter().find(|member| member.device == device).cloned();
    let new_host = member.ok_or("the device is no group member")?;
    if give_last_copy(world, group, device)? {
        update_owner_key_on(world, test, group, device)?;
        approve_on_new_host(world, test, group, &new_host, FormerHost::Stays)?;
    }
    Ok(())
}

/// The calls since `mark` that returned a status `admits` does not give their function, by participant and
/// function. A device that stopped because the group owner removed it (`reason_of_a_stop`) gives
/// `CPB_STATUS_STOPPED` from then on, after a restart too (api.md 3.3, 7.4).
#[must_use]
pub fn unlawful_calls(world: &World, mark: usize, admits: impl Fn(&str, cpb_status) -> bool) -> Vec<String> {
    let mut removed = BTreeSet::new();
    let mut unlawful = Vec::new();
    let entries = world.history.get(mark..).unwrap_or_default();
    for (place, entry) in entries.iter().enumerate() {
        let participant = entry.participant;
        let is_put_off = |call: &Call| {
            let has_no_place = |device| had_no_place_left(world, mark.saturating_add(place), device);
            is_refused_session(call) && matches!(participant, Participant::Device(device) if has_no_place(device))
        };
        let after = entries.get(place.saturating_add(1)..).unwrap_or_default();
        if reason_of_a_stop(entry, after) == Some(cpb_stop_reason::CPB_STOP_REMOVED) {
            removed.insert(participant);
        }
        match &entry.happening {
            Happening::Call(call) | Happening::Delivered { call, .. } => {
                let is_stopped = call.status == cpb_status::CPB_STATUS_STOPPED && removed.contains(&participant);
                let is_judged = !matches!(participant, Participant::Attacker | Participant::Captured(_));
                if is_judged && !is_stopped && !is_put_off(call) && !admits(call.function, call.status) {
                    unlawful.push(format!("{participant:?}: {} returned {:?}", call.function, call.status));
                }
            }
            _ => {}
        }
    }
    unlawful
}

/// Whether the host moved to its epoch by an owner key update and the group owner has approved no group
/// state there yet. No group member is ready then: a group state certificate names a group state of the
/// epoch of the device that takes it (format 6.7, 9.6, 11.4). The snapshot gives the epoch of the host; the events of a
/// group state it took, or began with after a start, give the epoch of that group state. `CPB_EVENT_EPOCH_CHANGED`
/// alone would not do: a loss of power takes an event that the application has not taken yet.
///
/// # Errors
///
/// The host has no power, or its snapshot could not be read.
pub fn lacks_a_group_state(world: &mut World, host: usize) -> Result<bool, Failure> {
    let of_a_group_state =
        [cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES];
    let current = state_of(world, host)?.epoch;
    let events = world.events_since(Participant::Device(host), 0);
    let held =
        events.iter().filter(|event| of_a_group_state.contains(&event.kind)).rev().find_map(|event| {
            if let EventDetail::GroupState { epoch, .. } = &event.detail { Some(*epoch) } else { None }
        });
    Ok(held != Some(current))
}

/// The group after its schedule, on a network that loses nothing: with a group state in the epoch of the
/// host, no suspension left and a new session of every device, the group members are where the host is, and
/// a transfer passes.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn works_again(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    const SECTION: &str = "goals 3, 9; format 7.1, 9.5, 9.6, 9.7";
    world.faults = Faults::default();
    settle_network(world, test)?;
    let host = group.host.device;
    let call = world.start_session(host)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    settle_network(world, test)?;
    if lacks_a_group_state(world, host)? {
        approve(world, test, group, &[Change::GroupName(FIRST_NAME_OF_THE_EPOCH)])?;
    }
    begin_member_sessions(world, test, group)?;
    for member in &group.members {
        // The device need not be suspended: what the call returns then is not said (api.md 7.1).
        world.cancel_suspension(host, &member.reference)?;
        settle_network(world, test)?;
    }
    let [sender, receiver, ..] = group.members.as_slice() else {
        return Err(Failure::from("the group has fewer than two members"));
    };
    // A former host is a group member now, and no line permits a transfer between it and another yet.
    let permitted = Change::Permission { sender: &sender.reference, receiver: &receiver.reference, allowed: true };
    approve(world, test, group, &[permitted])?;
    let of_host = state_of(world, host)?;
    for member in &group.members {
        let state = state_of(world, member.device)?;
        let is_with_the_host = (state.epoch, state.group_state_number) == (of_host.epoch, of_host.group_state_number);
        step(
            world,
            test,
            SECTION,
            "after a new session of every device each group member is ready and not suspended, in the epoch and the \
             group state of the host",
            &format!(
                "ready {}, suspended {}, epoch {} and group state {}; the host: {} and {}",
                state.ready,
                state.suspended,
                state.epoch,
                state.group_state_number,
                of_host.epoch,
                of_host.group_state_number
            ),
            state.ready && !state.suspended && is_with_the_host,
        )?;
    }
    let taker = Participant::Device(receiver.device);
    let mark = world.mark();
    let (opened, _) = world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    step_ok(world, test, "api.md 6.1", opened)?;
    settle_network(world, test)?;
    step(
        world,
        test,
        SECTION,
        "a transfer between two of them arrives: the receiver reports CPB_EVENT_TRANSFER_OPENED",
        &event_kinds(world, taker, mark),
        reported(world, taker, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED),
    )
}

/// How often since `since` a device started from a record of `kind` that its core had asked to delete, since the
/// deletion was not carried out, and from another of that kind that it asked to write later.
#[must_use]
pub fn starts_beside_a_kept_record(world: &World, since: usize, kind: cpb_record_kind) -> usize {
    let entries = world.history.get(since..).unwrap_or_default();
    (0..world.devices.len())
        .map(|device| {
            let mut asked: BTreeMap<RecordName, LastRequest> = BTreeMap::new();
            let mut starts = 0_usize;
            let of_the_device =
                entries.iter().enumerate().filter(|(_, entry)| entry.participant == Participant::Device(device));
            for (place, entry) in of_the_device {
                match &entry.happening {
                    Happening::StoreAsked { name, record, .. } if name.kind == kind.0 => {
                        let last =
                            if record.is_some() { LastRequest::Write(place) } else { LastRequest::Delete(place) };
                        asked.insert(*name, last);
                    }
                    Happening::RecordsHeld(records) => {
                        let held: Vec<LastRequest> =
                            records.iter().filter_map(|(name, _)| asked.get(name).copied()).collect();
                        starts = starts.saturating_add(usize::from(has_a_write_after_a_deletion(&held)));
                    }
                    _ => {}
                }
            }
            starts
        })
        .fold(0, usize::saturating_add)
}

/// The last request of a core for one record, with its place in the history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastRequest {
    /// To write it.
    Write(usize),
    /// To delete it.
    Delete(usize),
}

/// Whether one of the records was last to be written after another was last to be deleted.
fn has_a_write_after_a_deletion(held: &[LastRequest]) -> bool {
    held.iter().any(|deleted| {
        let LastRequest::Delete(deletion) = deleted else {
            return false;
        };
        held.iter().any(|written| matches!(written, LastRequest::Write(write) if write > deletion))
    })
}

/// Records the account of a schedule that failed and is played again, and gives it, so that the test can say it
/// too.
///
/// # Errors
///
/// A device broke a rule of the interface.
pub fn tell_the_run(
    world: &mut World,
    test: &str,
    devices: &[NamedDevice],
    steps: &[(usize, String)],
) -> Result<String, Failure> {
    let told = account(world, devices, steps);
    let claim = Claim {
        test,
        requirements: &[],
        section: "api.md 5.3, 9.1, 9.2",
        expected: "no finding in this schedule; what follows is the account of its run",
        strength: Strength::Required,
    };
    record(world, claim, &told, false)?;
    Ok(told)
}

#[cfg(test)]
mod tests {
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening, RecordMark};
    use cpb_simulator::{Call, DeviceConfig, Participant, World};
    use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_status, cpb_stop_reason};

    use super::{starts_beside_a_kept_record, unlawful_calls};

    const SEED: u64 = 1;
    const KIND: cpb_record_kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
    const DECIDED: RecordName = RecordName { kind: KIND.0, index: 0 };
    const LATER: RecordName = RecordName { kind: KIND.0, index: 1 };
    const MARK: RecordMark = RecordMark { length: 1, hash: 1 };

    fn write(name: RecordName) -> Happening {
        Happening::StoreAsked { store_id: 0, name, record: Some(MARK) }
    }

    fn starts(happenings: Vec<Happening>) -> usize {
        let mut world = World::new(SEED);
        let suite = cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256;
        world.add_device("host", DeviceConfig::new(suite));
        let entries =
            happenings.into_iter().map(|happening| Entry { time: 0, participant: Participant::Device(0), happening });
        world.history.extend(entries);
        starts_beside_a_kept_record(&world, 0, KIND)
    }

    /// A stopped status is lawful from the report of the removal on, from the start that this report follows on, and
    /// for no other device.
    #[test]
    fn a_removed_device_alone_may_give_that_it_stopped() {
        let stopped_at = |function, device| Entry {
            time: 0,
            participant: Participant::Device(device),
            happening: Happening::Call(Call { function, status: cpb_status::CPB_STATUS_STOPPED }),
        };
        let stopped = |device| stopped_at("cpb_core_start_session", device);
        let not_a_start = || stopped_at("cpb_core_draft_begin", 0);
        let told = |reason: cpb_stop_reason| Entry {
            time: 0,
            participant: Participant::Device(0),
            happening: Happening::Event(Event {
                kind: cpb_event_kind::CPB_EVENT_STOPPED,
                state_version: 0,
                detail: EventDetail::Stopped { reason: reason.0 },
            }),
        };
        let found = |entries: Vec<Entry>| {
            let mut world = World::new(SEED);
            world.history.extend(entries);
            unlawful_calls(&world, 0, |_, status| status == cpb_status::CPB_STATUS_OK).len()
        };
        let (removed, copied) = (cpb_stop_reason::CPB_STOP_REMOVED, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED);
        assert_eq!(found(vec![told(removed), stopped(0)]), 0);
        assert_eq!(found(vec![stopped(0), told(removed)]), 0);
        assert_eq!(found(vec![stopped(0), told(copied)]), 1);
        assert_eq!(found(vec![stopped(0)]), 1);
        assert_eq!(found(vec![stopped(0), not_a_start(), told(removed)]), 0);
        assert_eq!(found(vec![not_a_start(), stopped(0), told(removed)]), 1);
        assert_eq!(found(vec![told(removed), stopped(1)]), 1);
        assert_eq!(found(vec![told(copied), stopped(0)]), 1);
    }

    /// Only a start from both records counts, and only if the later one was asked for after the deletion.
    #[test]
    fn a_start_from_a_kept_record_and_a_later_one_is_counted() {
        let delete = Happening::StoreAsked { store_id: 0, name: DECIDED, record: None };
        let held = |names: &[RecordName]| Happening::RecordsHeld(names.iter().map(|name| (*name, MARK)).collect());
        let both = held(&[DECIDED, LATER]);
        assert_eq!(starts(vec![write(DECIDED), delete.clone(), write(LATER), both.clone()]), 1);
        assert_eq!(starts(vec![write(DECIDED), write(LATER), delete.clone(), both.clone()]), 0);
        assert_eq!(starts(vec![write(DECIDED), delete.clone(), write(LATER), held(&[LATER])]), 0);
        assert_eq!(starts(vec![write(DECIDED), delete, write(DECIDED), write(LATER), both]), 0);
    }
}
