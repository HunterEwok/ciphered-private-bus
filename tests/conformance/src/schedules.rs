// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the fuzzers of schedules share: the steps that the devices of a group and its owner take in them,
//! the calls judged from the history, and the group after its schedule, which works again.

use cpb_simulator::world::Happening;
use cpb_simulator::{Faults, Participant, Random, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_role, cpb_status};

use crate::account::{NamedDevice, account};
use crate::group::{Group, begin_member_sessions, event_kinds, reported, settle_network, state_of, step, step_ok};
use crate::manage::{
    Change, FormerHost, GROUP_COPY_PART, approve, approve_on_new_host, last_group_copy, next_owner_keys,
    update_owner_key_on,
};
use crate::observe::suite_lengths;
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

/// The epoch of the latest Group of a group copy: that of the next owner key proof that ends the copy, in
/// which the Group ends with its epoch and the hash of the next owner key, before the signature (format 5,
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

/// The host suspends a group member or cancels its suspension.
///
/// # Errors
///
/// The host broke a rule of the interface.
pub fn suspend_or_cancel(world: &mut World, random: &mut Random, host: usize, member: &[u8]) -> Result<(), String> {
    if random.chance(1, SUSPEND_ONE_IN) {
        world.suspend_member(host, member)?;
    } else {
        world.cancel_suspension(host, member)?;
    }
    Ok(())
}

/// The group owner approves a next group state on the host, with a display name of the group that is the turn
/// of `round`; the statuses of the calls are judged from the history.
///
/// # Errors
///
/// The host broke a rule of the interface.
pub fn approve_next_name(world: &mut World, host: usize, round: u64) -> Result<(), String> {
    let turn = round % u64::try_from(GROUP_NAMES.len()).unwrap_or(1);
    let name = GROUP_NAMES.get(usize::try_from(turn).unwrap_or(0)).copied().unwrap_or_default();
    world.draft_begin(host)?;
    world.draft_set_group_name(host, name)?;
    world.approve_draft(host)?;
    Ok(())
}

/// One of `count` things, at random.
pub fn pick(random: &mut Random, count: usize) -> usize {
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

/// The group owner gives the group member `device` the group copy saved last with the public next owner
/// key; gives whether the device took it. It does so unless it still holds
/// itself the host: a former host that has not yet learned of the new one (api.md 8.5).
///
/// # Errors
///
/// The device took the copy or refused it otherwise than the text says, or there is no copy.
pub fn give_last_copy(world: &mut World, group: &Group, device: usize) -> Result<bool, Failure> {
    let role = state_of(world, device)?.role;
    let copy = last_group_copy(world, group)?;
    let (next, _) = next_owner_keys(world, group)?;
    let status = world.take_group_copy(device, &copy, GROUP_COPY_PART, &next)?.status;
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
/// function.
#[must_use]
pub fn unlawful_calls(world: &World, mark: usize, admits: impl Fn(&str, cpb_status) -> bool) -> Vec<String> {
    let calls = world.history.get(mark..).unwrap_or_default().iter().filter_map(|entry| match &entry.happening {
        Happening::Call(call) | Happening::Delivered { call, .. } => Some((entry.participant, call)),
        _ => None,
    });
    calls
        .filter(|(participant, call)| {
            !matches!(participant, Participant::Attacker | Participant::Captured(_))
                && !admits(call.function, call.status)
        })
        .map(|(participant, call)| format!("{participant:?}: {} returned {:?}", call.function, call.status))
        .collect()
}

/// Whether the host moved to its epoch by an owner key update and the group owner has approved no group
/// state there yet. No group member is ready then: a group state certificate names a group state of the
/// epoch of the device that takes it (format 6.7, 9.6, 11.4).
#[must_use]
pub fn lacks_a_group_state(world: &World, host: usize) -> bool {
    let of_the_epoch = [cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED];
    let events = world.events_since(Participant::Device(host), 0);
    let last = events.iter().map(|event| event.kind).rfind(|kind| of_the_epoch.contains(kind));
    last == Some(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED)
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
    if lacks_a_group_state(world, host) {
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
