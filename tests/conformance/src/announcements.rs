// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The session announcements of a captured device (format 7.1, 7.2, 7.5): those it sent, one of an
//! earlier session made again, those held back from the network, and what a core holds of its session. And the
//! second device that starts from a copy of the records of a core.

use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::cpb_message_kind;

use crate::Failure;
use crate::captured::{Captured, CapturedDevice, bytes_change, bytes_of};
use crate::group::{Group, settle_network, state_of, step_ok};
use crate::json::{self, Value};
use crate::observe::deliver_holding;
use crate::states::message_kind;

/// The three kinds of message that carry a session announcement (format 7.1, 7.2, 7.5).
const ANNOUNCEMENTS: [cpb_message_kind; 3] = [
    cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE,
];

/// The boot count a peer without a session is shown with.
const NO_SESSION: u32 = 0;

/// The last session announcement the captured device sent since `mark`, as read, without the line that
/// may stand beside it.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn announced(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    mark: usize,
) -> Result<Value, Failure> {
    let last = world
        .sent_since(Participant::Captured(device.position), mark)
        .into_iter()
        .rfind(|envelope| is_announcement(envelope))
        .map(|envelope| envelope.bytes.clone())
        .ok_or("the captured device announced no session")?;
    let inner = alone(world, captured, device, last)?;
    Ok(captured.read(world, device, &inner)?.value)
}

/// Every session announcement the captured device sent since `mark`, as bytes, each without its line.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn all_announced(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    mark: usize,
) -> Result<Vec<Vec<u8>>, Failure> {
    let sent: Vec<Vec<u8>> = world
        .sent_since(Participant::Captured(device.position), mark)
        .into_iter()
        .filter(|envelope| is_announcement(envelope))
        .map(|envelope| envelope.bytes.clone())
        .collect();
    sent.into_iter().map(|bytes| alone(world, captured, device, bytes)).collect()
}

/// The session announcement in `bytes`, without the line that may stand beside it.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn alone(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, Failure> {
    let message = captured.read(world, device, &bytes)?;
    if message.type_name == "AnnouncementWithLine" {
        return Ok(bytes_of(&message.value, "announcement")?);
    }
    Ok(bytes)
}

/// The session `session` of the captured device announced once more, with its line in the group state it
/// holds now.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn announced_again(
    world: &mut World,
    captured: &Captured,
    device: &CapturedDevice,
    session: &Value,
) -> Result<Vec<u8>, Failure> {
    let session_key = bytes_of(session, "session_key")?;
    let boot_count = session.get("boot_count").cloned().ok_or("the announcement has no boot count")?;
    let changes = json::object([("session_key", bytes_change(&session_key)), ("boot_count", boot_count)]);
    let answer = captured.command(world, device, "announcement", [("changes", changes)])?;
    Ok(bytes_of(&answer, "bytes")?)
}

/// Starts a second device from a copy of the records of `device`, as a thief who copied its
/// memory would (format 7.3, 12): it holds the same device key and begins a session with a boot
/// count one above the one it copied. Gives its position and that boot count.
///
/// # Errors
///
/// A step did not give what the text says.
pub fn start_copy(world: &mut World, test: &str, device: usize) -> Result<(usize, u32), Failure> {
    let holder = world.devices.get(device).ok_or("no such device")?;
    let config = holder.config.clone();
    let records = holder.store.clone();
    let copy = world.add_device("copy of a device", config);
    world.restore_records(copy, &records)?;
    let call = world.start_device(copy, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    let boot_count = state_of(world, copy)?.boot_count;
    Ok((copy, boot_count))
}

/// Whether `envelope` carries a session announcement, addressed or not, with a line beside it or alone.
#[must_use]
pub fn is_announcement(envelope: &Envelope) -> bool {
    message_kind(&envelope.bytes).is_some_and(|kind| ANNOUNCEMENTS.contains(&kind))
}

/// Delivers what is in flight and what follows, but for the session announcements of `device`, which it
/// gives.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn hold_announcements_of(world: &mut World, device: &CapturedDevice) -> Result<Vec<Envelope>, Failure> {
    let sender = Participant::Captured(device.position);
    deliver_holding(world, |envelope| envelope.from == sender && is_announcement(envelope))
}

/// Delivers the messages `held` back, each to whom it was sent, and what follows.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn release(world: &mut World, test: &str, held: &[Envelope]) -> Result<(), Failure> {
    for envelope in held {
        for recipient in world.recipients(envelope) {
            let _ = world.deliver_to(envelope, recipient)?;
        }
    }
    settle_network(world, test)
}

/// A session announcement under the key of `device`, with the boot count of its session and another session public
/// key, as a second holder of the key makes it.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn announced_by_a_second_holder(
    world: &mut World,
    captured: &Captured,
    (group, device): (&Group, usize),
    holder: &CapturedDevice,
) -> Result<Vec<u8>, Failure> {
    let binding = captured.group_of(world, group)?;
    captured.command(world, holder, "bind_group", [("group", binding)])?;
    captured.quietly(world, holder, "start_session", [])?;
    let boot_count = i128::from(state_of(world, device)?.boot_count);
    let changes = json::object([("boot_count", Value::Number(boot_count))]);
    let fields = [("changes", changes), ("fresh_session_key", Value::Bool(true))];
    let answer = captured.command(world, holder, "announcement", fields)?;
    alone(world, captured, holder, bytes_of(&answer, "bytes")?)
}

/// The boot count of the session of the device `reference` that the core `device` holds, if it holds one
/// (api.md, `cpb_peer_state`).
///
/// # Errors
///
/// There is no such device, or it broke a rule of the interface.
pub fn held_boot_count(world: &mut World, device: usize, reference: &[u8]) -> Result<Option<u32>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let peer = holder.peer_named(reference)?;
    Ok(peer.map(|peer| peer.boot_count).filter(|boot_count| *boot_count != NO_SESSION))
}

/// The encapsulations in the addressed session announcements `device` sent to the captured device
/// `addressee` since `mark`, as the second reader of the format reads them.
///
/// # Errors
///
/// A device broke a rule of the interface, or the captured devices failed.
pub fn encapsulations_to(
    world: &mut World,
    captured: &Captured,
    addressee: &CapturedDevice,
    device: usize,
    mark: usize,
) -> Result<Vec<Vec<u8>>, Failure> {
    let sent: Vec<Vec<u8>> =
        world.sent_since(Participant::Device(device), mark).iter().map(|envelope| envelope.bytes.clone()).collect();
    let mut encapsulations = Vec::new();
    for bytes in sent {
        let mut message = captured.read(world, addressee, &bytes)?;
        if message.type_name == "AnnouncementWithLine" {
            let inner = bytes_of(&message.value, "announcement")?;
            message = captured.read(world, addressee, &inner)?;
        }
        if message.type_name == "AddressedSessionAnnouncement"
            && bytes_of(&message.value, "addressee")? == addressee.reference
        {
            encapsulations.push(bytes_of(&message.value, "encapsulation")?);
        }
    }
    Ok(encapsulations)
}
