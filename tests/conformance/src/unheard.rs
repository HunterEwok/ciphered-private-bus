// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Whether two devices heard each other's announcements. A device answers a session announcement of another with
//! one addressed session announcement for each pipe, and only a host makes one again (format 7.2, 7.4): if the
//! other does not get it, or discards it because it does not hold the line or the epoch of the sender yet, one of
//! the two has the keys of their pipe and the other not, until either begins a new session. The interface does not
//! show it, and the text asks no more of the two in these sessions.

use std::collections::BTreeMap;

use cpb_simulator::interface::Destination;
use cpb_simulator::world::Happening;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_message_kind, cpb_record_kind};

use crate::observe::own_announcement;
use crate::owed::what_followed;

/// Why a device may discard an announcement of another that is as the text says: it does not hold the group state
/// in which the other made it (format 7.1, 7.5).
const FROM_ANOTHER_GROUP_STATE: [cpb_check; 3] =
    [cpb_check::CPB_CHECK_LINE_NOT_HELD, cpb_check::CPB_CHECK_EPOCH, cpb_check::CPB_CHECK_GROUP_STATE_NUMBER];

/// The last announcement of the current session of a device that was for the other: an addressed one if there is
/// one, which carries the encapsulation.
#[derive(Clone, Copy, Debug)]
struct Last {
    id: u64,
    is_addressed: bool,
    is_heard: bool,
}

/// Whether the last announcement that `sender` made for `receiver` in its current session did not get there, or
/// came while the receiver held another group state. Each device is given with its key reference.
#[must_use]
pub fn announcement_was_lost(world: &World, sender: (usize, &[u8]), receiver: (usize, &[u8])) -> bool {
    let (sender, sender_reference) = sender;
    let sent: BTreeMap<u64, &Envelope> = world
        .seen
        .iter()
        .filter(|envelope| envelope.from == Participant::Device(sender))
        .map(|envelope| (envelope.id, envelope))
        .collect();
    let mut copies = BTreeMap::new();
    let mut last: Option<Last> = None;
    for (place, entry) in world.history.iter().enumerate() {
        let is_of_the_sender = entry.participant == Participant::Device(sender);
        match &entry.happening {
            Happening::PowerLost if is_of_the_sender => last = None,
            // The session before has ended, and the next one is announced once this is stored (format 7.1).
            Happening::StoreAsked { name, record: Some(_), .. }
                if is_of_the_sender && name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 =>
            {
                last = None;
            }
            Happening::Sent { id, .. } if is_of_the_sender => {
                let Some(envelope) = sent.get(id).filter(|envelope| is_for(world, envelope, receiver)) else {
                    continue;
                };
                let Some(kind) = own_announcement(&envelope.bytes, sender_reference) else { continue };
                let is_addressed = kind == cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
                if is_addressed || !last.is_some_and(|last| last.is_addressed) {
                    last = Some(Last { id: *id, is_addressed, is_heard: false });
                }
            }
            Happening::Repeated { id, copied } => {
                copies.insert(*id, copies.get(copied).copied().unwrap_or(*copied));
            }
            Happening::Delivered { id, call } if entry.participant == Participant::Device(receiver.0) => {
                let original = copies.get(id).copied().unwrap_or(*id);
                let Some(last) = last.as_mut().filter(|last| last.id == original) else { continue };
                if world.changed.contains(id) || world.changed.contains(&original) {
                    continue;
                }
                let after = world.history.get(place.saturating_add(1)..).unwrap_or_default();
                let is_early = what_followed(after, entry.participant).iter().any(|later| {
                    matches!(&later.happening, Happening::Log(log) if FROM_ANOTHER_GROUP_STATE.contains(&log.check))
                });
                last.is_heard |= call.is_ok() || !is_early;
            }
            _ => {}
        }
    }
    last.is_some_and(|last| !last.is_heard)
}

/// Whether a message goes to a device, alone or with others.
fn is_for(world: &World, envelope: &Envelope, (device, reference): (usize, &[u8])) -> bool {
    match &envelope.destination {
        Destination::AllDevices => true,
        Destination::Device { key_reference, .. } => key_reference.as_slice() == reference,
        Destination::Reply { address } => world.devices.get(device).is_some_and(|holder| holder.address == *address),
        Destination::Application => false,
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::LogRecord;
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, RecordMark};
    use cpb_sys::{cpb_diagnostics_mode, cpb_log_level, cpb_packet_kind, cpb_status};

    use super::{
        Destination, Envelope, Happening, Participant, World, announcement_was_lost, cpb_check, cpb_message_kind,
        cpb_record_kind,
    };
    use crate::observe::announcement_like;

    const SENDER: (usize, &[u8]) = (0, b"sender");
    const RECEIVER: (usize, &[u8]) = (1, b"receiver");
    const TO_ALL: u64 = 1;
    const ADDRESSED: u64 = 2;

    fn of(device: usize, happening: Happening) -> Entry {
        Entry { time: 0, participant: Participant::Device(device), happening }
    }

    fn given(id: u64, status: cpb_status) -> Entry {
        of(RECEIVER.0, Happening::Delivered { id, call: Call { function: "cpb_core_receive", status } })
    }

    fn named(check: cpb_check) -> Entry {
        let record = LogRecord {
            level: cpb_log_level::CPB_LOG_NOTICE,
            status: cpb_status::CPB_STATUS_DISCARDED,
            check,
            section: String::new(),
            message_kind: cpb_message_kind(0),
            packet_kind: cpb_packet_kind(0),
            device: Vec::new(),
            transfer_number: 0,
            packet_number: 0,
            underlying_code: 0,
            source_location: String::new(),
            dropped_before: 0,
            time: 0,
            diagnostics: cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE,
        };
        of(RECEIVER.0, Happening::Log(record))
    }

    /// The sender announces its session to all and then to the receiver; `after` follows.
    fn is_lost(after: Vec<Entry>) -> bool {
        let mut world = World::new(0);
        let to_the_receiver = Destination::Device { key_reference: RECEIVER.1.to_vec(), address: Vec::new() };
        for (id, kind, destination) in [
            (TO_ALL, cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, Destination::AllDevices),
            (ADDRESSED, cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT, to_the_receiver),
        ] {
            let bytes = announcement_like(kind, SENDER.1);
            world.history.push(of(SENDER.0, Happening::Sent { id, length: bytes.len() }));
            let from = Participant::Device(SENDER.0);
            world.seen.push(Envelope { id, from, from_address: Vec::new(), destination, bytes, sent_at: 0 });
        }
        world.history.extend(after);
        announcement_was_lost(&world, SENDER, RECEIVER)
    }

    #[test]
    fn the_addressed_announcement_has_to_be_heard() {
        const OK: cpb_status = cpb_status::CPB_STATUS_OK;
        const DISCARDED: cpb_status = cpb_status::CPB_STATUS_DISCARDED;
        assert!(is_lost(vec![]));
        assert!(is_lost(vec![given(TO_ALL, OK)]));
        assert!(!is_lost(vec![given(ADDRESSED, OK)]));
        assert!(is_lost(vec![given(ADDRESSED, DISCARDED), named(cpb_check::CPB_CHECK_LINE_NOT_HELD)]));
        // One that the receiver had no such reason to discard keeps the two under the check.
        assert!(!is_lost(vec![given(ADDRESSED, DISCARDED), named(cpb_check::CPB_CHECK_SIGNATURE)]));
        let repeated = Happening::Repeated { id: ADDRESSED + 1, copied: ADDRESSED };
        assert!(!is_lost(vec![of(SENDER.0, repeated), given(ADDRESSED + 1, OK)]));
    }

    #[test]
    fn only_the_current_session_of_the_sender_counts() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
        let asked = Happening::StoreAsked { store_id: 1, name, record: Some(RecordMark { length: 0, hash: 0 }) };
        assert!(!is_lost(vec![of(SENDER.0, asked)]));
        assert!(!is_lost(vec![of(SENDER.0, Happening::PowerLost)]));
    }
}
