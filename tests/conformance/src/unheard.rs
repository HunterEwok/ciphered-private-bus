// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Whether a loss may have left two devices without the keys of their pipe, or one without the line of the other. A
//! device answers the session announcement of another with one addressed session announcement for each pipe, which the
//! other discards if the two hold different group states. The device therefore sends its answer again when it takes a
//! later group state, and each time it takes the announcement of that session again (format 7.2, 7.5): once
//! both are in one group state, whatever they announce from then on gives both the keys, unless something of it does
//! not arrive. A host and a group member send nothing again for a group state they take, and discard nothing for its
//! number: between them everything counts that they announced since both are in their sessions. The interface does not
//! show the keys, so this reads the history.

use std::collections::BTreeMap;

use cpb_simulator::interface::Destination;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status};

use crate::observe::own_announcement;
use crate::owed::what_followed;
use crate::states::message_kind;

/// The records whose writes come before a device holds a group state: that of a group member, and that of a host.
const OF_A_GROUP_STATE: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE];

/// A device and its key reference.
pub type Named<'world> = (usize, &'world [u8]);

/// What the two may lack of each other for a reason the text allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Missed {
    /// The keys of their pipe: something they announced did not arrive.
    pub keys: bool,
    /// The line of the other in the group state both hold: a packet or something they announced did not arrive.
    pub line: bool,
}

/// What the history says of the two since their sessions began.
#[derive(Clone, Debug, Default)]
struct Heard {
    /// Where in the history each of the two began the session it is in.
    sessions: [usize; 2],
    /// Where in the history each of the two began to be in the session and the group state it is in.
    begins: [usize; 2],
    /// Where each first asked for the write of a group state that it has not told its application of yet. It may ask for
    /// more writes of it before its application takes that event: again after a failed one, and with the display names.
    asked: [Option<usize>; 2],
    /// Whether each lost its power and has told nothing of its group state since: it then tells the display names of
    /// the group state in its records, whatever it has asked to write by then.
    has_started: [bool; 2],
    /// The announcements of one for the other: where each was sent, and whether it was taken in.
    announced: BTreeMap<u64, (usize, bool)>,
    /// As `announced`, the packets of one for the other.
    packets: BTreeMap<u64, (usize, bool)>,
}

/// The later of two places.
fn later_of(places: [usize; 2]) -> usize {
    places.into_iter().max().unwrap_or_default()
}

/// Whether one of `messages` that was sent at `place` or later was not taken in.
fn is_one_lost(messages: &BTreeMap<u64, (usize, bool)>, place: usize) -> bool {
    messages.values().any(|(sent, is_heard)| *sent >= place && !is_heard)
}

impl Heard {
    fn begin(&mut self, side: usize, place: usize) {
        if let Some(begins) = self.begins.get_mut(side) {
            *begins = place;
        }
    }

    /// The session of the device on `side` ends, and with it their pipe.
    fn end_session(&mut self, side: usize, place: usize) {
        self.begin(side, place);
        if let Some(session) = self.sessions.get_mut(side) {
            *session = place;
        }
        self.forget_what_it_asked(side);
    }

    /// The device on `side` tells display names: what it asked to write was the group state it holds, with the names,
    /// unless they are those it tells after a start.
    fn tell_names(&mut self, side: usize) {
        if !self.is_first_since_a_start(side) {
            self.forget_what_it_asked(side);
        }
    }

    /// The device on `side` tells something of its group state; whether that is the first time since a start.
    fn is_first_since_a_start(&mut self, side: usize) -> bool {
        self.has_started.get_mut(side).is_some_and(std::mem::take)
    }

    fn forget_what_it_asked(&mut self, side: usize) {
        if let Some(asked) = self.asked.get_mut(side) {
            *asked = None;
        }
    }

    /// The device on `side` holds the group state it asked to write.
    fn take_group_state(&mut self, side: usize) {
        if let Some(place) = self.asked.get_mut(side).and_then(Option::take) {
            self.begin(side, place);
        }
    }

    /// Where the message `id` was sent, and whether it was taken in.
    fn message(&mut self, id: u64) -> Option<&mut (usize, bool)> {
        self.announced.get_mut(&id).or_else(|| self.packets.get_mut(&id))
    }

    /// What may be lacking since something did not arrive that was sent once both were where they are now.
    fn missed(&self, is_with_the_host: bool) -> Missed {
        let both = later_of(self.begins);
        let keys = is_one_lost(&self.announced, if is_with_the_host { later_of(self.sessions) } else { both });
        Missed { keys, line: keys || is_one_lost(&self.packets, both) }
    }
}

/// What the two may lack of each other, one of them being the host of the group state both hold if
/// `is_with_the_host`.
#[must_use]
pub fn may_lack(world: &World, one: Named<'_>, other: Named<'_>, is_with_the_host: bool) -> Missed {
    let sides = [(one, other), (other, one)];
    let side_of =
        |entry: &Entry| sides.iter().position(|((device, _), _)| entry.participant == Participant::Device(*device));
    let sent: BTreeMap<u64, &Envelope> = world.seen.iter().map(|envelope| (envelope.id, envelope)).collect();
    let mut copies = BTreeMap::new();
    let mut heard = Heard::default();
    for (place, entry) in world.history.iter().enumerate() {
        if let Happening::Repeated { id, copied } = &entry.happening {
            copies.insert(*id, copies.get(copied).copied().unwrap_or(*copied));
        }
        let Some(side) = side_of(entry) else { continue };
        match &entry.happening {
            Happening::PowerLost => {
                heard.end_session(side, place);
                if let Some(started) = heard.has_started.get_mut(side) {
                    *started = true;
                }
            }
            Happening::StoreAsked { name, record: Some(_), .. } => {
                if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 {
                    // The session before has ended, and the next one is announced once this is stored (format 7.1).
                    heard.end_session(side, place);
                } else if OF_A_GROUP_STATE.iter().any(|kind| name.kind == kind.0) {
                    if let Some(asked) = heard.asked.get_mut(side) {
                        asked.get_or_insert(place);
                    }
                }
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
                let _ = heard.is_first_since_a_start(side);
                heard.take_group_state(side);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES => {
                heard.tell_names(side);
            }
            Happening::Sent { id, .. } => {
                let Some((sender, receiver)) = sides.get(side) else { continue };
                let Some(envelope) = sent.get(id).filter(|envelope| is_for(world, envelope, *receiver)) else {
                    continue;
                };
                if own_announcement(&envelope.bytes, sender.1).is_some() {
                    heard.announced.insert(*id, (place, false));
                } else if message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET) {
                    heard.packets.insert(*id, (place, false));
                }
            }
            Happening::Delivered { id, call } => {
                let original = copies.get(id).copied().unwrap_or(*id);
                let is_a_packet = heard.packets.contains_key(&original);
                let Some((_, is_heard)) = heard.message(original) else { continue };
                if world.changed.contains(id) || world.changed.contains(&original) {
                    continue;
                }
                let after = world.history.get(place.saturating_add(1)..).unwrap_or_default();
                let checks = checks_named(after, entry.participant);
                let is_open = call.is_ok() || (call.status == cpb_status::CPB_STATUS_DISCARDED && !is_a_packet);
                *is_heard |= is_open && !checks.iter().any(|check| depends_on_more(world, entry.participant, *check));
            }
            _ => {}
        }
    }
    heard.missed(is_with_the_host)
}

/// The checks that the log records of `participant` name for the message it was given before `after`.
fn checks_named(after: &[Entry], participant: Participant) -> Vec<cpb_check> {
    what_followed(after, participant)
        .iter()
        .filter_map(|later| match &later.happening {
            Happening::Log(log) => Some(log.check),
            _ => None,
        })
        .collect()
}

/// Whether a device discards an announcement for a reason that is not the group state of the two, and that may be
/// gone later: the key of the sender was revoked, or the device had no room and is not made to have room for every
/// other.
fn depends_on_more(world: &World, participant: Participant, check: cpb_check) -> bool {
    let Participant::Device(device) = participant else { return false };
    let others = world.devices.len().saturating_add(world.captured.len()).saturating_sub(1);
    let has_room = world
        .devices
        .get(device)
        .is_some_and(|holder| usize::try_from(holder.config.limits.max_peers).is_ok_and(|peers| peers >= others));
    check == cpb_check::CPB_CHECK_KEY_REVOKED || (check == cpb_check::CPB_CHECK_CAPACITY && !has_room)
}

/// Whether a message goes to a device, alone or with others.
fn is_for(world: &World, envelope: &Envelope, (device, reference): Named<'_>) -> bool {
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
    use cpb_simulator::interface::{Event, EventDetail, LogRecord};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::RecordMark;
    use cpb_sys::{cpb_diagnostics_mode, cpb_log_level, cpb_packet_kind};

    use super::{
        Destination, Entry, Envelope, Happening, Missed, Named, Participant, World, cpb_check, cpb_event_kind,
        cpb_message_kind, cpb_record_kind, cpb_status, may_lack,
    };
    use crate::observe::announcement_like;

    const FIRST: Named<'static> = (0, b"first device");
    const SECOND: Named<'static> = (1, b"other device");
    const BOOT_COUNT: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
    const GROUP_STATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE;

    /// A history of the two, told step by step.
    struct Told(World);

    impl Told {
        fn new() -> Self {
            Self(World::new(0))
        }

        fn tell(&mut self, (device, _): Named<'_>, happening: Happening) {
            self.0.history.push(Entry { time: 0, participant: Participant::Device(device), happening });
        }

        /// The first of the two answers the session of the second; gives the number of the message.
        fn answer(&mut self) -> u64 {
            self.send(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT)
        }

        fn send(&mut self, kind: cpb_message_kind) -> u64 {
            let id = u64::try_from(self.0.seen.len()).unwrap_or_default();
            let bytes = announcement_like(kind, FIRST.1);
            self.tell(FIRST, Happening::Sent { id, length: bytes.len() });
            let destination = Destination::Device { key_reference: SECOND.1.to_vec(), address: Vec::new() };
            let from = Participant::Device(FIRST.0);
            self.0.seen.push(Envelope { id, from, from_address: Vec::new(), destination, bytes, sent_at: 0 });
            id
        }

        /// The second is given the message, and discards it if a check is named.
        fn give(&mut self, id: u64, check: Option<cpb_check>) {
            let status = check.map_or(cpb_status::CPB_STATUS_OK, |_| cpb_status::CPB_STATUS_DISCARDED);
            self.tell(SECOND, Happening::Delivered { id, call: Call { function: "cpb_core_receive", status } });
            if let Some(check) = check {
                self.tell(SECOND, Happening::Log(log_naming(check)));
            }
        }

        fn ask_to_write(&mut self, device: Named<'_>, kind: cpb_record_kind) {
            let name = RecordName { kind: kind.0, index: 0 };
            let record = Some(RecordMark { length: 0, hash: 0 });
            self.tell(device, Happening::StoreAsked { store_id: 1, name, record });
        }

        fn take_group_state(&mut self, device: Named<'_>) {
            self.ask_to_write(device, GROUP_STATE);
            let kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
            self.tell(device, Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }));
        }

        fn may_lack_keys(&self) -> bool {
            self.missed(false).keys
        }

        fn missed(&self, is_with_the_host: bool) -> Missed {
            may_lack(&self.0, FIRST, SECOND, is_with_the_host)
        }
    }

    fn log_naming(check: cpb_check) -> LogRecord {
        LogRecord {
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
        }
    }

    #[test]
    fn an_answer_has_to_arrive() {
        let mut told = Told::new();
        let id = told.answer();
        assert!(told.may_lack_keys());
        told.give(id, None);
        assert!(!told.may_lack_keys());
    }

    #[test]
    fn a_repeated_answer_arrives_too() {
        let mut told = Told::new();
        let id = told.answer();
        let copy = id.saturating_add(1);
        told.tell(FIRST, Happening::Repeated { id: copy, copied: id });
        told.give(copy, None);
        assert!(!told.may_lack_keys());
        told.0.changed.insert(copy);
        assert!(told.may_lack_keys());
    }

    /// An answer from another group state is discarded, and the answer sent again makes up for it: that is no reason
    /// to lack the keys. Neither is a loss before the later of the two took the group state.
    #[test]
    fn another_group_state_is_no_reason() {
        let mut told = Told::new();
        let id = told.answer();
        told.give(id, Some(cpb_check::CPB_CHECK_GROUP_STATE_NUMBER));
        assert!(!told.may_lack_keys());
        let _lost = told.answer();
        assert!(told.may_lack_keys());
        told.ask_to_write(FIRST, GROUP_STATE);
        assert!(told.may_lack_keys(), "a group state that was not taken changes nothing");
        told.take_group_state(SECOND);
        assert!(!told.may_lack_keys());
        let _lost = told.answer();
        assert!(told.may_lack_keys());
    }

    /// An application that takes its events late learns of a group state after its core asked to write the display names
    /// of it too: an answer lost between the two writes counts.
    #[test]
    fn a_group_state_told_late_begins_with_its_first_write() {
        let mut told = Told::new();
        told.ask_to_write(SECOND, GROUP_STATE);
        let _lost = told.answer();
        told.take_group_state(SECOND);
        assert!(told.may_lack_keys());
        let kind = cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES;
        told.ask_to_write(SECOND, GROUP_STATE);
        told.tell(SECOND, Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }));
        told.take_group_state(SECOND);
        assert!(!told.may_lack_keys());
        told.tell(SECOND, Happening::PowerLost);
        told.ask_to_write(SECOND, GROUP_STATE);
        let _lost = told.answer();
        told.tell(SECOND, Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }));
        told.take_group_state(SECOND);
        assert!(told.may_lack_keys(), "the names after a start are those of the group state before");
    }

    #[test]
    fn a_new_session_of_either_begins_anew() {
        for device in [FIRST, SECOND] {
            let mut told = Told::new();
            let _lost = told.answer();
            told.ask_to_write(device, BOOT_COUNT);
            assert!(!told.may_lack_keys());
            let _lost = told.answer();
            assert!(told.may_lack_keys());
            told.tell(device, Happening::PowerLost);
            assert!(!told.may_lack_keys());
        }
    }

    /// A device whose pipe a group state ended begins a new session with the next one.
    #[test]
    fn a_pipe_that_a_group_state_ended_is_no_reason() {
        let mut told = Told::new();
        let id = told.answer();
        told.give(id, Some(cpb_check::CPB_CHECK_PERMISSION));
        assert!(!told.may_lack_keys());
    }

    /// The host and a group member send nothing again for a group state they take.
    #[test]
    fn a_loss_before_a_group_state_counts_between_a_host_and_a_group_member() {
        let mut told = Told::new();
        let _lost = told.answer();
        told.take_group_state(SECOND);
        assert_eq!([false, true].map(|is_with_the_host| told.missed(is_with_the_host).keys), [false, true]);
        told.ask_to_write(SECOND, BOOT_COUNT);
        assert!(!told.missed(true).keys);
    }

    /// Without a packet that did not arrive, or was discarded, a device may lack the line of the other but not the
    /// keys.
    #[test]
    fn a_lost_packet_is_a_reason_to_lack_the_line_alone() {
        let line_alone = Missed { keys: false, line: true };
        let mut told = Told::new();
        let id = told.send(cpb_message_kind::CPB_MESSAGE_PACKET);
        assert_eq!(told.missed(false), line_alone);
        told.give(id, Some(cpb_check::CPB_CHECK_PACKET_KEY));
        assert_eq!(told.missed(false), line_alone);
        told.give(id, None);
        assert_eq!(told.missed(false), Missed::default());
        let _lost = told.answer();
        assert_eq!(told.missed(false), Missed { keys: true, line: true });
    }

    #[test]
    fn a_revoked_key_is_a_reason_and_a_wrong_signature_is_none() {
        for (check, may_lack) in [(cpb_check::CPB_CHECK_KEY_REVOKED, true), (cpb_check::CPB_CHECK_SIGNATURE, false)] {
            let mut told = Told::new();
            let id = told.answer();
            told.give(id, Some(check));
            assert_eq!(told.may_lack_keys(), may_lack);
        }
    }
}
