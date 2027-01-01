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
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{Entry, Happening, RecordMark};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status};

use crate::observe::own_announcement;
use crate::owed::what_followed;
use crate::states::message_kind;

/// The records whose writes come before a device holds a group state: that of a group member, and that of a host.
const OF_A_GROUP_STATE: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE];

/// The function that gives a device the group copy of another host.
const TAKE_GROUP_COPY: &str = "cpb_core_take_group_copy";

/// A device and its key reference.
pub type Named<'world> = (usize, &'world [u8]);

/// What the two may lack of each other for a reason the text allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Missed {
    /// The keys of their pipe: something they announced did not arrive.
    pub keys: bool,
    /// The line of the other in the group state both hold: a packet or something they announced did not arrive. A display
    /// name packet counts for nothing: no line comes with it.
    pub line: bool,
}

/// A group state record that a device asked to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Asked {
    record: RecordMark,
    /// Where in the history it first asked.
    place: usize,
    /// It was the host until then.
    was_host: bool,
    /// The last message it was given was a display name packet: the group state is the one it held, with that name.
    is_of_a_name: bool,
}

/// The full group state of a group copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Copy {
    /// The device took none.
    #[default]
    None,
    /// It took one, and asks for the write next.
    Taken,
    /// It asked for the write of this record.
    Asked(RecordMark),
}

/// What the history says of the two since their sessions began.
#[derive(Clone, Debug, Default)]
struct Heard {
    /// Where in the history each of the two began the session it is in.
    sessions: [usize; 2],
    /// Where in the history each of the two began to be in the session and the group state it is in.
    begins: [usize; 2],
    /// The group state records of each that its application has not heard of yet, oldest first, and where it first asked
    /// for the write of each. A record comes for each group state and one more for each display name of it that follows,
    /// and the application hears of them in that order, however late it takes the events: a failed write comes again
    /// with the same record.
    asked: [Vec<Asked>; 2],
    /// Whether the last group state record of each was that of a host.
    is_host: [bool; 2],
    /// What each holds of a group copy it took: the record is not of the group state the device is in, and no event
    /// tells of it (api.md 8.5).
    copy: [Copy; 2],
    /// Whether each lost its power and has told of no session since: the display names it tells by then are those of the
    /// group state in its records, whatever it has asked to write.
    is_starting: [bool; 2],
    /// Whether the last message each was given is a display name packet.
    was_given_a_name: [bool; 2],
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
    }

    /// The device on `side` loses its power: no application hears of what its core asked to write, and what it tells
    /// first after the start is in its records.
    fn lose_power(&mut self, side: usize, place: usize) {
        self.end_session(side, place);
        if let (Some(asked), Some(is_starting)) = (self.asked.get_mut(side), self.is_starting.get_mut(side)) {
            asked.clear();
            *is_starting = true;
        }
    }

    /// The device on `side` takes a part of a group copy.
    fn take_copy(&mut self, side: usize) {
        if let Some(copy) = self.copy.get_mut(side) {
            *copy = Copy::Taken;
        }
    }

    /// The device on `side` asks for the write of a group state record.
    fn ask(&mut self, side: usize, name: RecordName, record: RecordMark, place: usize) {
        let is_full = name.kind == cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE.0;
        if let Some(copy) = self.copy.get_mut(side).filter(|_| is_full) {
            if *copy == Copy::Taken {
                *copy = Copy::Asked(record);
            }
            if *copy == Copy::Asked(record) {
                return;
            }
        }
        let was_host =
            self.is_host.get_mut(side).is_some_and(|is_host| std::mem::replace(is_host, is_full) && !is_full);
        // No message has to come before the group owner approves a group state on the host.
        let is_of_a_name = !is_full && self.was_given_a_name.get(side) == Some(&true);
        if let Some(asked) = self.asked.get_mut(side) {
            if asked.iter().all(|waiting| waiting.record != record) {
                asked.push(Asked { record, place, was_host, is_of_a_name });
            }
        }
    }

    /// The device on `side` tells display names: the oldest records it has not told of are those of the group state it
    /// holds with each name that came in a packet of its own, or the one with both names from a group state update
    /// packet, unless they are those it tells at a start.
    fn tell_names(&mut self, side: usize) {
        if self.is_starting.get(side) != Some(&true) && !self.forget_names(side) {
            let _with_the_names = self.oldest_asked(side);
        }
    }

    /// The device on `side` tells that a session has begun.
    fn tell_a_session(&mut self, side: usize) {
        if let Some(is_starting) = self.is_starting.get_mut(side) {
            *is_starting = false;
        }
    }

    /// Where the device on `side` first asked for the write of the oldest record that it had not told of until now.
    fn oldest_asked(&mut self, side: usize) -> Option<usize> {
        self.forget_names(side);
        let asked = self.asked.get_mut(side).filter(|asked| !asked.is_empty())?;
        Some(asked.remove(0).place)
    }

    /// Takes away the oldest records that are of nothing but a display name; false if there is none.
    fn forget_names(&mut self, side: usize) -> bool {
        let Some(asked) = self.asked.get_mut(side) else { return false };
        let names = asked.iter().take_while(|asked| asked.is_of_a_name).count();
        asked.drain(..names);
        names > 0
    }

    /// The device on `side` is given a message.
    fn give(&mut self, side: usize, is_a_name: bool) {
        if let Some(was_given_a_name) = self.was_given_a_name.get_mut(side) {
            *was_given_a_name = is_a_name;
        }
    }

    /// The device on `side` tells of an owner key update: a host that this one makes a group member writes the group
    /// state it holds once more, as a group member holds it, and tells of nothing else.
    fn tell_an_epoch(&mut self, side: usize) {
        self.forget_names(side);
        if self.asked.get(side).and_then(|asked| asked.first()).is_some_and(|oldest| oldest.was_host) {
            let _held_before = self.oldest_asked(side);
        }
    }

    /// The device on `side` tells of a group state: it has held it since it asked for the write of its record, and in
    /// the session it is in at the earliest since that began.
    fn take_group_state(&mut self, side: usize) {
        if let Some(place) = self.oldest_asked(side) {
            let session = self.sessions.get(side).copied().unwrap_or_default();
            self.begin(side, later_of([place, session]));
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
                heard.lose_power(side, place);
            }
            Happening::StoreAsked { name, record: Some(record), .. } => {
                if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 {
                    // The session before has ended, and the next one is announced once this is stored (format 7.1).
                    heard.end_session(side, place);
                } else if OF_A_GROUP_STATE.iter().any(|kind| name.kind == kind.0) {
                    heard.ask(side, *name, *record, place);
                }
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
                heard.take_group_state(side);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_EPOCH_CHANGED => {
                heard.tell_an_epoch(side);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                heard.tell_a_session(side);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES => {
                heard.tell_names(side);
            }
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPED => {
                // The group state of the host does not name the device yet.
                let _not_its_own = heard.oldest_asked(side);
            }
            Happening::Call(call) if call.function == TAKE_GROUP_COPY && call.is_ok() => heard.take_copy(side),
            Happening::Sent { id, .. } => {
                let Some((sender, receiver)) = sides.get(side) else { continue };
                let Some(envelope) = sent.get(id).filter(|envelope| is_for(world, envelope, *receiver)) else {
                    continue;
                };
                if own_announcement(&envelope.bytes, sender.1).is_some() {
                    heard.announced.insert(*id, (place, false));
                } else if message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
                    && !world.brings_a_name(envelope)
                {
                    heard.packets.insert(*id, (place, false));
                }
            }
            Happening::Delivered { id, call } => {
                let original = copies.get(id).copied().unwrap_or(*id);
                heard.give(side, sent.get(&original).is_some_and(|envelope| world.brings_a_name(envelope)));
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
    use cpb_sys::{cpb_diagnostics_mode, cpb_log_level, cpb_packet_kind};

    use super::{
        Destination, Entry, Envelope, Happening, Missed, Named, Participant, RecordMark, RecordName, World, cpb_check,
        cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_status, may_lack,
    };
    use crate::observe::announcement_like;

    const FIRST: Named<'static> = (0, b"first device");
    const SECOND: Named<'static> = (1, b"other device");
    const BOOT_COUNT: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
    const GROUP_STATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE;
    const OF_THE_HOST: cpb_record_kind = cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE;
    const ACCEPTED: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED;
    const NAMES: cpb_event_kind = cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES;
    const SESSION: cpb_event_kind = cpb_event_kind::CPB_EVENT_SESSION_STARTED;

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
            self.send_bytes(announcement_like(kind, FIRST.1))
        }

        /// The first sends the second a display name packet, which its length tells from others.
        fn send_a_name(&mut self) -> u64 {
            const LENGTH: usize = 80;
            let mut bytes = announcement_like(cpb_message_kind::CPB_MESSAGE_PACKET, FIRST.1);
            bytes.resize(LENGTH, 0);
            self.send_bytes(bytes)
        }

        fn send_bytes(&mut self, bytes: Vec<u8>) -> u64 {
            let id = u64::try_from(self.0.seen.len()).unwrap_or_default();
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

        /// Asks for the write of a record that is like no other.
        fn ask_to_write(&mut self, device: Named<'_>, kind: cpb_record_kind) {
            self.ask_to_write_again(device, kind, self.0.history.len());
        }

        /// Asks for the write of the record that was first asked for at `place` of the history.
        fn ask_to_write_again(&mut self, device: Named<'_>, kind: cpb_record_kind, place: usize) {
            let name = RecordName { kind: kind.0, index: 0 };
            let record = Some(RecordMark { length: place, hash: 0 });
            self.tell(device, Happening::StoreAsked { store_id: 1, name, record });
        }

        fn report(&mut self, device: Named<'_>, kind: cpb_event_kind) {
            self.tell(device, Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }));
        }

        fn take_group_state(&mut self, device: Named<'_>) {
            self.ask_to_write(device, GROUP_STATE);
            self.report(device, ACCEPTED);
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
        told.ask_to_write(SECOND, GROUP_STATE);
        told.report(SECOND, ACCEPTED);
        assert!(told.may_lack_keys());
        told.report(SECOND, NAMES);
        told.take_group_state(SECOND);
        assert!(!told.may_lack_keys());
        told.tell(SECOND, Happening::PowerLost);
        told.ask_to_write(SECOND, GROUP_STATE);
        let _lost = told.answer();
        told.report(SECOND, NAMES);
        told.report(SECOND, ACCEPTED);
        assert!(told.may_lack_keys(), "the names at a start are those of the group state before");
    }

    /// Two group states told in a row each begin with a record of their own, also if the write of the first failed and
    /// came again.
    #[test]
    fn two_group_states_told_late_begin_with_their_own_writes() {
        for (is_lost_before, count) in [(true, false), (false, true)] {
            let mut told = Told::new();
            let first = told.0.history.len();
            told.ask_to_write(SECOND, GROUP_STATE);
            told.ask_to_write_again(SECOND, GROUP_STATE, first);
            if is_lost_before {
                let _lost = told.answer();
            }
            told.ask_to_write(SECOND, GROUP_STATE);
            if !is_lost_before {
                let _lost = told.answer();
            }
            told.ask_to_write(SECOND, GROUP_STATE);
            told.report(SECOND, ACCEPTED);
            told.report(SECOND, ACCEPTED);
            assert_eq!(told.may_lack_keys(), count);
            told.report(SECOND, NAMES);
            assert_eq!(told.may_lack_keys(), count);
        }
    }

    /// A session that began after the write of a group state counts from its own beginning.
    #[test]
    fn a_group_state_told_after_the_next_session_begins_with_that_session() {
        let mut told = Told::new();
        told.ask_to_write(SECOND, GROUP_STATE);
        let _lost = told.answer();
        told.ask_to_write(SECOND, BOOT_COUNT);
        told.report(SECOND, ACCEPTED);
        assert!(!told.may_lack_keys());
        let _lost = told.answer();
        assert!(told.may_lack_keys());
    }

    /// Records of a group state that no `CPB_EVENT_GROUP_STATE_ACCEPTED` tells of leave the next one its own: that of a
    /// bootstrapped device, that of a group copy, that of a former host, and the display names a device without them in
    /// its records takes after a start.
    #[test]
    fn a_record_without_an_event_of_its_own_moves_no_beginning() {
        type Records = fn(&mut Told);
        let cases: [(&str, Records); 4] = [
            ("bootstrapped", |told| {
                told.ask_to_write(SECOND, GROUP_STATE);
                told.report(SECOND, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
            }),
            ("group copy", |told| {
                let call = Call { function: super::TAKE_GROUP_COPY, status: cpb_status::CPB_STATUS_OK };
                told.tell(SECOND, Happening::Call(call));
                let copy = told.0.history.len();
                told.ask_to_write(SECOND, OF_THE_HOST);
                told.ask_to_write_again(SECOND, OF_THE_HOST, copy);
            }),
            ("former host", |told| {
                told.ask_to_write(SECOND, OF_THE_HOST);
                told.report(SECOND, ACCEPTED);
                told.ask_to_write(SECOND, GROUP_STATE);
                told.report(SECOND, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
            }),
            ("names after a start", |told| {
                told.tell(SECOND, Happening::PowerLost);
                told.report(SECOND, SESSION);
                told.ask_to_write(SECOND, GROUP_STATE);
                told.report(SECOND, NAMES);
            }),
        ];
        for (name, records) in cases {
            let mut told = Told::new();
            records(&mut told);
            let _lost = told.answer();
            assert!(told.may_lack_keys(), "{name}");
            told.take_group_state(SECOND);
            assert!(!told.may_lack_keys(), "{name}");
        }
    }

    /// Each display name that comes in a packet of its own is stored with the group state that the device holds, and one
    /// event tells of both: a later group state begins with its own record, whether both names came before it or one.
    #[test]
    fn names_that_come_one_by_one_move_no_beginning() {
        const BOTH: usize = 2;
        for names in 1..=BOTH {
            let mut told = Told::new();
            told.take_group_state(SECOND);
            for _ in 0..names {
                let id = told.send_a_name();
                told.give(id, None);
                told.ask_to_write(SECOND, GROUP_STATE);
            }
            if names == BOTH {
                told.report(SECOND, NAMES);
            }
            let id = told.send(cpb_message_kind::CPB_MESSAGE_PACKET);
            told.give(id, None);
            let _lost = told.answer();
            assert!(told.may_lack_keys(), "{names}");
            told.take_group_state(SECOND);
            assert!(!told.may_lack_keys(), "{names}");
        }
    }

    /// A group member whose last message was a display name packet becomes the host, and the group owner approves a group
    /// state on it: the record of that is not one of the name, and what was lost before is no reason any more.
    #[test]
    fn a_group_state_of_a_host_is_none_of_the_name_that_came_before() {
        let mut told = Told::new();
        let _lost = told.answer();
        let name = told.send_a_name();
        told.give(name, None);
        assert!(told.may_lack_keys());
        told.ask_to_write(SECOND, OF_THE_HOST);
        told.report(SECOND, ACCEPTED);
        assert!(!told.may_lack_keys());
        let _lost = told.answer();
        assert!(told.may_lack_keys());
    }

    #[test]
    fn a_lost_name_is_no_reason() {
        let mut told = Told::new();
        let _lost = told.send_a_name();
        assert_eq!(told.missed(false), Missed::default());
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
