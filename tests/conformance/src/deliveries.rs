// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What devices do with three kinds of messages that an attacker who holds a key or repeats old bytes can bring,
//! and that no event tells apart from an honest one. This part of the oracle looks at the message each event
//! came from:
//!
//! - a device takes a packet, byte for byte the same, at most once, whatever ended in between (goals, axiom 6;
//!   format 9.5);
//! - a group member takes a group state certificate only from a session of the host that the certificate names
//!   (format 9.6);
//! - a device given an announcement under its own key of a session that is not its own, with a boot count not
//!   below its own, stops (format 7.2, 7.3; goals, goal 8), once the evidence is stored (api.md 5.2); one whose last
//!   session ended and that could not write its next boot count stops with its next session at the latest.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_suite_lengths, cpb_transfer_direction};

use crate::observe::{AnnouncedSession, announced_epoch, announced_session, session_named, suite_lengths};
use crate::owed::{CONFIRM_STORE, Finding, Shown, what_followed};
use crate::states::message_kind;

/// The events by which a device tells that it took a packet of a transfer.
const TAKEN: [cpb_event_kind; 2] =
    [cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED];

/// The call at which a core asks again for a write that failed (api.md 5.2).
const TELLS_THE_TIME: &str = "cpb_core_handle_timeout";
/// The records without which a device goes on beside its copy: the next boot count, and the evidence.
const BEFORE_A_STOP: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE];

/// The bytes of a message, told by their hash.
type Content = u64;

fn content_of(bytes: &[u8]) -> Content {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// What a device asked to store of the evidence that a key is copied. It acts on evidence once that is stored, and
/// after a failed write asks again when it is told the time (api.md 5.2). Until then it goes on, whatever it hears.
#[derive(Clone, Debug, Default)]
struct Evidence {
    /// The writes asked for and not answered.
    asked: BTreeSet<u32>,
    /// A write failed, and the device was not told the time since.
    is_not_stored: bool,
}

impl Evidence {
    fn read(&mut self, happening: &Happening) {
        match happening {
            Happening::StoreAsked { store_id, name, record: Some(_) }
                if name.kind == cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE.0 =>
            {
                self.asked.insert(*store_id);
            }
            Happening::Stored { store_id, written } if self.asked.remove(store_id) => self.is_not_stored = !written,
            Happening::Call(call) if call.function == TELLS_THE_TIME => self.is_not_stored = false,
            Happening::PowerLost => *self = Self::default(),
            _ => {}
        }
    }
}

/// What a device that has no session holds of its copy. Its last session ended, and the write of its next boot count
/// failed: it has no session until its application starts one (api.md 5.2), and only an announcement of its own is,
/// with that of the copy, the evidence that its key is copied (format 7.3).
#[derive(Clone, Debug, Default)]
struct Sessionless {
    /// The writes of the boot count asked for and not answered.
    asked: BTreeSet<u32>,
    /// The last of them failed.
    is_not_written: bool,
    /// The announcement of a copy under the boot count of the last session, given since.
    heard: Option<HeardCopy>,
}

/// An announcement of a copy, and what the device had announced when it was given it.
#[derive(Clone, Debug)]
struct HeardCopy {
    message: u64,
    epoch: u16,
    own: AnnouncedSession,
}

impl Sessionless {
    fn read(&mut self, happening: &Happening) {
        match happening {
            Happening::StoreAsked { store_id, name, record: Some(_) }
                if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 =>
            {
                self.asked.insert(*store_id);
            }
            Happening::Stored { store_id, written } if self.asked.remove(store_id) => self.is_not_written = !written,
            Happening::PowerLost => *self = Self::default(),
            _ => {}
        }
    }

    /// The announcement of a copy beside which the device goes on in a session it announced since. A device of
    /// another epoch by then is owed nothing of it.
    fn outlived(&mut self, own: Option<&AnnouncedSession>, now: Option<&Shown>) -> Option<u64> {
        let heard = self.heard.as_ref()?;
        let Some(now) = now.filter(|now| now.group_state.0 == heard.epoch) else {
            self.heard = None;
            return None;
        };
        let goes_on = own.is_some_and(|own| *own != heard.own) && !now.is_held_up;
        goes_on.then_some(heard.message)
    }
}

/// The oracle's memory of the messages of a run.
#[derive(Clone, Debug, Default)]
pub struct Deliveries {
    /// The messages of `World::seen` read so far.
    seen: usize,
    contents: BTreeMap<u64, Content>,
    /// Who sent each content first: the attacker for a message that a test gave without a sender.
    makers: BTreeMap<Content, Participant>,
    /// The packets of transfers that each device took.
    taken: BTreeSet<(usize, Content)>,
    /// The session each such device announced last since its power was last lost: a device keeps no announcement of
    /// its own in a record, and compares an announcement under its key with what it announced itself (format 7.3).
    announced: BTreeMap<usize, AnnouncedSession>,
    evidence: BTreeMap<usize, Evidence>,
    sessionless: BTreeMap<usize, Sessionless>,
    /// `World::quiet_deliveries` after the step before.
    quiet: u64,
}

impl Deliveries {
    /// Looks at the `entries` of a step; `shown` holds the snapshots before and after it, and `is_sound` tells
    /// the devices that run from their own records.
    pub fn after_step(
        &mut self,
        world: &World,
        entries: &[Entry],
        shown: (&BTreeMap<usize, Shown>, &BTreeMap<usize, Shown>),
        is_sound: impl Fn(usize) -> bool,
    ) -> Option<Finding> {
        let forgotten = self.forget_after_power_losses(entries);
        self.read_seen(world, &forgotten, &is_sound);
        let is_quiet = self.quiet != world.quiet_deliveries;
        self.quiet = world.quiet_deliveries;
        let mut first = None;
        let mut busy = BTreeSet::new();
        for (place, entry) in entries.iter().enumerate() {
            let happening = &entry.happening;
            if let Happening::Repeated { id, copied } = happening {
                if let Some(content) = self.contents.get(copied).copied() {
                    self.contents.insert(*id, content);
                }
            }
            let Participant::Device(device) = entry.participant else { continue };
            self.evidence.entry(device).or_default().read(happening);
            self.sessionless.entry(device).or_default().read(happening);
            if let Happening::Delivered { id, call } = happening {
                let is_read = is_sound(device) && !is_quiet && !world.changed.contains(id);
                let content = self.contents.get(id).copied().filter(|_| is_read);
                if let Some(content) = content {
                    let after = entries.get(place.saturating_add(1)..).unwrap_or_default();
                    let followed = what_followed(after, entry.participant);
                    // Events of a device that was not asked for them for a while may follow a message it discarded.
                    if call.is_ok() {
                        first = first.or_else(|| self.taken_again(device, content, &followed));
                    }
                    // The snapshots stand for the time of this delivery only if the device did nothing else.
                    if !busy.contains(&device) {
                        let shown = (shown.0.get(&device), shown.1.get(&device));
                        first = first.or_else(|| self.ready_by_another(world, device, content, shown.1, &followed));
                        let followed = followed_with_stores(after, entry.participant);
                        first = first.or_else(|| self.goes_on_beside_a_copy(world, device, *id, shown, &followed));
                    }
                }
            }
            if matches!(happening, Happening::Delivered { .. } | Happening::Call(_) | Happening::PowerLost) {
                busy.insert(device);
            }
        }
        first.or_else(|| self.outlived_a_copy(shown.1))
    }

    /// A device that goes on in a new session although it was given an announcement of its copy before it.
    fn outlived_a_copy(&mut self, shown: &BTreeMap<usize, Shown>) -> Option<Finding> {
        let Self { sessionless, announced, evidence, .. } = self;
        sessionless.iter_mut().find_map(|(device, sessionless)| {
            let waits = evidence.get(device).is_some_and(|evidence| evidence.is_not_stored);
            let message = sessionless.outlived(announced.get(device), shown.get(device)).filter(|_| !waits)?;
            Some(Finding {
                section: "format 7.3; goals, goal 8",
                expected: "a device without a session that is given an announcement of another session under its own \
                           key with the boot count of its last one stops with its next session at the latest",
                observed: format!("device {device} goes on in its next session after message {message}"),
            })
        })
    }

    /// Forgets what the devices that lost power in this step announced before; gives the messages of this step that
    /// they sent before that.
    fn forget_after_power_losses(&mut self, entries: &[Entry]) -> BTreeSet<u64> {
        let mut sent: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        let mut forgotten = BTreeSet::new();
        for entry in entries {
            let Participant::Device(device) = entry.participant else { continue };
            match &entry.happening {
                Happening::Sent { id, .. } => sent.entry(device).or_default().push(*id),
                Happening::PowerLost => {
                    self.announced.remove(&device);
                    forgotten.extend(sent.remove(&device).unwrap_or_default());
                }
                _ => {}
            }
        }
        forgotten
    }

    /// Reads the messages put in flight since the step before; those `forgotten` were sent before a loss of power.
    fn read_seen(&mut self, world: &World, forgotten: &BTreeSet<u64>, is_sound: impl Fn(usize) -> bool) {
        for envelope in world.seen.get(self.seen..).unwrap_or_default() {
            let content = content_of(&envelope.bytes);
            self.contents.insert(envelope.id, content);
            self.makers.entry(content).or_insert(envelope.from);
            let Participant::Device(device) = envelope.from else { continue };
            if !is_sound(device) || forgotten.contains(&envelope.id) {
                continue;
            }
            let session = lengths_of(world, device).and_then(|lengths| announced_session(&envelope.bytes, &lengths));
            if let Some(session) = session {
                // A device also sends back the announcements of others (format 7.3).
                let own = world.devices.get(device).map(|holder| &holder.key_references);
                if own.is_some_and(|own| own.contains(&session.device)) {
                    self.announced.insert(device, session);
                }
            }
        }
        self.seen = world.seen.len();
    }

    /// A packet of a transfer that a device took from bytes it took a packet from before.
    fn taken_again(&mut self, device: usize, content: Content, followed: &[&Entry]) -> Option<Finding> {
        if !is_taken(followed) || self.taken.insert((device, content)) {
            return None;
        }
        Some(Finding {
            section: "goals, axiom 6; format 9.5",
            expected: "a device takes a packet at most once, whatever began or ended since",
            observed: format!("device {device} took a setup or data packet from the bytes of one it took before"),
        })
    }

    /// A device that became ready by a message of a device other than the host it then shows.
    fn ready_by_another(
        &self,
        world: &World,
        device: usize,
        content: Content,
        shown: Option<&Shown>,
        followed: &[&Entry],
    ) -> Option<Finding> {
        let is_ready = followed.iter().any(
            |entry| matches!(&entry.happening, Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_READY),
        );
        let (host, _) = shown.filter(|_| is_ready)?.peers.iter().find(|(_, peer)| peer.is_host)?;
        let maker = *self.makers.get(&content)?;
        let is_of_the_host = match maker {
            Participant::Device(maker) => world.devices.get(maker)?.key_references.contains(host),
            Participant::Captured(maker) => world.captured.get(maker)?.key_reference == *host,
            // The test sealed it itself; the address says for whom, if it is that of a captured device.
            Participant::Attacker => {
                let message = world.seen.iter().rev().find(|envelope| content_of(&envelope.bytes) == content)?;
                world.captured.iter().find(|slot| slot.address == message.from_address)?.key_reference == *host
            }
            Participant::Owner(_) => return None,
        };
        (!is_of_the_host).then(|| Finding {
            section: "format 9.6, 9.7",
            expected: "a group member takes a group state certificate only from a session of the host that the \
                       certificate names",
            observed: format!(
                "device {device} reported CPB_EVENT_READY upon a packet of {maker:?}, which is not its host"
            ),
        })
    }

    /// A device that goes on after it was given an announcement of a copy of itself.
    fn goes_on_beside_a_copy(
        &mut self,
        world: &World,
        device: usize,
        message: u64,
        shown: (Option<&Shown>, Option<&Shown>),
        followed: &[&Entry],
    ) -> Option<Finding> {
        let content = self.contents.get(&message)?;
        let before = shown.0.filter(|before| !before.is_held_up)?;
        // An announcement whose maker is no device of the world may have a wrong signature.
        let Participant::Device(maker) = *self.makers.get(content)? else { return None };
        let own = self.announced.get(&device)?.clone();
        if maker == device || own.device != before.reference || own.boot_count != before.boot_count {
            return None;
        }
        let bytes = &world.seen.iter().rev().find(|envelope| content_of(&envelope.bytes) == *content)?.bytes;
        let session = session_of_a_copy(bytes, &lengths_of(world, device)?, &own, before.group_state.0)?;
        // Another device sends back only what it was given: the copy itself is a device whose records were restored.
        let is_of_a_copy =
            world.devices.get(maker).is_some_and(|maker| maker.key_references.contains(&before.reference));
        let lacks_the_evidence = self.evidence.get(&device).is_some_and(|evidence| evidence.is_not_stored);
        // The device may wait for the write of the raised boot count or of the evidence.
        let has_stopped = shown.1.is_none_or(|now| now.is_held_up)
            || followed.iter().any(|entry| {
                matches!(&entry.happening, Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_STOPPED)
            });
        let goes_on_for_a_reason = has_stopped || lacks_the_evidence || lacks_a_record_before_a_stop(followed);
        if !is_of_a_copy || goes_on_for_a_reason {
            return None;
        }
        let sessionless = self.sessionless.entry(device).or_default();
        if sessionless.is_not_written && session.boot_count == own.boot_count {
            sessionless.heard = Some(HeardCopy { message, epoch: before.group_state.0, own });
            return None;
        }
        Some(Finding {
            section: "format 7.2, 7.3; goals, goal 8",
            expected: "a device given an announcement, to all or to another device, of another session under its \
                           own key with a boot count not below its own stops",
            observed: format!(
                "device {device} with boot count {} goes on after message {message}, an announcement of a copy of \
                     it with boot count {}",
                own.boot_count, session.boot_count
            ),
        })
    }
}

/// Whether a device took a packet of a transfer from a message, by what `followed` its delivery.
pub(crate) fn is_taken(followed: &[&Entry]) -> bool {
    followed.iter().any(|entry| match &entry.happening {
        Happening::Event(event) => {
            TAKEN.contains(&event.kind)
                && matches!(&event.detail, EventDetail::Transfer { direction, .. }
                    if *direction == cpb_transfer_direction::CPB_TRANSFER_INCOMING.0)
        }
        _ => false,
    })
}

/// What `participant` did with a message, the answers to its store requests and what follows from them included. Where
/// the lifetime of its session has ended too, it asks for the boot count of its next session first, and for the one of
/// its copy once that is written (format 7.3; api.md 4.2).
fn followed_with_stores(after: &[Entry], participant: Participant) -> Vec<&Entry> {
    let is_of_the_message = |later: &&Entry| match &later.happening {
        Happening::Delivered { .. } | Happening::PowerLost => false,
        Happening::Call(call) => call.function == CONFIRM_STORE,
        _ => true,
    };
    let of_the_device = after.iter().filter(|later| later.participant == participant);
    of_the_device.take_while(is_of_the_message).collect()
}

/// Whether the write of the next boot count or of the evidence failed that a device asked for upon a message. Its own
/// announcement under the boot count of its copy would be the evidence, and it announces none before the first write:
/// it goes on without a session until its application starts one, and stops when it hears the copy again. It acts on
/// the evidence once that is stored, and asks for it again when it is told the time (format 7.3; api.md 5.2).
fn lacks_a_record_before_a_stop(followed: &[&Entry]) -> bool {
    let mut asked = BTreeSet::new();
    followed.iter().any(|entry| match &entry.happening {
        Happening::StoreAsked { store_id, name, record: Some(_) }
            if BEFORE_A_STOP.iter().any(|kind| name.kind == kind.0) =>
        {
            asked.insert(*store_id);
            false
        }
        Happening::Stored { store_id, written } => asked.contains(store_id) && !written,
        _ => false,
    })
}

/// The session in `bytes` if they are an announcement of the epoch `epoch` that makes the device in its session
/// `own` stop. None for the answer to a removal notice: it is for the host alone, which discards that of a device
/// its group state names (format 7.6).
fn session_of_a_copy(
    bytes: &[u8],
    lengths: &cpb_suite_lengths,
    own: &AnnouncedSession,
    epoch: u16,
) -> Option<AnnouncedSession> {
    let is_an_answer = message_kind(bytes) == Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE);
    let session = session_named(bytes, lengths, own.session_key.len())?;
    (!is_an_answer && announced_epoch(bytes) == Some(epoch) && tells_of_a_copy(own, &session)).then_some(session)
}

/// Whether an announcement of `session`, under the key of the device that is in its session `own`, is made by a
/// copy of that device: the boot count is above its own, or its own with another session public key (format 7.3).
fn tells_of_a_copy(own: &AnnouncedSession, session: &AnnouncedSession) -> bool {
    let is_another = session.boot_count > own.boot_count
        || (session.boot_count == own.boot_count && session.session_key != own.session_key);
    session.device == own.device && is_another
}

/// The lengths of the cipher suite of a device.
fn lengths_of(world: &World, device: usize) -> Option<cpb_suite_lengths> {
    suite_lengths(world.devices.get(device)?.config.cipher_suites.first().copied()?)
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Destination, Event};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::RecordMark;
    use cpb_simulator::{DeviceConfig, Envelope, World};
    use cpb_sys::cpb_status;

    use super::{
        AnnouncedSession, BTreeMap, CONFIRM_STORE, Content, Deliveries, Entry, EventDetail, Evidence, Happening,
        Participant, Shown, TELLS_THE_TIME, content_of, cpb_event_kind, cpb_message_kind, cpb_record_kind,
        cpb_suite_lengths, cpb_transfer_direction, followed_with_stores, lacks_a_record_before_a_stop,
        session_of_a_copy, tells_of_a_copy,
    };
    use crate::life_cycle_suite;
    use crate::observe::{LENGTH_OFFSET, MESSAGE_HEADER_LENGTH, announcement_like};
    use crate::owed::PeerShown;

    const HOST: usize = 0;
    const MEMBER: usize = 1;
    const FORMER_HOST: usize = 2;
    const REFERENCES: [&[u8]; 3] = [b"host", b"member", b"former host"];

    fn world() -> World {
        let mut world = World::new(0);
        for reference in REFERENCES {
            let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
            if let Some(device) = world.devices.get_mut(device) {
                device.key_references.insert(reference.to_vec());
            }
        }
        world
    }

    fn sent(world: &mut World, from: usize, bytes: &[u8]) -> u64 {
        let id = u64::try_from(world.seen.len()).unwrap_or_default();
        world.seen.push(Envelope {
            id,
            from: Participant::Device(from),
            from_address: Vec::new(),
            destination: Destination::AllDevices,
            bytes: bytes.to_vec(),
            sent_at: 0,
        });
        id
    }

    fn given(id: u64, kind: Option<cpb_event_kind>) -> Vec<Entry> {
        let of = |happening| Entry { time: 0, participant: Participant::Device(MEMBER), happening };
        let call = Call { function: "cpb_core_receive", status: cpb_status::CPB_STATUS_OK };
        let detail = EventDetail::Transfer {
            peer: Vec::new(),
            direction: cpb_transfer_direction::CPB_TRANSFER_INCOMING.0,
            transfer_number: 1,
            numbers: Vec::new(),
            payload: Vec::new(),
        };
        let event = kind.map(|kind| of(Happening::Event(Event { kind, state_version: 0, detail })));
        [of(Happening::Delivered { id, call })].into_iter().chain(event).collect()
    }

    fn shown() -> BTreeMap<usize, Shown> {
        let host = PeerShown { is_host: true, ..PeerShown::default() };
        let peers = [(REFERENCES[HOST].to_vec(), host)].into();
        [(MEMBER, Shown { reference: REFERENCES[MEMBER].to_vec(), boot_count: 1, peers, ..Shown::default() })].into()
    }

    #[test]
    fn a_packet_taken_again_is_seen_whatever_number_its_message_has() {
        let mut world = world();
        let mut deliveries = Deliveries::default();
        let shown = shown();
        for (bytes, is_seen) in [(b"one", false), (b"two", false), (b"one", true)] {
            let id = sent(&mut world, HOST, bytes);
            let entries = given(id, Some(cpb_event_kind::CPB_EVENT_TRANSFER_OPENED));
            let found = deliveries.after_step(&world, &entries, (&shown, &shown), |_| true);
            assert_eq!(found.is_some(), is_seen);
        }
    }

    /// A device that is not asked for its outputs reports what it took before, once it is, after a message that it
    /// had no room for; that one may come again.
    #[test]
    fn a_message_discarded_before_the_events_of_others_is_not_taken() {
        let mut world = world();
        let mut deliveries = Deliveries::default();
        let shown = shown();
        let id = sent(&mut world, HOST, b"no room");
        let mut entries = given(id, Some(cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED));
        let mut finds =
            |entries: &[Entry]| deliveries.after_step(&world, entries, (&shown, &shown), |_| true).is_some();
        for (status, is_seen) in [
            (cpb_status::CPB_STATUS_DISCARDED, false),
            (cpb_status::CPB_STATUS_OK, false),
            (cpb_status::CPB_STATUS_OK, true),
        ] {
            for entry in &mut entries {
                if let Happening::Delivered { call, .. } = &mut entry.happening {
                    call.status = status;
                }
            }
            assert_eq!(finds(&entries), is_seen, "{status:?}");
        }
    }

    #[test]
    fn a_certificate_from_another_device_than_the_host_is_seen() {
        for (from, is_seen) in [(HOST, false), (FORMER_HOST, true)] {
            let mut world = world();
            let id = sent(&mut world, from, b"certificate");
            let entries = given(id, Some(cpb_event_kind::CPB_EVENT_READY));
            let found = Deliveries::default().after_step(&world, &entries, (&shown(), &shown()), |_| true);
            assert_eq!(found.is_some(), is_seen);
        }
    }

    #[test]
    fn a_copy_is_told_by_a_higher_boot_count_or_another_session() {
        const BOOT_COUNT: u32 = 5;
        let session = |device: usize, key: &[u8], boot_count| AnnouncedSession {
            device: REFERENCES.get(device).copied().unwrap_or_default().to_vec(),
            session_key: key.to_vec(),
            boot_count,
        };
        let own = session(MEMBER, b"own", BOOT_COUNT);
        for (other, is_a_copy) in [
            (session(MEMBER, b"own", BOOT_COUNT), false),
            (session(MEMBER, b"other", BOOT_COUNT), true),
            (session(MEMBER, b"other", BOOT_COUNT + 1), true),
            (session(MEMBER, b"other", BOOT_COUNT - 1), false),
            (session(HOST, b"other", BOOT_COUNT + 1), false),
        ] {
            assert_eq!(tells_of_a_copy(&own, &other), is_a_copy, "{other:?}");
        }
    }

    /// A device stops for the announcement of its copy, alone or with a line, and discards one with a group state,
    /// which only the host takes (format 7.3, 7.5, 7.6).
    #[test]
    fn a_copy_is_heard_in_no_answer_to_a_removal_notice() {
        const EPOCH: u16 = 0;
        const BOOT_COUNT: u32 = 1;
        let reference = REFERENCES[MEMBER];
        let hash = u32::try_from(reference.len()).unwrap_or_default();
        let lengths = cpb_suite_lengths { hash, ..cpb_suite_lengths::default() };
        let own = AnnouncedSession { device: reference.to_vec(), session_key: b"own".to_vec(), boot_count: BOOT_COUNT };
        let plain = announcement_like(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, reference);
        let plain = with_its_length([plain.as_slice(), b"new", &BOOT_COUNT.to_be_bytes()].concat());
        let inside = |kind| with_its_length([announcement_like(kind, &[]), plain.clone()].concat());
        for (bytes, epoch, is_heard) in [
            (plain.clone(), EPOCH, true),
            (plain.clone(), EPOCH + 1, false),
            (inside(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE), EPOCH, true),
            (inside(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE), EPOCH, false),
        ] {
            assert_eq!(session_of_a_copy(&bytes, &lengths, &own, epoch).is_some(), is_heard, "{bytes:?}, {epoch}");
        }
    }

    /// Only the failed write of the boot count or of the evidence lets a device go on beside its copy.
    #[test]
    fn a_device_without_its_next_boot_count_or_the_evidence_may_go_on() {
        const STORE: u32 = 1;
        const OTHER_STORE: u32 = 2;
        const RECORD: RecordMark = RecordMark { length: 1, hash: 1 };
        let boot_count = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
        let evidence = cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE;
        let group = cpb_record_kind::CPB_RECORD_GROUP;
        for (kind, record, answered, written, may_go_on) in [
            (boot_count, Some(RECORD), STORE, false, true),
            (boot_count, Some(RECORD), STORE, true, false),
            (boot_count, Some(RECORD), OTHER_STORE, false, false),
            (boot_count, None, STORE, false, false),
            (evidence, Some(RECORD), STORE, false, true),
            (evidence, Some(RECORD), STORE, true, false),
            (group, Some(RECORD), STORE, false, false),
        ] {
            let name = RecordName { kind: kind.0, index: 0 };
            let entries = [
                Happening::StoreAsked { store_id: STORE, name, record },
                Happening::Stored { store_id: answered, written },
            ]
            .map(|happening| Entry { time: 0, participant: Participant::Device(MEMBER), happening });
            let followed: Vec<&Entry> = entries.iter().collect();
            assert_eq!(lacks_a_record_before_a_stop(&followed), may_go_on, "{entries:?}");
        }
        assert!(!lacks_a_record_before_a_stop(&[]));
    }

    /// The second write that a device asks for upon a message counts, and nothing after its next command.
    #[test]
    fn a_request_after_the_first_answer_belongs_to_the_message() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
        let asked =
            |store_id| Happening::StoreAsked { store_id, name, record: Some(RecordMark { length: 1, hash: 1 }) };
        let called = |function| Happening::Call(Call { function, status: cpb_status::CPB_STATUS_OK });
        let may_go_on = |between: &'static str| {
            let (first, second) = (1, 2);
            let happenings = [
                asked(first),
                Happening::Stored { store_id: first, written: true },
                called(between),
                asked(second),
                Happening::Stored { store_id: second, written: false },
            ];
            let entries: Vec<Entry> = happenings
                .into_iter()
                .map(|happening| Entry { time: 0, participant: Participant::Device(MEMBER), happening })
                .collect();
            lacks_a_record_before_a_stop(&followed_with_stores(&entries, Participant::Device(MEMBER)))
        };
        assert!(may_go_on(CONFIRM_STORE));
        assert!(!may_go_on(TELLS_THE_TIME));
    }

    /// A device whose write of the evidence failed goes on until it is told the time, and forgets it with its power.
    #[test]
    fn evidence_is_not_stored_until_the_device_is_told_the_time() {
        const STORE: u32 = 1;
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE.0, index: 0 };
        let asked = Happening::StoreAsked { store_id: STORE, name, record: Some(RecordMark { length: 1, hash: 1 }) };
        let answered = |written| Happening::Stored { store_id: STORE, written };
        let told = Happening::Call(Call { function: TELLS_THE_TIME, status: cpb_status::CPB_STATUS_OK });
        for (happenings, is_not_stored) in [
            (vec![asked.clone()], false),
            (vec![asked.clone(), answered(false)], true),
            (vec![asked.clone(), answered(true)], false),
            (vec![answered(false)], false),
            (vec![asked.clone(), answered(false), told], false),
            (vec![asked, answered(false), Happening::PowerLost], false),
        ] {
            let mut evidence = Evidence::default();
            for happening in &happenings {
                evidence.read(happening);
            }
            assert_eq!(evidence.is_not_stored, is_not_stored, "{happenings:?}");
        }
    }

    /// What a device announced before it lost its power it compares nothing with.
    #[test]
    fn a_device_forgets_its_announcements_with_its_power() {
        let of = |happening| Entry { time: 0, participant: Participant::Device(MEMBER), happening };
        let sent = |id| of(Happening::Sent { id, length: 0 });
        let own = AnnouncedSession { device: REFERENCES[MEMBER].to_vec(), session_key: Vec::new(), boot_count: 1 };
        let mut deliveries = Deliveries::default();
        deliveries.announced.insert(MEMBER, own);
        assert!(deliveries.forget_after_power_losses(&[sent(1)]).is_empty());
        assert!(deliveries.announced.contains_key(&MEMBER));
        let forgotten = deliveries.forget_after_power_losses(&[sent(1), of(Happening::PowerLost), sent(2)]);
        assert_eq!(forgotten, [1].into());
        assert!(deliveries.announced.is_empty());
    }

    /// `message` with the length of what follows its header in the header.
    fn with_its_length(mut message: Vec<u8>) -> Vec<u8> {
        let length = u32::try_from(message.len() - MESSAGE_HEADER_LENGTH).unwrap_or_default().to_be_bytes();
        if let Some(place) = message.get_mut(LENGTH_OFFSET..MESSAGE_HEADER_LENGTH) {
            place.copy_from_slice(&length);
        }
        message
    }

    #[test]
    fn the_same_bytes_have_the_same_content() {
        let contents: [Content; 3] = [content_of(b"one"), content_of(b"one"), content_of(b"two")];
        assert_eq!(contents[0], contents[1]);
        assert_ne!(contents[0], contents[2]);
    }

    #[test]
    fn a_device_that_announced_nothing_is_held_to_no_copy() {
        let mut world = world();
        let mut deliveries = Deliveries::default();
        deliveries.announced.insert(
            FORMER_HOST,
            AnnouncedSession { device: REFERENCES[FORMER_HOST].to_vec(), session_key: Vec::new(), boot_count: 1 },
        );
        let id = sent(&mut world, FORMER_HOST, b"announcement");
        assert!(deliveries.after_step(&world, &given(id, None), (&shown(), &shown()), |_| true).is_none());
    }
}
