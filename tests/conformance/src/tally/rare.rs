// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Situations that chance seldom brings about, each with a name. A scenario test of its own tries each of them; the
//! random runs count how often they come to it too, so that one that they never come to is seen. A run says nothing
//! of what a device does there: that is the matter of the oracle.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::{Event, EventDetail, LogRecord};
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Call, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason};

use super::steps::{Act, Look, Message, Step, Steps};
use crate::refused_session::is_refused_session;

/// A situation that chance seldom brings about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rare {
    /// A device is given a message while a store request of its own is not answered yet.
    MessageWhileRecordsWait,
    /// A device is given a message after a write or a deletion failed and before it was carried out.
    MessageAfterAFailedRecord,
    /// A device is given a packet of its host while the record of a certificate waits.
    HostPacketWhileACertificateWaits,
    /// The same while its group state waits.
    HostPacketWhileAGroupStateWaits,
    /// The host is ordered to suspend a group member, or no longer, while the record of a certificate waits.
    OrderWhileACertificateWaits,
    /// The record of a certificate failed, and the core had it written later.
    FailedCertificateWritten,
    /// The record of a group state failed, and the core had it written later.
    FailedGroupStateWritten,
    /// Evidence that a key is copied comes to a device while records of it wait or have failed.
    EvidenceWhileRecordsWait,
    /// A device loses its power after a write or a deletion failed and before it was carried out.
    PowerLostAfterAFailedRecord,
    /// The display names of a group state that came without them follow.
    NamesAfterTheGroupState,
    /// They follow only after the device lost its power.
    NamesAfterAPowerLoss,
    /// The record of a display name that came after its group state fails.
    FailedNameRecord,
    /// A device loses its power while such a record waits, or after it failed.
    PowerLostBeforeANameRecord,
    /// A later group state comes before them.
    LaterGroupStateBeforeTheNames,
    /// A device takes the setup packet of another one, all of whose packets to it in these sessions were lost.
    TransferAfterLostPackets,
    /// A device takes the setup packet of another one whose display name it does not hold.
    TransferWithoutAName,
    /// The host takes the revocation of a key back while an answer to a session of that device, or of it, is under
    /// way.
    RevocationLiftedDuringAnAnswer,
    /// A device is given a message while messages for others wait in its core.
    MessageWhileOthersWaitInTheCore,
    /// A device is given a message while its application leaves the events in the core.
    MessageWhileEventsWaitInTheCore,
    /// A stopped device is given a message.
    MessageToAStoppedDevice,
    /// The group owner admits a removed device again under the same key (`Tally::names` sees it).
    KeyAdmittedAgain,
    /// The host learns that the key of a device it bootstraps is copied.
    CopiedKeyOfABootstrappedDevice,
    /// A device that no group state names is asked for a transfer.
    TransferOfANewDevice,
    /// The host takes an owner key update after the group owner began the closure of the group.
    UpdateAfterAClosureBegan,
    /// A device used up its boot counts and stopped.
    NoSessionLeft,
    /// A device discards a session announcement for want of room.
    AnnouncementWithoutRoom,
    /// A core refuses to begin a session for want of room.
    SessionWithoutRoom,
    /// A core gives a deadline not later than the time once it gave all it had, and more when it is told the time.
    AnotherPassGivesMore,
    /// It gives such a deadline, and nothing when it is told the time.
    AnotherPassGivesNothing,
}

impl Rare {
    /// Every one of them with its name in the counts of a run.
    pub const ALL: [(Self, &'static str); 29] = [
        (Self::MessageWhileRecordsWait, "a message comes while records wait"),
        (Self::MessageAfterAFailedRecord, "a message comes after a record failed"),
        (Self::HostPacketWhileACertificateWaits, "a packet of the host comes while a certificate waits"),
        (Self::HostPacketWhileAGroupStateWaits, "a packet of the host comes while a group state waits"),
        (Self::OrderWhileACertificateWaits, "the host is given an order while a certificate waits"),
        (Self::FailedCertificateWritten, "a failed certificate record is written later"),
        (Self::FailedGroupStateWritten, "a failed group state record is written later"),
        (Self::EvidenceWhileRecordsWait, "copied key evidence comes while records wait"),
        (Self::PowerLostAfterAFailedRecord, "the power is lost after a record failed"),
        (Self::NamesAfterTheGroupState, "display names follow their group state"),
        (Self::NamesAfterAPowerLoss, "display names follow after a power loss"),
        (Self::FailedNameRecord, "the record of a late display name fails"),
        (Self::PowerLostBeforeANameRecord, "the power is lost before a late display name is stored"),
        (Self::LaterGroupStateBeforeTheNames, "a later group state comes before the display names"),
        (Self::TransferAfterLostPackets, "a transfer is taken after all earlier packets were lost"),
        (Self::TransferWithoutAName, "a transfer is taken without the display name of its sender"),
        (Self::RevocationLiftedDuringAnAnswer, "a revocation is lifted while an answer is under way"),
        (Self::MessageWhileOthersWaitInTheCore, "a message comes while others wait in the core"),
        (Self::MessageWhileEventsWaitInTheCore, "a message comes while events wait in the core"),
        (Self::MessageToAStoppedDevice, "a message comes to a stopped device"),
        (Self::KeyAdmittedAgain, "a removed key is admitted again"),
        (Self::CopiedKeyOfABootstrappedDevice, "the key of a bootstrapped device is copied"),
        (Self::TransferOfANewDevice, "a new device is asked for a transfer"),
        (Self::UpdateAfterAClosureBegan, "an owner key update follows a begun closure"),
        (Self::NoSessionLeft, "a device has no session left"),
        (Self::AnnouncementWithoutRoom, "a session announcement finds no room"),
        (Self::SessionWithoutRoom, "a session is refused for want of room"),
        (Self::AnotherPassGivesMore, "the deadline asks for another pass, which gives more"),
        (Self::AnotherPassGivesNothing, "the deadline asks for another pass, which gives nothing"),
    ];
}

/// The records of a certificate: that of the host, and what a group member keeps of the one it took.
const CERTIFICATES: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE, cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER];
/// The records of a group state: that of a group member and that of the host.
const GROUP_STATES: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE];
/// The records of a group member that hold its display names: that of the group and its own.
const NAME_RECORDS: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_GROUP_STATE, cpb_record_kind::CPB_RECORD_OWN_LINE];
/// The orders of the host's application that a certificate carries.
const ORDERS: [&str; 2] = ["cpb_core_suspend_member", "cpb_core_cancel_suspension"];
/// The messages that hold a session announcement.
const ANNOUNCEMENTS: [cpb_message_kind; 4] = [
    cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE,
    cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE,
];

/// Whether the application lacks the display names of the group state it was told last.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Names {
    #[default]
    Told,
    Lacking,
    /// They were lacking when the device lost its power.
    LackingSinceAPowerLoss,
}

/// What a device went through that a situation depends on.
#[derive(Clone, Debug, Default)]
struct Memory {
    /// The records of the store requests that are not answered.
    waiting: BTreeMap<u32, RecordName>,
    /// Those of the requests that failed and were not carried out since.
    failed: BTreeSet<RecordName>,
    names: Names,
    /// The index of the group state that it wrote last.
    index: Option<u32>,
    /// The records that it writes again for the display names that came after that group state.
    name_records: BTreeSet<RecordName>,
    /// The group owner began a group closure on it.
    has_begun_a_closure: bool,
}

impl Memory {
    fn waits_for(&self, kinds: &[cpb_record_kind]) -> bool {
        self.waiting.values().any(|name| kinds.contains(&cpb_record_kind(name.kind)))
    }

    /// A device asks for a write or a deletion of the record `name`.
    fn asks(&mut self, store_id: u32, name: RecordName) {
        self.waiting.insert(store_id, name);
        let holds_names = NAME_RECORDS.contains(&cpb_record_kind(name.kind));
        // Of the group state that it holds already the record changes only by the names.
        if self.names != Names::Told && holds_names && self.index == Some(name.index) {
            self.name_records.insert(name);
        }
    }

    fn answered(&mut self, store_id: u32, written: bool) -> Option<Rare> {
        let name = self.waiting.remove(&store_id)?;
        if !written {
            self.failed.insert(name);
            return self.name_records.contains(&name).then_some(Rare::FailedNameRecord);
        }
        self.name_records.remove(&name);
        let kind = cpb_record_kind(name.kind);
        if kind == cpb_record_kind::CPB_RECORD_GROUP_STATE {
            self.index = Some(name.index);
        }
        let was_failed = self.failed.remove(&name);
        if was_failed && CERTIFICATES.contains(&kind) {
            Some(Rare::FailedCertificateWritten)
        } else {
            (was_failed && GROUP_STATES.contains(&kind)).then_some(Rare::FailedGroupStateWritten)
        }
    }

    fn loses_its_power(&mut self) -> Vec<Rare> {
        let had_failed = !self.failed.is_empty();
        let had_a_name = !std::mem::take(&mut self.name_records).is_empty();
        if self.names == Names::Lacking {
            self.names = Names::LackingSinceAPowerLoss;
        }
        self.waiting.clear();
        self.failed.clear();
        self.has_begun_a_closure = false;
        let after_a_failure = had_failed.then_some(Rare::PowerLostAfterAFailedRecord);
        after_a_failure.into_iter().chain(had_a_name.then_some(Rare::PowerLostBeforeANameRecord)).collect()
    }

    fn told(&mut self, event: &Event) -> Option<Rare> {
        match (&event.detail, event.kind) {
            (EventDetail::GroupState { group_display_name, .. }, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED) => {
                let had = self.names;
                self.names = if group_display_name.is_empty() { Names::Lacking } else { Names::Told };
                (had != Names::Told).then_some(Rare::LaterGroupStateBeforeTheNames)
            }
            (_, cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES) => {
                match std::mem::take(&mut self.names) {
                    // Every start tells the names of the group state in the records.
                    Names::Told => None,
                    Names::Lacking => Some(Rare::NamesAfterTheGroupState),
                    Names::LackingSinceAPowerLoss => Some(Rare::NamesAfterAPowerLoss),
                }
            }
            (_, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED) => {
                std::mem::take(&mut self.has_begun_a_closure).then_some(Rare::UpdateAfterAClosureBegan)
            }
            (EventDetail::Stopped { reason }, _) => {
                (*reason == cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED.0).then_some(Rare::NoSessionLeft)
            }
            _ => None,
        }
    }
}

/// What became of the packets from one device to another since the two sessions began.
#[derive(Clone, Copy, Debug, Default)]
struct Packets {
    sessions: (u32, u32),
    has_lost: bool,
    has_given: bool,
}

/// Follows the devices of a run.
#[derive(Debug, Default)]
pub(super) struct Rarities {
    memories: BTreeMap<usize, Memory>,
    packets: BTreeMap<(usize, usize), Packets>,
}

impl Rarities {
    /// Follows a step; `steps` holds what the devices show after it, and `before` what they showed before.
    pub(super) fn after_step(
        &mut self,
        world: &World,
        (before, steps): (&[Option<Look>], &Steps),
        step: &Step,
        met: &mut BTreeMap<Rare, u64>,
    ) {
        let mut add = |rare: Rare| {
            let times = met.entry(rare).or_default();
            *times = times.saturating_add(1);
        };
        self.follow_the_packets(world, steps, step);
        for entry in world.history.get(step.from..).unwrap_or_default() {
            let Participant::Device(device) = entry.participant else { continue };
            for rare in self.read(world, (before, steps), device, entry) {
                add(rare);
            }
        }
    }

    fn read(
        &mut self,
        world: &World,
        (before, steps): (&[Option<Look>], &Steps),
        device: usize,
        entry: &Entry,
    ) -> Vec<Rare> {
        let is_a_transfer = |event: &Event| event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED;
        let comes_after_lost_packets = matches!(&entry.happening, Happening::Event(event) if is_a_transfer(event) && self.were_all_lost(steps, device, event));
        let memory = self.memories.entry(device).or_default();
        let look = before.get(device).and_then(Option::as_ref);
        match &entry.happening {
            Happening::StoreAsked { store_id, name, .. } => {
                let is_evidence = name.kind == cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE.0;
                let comes_late = is_evidence && !(memory.waiting.is_empty() && memory.failed.is_empty());
                memory.asks(*store_id, *name);
                comes_late.then_some(Rare::EvidenceWhileRecordsWait).into_iter().collect()
            }
            Happening::Stored { store_id, written } => memory.answered(*store_id, *written).into_iter().collect(),
            Happening::PowerLost => memory.loses_its_power(),
            Happening::Event(event) => {
                let lifts = event.kind == cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED
                    && matches!(&event.detail, EventDetail::Device { suspended: false, .. });
                let mut found: Vec<Rare> = memory.told(event).into_iter().collect();
                if lifts
                    && matches!(&event.detail, EventDetail::Device { device, .. } if is_answered(world, steps, device))
                {
                    found.push(Rare::RevocationLiftedDuringAnAnswer);
                }
                let is_copied = event.kind == cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE;
                if is_copied && matches!(&event.detail, EventDetail::Device { device, .. } if is_new(before, device)) {
                    found.push(Rare::CopiedKeyOfABootstrappedDevice);
                }
                found.extend(comes_after_lost_packets.then_some(Rare::TransferAfterLostPackets));
                let comes_without_a_name = is_a_transfer(event) && lacks_the_name(steps, device, event);
                found.extend(comes_without_a_name.then_some(Rare::TransferWithoutAName));
                found
            }
            Happening::Log(logged) => {
                finds_no_room(logged).then_some(Rare::AnnouncementWithoutRoom).into_iter().collect()
            }
            Happening::Call(call) if call.function == "cpb_core_sign_group_closure" && call.is_ok() => {
                memory.has_begun_a_closure = true;
                Vec::new()
            }
            Happening::Call(call) if is_refused_session(call) => vec![Rare::SessionWithoutRoom],
            Happening::ToldAtOnce { gives_more: true, .. } => vec![Rare::AnotherPassGivesMore],
            Happening::ToldAtOnce { gives_more: false, .. } => vec![Rare::AnotherPassGivesNothing],
            Happening::Call(call) => ordered(memory, look, call).into_iter().collect(),
            Happening::Delivered { id, .. } => given(world, memory, (device, look), steps.messages.get(id)),
            _ => Vec::new(),
        }
    }

    /// Notes which packets of the pairs were lost and which were given, but for those of transfers and of display names.
    fn follow_the_packets(&mut self, world: &World, steps: &Steps, step: &Step) {
        let is_a_packet = |message: &&Message| message.kind == cpb_message_kind::CPB_MESSAGE_PACKET.0;
        for act in &step.acts {
            let (id, is_lost) = match act {
                Act::Lost { id } => (id, true),
                Act::Given { id, .. } => (id, false),
                _ => continue,
            };
            let original = world.original_of(*id);
            // A display name says nothing of what the two can do.
            let is_a_name = || {
                world.seen.iter().rev().find(|sent| sent.id == original).is_some_and(|sent| world.brings_a_name(sent))
            };
            if world.transfer_packets.contains_key(&original) || is_a_name() {
                continue;
            }
            let Some(message) = steps.messages.get(id).filter(is_a_packet) else { continue };
            let (Some(from), Some(to)) = (message.from, &message.to) else { continue };
            for (receiver, look) in steps.looks.iter().enumerate() {
                let Some(look) = look.as_ref().filter(|look| look.reference == *to) else { continue };
                let packets = self.packets_of(steps, from, (receiver, look));
                packets.has_lost |= is_lost;
                packets.has_given |= !is_lost && matches!(act, Act::Given { to, .. } if *to == receiver);
            }
        }
    }

    fn packets_of(&mut self, steps: &Steps, from: usize, (to, look): (usize, &Look)) -> &mut Packets {
        let sender = steps.looks.get(from).and_then(Option::as_ref);
        let sessions = (sender.map_or(0, |sender| sender.boot_count), look.boot_count);
        let packets = self.packets.entry((from, to)).or_default();
        if packets.sessions != sessions {
            *packets = Packets { sessions, ..Packets::default() };
        }
        packets
    }

    /// Whether the transfer that `event` reports comes from a device all of whose earlier packets were lost.
    fn were_all_lost(&self, steps: &Steps, device: usize, event: &Event) -> bool {
        let EventDetail::Transfer { peer, .. } = &event.detail else { return false };
        let is_the_sender = |look: &Option<Look>| look.as_ref().is_some_and(|look| look.reference == *peer);
        let Some(sender) = steps.looks.iter().position(is_the_sender) else { return false };
        self.packets.get(&(sender, device)).is_some_and(|packets| packets.has_lost && !packets.has_given)
    }
}

/// Whether `device` holds the session of the device whose transfer `event` reports, and not its display name.
fn lacks_the_name(steps: &Steps, device: usize, event: &Event) -> bool {
    let EventDetail::Transfer { peer, .. } = &event.detail else { return false };
    let look = steps.looks.get(device).and_then(Option::as_ref);
    look.and_then(|look| look.peers.get(peer)).is_some_and(|sender| !sender.has_a_name)
}

/// What an order of the application is, given what the device went through and showed before it.
fn ordered(memory: &Memory, look: Option<&Look>, call: &Call) -> Option<Rare> {
    if ORDERS.contains(&call.function) && call.is_ok() && memory.waits_for(&CERTIFICATES) {
        return Some(Rare::OrderWhileACertificateWaits);
    }
    let is_new = look.is_some_and(|look| look.role == cpb_role::CPB_ROLE_NEW_DEVICE);
    (call.function == "cpb_core_open_transfer" && is_new).then_some(Rare::TransferOfANewDevice)
}

/// What a message is that a device is given, given what the device went through and showed before it.
fn given(
    world: &World,
    memory: &Memory,
    (device, look): (usize, Option<&Look>),
    message: Option<&Message>,
) -> Vec<Rare> {
    let kind = message.map(|message| cpb_message_kind(message.kind));
    let host = look.and_then(|look| look.host.as_ref());
    let is_of_the_host = host.is_some() && message.and_then(|message| message.sender.as_ref()) == host;
    let is_a_host_packet = is_of_the_host && kind == Some(cpb_message_kind::CPB_MESSAGE_PACKET);
    let is_waiting = !memory.waiting.is_empty();
    let holder = world.devices.get(device);
    let is_evidence = kind == Some(cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE);
    [
        (is_waiting, Rare::MessageWhileRecordsWait),
        (!memory.failed.is_empty(), Rare::MessageAfterAFailedRecord),
        (is_a_host_packet && memory.waits_for(&CERTIFICATES), Rare::HostPacketWhileACertificateWaits),
        (is_a_host_packet && memory.waits_for(&GROUP_STATES), Rare::HostPacketWhileAGroupStateWaits),
        (is_evidence && (is_waiting || !memory.failed.is_empty()), Rare::EvidenceWhileRecordsWait),
        (holder.is_some_and(|holder| holder.leaves_transmits), Rare::MessageWhileOthersWaitInTheCore),
        (holder.is_some_and(|holder| holder.leaves_events), Rare::MessageWhileEventsWaitInTheCore),
        (look.is_some_and(|look| look.role == cpb_role::CPB_ROLE_STOPPED), Rare::MessageToAStoppedDevice),
    ]
    .into_iter()
    .filter_map(|(is_so, rare)| is_so.then_some(rare))
    .collect()
}

/// Whether the device `reference` was in no group state yet.
fn is_new(before: &[Option<Look>], reference: &[u8]) -> bool {
    let mut looks = before.iter().flatten();
    looks.any(|look| look.reference == reference && look.role == cpb_role::CPB_ROLE_NEW_DEVICE)
}

fn finds_no_room(logged: &LogRecord) -> bool {
    logged.check == cpb_check::CPB_CHECK_CAPACITY && ANNOUNCEMENTS.contains(&logged.message_kind)
}

/// Whether an answer to a session of the device `reference`, or one of its own, is under way.
fn is_answered(world: &World, steps: &Steps, reference: &[u8]) -> bool {
    let is_of_the_device =
        |message: &Message| [&message.to, &message.sender].iter().any(|one| one.as_deref() == Some(reference));
    let mut under_way = world.network.in_flight().filter_map(|envelope| steps.messages.get(&envelope.id));
    under_way.any(|message| message.is_an_answer && is_of_the_device(message))
}

#[cfg(test)]
mod tests {
    use cpb_simulator::interface::Destination;
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::TransferPacket;
    use cpb_simulator::{Call, Participant, World};
    use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason};

    use super::super::steps::{Act, Look, Message, Step, Steps};
    use super::{Event, EventDetail, Memory, Rare, Rarities, given, is_new, ordered};
    use crate::observe::announcement_like;

    const SEED: u64 = 1;
    const REQUEST: u32 = 1;
    const NEXT_REQUEST: u32 = 2;
    const HOST: &[u8] = b"host";
    const DEVICE: usize = 0;

    fn asked(memory: &mut Memory, store_id: u32, kind: cpb_record_kind) {
        memory.asks(store_id, RecordName { kind: kind.0, index: 0 });
    }

    fn a_group_state(name: &[u8]) -> Event {
        let detail = EventDetail::GroupState {
            epoch: 1,
            group_state_number: 1,
            role: cpb_role::CPB_ROLE_MEMBER.0,
            own_display_name: Vec::new(),
            group_display_name: name.to_vec(),
            application_data_hash: Vec::new(),
        };
        Event { kind: cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, state_version: 0, detail }
    }

    const fn event(kind: cpb_event_kind) -> Event {
        Event { kind, state_version: 0, detail: EventDetail::None }
    }

    #[test]
    fn every_situation_has_a_name_of_its_own() {
        let names: std::collections::BTreeSet<&str> = Rare::ALL.iter().map(|(_, name)| *name).collect();
        let all: std::collections::BTreeSet<Rare> = Rare::ALL.iter().map(|(rare, _)| *rare).collect();
        assert_eq!((names.len(), all.len()), (Rare::ALL.len(), Rare::ALL.len()));
    }

    #[test]
    fn a_failed_record_is_remembered_until_it_is_written_or_the_power_is_lost() {
        let mut memory = Memory::default();
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_GROUP_STATE);
        assert_eq!(memory.answered(REQUEST, false), None);
        asked(&mut memory, NEXT_REQUEST, cpb_record_kind::CPB_RECORD_GROUP_STATE);
        assert_eq!(memory.answered(NEXT_REQUEST, true), Some(Rare::FailedGroupStateWritten));
        assert!(memory.loses_its_power().is_empty());
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER);
        assert_eq!(memory.answered(REQUEST, false), None);
        assert_eq!(memory.loses_its_power(), [Rare::PowerLostAfterAFailedRecord]);
        asked(&mut memory, NEXT_REQUEST, cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER);
        assert_eq!(memory.answered(NEXT_REQUEST, true), None);
    }

    #[test]
    fn display_names_are_late_only_after_a_group_state_without_them() {
        let names = event(cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES);
        let mut memory = Memory::default();
        assert_eq!(memory.told(&a_group_state(b"home")), None);
        assert_eq!(memory.told(&a_group_state(b"")), None);
        assert_eq!(memory.told(&names), Some(Rare::NamesAfterTheGroupState));
        assert_eq!(memory.told(&a_group_state(b"")), None);
        assert_eq!(memory.told(&a_group_state(b"")), Some(Rare::LaterGroupStateBeforeTheNames));
        assert!(memory.loses_its_power().is_empty());
        assert_eq!(memory.told(&names), Some(Rare::NamesAfterAPowerLoss));
        assert!(memory.loses_its_power().is_empty());
        assert_eq!(memory.told(&names), None);
        assert_eq!(memory.told(&a_group_state(b"home")), None);
    }

    #[test]
    fn the_record_of_a_late_name_is_told_from_that_of_its_group_state() {
        let state = cpb_record_kind::CPB_RECORD_GROUP_STATE;
        let mut memory = Memory::default();
        asked(&mut memory, REQUEST, state);
        assert_eq!(memory.answered(REQUEST, true), None);
        assert_eq!(memory.told(&a_group_state(b"")), None);
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER);
        assert_eq!(memory.answered(REQUEST, true), None);
        asked(&mut memory, REQUEST, state);
        assert_eq!(memory.answered(REQUEST, false), Some(Rare::FailedNameRecord));
        assert_eq!(memory.loses_its_power(), [Rare::PowerLostAfterAFailedRecord, Rare::PowerLostBeforeANameRecord]);
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_OWN_LINE);
        assert_eq!(memory.loses_its_power(), [Rare::PowerLostBeforeANameRecord]);
        let next = RecordName { kind: state.0, index: 1 };
        memory.asks(REQUEST, next);
        assert!(memory.loses_its_power().is_empty());
    }

    #[test]
    fn an_owner_key_update_counts_once_after_a_closure_that_began_in_the_same_session() {
        let update = event(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
        let mut memory = Memory { has_begun_a_closure: true, ..Memory::default() };
        assert_eq!(memory.told(&update), Some(Rare::UpdateAfterAClosureBegan));
        assert_eq!(memory.told(&update), None);
        memory.has_begun_a_closure = true;
        assert!(memory.loses_its_power().is_empty());
        assert_eq!(memory.told(&update), None);
        let detail = EventDetail::Stopped { reason: cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED.0 };
        let stopped = Event { kind: cpb_event_kind::CPB_EVENT_STOPPED, state_version: 0, detail };
        assert_eq!(memory.told(&stopped), Some(Rare::NoSessionLeft));
    }

    #[test]
    fn a_message_is_told_by_what_waits_and_by_its_sender() {
        let world = World::new(SEED);
        let look = Look { role: cpb_role::CPB_ROLE_MEMBER, host: Some(HOST.to_vec()), ..Look::default() };
        let packet = Message {
            kind: cpb_message_kind::CPB_MESSAGE_PACKET.0,
            from: None,
            sender: Some(HOST.to_vec()),
            to: None,
            is_an_answer: false,
        };
        let found = |memory: &Memory, message: &Message| given(&world, memory, (DEVICE, Some(&look)), Some(message));
        let mut memory = Memory::default();
        assert_eq!(found(&memory, &packet), []);
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER);
        assert_eq!(found(&memory, &packet), [Rare::MessageWhileRecordsWait, Rare::HostPacketWhileACertificateWaits]);
        let of_another = Message { sender: Some(b"member".to_vec()), ..packet };
        assert_eq!(found(&memory, &of_another), [Rare::MessageWhileRecordsWait]);
        assert_eq!(memory.answered(REQUEST, false), None);
        let evidence = Message { kind: cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE.0, ..of_another };
        assert_eq!(found(&memory, &evidence), [Rare::MessageAfterAFailedRecord, Rare::EvidenceWhileRecordsWait]);
        let stopped = Look { role: cpb_role::CPB_ROLE_STOPPED, ..Look::default() };
        let of_a_stopped_one = given(&world, &Memory::default(), (DEVICE, Some(&stopped)), None);
        assert_eq!(of_a_stopped_one, [Rare::MessageToAStoppedDevice]);
    }

    /// A copy that the network makes of a display name packet or of a data packet counts as little as what it copies,
    /// and the copy of any other packet counts.
    #[test]
    fn a_lost_copy_counts_as_what_it_copies() -> Result<(), String> {
        const SENDER: usize = 1;
        const LENGTH_OF_A_NAME: usize = 80;
        const LENGTH_OF_ANOTHER: usize = 300;
        for (length, is_of_a_transfer, counts) in
            [(LENGTH_OF_A_NAME, false, false), (LENGTH_OF_A_NAME, true, false), (LENGTH_OF_ANOTHER, false, true)]
        {
            let mut world = World::new(SEED);
            world.faults.duplicate_one_in = 1;
            let mut bytes = announcement_like(cpb_message_kind::CPB_MESSAGE_PACKET, HOST);
            bytes.resize(length, 0);
            let original = world.network.send(Participant::Attacker, b"sender", Destination::Application, bytes, 0);
            world.seen.extend(world.network.in_flight().cloned());
            if is_of_a_transfer {
                let receiver = HOST.to_vec();
                let packet =
                    TransferPacket { sender: SENDER, receiver, transfer_number: 1, packet_number: 1, is_last: false };
                world.transfer_packets.insert(original, packet);
            }
            world.step()?;
            let copy = world.network.in_flight().next().map(|copy| copy.id).ok_or("the network made no copy")?;
            let look = |reference: &[u8]| Some(Look { reference: reference.to_vec(), ..Look::default() });
            let mut steps = Steps::default();
            steps.looks = vec![look(HOST), look(b"member")];
            let kind = cpb_message_kind::CPB_MESSAGE_PACKET.0;
            let message =
                Message { kind, from: Some(SENDER), sender: None, to: Some(HOST.to_vec()), is_an_answer: false };
            steps.messages.insert(copy, message);
            let mut rarities = Rarities::default();
            let lost = Step { acts: vec![Act::Lost { id: copy }], ..Step::default() };
            rarities.follow_the_packets(&world, &steps, &lost);
            let has_lost = rarities.packets.get(&(SENDER, DEVICE)).is_some_and(|packets| packets.has_lost);
            assert_eq!(has_lost, counts, "length {length}, of a transfer {is_of_a_transfer}");
        }
        Ok(())
    }

    #[test]
    fn an_order_counts_while_the_certificate_waits_and_a_transfer_by_the_role() {
        let call = |function| Call { function, status: cpb_status::CPB_STATUS_OK };
        let suspends = call("cpb_core_suspend_member");
        let mut memory = Memory::default();
        assert_eq!(ordered(&memory, None, &suspends), None);
        asked(&mut memory, REQUEST, cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE);
        assert_eq!(ordered(&memory, None, &suspends), Some(Rare::OrderWhileACertificateWaits));
        let refused = Call { status: cpb_status::CPB_STATUS_WRONG_STATE, ..suspends };
        assert_eq!(ordered(&memory, None, &refused), None);
        let mut look = Look { reference: HOST.to_vec(), role: cpb_role::CPB_ROLE_NEW_DEVICE, ..Look::default() };
        let opens = call("cpb_core_open_transfer");
        assert_eq!(ordered(&memory, Some(&look), &opens), Some(Rare::TransferOfANewDevice));
        assert!(is_new(&[None, Some(look.clone())], HOST));
        look.role = cpb_role::CPB_ROLE_MEMBER;
        assert_eq!(ordered(&memory, Some(&look), &opens), None);
        assert!(!is_new(&[Some(look)], HOST));
    }
}
