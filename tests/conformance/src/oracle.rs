// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The properties of the bus model (`models/bus/bus.pyv`, its `safety` lines) that the interface
//! shows, checked after every step of a run of the simulator. `tests/model.toml` says, for every
//! property of the model, which check here holds it or why the interface does not show it.
//!
//! The oracle reads what the simulator keeps: the events and log records of each core, the calls
//! and their statuses, the messages put in flight and the state snapshot of each core
//! (`cpb_core_get_state`). From them it keeps, for each device, what the model calls its memory as
//! far as it shows: the session it is in, whether it holds a group state certificate in it, the
//! sessions of other devices it holds, the transfers it accepted, the devices it knows to be
//! suspended or copied, whether it stopped. A device whose records the test gave to another core, or
//! put back older, holds a key in the adversary's hands (the model's `bad`): the oracle checks
//! nothing of what that device does, and keeps checking what honest devices do with it.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::owner::GroupStateOrder;
use cpb_simulator::world::{Ending, Entry, Happening, KeyShown, Observer};
use cpb_simulator::{Device, Envelope, Participant, World};
use cpb_sys::{
    cpb_core_state, cpb_event_kind, cpb_key_reference, cpb_message_kind, cpb_peer_state, cpb_record_kind, cpb_role,
    cpb_transfer_direction,
};

use crate::at_rest::end_at_rest;
use crate::conflicts::Conflicts;
use crate::deliveries::Deliveries;
use crate::ends_told::EndsTold;
use crate::observe::{AnnouncedSession, announced_session, suite_lengths};
use crate::owed::{Finding, Owed, PeerShown, Shown, what_followed};
use crate::ready_told::ReadyTold;
use crate::requests_told::RequestsTold;
use crate::states::message_kind;
use crate::stops::Stops;
use crate::told_names::ToldNames;
use crate::{Claim, Strength, record};

/// The kind byte of a message header (format 3.1).
const KIND_OFFSET: usize = 2;
/// Where the key pointer begins in a packet header, and the bytes of that header: the sequence number
/// follows the key pointer and ends it (format 9.1).
const KEY_POINTER_OFFSET: usize = 3;
const PACKET_HEADER_LENGTH: usize = 19;
/// The function that erases a core: what the device was is gone with it (api.md 3.4).
const WIPE: &str = "cpb_core_wipe";
/// The functions of a startup after the records are loaded (api.md 3.1, step 4).
const HANDLE_TIMEOUT: &str = "cpb_core_handle_timeout";
const START_SESSION: &str = "cpb_core_start_session";
/// The messages in the clear of a new device to the host that bootstraps it (format 8.2, 8.4, 8.6).
const OF_A_NEW_DEVICE: [cpb_message_kind; 5] = [
    cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
    cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
];
/// The functions by which a device sends in a transfer.
const SENDING: [&str; 2] = ["cpb_core_open_transfer", "cpb_core_send_data"];
/// In the numbers of `CPB_EVENT_TRANSFER_OPENED`: the declared length, then the receiver's limit.
const OPENED_LENGTH: usize = 0;
const OPENED_LIMIT: usize = 1;
/// In the numbers of `CPB_EVENT_PACKET_ACCEPTED`: the packet number, then the end-of-transfer flag.
const ACCEPTED_NUMBER: usize = 0;
const ACCEPTED_END: usize = 1;
/// The number of the setup packet of a transfer: its data packets are numbered from the next one
/// (format 9.5).
const SETUP_PACKET_NUMBER: u64 = 0;

/// An incoming transfer a device accepted the setup packet of, in its current session.
#[derive(Clone, Debug, Default)]
struct Incoming {
    length: u64,
    limit: u64,
    packets: BTreeSet<u64>,
    end: Option<u64>,
}

/// Whether a device goes on in its group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Standing {
    #[default]
    Going,
    /// It stopped: it takes no further step.
    Stopped,
    /// A host that took the group closure: it only brings group members that fell behind.
    Closing,
}

/// Whether a device may open transfers and send data in them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Sending {
    #[default]
    Allowed,
    /// The host suspended its outgoing transfers.
    Suspended,
}

/// What a former host does with the records it kept as host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HostRecords {
    /// It is no former host, or has ended with them.
    #[default]
    Settled,
    /// It reported that it is no longer the host, and deletes them.
    Deleting,
}

/// How far a device that lost its power is in its next startup (api.md 3.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Startup {
    /// It lost no power, or has started a session or shown its group since.
    #[default]
    Done,
    /// It loads its records.
    Loading,
    /// It was told the time and has started no session.
    ToldTheTime,
}

/// The events of the admission of new devices, which a host that took the group closure has ended (format 6.6, 8.1).
const ADMITTING: [cpb_event_kind; 2] =
    [cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD];

/// The events of a step of a device: in the model each is a step of the bus the device takes.
const TAKING: [cpb_event_kind; 9] = [
    cpb_event_kind::CPB_EVENT_SESSION_STARTED,
    cpb_event_kind::CPB_EVENT_READY,
    cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
    cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
    cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED,
    cpb_event_kind::CPB_EVENT_TRANSFER_OPENED,
    cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED,
    cpb_event_kind::CPB_EVENT_BOOTSTRAPPED,
    cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD,
];
/// Of those, what a host that took the group closure may still report: it starts sessions with the
/// members it brings, and whether it reports holding a member's session, which it holds as far as
/// its answer and the update unavailable packet need, the texts leave open (format C.3,
/// Appendix B). It discards owner key updates, so it never moves to another epoch.
const CLOSING_HOST_STEPS: [cpb_event_kind; 2] =
    [cpb_event_kind::CPB_EVENT_SESSION_STARTED, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED];

/// What the application of a device does with the events of its core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Events {
    /// It takes them after every call.
    #[default]
    Taken,
    /// It leaves them in the core for a while.
    Left,
}

/// Whether the events of a device tell which group state it holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HeldState {
    /// It reported accepting the group state it holds.
    #[default]
    Reported,
    /// Its power failed since, or its application leaves the events: it may hold a later one than it told.
    MayBeLater,
}

/// What the oracle keeps of one device.
#[derive(Clone, Debug, Default)]
struct View {
    /// Its key reference, from its snapshot.
    reference: Vec<u8>,
    /// Its records were given to another core or put back older: its key is the adversary's.
    captured: bool,
    /// Whether it stopped, or is a host that took the group closure.
    standing: Standing,
    /// It holds a group state certificate of the group state it holds, taken in its current
    /// session; for a group member a new group state ends it (format 9.5).
    ready: bool,
    /// For each device whose session it holds in its current session: how many sessions of it it
    /// took so far, so that transfers of one session of the sender are told from another's.
    held: BTreeMap<Vec<u8>, u32>,
    sessions_taken: BTreeMap<Vec<u8>, u32>,
    /// The highest boot count its snapshots of its current session show of each other device.
    boot_counts: BTreeMap<Vec<u8>, u32>,
    /// Incoming transfers, by sender, the sender's session as counted in `sessions_taken`, and
    /// transfer number.
    incoming: BTreeMap<(Vec<u8>, u32, u32), Incoming>,
    /// Devices whose key it reported copied. Only a wipe clears it.
    copied: BTreeSet<Vec<u8>>,
    suspended: BTreeSet<Vec<u8>>,
    /// Devices whose key the group state certificate it holds revokes.
    revoked: BTreeSet<Vec<u8>>,
    /// The epoch of the last group state it reported accepting: group states are ordered by the pair
    /// of epoch and number, and the number may begin again with an epoch (format 6.1).
    state_epoch: u16,
    /// `state_epoch` when it gave its last snapshot.
    snapshot_state_epoch: u16,
    /// The host of the group state it holds, whoever it is, a captured device included: the one of
    /// `cpb_core_get_peer` whose `is_host` is set. None from a new group state to the next snapshot.
    host: Option<Vec<u8>>,
    /// Whether the host suspended its own outgoing transfers, as its last snapshot shows.
    sending: Sending,
    /// The last snapshot, but for those that `shows_no_group_yet`.
    last: Option<cpb_core_state>,
    /// How far it is in its startup.
    startup: Startup,
    /// The records it kept as host, once it is no longer the host.
    host_records: HostRecords,
    /// It gave a snapshot since it was last powered or wiped.
    snapshot_given: bool,
    /// The last group state number it reported accepting.
    accepted_number: u32,
    /// The epoch and number of the last group state an event told, which `state_epoch` and `accepted_number` leave
    /// behind where a snapshot shows a later one first.
    told_state: (u16, u32),
    /// Its role as its events tell it: that of the group state it reported last, or of a snapshot while no event waits in
    /// the core. An event that its application takes late came about in this role and not in that of the last snapshot.
    /// None from a loss of power to the next snapshot.
    told_role: Option<cpb_role>,
    /// Whether its application left events in the core at the last step: what is in force is then what the snapshots show,
    /// and the events follow later.
    events: Events,
    /// What it shows of the keys of others, for a device whose application leaves the events.
    keys: KeysShown,
    /// Whether it may hold a later group state than that.
    held_state: HeldState,
    /// The host of the group states it held in each epoch, by its own snapshots.
    host_of_epoch: BTreeMap<u16, Vec<u8>>,
}

impl View {
    /// The device gives the snapshot `state`, which shows its group.
    fn shows(&mut self, state: cpb_core_state) {
        if self.events == Events::Taken || self.told_role.is_none() {
            self.told_role = Some(state.role);
        }
        self.last = Some(state);
        self.snapshot_state_epoch = self.state_epoch;
        self.startup = Startup::Done;
    }
}

/// What a device showed of the keys of other devices when it was polled last and the time before.
#[derive(Clone, Debug, Default)]
struct KeysShown {
    before: BTreeMap<Vec<u8>, KeyShown>,
    now: BTreeMap<Vec<u8>, KeyShown>,
    /// The messages polled next are judged by these, since no event was polled after them.
    are_latest: bool,
}

impl KeysShown {
    /// The device shows `keys` now.
    fn show(&mut self, keys: &[KeyShown]) {
        let now = keys.iter().map(|key| (key.device.clone(), key.clone())).collect();
        self.before = std::mem::replace(&mut self.now, now);
    }

    /// Whether `is_so` holds of the key `device` both now and before; none if the events tell it, or no session of
    /// that device is held.
    fn stay(&self, device: &[u8], is_so: impl Fn(&KeyShown) -> bool) -> Option<bool> {
        let now = self.now.get(device).filter(|_| self.are_latest)?;
        Some(is_so(now) && self.before.get(device).is_none_or(is_so))
    }
}

/// One broken property: its name in the model and what was seen.
struct Broken {
    property: &'static str,
    expected: &'static str,
    observed: String,
}

/// The oracle of one test.
#[derive(Clone, Debug)]
pub struct Oracle {
    test: String,
    position: usize,
    views: BTreeMap<usize, View>,
    /// The group states the group owner signed, for a core that asked or with a key store the test holds.
    approved: BTreeSet<GroupStateOrder>,
    /// Key references of devices whose records the adversary holds.
    captured_keys: BTreeSet<Vec<u8>>,
    /// The first message an honest device sent under each key pointer and sequence number, as the packet
    /// header holds the two.
    sealed: BTreeMap<Vec<u8>, u64>,
    /// The session public key an honest device announced under each boot count, by its key reference.
    announced: BTreeMap<(Vec<u8>, u32), Vec<u8>>,
    /// The packets that devices have to take.
    owed: Owed,
    /// What devices do with a packet they took before, with the certificate of a device that is not their host
    /// and with an announcement of a copy of themselves.
    deliveries: Deliveries,
    /// The group states signed with one number, and the devices that reported them.
    conflicts: Conflicts,
    /// The group states that devices reported without display names, and the names that followed.
    told_names: ToldNames,
    /// Why each device may have stopped when it starts again.
    stops: Stops,
    requests_told: RequestsTold,
    /// What a device does otherwise than that says.
    stopped_otherwise: Option<Finding>,
    /// The transfers that each device has open, until their ends are told.
    ends_told: EndsTold,
    /// The sessions of each device, until their start is told.
    ready_told: ReadyTold,
    /// A host that did not report a request it holds after a start.
    requests_untold: Option<Finding>,
}

impl Oracle {
    /// The oracle of `test`, from the start of the run.
    #[must_use]
    pub fn new(test: &str) -> Self {
        Self {
            test: test.to_owned(),
            position: 0,
            views: BTreeMap::new(),
            approved: BTreeSet::new(),
            captured_keys: BTreeSet::new(),
            sealed: BTreeMap::new(),
            announced: BTreeMap::new(),
            owed: Owed::default(),
            deliveries: Deliveries::default(),
            conflicts: Conflicts::default(),
            told_names: ToldNames::default(),
            stops: Stops::default(),
            requests_told: RequestsTold::default(),
            stopped_otherwise: None,
            requests_untold: None,
            ends_told: EndsTold::default(),
            ready_told: ReadyTold::default(),
        }
    }

    /// The result of a message that a device dealt with otherwise than the text says.
    fn dealt_otherwise(&self, world: &World, finding: &Finding) -> Result<(), String> {
        let claim = Claim {
            test: &self.test,
            requirements: &[],
            section: finding.section,
            expected: finding.expected,
            strength: Strength::Required,
        };
        record(world, claim, &finding.observed, false).map_err(|failure| failure.0)?;
        Err(format!("{}: {}, {}: {}", self.test, finding.section, finding.expected, finding.observed))
    }

    fn view(&mut self, device: usize) -> &mut View {
        self.views.entry(device).or_default()
    }

    fn honest(&self, device: usize) -> bool {
        self.views.get(&device).is_some_and(|view| !view.captured && !self.captured_keys.contains(&view.reference))
    }

    /// A device whose core was erased begins anew.
    fn forgets(&mut self, device: usize) {
        *self.view(device) = View::default();
        self.stops.forgets(device);
        self.requests_told.forgets(device);
        self.ends_told.forgets(device);
        self.ready_told.forgets(device);
    }

    fn read_history(&mut self, world: &World) -> Vec<Broken> {
        let mut broken = Vec::new();
        let entries = world.history.get(self.position..).unwrap_or_default().to_vec();
        self.stops.sees(&entries);
        self.requests_told.sees(&entries);
        self.ends_told.sees(&entries);
        for (device, _) in world.devices.iter().enumerate().filter(|(_, holder)| holder.leaves_events) {
            self.ready_told.leaves_events(device);
        }
        self.ready_told.sees(&entries);
        self.position = world.history.len();
        for (place, entry) in entries.iter().enumerate() {
            if let Participant::Device(device) = entry.participant {
                self.view(device);
            }
            match (entry.participant, entry.happening.clone()) {
                (_, Happening::OwnerSignedGroupState { order }) => {
                    self.approved.insert(order);
                }
                (Participant::Device(device), Happening::RecordsRestored) => {
                    let view = self.view(device);
                    view.captured = true;
                    let reference = view.reference.clone();
                    if !reference.is_empty() {
                        self.captured_keys.insert(reference);
                    }
                }
                (Participant::Device(device), Happening::Call(call)) if call.function == WIPE && call.is_ok() => {
                    self.forgets(device);
                }
                (Participant::Device(device), Happening::Call(call)) if SENDING.contains(&call.function) => {
                    if call.is_ok() && self.honest(device) && self.view(device).sending == Sending::Suspended {
                        broken.push(Broken {
                            property: "no_packet_from_a_suspended_group_member",
                            expected: "a device whose outgoing transfers the host suspended opens no transfer and \
                                       sends no data packet",
                            observed: format!(
                                "device {device} is suspended and {} returned CPB_STATUS_OK",
                                call.function
                            ),
                        });
                    }
                }
                (Participant::Device(device), Happening::Call(call)) if call.function == START_SESSION => {
                    if call.is_ok() {
                        self.view(device).startup = Startup::Done;
                    }
                }
                (Participant::Device(device), Happening::Call(call)) if call.function == HANDLE_TIMEOUT => {
                    let view = self.view(device);
                    if call.is_ok() && view.startup == Startup::Loading {
                        view.startup = Startup::ToldTheTime;
                    }
                }
                (Participant::Device(device), Happening::KeysShown(keys)) => {
                    let view = self.view(device);
                    view.events = Events::Left;
                    view.keys.are_latest = true;
                    view.keys.show(&keys);
                }
                (Participant::Device(device), Happening::PowerLost) => {
                    let view = self.view(device);
                    if view.events == Events::Left {
                        // The events left in the core are lost, so it may report the group state again.
                        (view.state_epoch, view.accepted_number) = view.told_state;
                    }
                    view.keys = KeysShown::default();
                    view.startup = Startup::Loading;
                    view.held_state = HeldState::MayBeLater;
                    view.snapshot_given = false;
                    view.told_role = None;
                    view.host = None;
                    view.sending = Sending::Allowed;
                    view.ready = false;
                    view.held.clear();
                    view.boot_counts.clear();
                    view.incoming.clear();
                    view.suspended.clear();
                    view.revoked.clear();
                }
                // The device ended its session before it asks for the next boot count, and the new session is
                // announced only once that is stored: what it remembers of others ended with the old one
                // (format 7.1, 7.5). The snapshot shows the sessions it still holds.
                (Participant::Device(device), Happening::StoreAsked { name, record: Some(_), .. })
                    if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 =>
                {
                    self.view(device).boot_counts.clear();
                }
                (Participant::Device(device), Happening::Delivered { id, call }) if call.is_ok() => {
                    let view = self.view(device);
                    for comes_anew in bootstrapping_senders(world, id) {
                        view.boot_counts.remove(&comes_anew);
                    }
                }
                (Participant::Device(device), Happening::Sent { id, .. }) => {
                    if self.honest(device) {
                        let after = entries.get(place.saturating_add(1)..).unwrap_or_default();
                        self.sent(world, device, id, &what_followed(after, entry.participant), &mut broken);
                    }
                }
                (Participant::Device(device), Happening::Event(event)) if self.honest(device) => {
                    self.event(device, event.kind, &event.detail, &mut broken);
                }
                _ => {}
            }
        }
        broken
    }

    /// The message `id` that an honest device sent, with what `followed` it in the same call: the core gives its
    /// messages and its events apart, so an event noted after the message may have come before it.
    fn sent(&mut self, world: &World, device: usize, id: u64, followed: &[&Entry], broken: &mut Vec<Broken>) {
        let view = self.view(device).clone();
        if view.standing == Standing::Stopped {
            broken.push(Broken {
                property: "stopped_device_takes_no_step_in_the_group",
                expected: "a device that stopped sends nothing",
                observed: format!("device {device} sent message {id} after it stopped"),
            });
        }
        let Some(envelope) = world.seen.iter().find(|envelope| envelope.id == id) else {
            return;
        };
        let is_kind = |kind: cpb_message_kind| envelope.bytes.get(KIND_OFFSET) == Some(&kind.0.to_le_bytes()[0]);
        let packet = is_kind(cpb_message_kind::CPB_MESSAGE_PACKET);
        if packet {
            self.sealed_packet(world, device, envelope, broken);
        }
        let suite = world.devices.get(device).and_then(|holder| holder.config.cipher_suites.first().copied());
        let session = suite.and_then(suite_lengths).and_then(|lengths| announced_session(&envelope.bytes, &lengths));
        if let Some(session) = session {
            self.announced_own_session(device, session, broken);
        }
        let for_its_group = packet || is_kind(cpb_message_kind::CPB_MESSAGE_HOST_LINE);
        if let Destination::Device { key_reference, .. } = &envelope.destination {
            if packet && key_reference.as_slice() == view.reference.as_slice() {
                broken.push(Broken {
                    property: "host_sends_no_certificate_to_itself",
                    expected: "a device sends no packet to itself",
                    observed: format!("device {device} sent packet {id} to its own key"),
                });
            }
            let is_revoked = view
                .keys
                .stay(key_reference, |key| key.revoked)
                .unwrap_or_else(|| view.revoked.contains(key_reference))
                && !ends_a_revocation(followed, key_reference);
            if for_its_group && is_revoked {
                broken.push(Broken {
                    property: "no_packet_to_or_from_a_device_with_a_revoked_key",
                    expected: "a device sends no packet and no HostLine to a device whose key the group state certificate it \
                               holds revokes",
                    observed: format!("device {device} sent message {id} to a device whose key is revoked"),
                });
            }
            let is_copied = view.copied.contains(key_reference)
                || view.keys.stay(key_reference, |key| key.copied).unwrap_or_default();
            if for_its_group && is_copied {
                broken.push(Broken {
                    property: "nothing_is_sent_to_a_device_whose_key_is_copied",
                    expected: "a device sends no packet and no HostLine to a device whose key it holds evidence is copied",
                    observed: format!("device {device} sent message {id} to a device whose key it knows copied"),
                });
            }
        }
    }

    /// A packet an honest device sent: the first under its key and sequence number, or byte for byte the one
    /// it sent before under them, which a device may send again (format 9.2, 9.9).
    fn sealed_packet(&mut self, world: &World, device: usize, packet: &Envelope, broken: &mut Vec<Broken>) {
        let Some(key_and_number) = packet.bytes.get(KEY_POINTER_OFFSET..PACKET_HEADER_LENGTH) else {
            return;
        };
        let first = *self.sealed.entry(key_and_number.to_vec()).or_insert(packet.id);
        let is_another = first != packet.id
            && world.seen.iter().any(|envelope| envelope.id == first && envelope.bytes != packet.bytes);
        if is_another {
            broken.push(Broken {
                property: "no_two_packets_are_sealed_with_one_key_and_sequence_number",
                expected: "a device seals no two packets with one key and sequence number",
                observed: format!(
                    "device {device} sent packet {} with the key pointer and sequence number of the other packet {first}",
                    packet.id
                ),
            });
        }
    }

    /// A session announcement an honest device sent: of its own session, the only one under that boot
    /// count, or one of another device, which it sends back as it is (format 7.3). A device that gave no
    /// snapshot yet holds no session of another.
    fn announced_own_session(&mut self, device: usize, session: AnnouncedSession, broken: &mut Vec<Broken>) {
        let view = self.view(device);
        let is_its_own = view.reference.is_empty() || view.reference == session.device;
        if !is_its_own || self.captured_keys.contains(&session.device) {
            return;
        }
        let boot_count = session.boot_count;
        let first = self.announced.entry((session.device, boot_count)).or_insert_with(|| session.session_key.clone());
        if *first != session.session_key {
            broken.push(Broken {
                property: "no_second_session_under_a_boot_count_announced",
                expected: "a device announces no second session under a boot count it announced a session under",
                observed: format!("device {device} announced two session key pairs under boot count {boot_count}"),
            });
        }
    }

    fn event(&mut self, device: usize, kind: cpb_event_kind, detail: &EventDetail, broken: &mut Vec<Broken>) {
        let approved = self.approved.clone();
        let view = self.view(device);
        // The application takes the events, so from here on they tell what is in force.
        view.keys.are_latest = false;
        standing(view, device, kind, broken);
        match kind {
            cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                view.ready = false;
                view.held.clear();
                view.boot_counts.clear();
                view.incoming.clear();
                view.suspended.clear();
                view.revoked.clear();
            }
            // An owner key update ends the session, and the device forgets the sessions and boot counts of
            // others, before it announces a session in the new epoch (format 7.1, 7.5).
            cpb_event_kind::CPB_EVENT_EPOCH_CHANGED => view.boot_counts.clear(),
            cpb_event_kind::CPB_EVENT_READY => view.ready = true,
            cpb_event_kind::CPB_EVENT_STOPPED => {
                view.standing = Standing::Stopped;
                view.host_records = HostRecords::Settled;
            }
            cpb_event_kind::CPB_EVENT_HOST_LOST => {
                view.host_records = HostRecords::Deleting;
                view.told_role = Some(cpb_role::CPB_ROLE_MEMBER);
            }
            cpb_event_kind::CPB_EVENT_GROUP_CLOSED => view.standing = Standing::Closing,
            cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
                // The numbers of transfers begin again with a new group state (format 9.5), and
                // the memory of incoming transfers goes with them.
                view.incoming.clear();
                view.host_records = HostRecords::Settled;
                // A group member is ready again only with a certificate of the new group state
                // (format 9.5; the bus model's `take_state`); a host that stays the host stays as it
                // was.
                let was_host = view.told_role == Some(cpb_role::CPB_ROLE_HOST);
                view.suspended.clear();
                view.revoked.clear();
                view.host = None;
                view.sending = Sending::Allowed;
                if let EventDetail::GroupState { epoch, group_state_number, role, .. } = detail {
                    if !was_host || *role != cpb_role::CPB_ROLE_HOST.0 {
                        view.ready = false;
                    }
                    view.told_role = Some(cpb_role(*role));
                    // An owner key update ends the memory of the sessions of others also where it comes with a group
                    // state of the host, and also in a device whose own session had ended before (format 7.1, 7.5).
                    if view.last.as_ref().is_some_and(|last| *epoch > last.epoch) {
                        view.boot_counts.clear();
                    }
                    group_state_accepted(view, device, (*epoch, *group_state_number), &approved, broken);
                }
            }
            cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED => {
                if let EventDetail::Device { device: peer, .. } = detail {
                    no_packet_from_an_older_session_of_the_sender(view, device, peer, broken);
                }
            }
            cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE => {
                if let EventDetail::Device { device: peer, .. } = detail {
                    view.copied.insert(peer.clone());
                }
            }
            cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED => {
                if let EventDetail::Device { device: peer, suspended, .. } = detail {
                    if *suspended {
                        view.suspended.insert(peer.clone());
                    } else {
                        view.suspended.remove(peer);
                    }
                }
            }
            cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED => {
                if let EventDetail::Device { device: peer, suspended: revoked, .. } = detail {
                    if *revoked {
                        view.revoked.insert(peer.clone());
                    } else {
                        view.revoked.remove(peer);
                    }
                }
            }
            cpb_event_kind::CPB_EVENT_TRANSFER_OPENED | cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED => {
                if let EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } = detail {
                    if *direction == cpb_transfer_direction::CPB_TRANSFER_INCOMING.0 {
                        let packet = Accepted {
                            peer,
                            transfer: *transfer_number,
                            numbers,
                            opened: kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED,
                        };
                        incoming(view, device, &packet, broken);
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether what `device` shows as `role` says nothing: a former host amid the deletion of the records it
    /// kept as host, the group state certificate it issued among them, of which it `kept` some, takes no step
    /// before the deletion ends, also started again, and the texts leave open what it shows until then (format
    /// 11.6; api.md 7.4).
    fn shows_nothing_yet(&mut self, device: usize, role: cpb_role, kept: bool) -> bool {
        let view = self.view(device);
        let is_settled = !kept && [cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_STOPPED].contains(&role);
        if is_settled {
            view.host_records = HostRecords::Settled;
        }
        view.host_records == HostRecords::Deleting
    }

    /// Reads the snapshot of every device with power. A device that gave a snapshot since it was
    /// last powered or wiped gives one on every later step: a refusal there breaks the interface
    /// (api.md 5.3), and is returned as the error of the step.
    fn snapshots(&mut self, world: &mut World) -> Result<Vec<Broken>, String> {
        let mut broken = Vec::new();
        self.owed.begin_snapshots();
        for device in 0..world.devices.len() {
            let Some(holder) = world.devices.get_mut(device) else {
                continue;
            };
            if !holder.is_powered() {
                continue;
            }
            let state = match holder.state() {
                Ok(state) => state,
                Err(error) if self.views.get(&device).is_some_and(|view| view.snapshot_given) => {
                    return Err(format!(
                        "{}: device {device} gave a snapshot before and now refuses: {error}",
                        self.test
                    ));
                }
                Err(_) => continue,
            };
            let kept = holder.store.records().any(|(name, _)| name.kind == cpb_record_kind::CPB_RECORD_HOSTED_GROUP.0);
            if self.shows_nothing_yet(device, state.role, kept) {
                continue;
            }
            let mut shown = shown_state(&state);
            let is_quiet = holder.store.pending().is_empty() && !holder.leaves_events;
            shown.is_held_up =
                state.suspended || is_held_up(holder) || world.unpolled.contains(&Participant::Device(device));
            shown.places = usize::try_from(holder.config.limits.max_open_transfers).unwrap_or(0);
            shown.window = u64::from(holder.config.limits.receive_window);
            shown.deadline = world.deadlines.get(device).copied().flatten();
            let mut host = None;
            let leaves_events = holder.leaves_events;
            let mut keys = Vec::new();
            let mut shown_uncopied = Vec::new();
            let mut shown_copied = Vec::new();
            let mut shown_sessions = Vec::new();
            for position in 0..state.peer_count {
                if let Ok((call, peer)) = holder.peer(position) {
                    if call.is_ok() {
                        shown.peers.insert(reference(&peer.device), shown_peer(&peer));
                        keys.push(KeyShown {
                            device: reference(&peer.device),
                            revoked: peer.key_revoked,
                            copied: peer.key_copied,
                        });
                    }
                    if call.is_ok() && peer.is_host {
                        host = Some(reference(&peer.device));
                    }
                    if call.is_ok() && !peer.key_copied {
                        shown_uncopied.push(reference(&peer.device));
                        shown_sessions.push((reference(&peer.device), peer.boot_count));
                    }
                    if call.is_ok() && peer.key_copied {
                        shown_copied.push(SessionFields::of(&peer));
                    }
                }
            }
            if [cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_HOST].contains(&state.role) {
                self.owed.shows(device, shown);
            }
            let view = self.view(device);
            view.snapshot_given = true;
            view.events = if leaves_events { Events::Left } else { Events::Taken };
            view.keys.are_latest = leaves_events;
            view.keys.show(&keys);
            if leaves_events {
                view.held_state = HeldState::MayBeLater;
            }
            let names_the_host = host.is_some();
            // A session with the host may have ended since: the host stays the one it named last.
            view.host = host.or_else(|| view.host.take());
            view.sending = if state.suspended { Sending::Suspended } else { Sending::Allowed };
            if view.reference.is_empty() {
                view.reference = reference(&state.device);
            }
            if view.captured && !view.reference.is_empty() {
                let copied = view.reference.clone();
                self.captured_keys.insert(copied);
            }
            let honest = self.honest(device);
            let view = self.views.entry(device).or_default();
            if honest {
                find_an_unreported_state(view, &state, names_the_host, &self.approved);
                same_host_in_epoch(view, device, &state, &mut broken);
                snapshot(view, device, &state, &mut broken);
                evidence_kept(view, device, &shown_uncopied, &mut broken);
                copied_has_no_session(device, &shown_copied, &mut broken);
                peer_boot_counts(view, device, shown_sessions, &mut broken);
            }
            let shows_its_group = !shows_no_group_yet(view, &state);
            if shows_its_group {
                view.shows(state);
            }
            if honest && shows_its_group {
                self.goes_on(world, device, &state, is_quiet);
            }
        }
        Ok(broken)
    }

    /// Notes what a device does not go on with after a start as it must; `is_quiet` says whether its application has
    /// answered all it asked and taken every event.
    fn goes_on(&mut self, world: &mut World, device: usize, state: &cpb_core_state, is_quiet: bool) {
        let finding = self.stops.shows(device, state, is_quiet);
        self.stopped_otherwise = self.stopped_otherwise.take().or(finding);
        if is_quiet && !world.unpolled.contains(&Participant::Device(device)) {
            self.ends_told.rests(device);
            self.ready_told.rests(device);
        }
        let is_host = state.role == cpb_role::CPB_ROLE_HOST && is_quiet;
        if let Some(host) = world.devices.get_mut(device).filter(|_| is_host) {
            let finding = self.requests_told.shows(device, host);
            self.requests_untold = self.requests_untold.take().or(finding);
        }
    }
}

/// Whether the application of a device leaves something in its core or unanswered that what it sends may wait for.
fn is_held_up(holder: &Device) -> bool {
    !holder.store.pending().is_empty()
        || holder.layer.is_some()
        || holder.leaves_events
        || holder.leaves_transmits
        || holder.leaves_signature_requests
}

/// Whether one of the happenings ends the revocation of the key `peer`: the event that says so, or one with which
/// the group state certificate that revokes it goes.
fn ends_a_revocation(happenings: &[&Entry], peer: &[u8]) -> bool {
    happenings.iter().any(|entry| {
        let Happening::Event(event) = &entry.happening else { return false };
        match (event.kind, &event.detail) {
            (cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED | cpb_event_kind::CPB_EVENT_SESSION_STARTED, _) => true,
            (cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED, EventDetail::Device { device, suspended, .. }) => {
                device == peer && !suspended
            }
            _ => false,
        }
    })
}

/// What `Owed` reads of the state of a device.
fn shown_state(state: &cpb_core_state) -> Shown {
    Shown {
        reference: reference(&state.device),
        boot_count: state.boot_count,
        is_host: state.role == cpb_role::CPB_ROLE_HOST,
        group_state: (state.epoch, state.group_state_number),
        is_ready: state.ready,
        ..Shown::default()
    }
}

/// What `Owed` reads of another device in the state of a device.
fn shown_peer(peer: &cpb_peer_state) -> PeerShown {
    PeerShown {
        boot_count: peer.boot_count,
        is_host: peer.is_host,
        is_held_back: peer.suspended || peer.key_revoked || peer.key_copied,
    }
}

/// The bytes of a key reference.
fn reference(key: &cpb_key_reference) -> Vec<u8> {
    let length = usize::from(key.length).min(key.bytes.len());
    key.bytes.get(..length).unwrap_or_default().to_vec()
}

/// The devices the snapshot shows without `key_copied`: none whose key the device reported copied,
/// before a restart too, since the evidence is a record.
fn evidence_kept(view: &View, device: usize, shown_uncopied: &[Vec<u8>], broken: &mut Vec<Broken>) {
    if shown_uncopied.iter().any(|peer| view.copied.contains(peer)) {
        broken.push(Broken {
            property: "copied_key_is_never_forgotten",
            expected: "a device that took the evidence that a key is copied holds it from then on",
            observed: format!("device {device} shows without key_copied a device whose key it reported copied"),
        });
    }
}

/// The key references of the device that sent the message `id`, if it is one of a new device to its host. Such a
/// message belongs to an open code and not to the sessions of the group: the host takes it also with a boot count
/// below the one it remembers of that key (format 7.5, 8.2, 8.6).
fn bootstrapping_senders(world: &World, id: u64) -> Vec<Vec<u8>> {
    let Some(message) = world.seen.iter().rev().find(|envelope| envelope.id == id) else {
        return Vec::new();
    };
    if !message_kind(&message.bytes).is_some_and(|kind| OF_A_NEW_DEVICE.contains(&kind)) {
        return Vec::new();
    }
    match message.from {
        Participant::Device(sender) => {
            world.devices.get(sender).map(|sender| sender.key_references.iter().cloned().collect()).unwrap_or_default()
        }
        Participant::Captured(sender) => {
            world.captured.get(sender).map(|slot| slot.key_reference.clone()).into_iter().collect()
        }
        // The test gives it itself; the address says for whom, if it is that of a captured device.
        Participant::Attacker => {
            let of_the_address = world.captured.iter().filter(|slot| slot.address == message.from_address);
            of_the_address.map(|slot| slot.key_reference.clone()).collect()
        }
        Participant::Owner(_) => Vec::new(),
    }
}

/// The boot counts of the sessions of other devices the snapshot shows, none of them below the highest one
/// shown before in the same session of the device, also after a group state ended the pipe of the two and a
/// later one made it again (format 7.5). A device shown with boot count zero has no session there.
fn peer_boot_counts(view: &mut View, device: usize, shown: Vec<(Vec<u8>, u32)>, broken: &mut Vec<Broken>) {
    for (peer, boot_count) in shown.into_iter().filter(|(_, boot_count)| *boot_count != 0) {
        let highest = view.boot_counts.entry(peer).or_insert(boot_count);
        if boot_count < *highest {
            broken.push(Broken {
                property: "no_packet_from_an_older_session_of_the_sender",
                expected: "a device that took a session of another holds no earlier session of it in the rest of its \
                           own session",
                observed: format!("device {device} shows a session with boot count {boot_count} after {highest}"),
            });
        }
        *highest = boot_count.max(*highest);
    }
}

/// The fields of a `cpb_peer_state` that come from a session of that device: its name too, which the
/// core learns within one (format 9.13).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SessionFields {
    boot_count: u32,
    last_received: u64,
    address_count: u32,
    display_name_length: usize,
}

impl SessionFields {
    fn of(peer: &cpb_peer_state) -> Self {
        Self {
            boot_count: peer.boot_count,
            last_received: peer.last_received,
            address_count: peer.address_count,
            display_name_length: peer.display_name.length,
        }
    }
}

/// The devices the snapshot shows with `key_copied`: the core ended the session of each when it took
/// the evidence (format 7.3), so the fields of a session are empty.
fn copied_has_no_session(device: usize, shown_copied: &[SessionFields], broken: &mut Vec<Broken>) {
    if let Some(fields) = shown_copied.iter().find(|fields| **fields != SessionFields::default()) {
        broken.push(Broken {
            property: "copied_has_no_session",
            expected: "a device shows no boot count, time, address or display name for a device whose key it holds as \
                       copied",
            observed: format!("device {device} shows a device with key_copied and {fields:?}"),
        });
    }
}

/// A step a device that stopped, or a host that took the group closure, does not take.
fn standing(view: &View, device: usize, kind: cpb_event_kind, broken: &mut Vec<Broken>) {
    if view.standing == Standing::Stopped && TAKING.contains(&kind) {
        broken.push(Broken {
            property: "stopped_device_takes_no_step_in_the_group",
            expected: "a device that stopped takes no further step",
            observed: format!("device {device} reported {kind:?} after it stopped"),
        });
    }
    if view.standing == Standing::Closing && kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED {
        broken.push(Broken {
            property: "device_that_took_group_closure_keeps_it",
            expected: "a device that took the group closure takes no other group state",
            observed: format!("device {device} accepted a group state after the group closure"),
        });
    }
    if view.standing == Standing::Closing && TAKING.contains(&kind) && !CLOSING_HOST_STEPS.contains(&kind) {
        broken.push(Broken {
            property: "host_after_group_closure_only_brings_members_that_fell_behind",
            expected: "a host that took the group closure only brings group members that fell behind",
            observed: format!("device {device} reported {kind:?} after it took the group closure"),
        });
    }
    if view.standing == Standing::Closing && ADMITTING.contains(&kind) {
        broken.push(Broken {
            property: "group_closure_ends_the_admission_of_devices",
            expected: "a host closes its open bootstrapping codes before it reports the group closure, and bootstraps no \
                       device later",
            observed: format!("device {device} reported {kind:?} after the group closure"),
        });
    }
}

/// A group state a device reports accepting: newer than the one it held, approved by the group
/// owner.
fn group_state_accepted(
    view: &mut View,
    device: usize,
    accepted: (u16, u32),
    approved: &BTreeSet<GroupStateOrder>,
    broken: &mut Vec<Broken>,
) {
    let (epoch, number) = accepted;
    // An event taken late is held against the event before it: the snapshots have gone on.
    let before = if view.events == Events::Left { view.told_state } else { (view.state_epoch, view.accepted_number) };
    if accepted <= before {
        broken.push(Broken {
            property: "device_never_returns_to_an_earlier_group_state",
            expected: "a device accepts only a group state newer than the one it holds",
            observed: format!(
                "device {device} accepted group state {number} of epoch {epoch} after {} of epoch {}",
                before.1, before.0
            ),
        });
    }
    view.told_state = accepted;
    if view.events == Events::Taken || accepted > (view.state_epoch, view.accepted_number) {
        (view.state_epoch, view.accepted_number) = accepted;
    }
    view.held_state = HeldState::Reported;
    if !approved.contains(&GroupStateOrder { epoch, number }) {
        broken.push(Broken {
            property: "device_holds_only_group_states_the_group_owner_approved",
            expected: "a device accepts only a group state the group owner approved",
            observed: format!(
                "device {device} accepted group state {number} of epoch {epoch}, which the group owner did not approve"
            ),
        });
    }
}

/// A session of another device a device reports holding: not its own, not of a copied key. The
/// transfers of the sender's earlier session end with it.
fn no_packet_from_an_older_session_of_the_sender(
    view: &mut View,
    device: usize,
    peer: &[u8],
    broken: &mut Vec<Broken>,
) {
    if peer == view.reference.as_slice() {
        broken.push(Broken {
            property: "device_holds_no_session_with_itself",
            expected: "a device holds no session of its own as a session of another device",
            observed: format!("device {device} took a session of itself"),
        });
    }
    if view.copied.contains(peer) {
        broken.push(Broken {
            property: "nothing_is_accepted_from_a_device_whose_key_is_copied",
            expected: "a device takes no announcement of a device whose key it holds evidence is copied",
            observed: format!("device {device} took a session of a device whose key it knows copied"),
        });
    }
    let count = view.sessions_taken.entry(peer.to_vec()).or_insert(0);
    *count += 1;
    let count = *count;
    view.held.insert(peer.to_vec(), count);
    view.incoming.retain(|(sender, _, _), _| sender.as_slice() != peer);
}

/// An incoming setup packet (`opened`) or data packet a device reports accepting.
struct Accepted<'a> {
    peer: &'a [u8],
    transfer: u32,
    numbers: &'a [u64],
    opened: bool,
}

/// A sender whose packets a device accepts none of: one whose key it holds evidence is copied, one
/// whose key its group state certificate revokes, one its group state certificate suspends.
fn refused_sender(view: &View, device: usize, peer: &[u8], what: &str, broken: &mut Vec<Broken>) {
    if view.copied.contains(peer) {
        broken.push(Broken {
            property: "nothing_is_accepted_from_a_device_whose_key_is_copied",
            expected: "a device accepts nothing from a device whose key it holds evidence is copied",
            observed: format!("device {device} accepted {what} from a device whose key it knows copied"),
        });
    }
    if view.revoked.contains(peer) {
        broken.push(Broken {
            property: "no_packet_to_or_from_a_device_with_a_revoked_key",
            expected: "a device accepts no packet from a device whose key the group state certificate it holds revokes",
            observed: format!("device {device} accepted {what} from a device whose key is revoked"),
        });
    }
    if view.suspended.contains(peer) {
        broken.push(Broken {
            property: "no_packet_from_a_suspended_group_member",
            expected: "a device accepts no packet from a sender its group state certificate suspends",
            observed: format!("device {device} accepted {what} from a suspended sender"),
        });
    }
}

/// The checks of one incoming setup packet or data packet a device accepted.
fn incoming(view: &mut View, device: usize, packet: &Accepted<'_>, broken: &mut Vec<Broken>) {
    let Accepted { peer, transfer, numbers, opened } = *packet;
    let what = if opened { "a setup packet" } else { "a data packet" };
    let Some(&session) = view.held.get(peer) else {
        broken.push(Broken {
            property: "packet_is_accepted_only_from_the_session_held_of_its_sender",
            expected: "a device accepts a packet only from a session of the sender it holds in its own session",
            observed: format!("device {device} accepted {what} of transfer {transfer} from a device whose session it took in no event of this session"),
        });
        return;
    };
    let own_role_host = view.told_role == Some(cpb_role::CPB_ROLE_HOST);
    // Between a restart or a new group state and the next snapshot the host is not known. An event taken late may be of
    // the group state before, with the host of that one.
    let was_its_host = view.events == Events::Left
        && view.host_of_epoch.get(&view.told_state.0).is_some_and(|host| host.as_slice() == peer);
    let is_from_another_member = !was_its_host && view.host.as_deref().is_some_and(|host| host != peer);
    if !view.ready && !own_role_host && is_from_another_member {
        broken.push(Broken {
            property: "no_exchange_between_members_before_the_certificate",
            expected: "a group member accepts no packet of another group member before it holds a group state certificate in its session",
            observed: format!("device {device} accepted {what} of transfer {transfer} before CPB_EVENT_READY in its session"),
        });
    }
    refused_sender(view, device, peer, what, broken);
    let key = (peer.to_vec(), session, transfer);
    if opened {
        setup_accepted(view, device, key, numbers, broken);
        return;
    }
    let Some(transfer_view) = view.incoming.get_mut(&key) else {
        broken.push(Broken {
            property: "data_is_accepted_only_in_an_accepted_transfer",
            expected: "a device accepts a data packet only of a transfer whose setup packet it accepted",
            observed: format!(
                "device {device} accepted a data packet of transfer {transfer} with no setup packet accepted"
            ),
        });
        return;
    };
    let number = numbers.get(ACCEPTED_NUMBER).copied().unwrap_or_default();
    let end = numbers.get(ACCEPTED_END).copied().unwrap_or_default() != 0;
    if number == SETUP_PACKET_NUMBER || number > transfer_view.length {
        broken.push(Broken {
            property: "sender_never_exceeds_the_length_it_declared",
            expected: "data is sent only in a transfer that was opened, numbered from 1 up to the length it declared",
            observed: format!(
                "device {device} accepted packet {number} of transfer {transfer}, declared {} packets long",
                transfer_view.length
            ),
        });
    }
    if !transfer_view.packets.insert(number) {
        broken.push(Broken {
            property: "packet_is_accepted_at_most_once",
            expected: "a device accepts each packet at most once",
            observed: format!("device {device} accepted packet {number} of transfer {transfer} twice"),
        });
    }
    let count = u64::try_from(transfer_view.packets.len()).unwrap_or(u64::MAX);
    if count > transfer_view.length {
        broken.push(Broken {
            property: "data_is_accepted_only_within_the_length_of_its_transfer",
            expected: "a device accepts no more data packets of a transfer than its setup packet declared",
            observed: format!(
                "device {device} accepted {count} packets of transfer {transfer}, declared {}",
                transfer_view.length
            ),
        });
    }
    if number > transfer_view.limit {
        broken.push(Broken {
            property: "data_is_accepted_only_within_the_limit_of_the_receiver",
            expected: "a device accepts no data packet numbered above its own limit for the transfer",
            observed: format!(
                "device {device} accepted packet {number} of transfer {transfer} under a limit of {}",
                transfer_view.limit
            ),
        });
    }
    // The first last packet stays the last one: a second one, above or below it, breaks the rule too.
    if end && transfer_view.end.is_none() {
        transfer_view.end = Some(number);
    }
    if let Some(last) = transfer_view.end {
        if transfer_view.packets.iter().any(|packet| *packet > last) || (end && number != last) {
            broken.push(Broken {
                property: "sender_sends_nothing_after_the_end_of_a_transfer",
                expected: "no packet of a transfer is accepted with a number above the one with the end mark",
                observed: format!(
                    "device {device} accepted a packet of transfer {transfer} above its last one, {last}"
                ),
            });
        }
    }
}

/// The checks of a setup packet a device accepted, and the transfer it opens in its view.
fn setup_accepted(view: &mut View, device: usize, key: (Vec<u8>, u32, u32), numbers: &[u64], broken: &mut Vec<Broken>) {
    let transfer = key.2;
    let length = numbers.get(OPENED_LENGTH).copied().unwrap_or_default();
    if let Some(earlier) = view.incoming.get(&key) {
        broken.push(Broken {
            property: "packet_is_accepted_at_most_once",
            expected: "a device accepts each packet at most once",
            observed: format!(
                "device {device} accepted the setup packet of transfer {transfer} twice in one session of the sender"
            ),
        });
        if earlier.length != length {
            broken.push(Broken {
                property: "transfer_has_one_maximum_length",
                expected: "a transfer is opened once, with one length",
                observed: format!(
                    "device {device} accepted transfer {transfer} declared {} packets long, then {length}",
                    earlier.length
                ),
            });
        }
    }
    let limit = numbers.get(OPENED_LIMIT).copied().unwrap_or_default();
    view.incoming.insert(key, Incoming { length, limit, ..Incoming::default() });
}

/// A device stores a group state before it reports it, and the power may fail in between: started again, it holds
/// that group state, and the texts leave open whether it reports it then (format 11.3, C.3 startup). Its number may
/// be lower than that of the one before, since the numbers begin again with an epoch (format 6.1), and its host another one. The
/// snapshot does not give the epoch of the group state: if it shows such a change, the device holds the first
/// group state with the number shown that the group owner approved in a later epoch, up to that of the device. Its
/// host is known only if the snapshot `names_the_host`.
fn find_an_unreported_state(
    view: &mut View,
    state: &cpb_core_state,
    names_the_host: bool,
    approved: &BTreeSet<GroupStateOrder>,
) {
    let number = state.group_state_number;
    if view.held_state == HeldState::Reported || number == 0 {
        return;
    }
    let has_a_lower_number = view.last.as_ref().is_some_and(|before| {
        let of_its_epoch = !waits_for_a_state_of_its_epoch(view, state);
        number < before.group_state_number
            || (number == before.group_state_number && of_its_epoch && state.host_number < before.host_number)
    });
    let has_another_host = number == view.accepted_number
        && shown_host(view, state)
            .is_some_and(|host| view.host_of_epoch.get(&view.state_epoch).is_some_and(|before| *before != host));
    if !has_a_lower_number && !has_another_host {
        return;
    }
    let later = approved
        .iter()
        .find(|order| order.number == number && order.epoch > view.state_epoch && order.epoch <= state.epoch);
    if let Some(order) = later {
        view.state_epoch = order.epoch;
        view.accepted_number = number;
        if !names_the_host {
            view.host = None;
        }
    }
}

/// The host of the group state a device holds: itself, or the one its snapshot named last.
fn shown_host(view: &View, state: &cpb_core_state) -> Option<Vec<u8>> {
    if state.role == cpb_role::CPB_ROLE_HOST { Some(view.reference.clone()) } else { view.host.clone() }
}

/// The host of the group state a device holds, itself or the one its snapshot names, is the host of
/// every group state of that epoch it held: the host changes only with the epoch (format 6.1). The
/// epoch is that of the group state it accepted last, which an owner key update alone does not move.
fn same_host_in_epoch(view: &mut View, device: usize, state: &cpb_core_state, broken: &mut Vec<Broken>) {
    if view.accepted_number == 0 || state.group_state_number != view.accepted_number {
        return;
    }
    let Some(host) = shown_host(view, state) else {
        return;
    };
    let before = view.host_of_epoch.entry(view.state_epoch).or_insert_with(|| host.clone());
    if *before != host {
        broken.push(Broken {
            property: "member_never_changes_the_host_within_an_epoch",
            expected: "the group states a device holds in one epoch name one host",
            observed: format!("device {device} held group states of epoch {} with two hosts", view.state_epoch),
        });
    }
}

/// Whether a device that shows `state` is a group member in a later epoch than the group state it holds: an
/// owner key update taken on its own moved it there. It holds no group state certificate of its epoch, and
/// its host number is zero until it takes one (format 6.5; api.md 5.3).
fn waits_for_a_state_of_its_epoch(view: &View, state: &cpb_core_state) -> bool {
    state.role == cpb_role::CPB_ROLE_MEMBER && view.state_epoch < state.epoch
}

/// Whether `state` is the snapshot of a device outside a group, given between a loss of power and the first
/// session after it. The texts leave open what a device shows there (api.md 3.1, 5.3), so it is neither compared
/// with the snapshots before nor kept for those after. A host without a group state starts no session: told the
/// time, it shows its role.
fn shows_no_group_yet(view: &View, state: &cpb_core_state) -> bool {
    let is_outside = (state.role, state.epoch, state.group_state_number) == (cpb_role::CPB_ROLE_OUTSIDE, 0, 0);
    let was_without_state =
        view.last.as_ref().is_some_and(|before| before.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE);
    match view.startup {
        Startup::Done => false,
        Startup::Loading => is_outside,
        Startup::ToldTheTime => is_outside && !was_without_state,
    }
}

/// The checks of one snapshot against the one before and the events reported until it.
fn snapshot(view: &View, device: usize, state: &cpb_core_state, broken: &mut Vec<Broken>) {
    // A new group state ends every suspension and revocation, and only its event tells so (api.md A.2): an application
    // that has not taken it may still name the host of that group state among those of the one before.
    let is_told_all = view.events == Events::Taken;
    let host_revoked = is_told_all && view.host.as_ref().is_some_and(|host| view.revoked.contains(host));
    if state.role == cpb_role::CPB_ROLE_MEMBER && host_revoked {
        broken.push(Broken {
            property: "certificate_that_revokes_the_key_of_its_host_is_refused",
            expected: "a device takes no group state certificate that revokes the key of its own host",
            observed: format!("device {device} reported a key revocation of the host of its group state"),
        });
    }
    let host_suspended = is_told_all && view.host.as_ref().is_some_and(|host| view.suspended.contains(host));
    if state.role == cpb_role::CPB_ROLE_MEMBER && host_suspended {
        broken.push(Broken {
            property: "certificate_that_suspends_its_own_host_is_refused",
            expected: "a device takes no group state certificate that suspends its own host",
            observed: format!("device {device} reported a suspension of the host of its group state"),
        });
    }
    if state.group_state_number != 0 && state.role == cpb_role::CPB_ROLE_OUTSIDE {
        broken.push(Broken {
            property: "device_holds_a_group_state_only_after_it_entered_the_group",
            expected: "a device that holds a group state knows its group",
            observed: format!(
                "device {device} holds group state {} and shows CPB_ROLE_OUTSIDE",
                state.group_state_number
            ),
        });
    }
    if state.ready && state.role != cpb_role::CPB_ROLE_MEMBER && state.role != cpb_role::CPB_ROLE_HOST {
        broken.push(Broken {
            property: "certificate_is_taken_only_by_a_group_member",
            expected: "a device holds a group state certificate only of a group state that names it",
            observed: format!("device {device} is ready with role {:?}", state.role),
        });
    }
    if state.group_state_number != 0 && view.state_epoch > state.epoch {
        broken.push(Broken {
            property: "held_group_state_is_never_of_a_later_epoch_than_the_device",
            expected: "a device holds a group state of the epoch it holds or of an earlier one",
            observed: format!(
                "device {device} holds epoch {} and accepted a group state of epoch {}",
                state.epoch, view.state_epoch
            ),
        });
    }
    // A stopped device takes no further step and need keep only that it has stopped, so what it shows of
    // the group state it held is not compared (api.md 3.3).
    let is_compared = state.role != cpb_role::CPB_ROLE_STOPPED && !shows_no_group_yet(view, state);
    let Some(before) = view.last.as_ref().filter(|_| is_compared) else {
        return;
    };
    let same_state_epoch = view.snapshot_state_epoch == view.state_epoch;
    // A device that takes an owner key update made on it drops the group state it held (format 11.6).
    let dropped_its_state = state.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE && state.group_state_number == 0;
    if same_state_epoch && !dropped_its_state && state.group_state_number < before.group_state_number {
        broken.push(Broken {
            property: "device_never_returns_to_an_earlier_group_state",
            expected: "the group state a device holds never goes back",
            observed: format!(
                "device {device}: group state {} then {}",
                before.group_state_number, state.group_state_number
            ),
        });
    }
    if state.epoch < before.epoch {
        broken.push(Broken {
            property: "device_never_returns_to_an_epoch_it_left",
            expected: "the epoch a device holds never goes back",
            observed: format!("device {device}: epoch {} then {}", before.epoch, state.epoch),
        });
    }
    let same_state = same_state_epoch && state.group_state_number == before.group_state_number;
    if same_state
        && !waits_for_a_state_of_its_epoch(view, state)
        && state.group_state_number != 0
        && state.host_number < before.host_number
    {
        broken.push(Broken {
            property: "device_never_takes_a_certificate_with_a_lower_number",
            expected: "the number of the group state certificate a device holds for its group state never goes back",
            observed: format!(
                "device {device}, group state {}: host number {} then {}",
                state.group_state_number, before.host_number, state.host_number
            ),
        });
    }
}

impl Observer for Oracle {
    fn packets_owed(&self) -> usize {
        self.owed.count()
    }

    fn packets_not_owed(&self) -> BTreeMap<&'static str, usize> {
        self.owed.not_owed().clone()
    }

    fn again(&self) -> Option<Box<dyn Observer>> {
        Some(Box::new(self.clone()))
    }

    fn after_step(&mut self, world: &mut World) -> Result<(), String> {
        let position = self.position;
        // What happened comes first: a wipe ends the snapshots of a device, restored records make it
        // a captured one, and the state it shows is the one its last events led to.
        let mut broken = self.read_history(world);
        broken.extend(self.snapshots(world)?);
        let entries = world.history.get(position..).unwrap_or_default();
        let honest: BTreeSet<usize> = (0..world.devices.len()).filter(|device| self.honest(*device)).collect();
        let is_honest = |device: usize| honest.contains(&device);
        let not_taken = self.owed.after_step(world, entries, is_honest);
        // A device whose key an adversary holds too still runs a core of its own, unless its records were replaced.
        let is_sound = |device: usize| self.views.get(&device).is_some_and(|view| !view.captured);
        let finding = self.deliveries.after_step(world, entries, self.owed.snapshots(), is_sound).or(not_taken);
        let finding = finding.or(self.conflicts.after_step(entries));
        let finding = finding
            .or(self.told_names.after_step(entries))
            .or(self.stopped_otherwise.take())
            .or(self.requests_untold.take())
            .or(self.ends_told.finding())
            .or(self.ready_told.finding());
        let Some(first) = broken.into_iter().next() else {
            return finding.map_or(Ok(()), |finding| self.dealt_otherwise(world, &finding));
        };
        let section = format!("models/bus/bus.pyv, safety [{}]", first.property);
        let claim = Claim {
            test: &self.test,
            requirements: &[],
            section: &section,
            expected: first.expected,
            strength: Strength::Required,
        };
        record(world, claim, &first.observed, false).map_err(|failure| failure.0)?;
        Err(format!("{}: the property {} of the bus does not hold: {}", self.test, first.property, first.observed))
    }

    fn ending(&self) -> Option<Ending> {
        let test = self.test.clone();
        Some(Box::new(move |world| end_at_rest(world, &test).map_err(|failure| failure.0)))
    }
}

/// Puts an oracle for `test` into the world, unless it has one.
pub fn ensure_oracle(world: &mut World, test: &str) {
    if world.observer.is_none() {
        world.observer = Some(Box::new(Oracle::new(test)));
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Destination, Event, EventDetail};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::{Entry, Happening, KeyShown, RecordMark};
    use cpb_simulator::{Envelope, Participant, World};
    use cpb_sys::{
        cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_transfer_direction,
    };

    use super::{
        AnnouncedSession, Broken, Events, GroupStateOrder, HeldState, KEY_POINTER_OFFSET, KIND_OFFSET, Oracle,
        PACKET_HEADER_LENGTH, Sending, SessionFields, WIPE, copied_has_no_session, evidence_kept,
        find_an_unreported_state, peer_boot_counts, same_host_in_epoch, snapshot,
    };

    /// The device under the oracle.
    const DEVICE: usize = 0;
    /// Its host, a captured device: no device of the world has this key reference.
    const CAPTURED_HOST: &[u8] = b"captured host";
    /// Another group member.
    const OTHER_MEMBER: &[u8] = b"other member";
    /// The transfer of every packet.
    const TRANSFER: u32 = 1;
    /// The declared length of the transfer, and a receive limit below it.
    const LENGTH: u64 = 9;
    const LIMIT: u64 = 5;
    /// The number of the group state the device takes, approved where a test says so.
    const GROUP_STATE: u32 = 2;
    /// It in the first epoch of the test and in the next.
    const IN_FIRST_EPOCH: GroupStateOrder = GroupStateOrder { epoch: 0, number: GROUP_STATE };
    const IN_NEXT_EPOCH: GroupStateOrder = GroupStateOrder { epoch: 1, number: GROUP_STATE };
    /// The end-of-transfer flag of a data packet.
    const LAST: u64 = 1;
    const NOT_LAST: u64 = 0;

    /// An oracle that knows `DEVICE` as a ready group member of `CAPTURED_HOST`.
    fn oracle() -> Oracle {
        let mut oracle = Oracle::new("oracle");
        let view = oracle.view(DEVICE);
        view.reference = b"device".to_vec();
        view.ready = true;
        view.host = Some(CAPTURED_HOST.to_vec());
        view.last = Some(cpb_core_state { role: cpb_role::CPB_ROLE_MEMBER, ..Default::default() });
        oracle
    }

    /// The properties the oracle finds broken when `happenings` befall `DEVICE`.
    fn broken_by(oracle: &mut Oracle, happenings: impl IntoIterator<Item = Happening>) -> Vec<&'static str> {
        let mut world = World::new(0);
        for happening in happenings {
            world.history.push(Entry { time: 0, participant: Participant::Device(DEVICE), happening });
        }
        oracle.position = 0;
        named(&oracle.read_history(&world))
    }

    fn named(broken: &[Broken]) -> Vec<&'static str> {
        broken.iter().map(|broken| broken.property).collect()
    }

    fn event(kind: cpb_event_kind, detail: EventDetail) -> Happening {
        Happening::Event(Event { kind, state_version: 0, detail })
    }

    #[test]
    fn a_code_closes_before_the_group_does() {
        let of = |kind| event(kind, EventDetail::None);
        let code = || of(cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED);
        let group = || of(cpb_event_kind::CPB_EVENT_GROUP_CLOSED);
        assert_eq!(broken_by(&mut oracle(), [code(), group()]), Vec::<&str>::new());
        assert_eq!(broken_by(&mut oracle(), [group(), code()]), ["group_closure_ends_the_admission_of_devices"]);
    }

    fn session_of(peer: &[u8]) -> Happening {
        let detail = EventDetail::Device { device: peer.to_vec(), display_name: Vec::new(), suspended: false };
        event(cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED, detail)
    }

    fn of_transfer(kind: cpb_event_kind, peer: &[u8], numbers: Vec<u64>) -> Happening {
        let detail = EventDetail::Transfer {
            peer: peer.to_vec(),
            direction: cpb_transfer_direction::CPB_TRANSFER_INCOMING.0,
            transfer_number: TRANSFER,
            numbers,
            payload: Vec::new(),
        };
        event(kind, detail)
    }

    fn opened(peer: &[u8]) -> Happening {
        of_transfer(cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, peer, vec![LENGTH, LIMIT])
    }

    fn packet(number: u64, end: u64) -> Happening {
        of_transfer(cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED, OTHER_MEMBER, vec![number, end])
    }

    fn accepted_state(epoch: u16) -> Happening {
        let detail = EventDetail::GroupState {
            epoch,
            group_state_number: GROUP_STATE,
            role: cpb_role::CPB_ROLE_MEMBER.0,
            own_display_name: Vec::new(),
            group_display_name: Vec::new(),
            application_data_hash: Vec::new(),
        };
        event(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, detail)
    }

    fn call(function: &'static str) -> Happening {
        Happening::Call(Call { function, status: cpb_status::CPB_STATUS_OK })
    }

    #[test]
    fn a_second_last_packet_does_not_hide_the_first() {
        for (first, second) in [(2, 4), (4, 2)] {
            let steps = [session_of(OTHER_MEMBER), opened(OTHER_MEMBER), packet(first, LAST), packet(second, LAST)];
            assert_eq!(broken_by(&mut oracle(), steps), ["sender_sends_nothing_after_the_end_of_a_transfer"]);
        }
        let steps = [session_of(OTHER_MEMBER), opened(OTHER_MEMBER), packet(4, LAST), packet(2, NOT_LAST)];
        assert!(broken_by(&mut oracle(), steps).is_empty());
    }

    #[test]
    fn one_packet_above_the_limit_is_enough() {
        for (number, broken) in
            [(LIMIT, &[][..]), (LIMIT + 1, &["data_is_accepted_only_within_the_limit_of_the_receiver"][..])]
        {
            let steps = [session_of(OTHER_MEMBER), opened(OTHER_MEMBER), packet(number, NOT_LAST)];
            assert_eq!(broken_by(&mut oracle(), steps), broken);
        }
    }

    #[test]
    fn a_member_that_is_not_ready_takes_packets_from_its_captured_host_alone() {
        for (peer, broken) in
            [(CAPTURED_HOST, &[][..]), (OTHER_MEMBER, &["no_exchange_between_members_before_the_certificate"][..])]
        {
            let mut oracle = oracle();
            oracle.view(DEVICE).ready = false;
            assert_eq!(broken_by(&mut oracle, [session_of(peer), opened(peer)]), broken);
        }
    }

    /// The application takes the events late: the snapshots show a group state of the next epoch with another host.
    #[test]
    fn a_setup_packet_told_late_is_judged_by_what_the_device_was_when_it_came() {
        const NEXT_HOST: &[u8] = b"next host";
        const BEFORE: &[&str] = &["no_exchange_between_members_before_the_certificate"];
        let setups = [
            (cpb_role::CPB_ROLE_HOST, OTHER_MEMBER, &[][..]),
            (cpb_role::CPB_ROLE_MEMBER, CAPTURED_HOST, &[][..]),
            (cpb_role::CPB_ROLE_MEMBER, OTHER_MEMBER, BEFORE),
        ];
        for (role_then, peer, broken) in setups {
            let mut oracle = oracle();
            oracle.approved.insert(IN_NEXT_EPOCH);
            let view = oracle.view(DEVICE);
            view.ready = false;
            view.host_of_epoch.insert(IN_FIRST_EPOCH.epoch, CAPTURED_HOST.to_vec());
            view.shows(cpb_core_state { role: role_then, ..Default::default() });
            view.events = Events::Left;
            view.host = Some(NEXT_HOST.to_vec());
            view.shows(cpb_core_state {
                role: cpb_role::CPB_ROLE_MEMBER,
                epoch: IN_NEXT_EPOCH.epoch,
                group_state_number: GROUP_STATE,
                ..Default::default()
            });
            let told = [session_of(peer), opened(peer), accepted_state(IN_NEXT_EPOCH.epoch)];
            assert_eq!(broken_by(&mut oracle, told), broken);
            // In the group state accepted since, every one of them is another member.
            let view = oracle.view(DEVICE);
            view.host = Some(NEXT_HOST.to_vec());
            assert_eq!(broken_by(&mut oracle, [session_of(peer), opened(peer)]), BEFORE);
        }
    }

    #[test]
    fn a_revocation_or_suspension_of_the_host_shows_whoever_the_host_is() {
        const REVOKED: cpb_event_kind = cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED;
        const SUSPENDED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED;
        for (kind, peer, broken) in [
            (REVOKED, OTHER_MEMBER, &[][..]),
            (REVOKED, CAPTURED_HOST, &["certificate_that_revokes_the_key_of_its_host_is_refused"][..]),
            (SUSPENDED, OTHER_MEMBER, &[][..]),
            (SUSPENDED, CAPTURED_HOST, &["certificate_that_suspends_its_own_host_is_refused"][..]),
        ] {
            let mut oracle = oracle();
            let detail = EventDetail::Device { device: peer.to_vec(), display_name: Vec::new(), suspended: true };
            let step = event(kind, detail);
            assert!(broken_by(&mut oracle, [step]).is_empty());
            let state = cpb_core_state { role: cpb_role::CPB_ROLE_MEMBER, ..Default::default() };
            let mut found = Vec::new();
            snapshot(oracle.view(DEVICE), DEVICE, &state, &mut found);
            assert_eq!(named(&found), broken);
            // The event of a later group state, which ends it, may wait in the core.
            oracle.view(DEVICE).events = Events::Left;
            found.clear();
            snapshot(oracle.view(DEVICE), DEVICE, &state, &mut found);
            assert!(found.is_empty());
        }
    }

    #[test]
    fn a_group_state_nobody_approved_is_seen_before_any_approval() {
        assert_eq!(
            broken_by(&mut oracle(), [accepted_state(0)]),
            ["device_holds_only_group_states_the_group_owner_approved"]
        );
        let mut oracle = oracle();
        oracle.approved.insert(IN_NEXT_EPOCH);
        assert_eq!(
            broken_by(&mut oracle, [accepted_state(0)]),
            ["device_holds_only_group_states_the_group_owner_approved"]
        );
        assert!(broken_by(&mut oracle, [accepted_state(1)]).is_empty());
    }

    #[test]
    fn the_snapshot_of_a_step_is_held_against_the_events_of_that_step() {
        let mut oracle = oracle();
        oracle.approved.insert(IN_NEXT_EPOCH);
        assert!(broken_by(&mut oracle, [accepted_state(1)]).is_empty());
        let state =
            cpb_core_state { role: cpb_role::CPB_ROLE_MEMBER, group_state_number: GROUP_STATE, ..Default::default() };
        let mut found = Vec::new();
        snapshot(oracle.view(DEVICE), DEVICE, &state, &mut found);
        assert_eq!(named(&found), ["held_group_state_is_never_of_a_later_epoch_than_the_device"]);
    }

    #[test]
    fn the_host_number_goes_back_only_in_an_epoch_after_the_group_state() {
        let of = |role, epoch, host_number| cpb_core_state {
            role,
            epoch,
            host_number,
            group_state_number: GROUP_STATE,
            ..Default::default()
        };
        let mut oracle = oracle();
        let view = oracle.view(DEVICE);
        let (member, host) = (cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_HOST);
        for (before, after, epoch, is_seen) in
            [(member, member, 0, true), (member, member, 1, false), (host, member, 1, false), (host, host, 1, true)]
        {
            let mut found = Vec::new();
            view.last = Some(of(before, 0, 2));
            snapshot(view, DEVICE, &of(after, epoch, 0), &mut found);
            assert_eq!(!found.is_empty(), is_seen);
        }
    }

    #[test]
    fn a_former_host_shows_nothing_until_its_deletion_ends() {
        let mut oracle = oracle();
        let lost = event(cpb_event_kind::CPB_EVENT_HOST_LOST, EventDetail::None);
        assert!(!oracle.shows_nothing_yet(DEVICE, cpb_role::CPB_ROLE_HOST, true));
        let _ = broken_by(&mut oracle, [lost, Happening::PowerLost]);
        assert!(oracle.shows_nothing_yet(DEVICE, cpb_role::CPB_ROLE_MEMBER, true));
        assert!(oracle.shows_nothing_yet(DEVICE, cpb_role::CPB_ROLE_OUTSIDE, false));
        assert!(!oracle.shows_nothing_yet(DEVICE, cpb_role::CPB_ROLE_STOPPED, false));
        assert!(!oracle.shows_nothing_yet(DEVICE, cpb_role::CPB_ROLE_OUTSIDE, true));
    }

    #[test]
    fn a_device_need_not_show_its_group_between_a_loss_of_power_and_its_session() {
        const TOLD: &str = "cpb_core_handle_timeout";
        const STARTED: &str = "cpb_core_start_session";
        let (member, without_state) = (cpb_role::CPB_ROLE_MEMBER, cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE);
        let (new_device, outside) = (cpb_role::CPB_ROLE_NEW_DEVICE, cpb_role::CPB_ROLE_OUTSIDE);
        for (before, calls, role, is_seen) in [
            (member, &[][..], outside, false),
            (member, &[TOLD][..], outside, false),
            (member, &[TOLD][..], new_device, true),
            (member, &[TOLD, STARTED][..], outside, true),
            (without_state, &[][..], outside, false),
            (without_state, &[TOLD][..], outside, true),
        ] {
            let mut oracle = oracle();
            let steps = calls.iter().map(|function| call(function));
            assert!(broken_by(&mut oracle, [Happening::PowerLost].into_iter().chain(steps)).is_empty());
            let view = oracle.view(DEVICE);
            view.last = Some(cpb_core_state { role: before, epoch: 1, ..Default::default() });
            let mut found = Vec::new();
            snapshot(view, DEVICE, &cpb_core_state { role, ..Default::default() }, &mut found);
            assert_eq!(!found.is_empty(), is_seen, "{before:?} {calls:?} {role:?}");
        }
    }

    #[test]
    fn a_stopped_device_need_not_show_what_it_held() {
        let held = cpb_core_state { group_state_number: GROUP_STATE, host_number: 1, ..Default::default() };
        let mut oracle = oracle();
        let view = oracle.view(DEVICE);
        for (role, is_seen) in [(cpb_role::CPB_ROLE_NEW_DEVICE, true), (cpb_role::CPB_ROLE_STOPPED, false)] {
            view.last = Some(cpb_core_state { role: cpb_role::CPB_ROLE_MEMBER, ..held });
            let mut found = Vec::new();
            snapshot(view, DEVICE, &cpb_core_state { role, ..Default::default() }, &mut found);
            assert_eq!(!found.is_empty(), is_seen, "{role:?}");
        }
    }

    #[test]
    fn another_host_is_seen_within_an_epoch_and_not_after_it() {
        let mut oracle = oracle();
        let held =
            cpb_core_state { role: cpb_role::CPB_ROLE_MEMBER, group_state_number: GROUP_STATE, ..Default::default() };
        let mut found = Vec::new();
        let view = oracle.view(DEVICE);
        view.accepted_number = GROUP_STATE;
        for (epoch, host) in [(0, CAPTURED_HOST), (0, CAPTURED_HOST), (1, OTHER_MEMBER)] {
            (view.state_epoch, view.host) = (epoch, Some(host.to_vec()));
            same_host_in_epoch(view, DEVICE, &held, &mut found);
        }
        assert!(found.is_empty());
        let as_host = cpb_core_state { role: cpb_role::CPB_ROLE_HOST, ..held };
        same_host_in_epoch(view, DEVICE, &as_host, &mut found);
        assert_eq!(named(&found), ["member_never_changes_the_host_within_an_epoch"]);
    }

    #[test]
    fn group_states_are_ordered_by_epoch_before_number() {
        let mut oracle = oracle();
        oracle.approved.extend([IN_FIRST_EPOCH, IN_NEXT_EPOCH]);
        oracle.view(DEVICE).accepted_number = GROUP_STATE + 1;
        assert!(broken_by(&mut oracle, [accepted_state(1)]).is_empty());
        assert_eq!(broken_by(&mut oracle, [accepted_state(1)]), ["device_never_returns_to_an_earlier_group_state"]);
        assert_eq!(broken_by(&mut oracle, [accepted_state(0)]), ["device_never_returns_to_an_earlier_group_state"]);
    }

    /// A group state stored just before the power failed is found by its number or its host; a number that goes
    /// back without a later approval, or without a loss of power, is seen as before.
    #[test]
    fn a_group_state_that_a_loss_of_power_left_unreported_is_found() {
        const EARLIER: &[&str] = &["device_never_returns_to_an_earlier_group_state"];
        const FIRST: u32 = 1;
        let first_of_next_epoch = GroupStateOrder { epoch: 1, number: FIRST };
        for (loses_power, approved, epoch, properties) in [
            (true, Some(first_of_next_epoch), 1, &[][..]),
            (false, Some(first_of_next_epoch), 1, EARLIER),
            (true, None, 1, EARLIER),
            (true, Some(first_of_next_epoch), 0, EARLIER),
        ] {
            let mut oracle = oracle();
            oracle.approved.extend([IN_FIRST_EPOCH].into_iter().chain(approved));
            assert!(broken_by(&mut oracle, [accepted_state(0)]).is_empty());
            let held = cpb_core_state { role: cpb_role::CPB_ROLE_HOST, epoch, ..Default::default() };
            oracle.view(DEVICE).last = Some(cpb_core_state { group_state_number: GROUP_STATE, ..held });
            if loses_power {
                assert!(broken_by(&mut oracle, [Happening::PowerLost]).is_empty());
            }
            let orders = oracle.approved.clone();
            let view = oracle.view(DEVICE);
            let state = cpb_core_state { group_state_number: FIRST, ..held };
            let mut found = Vec::new();
            find_an_unreported_state(view, &state, true, &orders);
            snapshot(view, DEVICE, &state, &mut found);
            assert_eq!(named(&found), properties, "{loses_power} {approved:?} {epoch}");
        }
    }

    #[test]
    fn another_host_after_a_loss_of_power_is_that_of_a_later_epoch() {
        for (approved, properties) in
            [(Some(IN_NEXT_EPOCH), &[][..]), (None, &["member_never_changes_the_host_within_an_epoch"][..])]
        {
            let mut oracle = oracle();
            oracle.approved.extend([IN_FIRST_EPOCH].into_iter().chain(approved));
            let state = cpb_core_state {
                role: cpb_role::CPB_ROLE_MEMBER,
                epoch: 1,
                group_state_number: GROUP_STATE,
                ..Default::default()
            };
            assert!(broken_by(&mut oracle, [accepted_state(0)]).is_empty());
            let mut found = Vec::new();
            oracle.view(DEVICE).host = Some(CAPTURED_HOST.to_vec());
            same_host_in_epoch(oracle.view(DEVICE), DEVICE, &state, &mut found);
            assert!(broken_by(&mut oracle, [Happening::PowerLost]).is_empty());
            let orders = oracle.approved.clone();
            let view = oracle.view(DEVICE);
            view.host = Some(OTHER_MEMBER.to_vec());
            find_an_unreported_state(view, &state, true, &orders);
            same_host_in_epoch(view, DEVICE, &state, &mut found);
            assert_eq!(named(&found), properties);
        }
    }

    #[test]
    fn the_host_named_before_is_not_that_of_an_unreported_state() {
        let mut oracle = oracle();
        oracle.approved.extend([IN_FIRST_EPOCH, IN_NEXT_EPOCH]);
        assert!(broken_by(&mut oracle, [accepted_state(0)]).is_empty());
        let shows = |number: u32| cpb_core_state {
            role: cpb_role::CPB_ROLE_MEMBER,
            epoch: 1,
            group_state_number: number,
            ..Default::default()
        };
        let orders = oracle.approved.clone();
        let view = oracle.view(DEVICE);
        view.accepted_number = GROUP_STATE + 1;
        view.host = Some(CAPTURED_HOST.to_vec());
        view.last = Some(shows(GROUP_STATE + 1));
        view.held_state = HeldState::MayBeLater;
        let mut found = Vec::new();
        for host in [None, Some(OTHER_MEMBER.to_vec())] {
            view.host = host.clone().or_else(|| view.host.take());
            find_an_unreported_state(view, &shows(GROUP_STATE), host.is_some(), &orders);
            same_host_in_epoch(view, DEVICE, &shows(GROUP_STATE), &mut found);
            view.last = Some(shows(GROUP_STATE));
        }
        assert!(found.is_empty(), "{:?}", named(&found));
    }

    #[test]
    fn a_suspended_sender_that_opens_a_transfer_is_seen() {
        for (sending, broken) in
            [(Sending::Allowed, &[][..]), (Sending::Suspended, &["no_packet_from_a_suspended_group_member"][..])]
        {
            let mut oracle = oracle();
            oracle.view(DEVICE).sending = sending;
            assert_eq!(broken_by(&mut oracle, [call("cpb_core_open_transfer")]), broken);
        }
    }

    #[test]
    fn a_host_line_to_a_device_whose_key_is_copied_or_revoked_is_seen() {
        const MESSAGE: u64 = 1;
        let kind = |kind: cpb_message_kind| kind.0.to_le_bytes()[0];
        let host_line = kind(cpb_message_kind::CPB_MESSAGE_HOST_LINE);
        let announcement = kind(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT);
        for (sent, copied, revoked, broken) in [
            (host_line, false, false, &[][..]),
            (host_line, true, false, &["nothing_is_sent_to_a_device_whose_key_is_copied"][..]),
            (host_line, false, true, &["no_packet_to_or_from_a_device_with_a_revoked_key"][..]),
            (announcement, false, true, &[][..]),
        ] {
            let mut oracle = oracle();
            let view = oracle.view(DEVICE);
            if copied {
                view.copied.insert(OTHER_MEMBER.to_vec());
            }
            if revoked {
                view.revoked.insert(OTHER_MEMBER.to_vec());
            }
            let mut world = World::new(0);
            world.seen.push(Envelope {
                id: MESSAGE,
                from: Participant::Device(DEVICE),
                from_address: Vec::new(),
                destination: Destination::Device { key_reference: OTHER_MEMBER.to_vec(), address: Vec::new() },
                bytes: vec![0, 0, sent],
                sent_at: 0,
            });
            let mut found = Vec::new();
            oracle.sent(&world, DEVICE, MESSAGE, &[], &mut found);
            assert_eq!(named(&found), broken);
        }
    }

    /// The certificate that lifts a revocation and the first packet after it may come of one call, in which the
    /// message is noted before the event.
    #[test]
    fn a_packet_noted_before_the_end_of_a_revocation_is_lawful() {
        const MESSAGE: u64 = 0;
        const BROKEN: &[&str] = &["no_packet_to_or_from_a_device_with_a_revoked_key"];
        let changed = |device: &[u8], suspended| {
            let detail = EventDetail::Device { device: device.to_vec(), suspended, display_name: Vec::new() };
            event(cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED, detail)
        };
        let sent = || Happening::Sent { id: MESSAGE, length: 0 };
        for (then, broken) in [
            (vec![sent()], BROKEN),
            (vec![sent(), changed(OTHER_MEMBER, false)], &[]),
            (vec![sent(), changed(OTHER_MEMBER, true)], BROKEN),
            (vec![sent(), changed(CAPTURED_HOST, false)], BROKEN),
            (vec![sent(), call("cpb_core_receive"), changed(OTHER_MEMBER, false)], BROKEN),
            (vec![changed(OTHER_MEMBER, false), sent()], &[]),
        ] {
            let mut oracle = oracle();
            oracle.view(DEVICE).revoked.insert(OTHER_MEMBER.to_vec());
            let mut world = World::new(0);
            world.seen.push(Envelope {
                destination: Destination::Device { key_reference: OTHER_MEMBER.to_vec(), address: Vec::new() },
                ..sent_packet(MESSAGE, 0, 0, 0)
            });
            let entry = |happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening };
            world.history.extend(then.iter().cloned().map(entry));
            assert_eq!(named(&oracle.read_history(&world)), broken, "{then:?}");
        }
    }

    /// The application of a device leaves the events: what it sends is judged by the keys it shows when it is
    /// polled, whatever the events told so far.
    #[test]
    fn what_a_device_shows_judges_what_it_sends_before_its_events_are_taken() {
        const MESSAGE: u64 = 0;
        const REVOKED: &[&str] = &["no_packet_to_or_from_a_device_with_a_revoked_key"];
        const COPIED: &[&str] = &["nothing_is_sent_to_a_device_whose_key_is_copied"];
        let shows =
            |revoked, copied| Happening::KeysShown(vec![KeyShown { device: OTHER_MEMBER.to_vec(), revoked, copied }]);
        let changed = |suspended| {
            let detail = EventDetail::Device { device: OTHER_MEMBER.to_vec(), suspended, display_name: Vec::new() };
            event(cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED, detail)
        };
        let sent = || Happening::Sent { id: MESSAGE, length: 0 };
        let other = || Happening::KeysShown(Vec::new());
        for (told_revoked, then, broken) in [
            (true, vec![shows(false, false), sent()], &[][..]),
            (false, vec![shows(true, false), shows(true, false), sent()], REVOKED),
            (true, vec![shows(true, false), shows(true, false), sent()], REVOKED),
            // The revocation came into force after the last poll: the message may have been made before it.
            (false, vec![shows(false, false), shows(true, false), sent()], &[]),
            (false, vec![shows(true, false), shows(false, false), sent()], &[]),
            (false, vec![shows(false, true), shows(false, true), sent()], COPIED),
            // It shows nothing of the key: the events are all that is known.
            (true, vec![other(), sent()], REVOKED),
            // The application takes the events again, which tell what is in force from then on.
            (true, vec![shows(true, false), shows(true, false), changed(false), sent()], &[]),
            (false, vec![shows(false, false), shows(false, false), changed(true), sent()], REVOKED),
        ] {
            let mut oracle = oracle();
            if told_revoked {
                oracle.view(DEVICE).revoked.insert(OTHER_MEMBER.to_vec());
            }
            let mut world = World::new(0);
            world.seen.push(Envelope {
                destination: Destination::Device { key_reference: OTHER_MEMBER.to_vec(), address: Vec::new() },
                ..sent_packet(MESSAGE, 0, 0, 0)
            });
            let entry = |happening| Entry { time: 0, participant: Participant::Device(DEVICE), happening };
            world.history.extend(then.iter().cloned().map(entry));
            assert_eq!(named(&oracle.read_history(&world)), broken, "{told_revoked} {then:?}");
        }
    }

    /// The application of a device leaves the event of a group state that its snapshot shows already: the event is
    /// held against the one before it, and a second one of the same group state is seen.
    #[test]
    fn a_group_state_told_late_is_held_against_the_event_before_it() {
        const EARLIER: &[&str] = &["device_never_returns_to_an_earlier_group_state"];
        for (events, is_lost, epochs, properties) in [
            (Events::Left, false, &[1][..], &[][..]),
            (Events::Left, false, &[1, 1], EARLIER),
            (Events::Left, false, &[0], EARLIER),
            (Events::Left, true, &[1], &[]),
            (Events::Taken, false, &[1], EARLIER),
        ] {
            let mut oracle = oracle();
            oracle.approved.extend([IN_FIRST_EPOCH, IN_NEXT_EPOCH]);
            assert!(broken_by(&mut oracle, [accepted_state(0)]).is_empty());
            let view = oracle.view(DEVICE);
            // Its snapshot shows the group state of the next epoch.
            (view.state_epoch, view.accepted_number) = (1, GROUP_STATE);
            view.events = events;
            let lost = is_lost.then_some(Happening::PowerLost);
            let told = epochs.iter().map(|epoch| accepted_state(*epoch));
            assert_eq!(broken_by(&mut oracle, lost.into_iter().chain(told)), properties, "{events:?} {epochs:?}");
            let view = oracle.view(DEVICE);
            assert_eq!((view.state_epoch, view.accepted_number), (1, GROUP_STATE));
        }
    }

    /// The packet number `id` that `DEVICE` sent under a key pointer and a sequence number of one byte each,
    /// the other bytes of both zero.
    fn sent_packet(id: u64, key: u8, number: u8, content: u8) -> Envelope {
        const LAST_OF_NUMBER: usize = PACKET_HEADER_LENGTH - 1;
        let header = (0..PACKET_HEADER_LENGTH).map(|offset| match offset {
            KIND_OFFSET => cpb_message_kind::CPB_MESSAGE_PACKET.0.to_le_bytes()[0],
            KEY_POINTER_OFFSET => key,
            LAST_OF_NUMBER => number,
            _ => 0,
        });
        let bytes = header.chain([content]).collect();
        Envelope {
            id,
            from: Participant::Device(DEVICE),
            from_address: Vec::new(),
            destination: Destination::Device { key_reference: OTHER_MEMBER.to_vec(), address: Vec::new() },
            bytes,
            sent_at: 0,
        }
    }

    #[test]
    fn another_packet_under_one_key_and_sequence_number_is_seen() {
        const KEY: u8 = 1;
        const CONTENT: u8 = 1;
        const OTHER: u8 = 2;
        for (key, number, content, broken) in [
            (KEY, 0, CONTENT, &[][..]),
            (KEY, 1, OTHER, &[][..]),
            (OTHER, 0, OTHER, &[][..]),
            (KEY, 0, OTHER, &["no_two_packets_are_sealed_with_one_key_and_sequence_number"][..]),
        ] {
            let mut world = World::new(0);
            world.seen = vec![sent_packet(0, KEY, 0, CONTENT), sent_packet(1, key, number, content)];
            let mut oracle = oracle();
            let mut found = Vec::new();
            oracle.sent(&world, DEVICE, 0, &[], &mut found);
            assert!(found.is_empty());
            oracle.sent(&world, DEVICE, 1, &[], &mut found);
            assert_eq!(named(&found), broken);
        }
    }

    #[test]
    fn a_second_session_under_one_boot_count_is_seen() {
        const DEVICE_REFERENCE: &[u8] = b"device";
        const SECOND: &[&str] = &["no_second_session_under_a_boot_count_announced"];
        let session = |device: &[u8], boot_count, key: &[u8]| AnnouncedSession {
            device: device.to_vec(),
            session_key: key.to_vec(),
            boot_count,
        };
        for (reference, captured, second, broken) in [
            (DEVICE_REFERENCE, false, session(DEVICE_REFERENCE, 1, b"first"), &[][..]),
            (DEVICE_REFERENCE, false, session(DEVICE_REFERENCE, 2, b"second"), &[][..]),
            (DEVICE_REFERENCE, false, session(DEVICE_REFERENCE, 1, b"second"), SECOND),
            (DEVICE_REFERENCE, true, session(DEVICE_REFERENCE, 1, b"second"), &[][..]),
            (DEVICE_REFERENCE, false, session(OTHER_MEMBER, 1, b"second"), &[][..]),
            (b"", false, session(DEVICE_REFERENCE, 1, b"second"), SECOND),
        ] {
            let mut oracle = oracle();
            oracle.view(DEVICE).reference = reference.to_vec();
            let mut found = Vec::new();
            oracle.announced_own_session(DEVICE, session(DEVICE_REFERENCE, 1, b"first"), &mut found);
            assert!(found.is_empty());
            if captured {
                oracle.captured_keys.insert(DEVICE_REFERENCE.to_vec());
            }
            oracle.announced_own_session(DEVICE, second, &mut found);
            assert_eq!(named(&found), broken);
        }
    }

    #[test]
    fn evidence_the_snapshot_no_longer_shows_is_lost() {
        let mut oracle = oracle();
        oracle.view(DEVICE).copied.insert(OTHER_MEMBER.to_vec());
        for (shown, properties) in [(CAPTURED_HOST, &[][..]), (OTHER_MEMBER, &["copied_key_is_never_forgotten"][..])] {
            let mut broken = Vec::new();
            evidence_kept(oracle.view(DEVICE), DEVICE, &[shown.to_vec()], &mut broken);
            assert_eq!(broken.iter().map(|one| one.property).collect::<Vec<_>>(), properties);
        }
    }

    #[test]
    fn a_session_shown_for_a_device_whose_key_is_copied_is_seen() {
        const NAME_LENGTH: usize = 4;
        let empty = SessionFields::default();
        for (shown, properties) in [
            (empty, &[][..]),
            (SessionFields { boot_count: 1, ..empty }, &["copied_has_no_session"][..]),
            (SessionFields { last_received: 1, ..empty }, &["copied_has_no_session"][..]),
            (SessionFields { address_count: 1, ..empty }, &["copied_has_no_session"][..]),
            (SessionFields { display_name_length: NAME_LENGTH, ..empty }, &["copied_has_no_session"][..]),
        ] {
            let mut broken = Vec::new();
            copied_has_no_session(DEVICE, &[empty, shown], &mut broken);
            assert_eq!(broken.iter().map(|one| one.property).collect::<Vec<_>>(), properties);
        }
    }

    #[test]
    fn an_earlier_session_of_another_device_is_seen_until_its_own_ends() {
        const EARLIER: u32 = 1;
        const LATER: u32 = 2;
        let started = || Some(event(cpb_event_kind::CPB_EVENT_SESSION_STARTED, EventDetail::None));
        let moved = || Some(event(cpb_event_kind::CPB_EVENT_EPOCH_CHANGED, EventDetail::None));
        let asks_to_write = |kind: cpb_record_kind| {
            let name = RecordName { kind: kind.0, index: 0 };
            Some(Happening::StoreAsked { store_id: 1, name, record: Some(RecordMark { length: 1, hash: 1 }) })
        };
        let broken = &["no_packet_from_an_older_session_of_the_sender"][..];
        let mut oracle = oracle();
        for (boot_count, before, properties) in [
            (LATER, None, &[][..]),
            (0, None, &[][..]),
            (EARLIER, None, broken),
            (LATER, None, &[][..]),
            (EARLIER, started(), &[][..]),
            (LATER, None, &[][..]),
            (EARLIER, moved(), &[][..]),
            (LATER, None, &[][..]),
            (EARLIER, asks_to_write(cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED), &[][..]),
            (LATER, None, &[][..]),
            (EARLIER, asks_to_write(cpb_record_kind::CPB_RECORD_GROUP), broken),
        ] {
            assert!(broken_by(&mut oracle, before).is_empty());
            let mut found = Vec::new();
            peer_boot_counts(oracle.view(DEVICE), DEVICE, vec![(OTHER_MEMBER.to_vec(), boot_count)], &mut found);
            assert_eq!(named(&found), properties);
        }
    }

    /// A group state of a later epoch ends the memory of the sessions of others, one of the same epoch does not.
    #[test]
    fn an_earlier_session_may_follow_a_group_state_of_a_later_epoch() {
        const EARLIER: u32 = 1;
        const LATER: u32 = 2;
        for (accepted, properties) in
            [(IN_NEXT_EPOCH, &[][..]), (IN_FIRST_EPOCH, &["no_packet_from_an_older_session_of_the_sender"][..])]
        {
            let mut oracle = oracle();
            oracle.approved.insert(accepted);
            let mut found = Vec::new();
            peer_boot_counts(oracle.view(DEVICE), DEVICE, vec![(OTHER_MEMBER.to_vec(), LATER)], &mut found);
            assert!(broken_by(&mut oracle, [accepted_state(accepted.epoch)]).is_empty());
            peer_boot_counts(oracle.view(DEVICE), DEVICE, vec![(OTHER_MEMBER.to_vec(), EARLIER)], &mut found);
            assert_eq!(named(&found), properties);
        }
    }

    /// A device that the host bootstraps anew may come with a lower boot count; one that announces a session may not.
    #[test]
    fn a_device_bootstrapped_anew_may_begin_with_a_lower_boot_count() {
        const MESSAGE: u64 = 0;
        for (kind, status, is_forgotten) in [
            (cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT, cpb_status::CPB_STATUS_OK, true),
            (cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT, cpb_status::CPB_STATUS_DISCARDED, false),
            (cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT, cpb_status::CPB_STATUS_OK, false),
        ] {
            let mut world = World::new(0);
            let sender = world.add_captured("captured", OTHER_MEMBER);
            let kind_byte = u8::try_from(kind.0).unwrap_or_default();
            world.seen.push(Envelope {
                id: MESSAGE,
                from: Participant::Captured(sender),
                from_address: Vec::new(),
                destination: Destination::AllDevices,
                bytes: [[0; KIND_OFFSET].as_slice(), &[kind_byte]].concat(),
                sent_at: 0,
            });
            let call = Call { function: "cpb_core_receive", status };
            let happening = Happening::Delivered { id: MESSAGE, call };
            world.history.push(Entry { time: 0, participant: Participant::Device(DEVICE), happening });
            let mut oracle = oracle();
            oracle.view(DEVICE).boot_counts.insert(OTHER_MEMBER.to_vec(), 2);
            assert!(oracle.read_history(&world).is_empty());
            assert_eq!(oracle.view(DEVICE).boot_counts.is_empty(), is_forgotten, "{kind:?} {status:?}");
        }
    }

    #[test]
    fn a_wiped_device_owes_no_snapshot_in_the_step_of_the_wipe() {
        let mut oracle = oracle();
        oracle.view(DEVICE).snapshot_given = true;
        assert!(broken_by(&mut oracle, [call(WIPE)]).is_empty());
        assert!(!oracle.view(DEVICE).snapshot_given);
    }

    #[test]
    fn a_copy_given_to_a_new_device_puts_its_key_with_the_adversary() {
        let mut oracle = oracle();
        oracle.view(DEVICE).ready = false;
        assert!(broken_by(&mut oracle, [Happening::RecordsRestored]).is_empty());
        assert!(!oracle.honest(DEVICE));
    }
}
