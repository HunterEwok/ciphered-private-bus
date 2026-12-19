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
use cpb_simulator::world::{Happening, Observer};
use cpb_simulator::{Participant, World};
use cpb_sys::{
    cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_role, cpb_tool_event_kind, cpb_transfer_direction,
};

use crate::{Claim, Strength, record};

/// The kind byte of a message header (format 3.1).
const KIND_OFFSET: usize = 2;
/// The function that erases a core: what the device was is gone with it (api.md 3.4).
const WIPE: &str = "cpb_core_wipe";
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
    /// Incoming transfers, by sender, the sender's session as counted in `sessions_taken`, and
    /// transfer number.
    incoming: BTreeMap<(Vec<u8>, u32, u32), Incoming>,
    /// Devices whose key it reported copied. Only a wipe clears it, so a later announcement or
    /// packet of such a device breaks the model's `evidence_kept` as well as `nothing_from_copied`.
    copied: BTreeSet<Vec<u8>>,
    suspended: BTreeSet<Vec<u8>>,
    /// Devices whose key the group state certificate it holds revokes.
    revoked: BTreeSet<Vec<u8>>,
    /// The epoch of the last group state it reported accepting.
    state_epoch: u16,
    /// The last snapshot.
    last: Option<cpb_core_state>,
    /// It gave a snapshot since it was last powered or wiped.
    snapshot_given: bool,
    /// The last group state number it reported accepting.
    accepted_number: u32,
}

/// One broken property: its name in the model and what was seen.
struct Broken {
    property: &'static str,
    expected: &'static str,
    observed: String,
}

/// The oracle of one test.
#[derive(Debug)]
pub struct Oracle {
    test: String,
    position: usize,
    views: BTreeMap<usize, View>,
    /// Group state numbers the group owner approved: in its tools, or signed with a key store the
    /// test holds.
    approved: BTreeSet<u32>,
    /// Key references of devices whose records the adversary holds.
    captured_keys: BTreeSet<Vec<u8>>,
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
        }
    }

    fn view(&mut self, device: usize) -> &mut View {
        self.views.entry(device).or_default()
    }

    fn hosts(&self) -> BTreeSet<Vec<u8>> {
        self.views
            .values()
            .filter(|view| {
                view.last.as_ref().is_some_and(|state| {
                    state.role == cpb_role::CPB_ROLE_HOST || state.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
                })
            })
            .map(|view| view.reference.clone())
            .collect()
    }

    fn honest(&self, device: usize) -> bool {
        self.views.get(&device).is_some_and(|view| !view.captured && !self.captured_keys.contains(&view.reference))
    }

    fn read_history(&mut self, world: &World) -> Vec<Broken> {
        let mut broken = Vec::new();
        let entries = world.history.get(self.position..).unwrap_or_default().to_vec();
        self.position = world.history.len();
        for entry in entries {
            match (entry.participant, entry.happening) {
                (Participant::Tool(_), Happening::ToolEvent(event)) => {
                    if event.kind == cpb_tool_event_kind::CPB_TOOL_EVENT_GROUP_STATE_APPROVED.0 {
                        self.approved.insert(event.group_state_number);
                    }
                }
                (_, Happening::OwnerSignedGroupState { group_state_number }) => {
                    self.approved.insert(group_state_number);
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
                    *self.view(device) = View::default();
                }
                (Participant::Device(device), Happening::PowerLost) => {
                    let view = self.view(device);
                    view.snapshot_given = false;
                    view.ready = false;
                    view.held.clear();
                    view.incoming.clear();
                    view.suspended.clear();
                    view.revoked.clear();
                }
                (Participant::Device(device), Happening::Sent { id, .. }) => {
                    if self.honest(device) {
                        self.sent(world, device, id, &mut broken);
                    }
                }
                (Participant::Device(device), Happening::Event(event)) => {
                    if self.honest(device) {
                        self.event(device, event.kind, &event.detail, &mut broken);
                    } else {
                        self.view(device);
                    }
                }
                _ => {}
            }
        }
        broken
    }

    fn sent(&mut self, world: &World, device: usize, id: u64, broken: &mut Vec<Broken>) {
        let view = self.view(device).clone();
        if view.standing == Standing::Stopped {
            broken.push(Broken {
                property: "stopped_is_silent",
                expected: "a device that stopped sends nothing",
                observed: format!("device {device} sent message {id} after it stopped"),
            });
        }
        let Some(envelope) = world.seen.iter().find(|envelope| envelope.id == id) else {
            return;
        };
        let packet = envelope.bytes.get(KIND_OFFSET) == Some(&cpb_message_kind::CPB_MESSAGE_PACKET.0.to_le_bytes()[0]);
        if let Destination::Device { key_reference, .. } = &envelope.destination {
            if packet && key_reference.as_slice() == view.reference.as_slice() {
                broken.push(Broken {
                    property: "no_own_state_packet",
                    expected: "a device sends no packet to itself",
                    observed: format!("device {device} sent packet {id} to its own key"),
                });
            }
            if packet && view.revoked.contains(key_reference) {
                broken.push(Broken {
                    property: "mark_kept",
                    expected: "a device sends no packet to a device whose key the group state certificate it holds revokes",
                    observed: format!("device {device} sent packet {id} to a device whose key is revoked"),
                });
            }
            if packet && view.copied.contains(key_reference) {
                broken.push(Broken {
                    property: "nothing_to_copied",
                    expected: "a device sends no packet to a device whose key it holds evidence is copied",
                    observed: format!("device {device} sent packet {id} to a device whose key it knows copied"),
                });
            }
        }
    }

    fn event(&mut self, device: usize, kind: cpb_event_kind, detail: &EventDetail, broken: &mut Vec<Broken>) {
        let hosts = self.hosts();
        let approved = self.approved.clone();
        let view = self.view(device);
        standing(view, device, kind, broken);
        match kind {
            cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                view.ready = false;
                view.held.clear();
                view.incoming.clear();
                view.suspended.clear();
                view.revoked.clear();
            }
            cpb_event_kind::CPB_EVENT_READY => view.ready = true,
            cpb_event_kind::CPB_EVENT_STOPPED => view.standing = Standing::Stopped,
            cpb_event_kind::CPB_EVENT_GROUP_CLOSED => view.standing = Standing::Closing,
            cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
                // The numbers of transfers begin again with a new group state (format 9.5), and
                // the memory of incoming transfers goes with them.
                view.incoming.clear();
                // A group member is ready again only with a certificate of the new group state
                // (format 9.5; the bus model's `take_state`); a host stays as it was.
                let hosting = view.last.as_ref().is_some_and(|state| {
                    state.role == cpb_role::CPB_ROLE_HOST || state.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
                });
                if !hosting {
                    view.ready = false;
                }
                view.suspended.clear();
                view.revoked.clear();
                if let EventDetail::GroupState { epoch, group_state_number, .. } = detail {
                    view.state_epoch = *epoch;
                    group_state_accepted(view, device, *group_state_number, &approved, broken);
                }
            }
            cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED => {
                if let EventDetail::Device { device: peer, .. } = detail {
                    peer_session(view, device, peer, broken);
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
                let member = view.last.as_ref().is_some_and(|state| state.role == cpb_role::CPB_ROLE_MEMBER);
                if let EventDetail::Device { device: peer, suspended: revoked, .. } = detail {
                    if *revoked {
                        view.revoked.insert(peer.clone());
                    } else {
                        view.revoked.remove(peer);
                    }
                    if member && hosts.contains(peer) {
                        broken.push(Broken {
                            property: "revoked_host_refused",
                            expected: "a device takes no group state certificate that revokes the key of its own host",
                            observed: format!("device {device} reported a key revocation of the host"),
                        });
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
                        incoming(view, device, &hosts, &packet, broken);
                    }
                }
            }
            _ => {}
        }
    }

    /// Reads the snapshot of every device with power. A device that gave a snapshot since it was
    /// last powered or wiped gives one on every later step: a refusal there breaks the interface
    /// (api.md 5.3), and is returned as the error of the step.
    fn snapshots(&mut self, world: &mut World) -> Result<Vec<Broken>, String> {
        let mut broken = Vec::new();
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
            let honest = self.honest(device);
            let view = self.view(device);
            view.snapshot_given = true;
            if view.reference.is_empty() {
                let length = usize::from(state.device.length).min(state.device.bytes.len());
                view.reference = state.device.bytes.get(..length).unwrap_or_default().to_vec();
            }
            if honest {
                snapshot(view, device, &state, &mut broken);
            }
            view.last = Some(state);
        }
        Ok(broken)
    }
}

/// A step a device that stopped, or a host that took the group closure, does not take.
fn standing(view: &View, device: usize, kind: cpb_event_kind, broken: &mut Vec<Broken>) {
    if view.standing == Standing::Stopped && TAKING.contains(&kind) {
        broken.push(Broken {
            property: "stopped_is_silent",
            expected: "a device that stopped takes no further step",
            observed: format!("device {device} reported {kind:?} after it stopped"),
        });
    }
    if view.standing == Standing::Closing && kind == cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED {
        broken.push(Broken {
            property: "closure_final",
            expected: "a device that took the group closure takes no other group state",
            observed: format!("device {device} accepted a group state after the group closure"),
        });
    }
    if view.standing == Standing::Closing && TAKING.contains(&kind) && !CLOSING_HOST_STEPS.contains(&kind) {
        broken.push(Broken {
            property: "closing_host_only_brings",
            expected: "a host that took the group closure only brings group members that fell behind",
            observed: format!("device {device} reported {kind:?} after it took the group closure"),
        });
    }
}

/// A group state a device reports accepting: newer than the one it held, approved by the group
/// owner.
fn group_state_accepted(
    view: &mut View,
    device: usize,
    number: u32,
    approved: &BTreeSet<u32>,
    broken: &mut Vec<Broken>,
) {
    if number <= view.accepted_number {
        broken.push(Broken {
            property: "no_rollback",
            expected: "a device accepts only a group state newer than the one it holds",
            observed: format!("device {device} accepted group state {number} after {}", view.accepted_number),
        });
    }
    view.accepted_number = number;
    if !approved.is_empty() && !approved.contains(&number) {
        broken.push(Broken {
            property: "only_owner",
            expected: "a device accepts only a group state the group owner approved",
            observed: format!("device {device} accepted group state {number}, which no tool approved"),
        });
    }
}

/// A session of another device a device reports holding: not its own, not of a copied key. The
/// transfers of the sender's earlier session end with it.
fn peer_session(view: &mut View, device: usize, peer: &[u8], broken: &mut Vec<Broken>) {
    if peer == view.reference.as_slice() {
        broken.push(Broken {
            property: "no_own_session",
            expected: "a device holds no session of its own as a session of another device",
            observed: format!("device {device} took a session of itself"),
        });
    }
    if view.copied.contains(peer) {
        broken.push(Broken {
            property: "nothing_from_copied",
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
            property: "nothing_from_copied",
            expected: "a device accepts nothing from a device whose key it holds evidence is copied",
            observed: format!("device {device} accepted {what} from a device whose key it knows copied"),
        });
    }
    if view.revoked.contains(peer) {
        broken.push(Broken {
            property: "mark_kept",
            expected: "a device accepts no packet from a device whose key the group state certificate it holds revokes",
            observed: format!("device {device} accepted {what} from a device whose key is revoked"),
        });
    }
    if view.suspended.contains(peer) {
        broken.push(Broken {
            property: "suspension_kept",
            expected: "a device accepts no packet from a sender its group state certificate suspends",
            observed: format!("device {device} accepted {what} from a suspended sender"),
        });
    }
}

/// The checks of one incoming setup packet or data packet a device accepted.
fn incoming(
    view: &mut View,
    device: usize,
    hosts: &BTreeSet<Vec<u8>>,
    packet: &Accepted<'_>,
    broken: &mut Vec<Broken>,
) {
    let Accepted { peer, transfer, numbers, opened } = *packet;
    let what = if opened { "a setup packet" } else { "a data packet" };
    let Some(&session) = view.held.get(peer) else {
        broken.push(Broken {
            property: "held_session",
            expected: "a device accepts a packet only from a session of the sender it holds in its own session",
            observed: format!("device {device} accepted {what} of transfer {transfer} from a device whose session it took in no event of this session"),
        });
        return;
    };
    let own_role_host = view.last.as_ref().is_some_and(|state| state.role == cpb_role::CPB_ROLE_HOST);
    if !view.ready && !own_role_host && !hosts.contains(peer) {
        broken.push(Broken {
            property: "state_first",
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
            property: "after_setup",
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
            property: "send_length",
            expected: "data is sent only in a transfer that was opened, numbered from 1 up to the length it declared",
            observed: format!(
                "device {device} accepted packet {number} of transfer {transfer}, declared {} packets long",
                transfer_view.length
            ),
        });
    }
    if !transfer_view.packets.insert(number) {
        broken.push(Broken {
            property: "at_most_once",
            expected: "a device accepts each packet at most once",
            observed: format!("device {device} accepted packet {number} of transfer {transfer} twice"),
        });
    }
    let count = u64::try_from(transfer_view.packets.len()).unwrap_or(u64::MAX);
    if count > transfer_view.length {
        broken.push(Broken {
            property: "length",
            expected: "a device accepts no more data packets of a transfer than its setup packet declared",
            observed: format!(
                "device {device} accepted {count} packets of transfer {transfer}, declared {}",
                transfer_view.length
            ),
        });
    }
    if count > transfer_view.limit {
        broken.push(Broken {
            property: "limit_below",
            expected: "a device accepts no more data packets of a transfer than its own limit",
            observed: format!(
                "device {device} accepted {count} packets of transfer {transfer} under a limit of {}",
                transfer_view.limit
            ),
        });
    }
    if end {
        transfer_view.end = Some(number);
    }
    if let Some(last) = transfer_view.end {
        if transfer_view.packets.iter().any(|packet| *packet > last) {
            broken.push(Broken {
                property: "end_is_last",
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
            property: "at_most_once",
            expected: "a device accepts each packet at most once",
            observed: format!(
                "device {device} accepted the setup packet of transfer {transfer} twice in one session of the sender"
            ),
        });
        if earlier.length != length {
            broken.push(Broken {
                property: "one_length",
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

/// The checks of one snapshot against the one before.
fn snapshot(view: &View, device: usize, state: &cpb_core_state, broken: &mut Vec<Broken>) {
    if state.group_state_number != 0 && state.role == cpb_role::CPB_ROLE_OUTSIDE {
        broken.push(Broken {
            property: "bind_first",
            expected: "a device that holds a group state knows its group",
            observed: format!(
                "device {device} holds group state {} and shows CPB_ROLE_OUTSIDE",
                state.group_state_number
            ),
        });
    }
    if state.ready && state.role != cpb_role::CPB_ROLE_MEMBER && state.role != cpb_role::CPB_ROLE_HOST {
        broken.push(Broken {
            property: "state_taken_by_member",
            expected: "a device holds a group state certificate only of a group state that names it",
            observed: format!("device {device} is ready with role {:?}", state.role),
        });
    }
    if state.group_state_number != 0 && view.state_epoch > state.epoch {
        broken.push(Broken {
            property: "held_epoch",
            expected: "a device holds a group state of the epoch it holds or of an earlier one",
            observed: format!(
                "device {device} holds epoch {} and accepted a group state of epoch {}",
                state.epoch, view.state_epoch
            ),
        });
    }
    let Some(before) = view.last.as_ref() else {
        return;
    };
    if state.group_state_number < before.group_state_number {
        broken.push(Broken {
            property: "no_rollback",
            expected: "the group state a device holds never goes back",
            observed: format!(
                "device {device}: group state {} then {}",
                before.group_state_number, state.group_state_number
            ),
        });
    }
    if state.epoch < before.epoch {
        broken.push(Broken {
            property: "no_way_back",
            expected: "the epoch a device holds never goes back",
            observed: format!("device {device}: epoch {} then {}", before.epoch, state.epoch),
        });
    }
    let same_state = state.group_state_number == before.group_state_number;
    if same_state && state.group_state_number != 0 && state.host_number < before.host_number {
        broken.push(Broken {
            property: "cstate_no_rollback",
            expected: "the number of the group state certificate a device holds for its group state never goes back",
            observed: format!(
                "device {device}, group state {}: host number {} then {}",
                state.group_state_number, before.host_number, state.host_number
            ),
        });
    }
}

impl Observer for Oracle {
    fn after_step(&mut self, world: &mut World) -> Result<(), String> {
        let mut broken = self.snapshots(world)?;
        broken.extend(self.read_history(world));
        let Some(first) = broken.into_iter().next() else {
            return Ok(());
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
        Err(format!("{}: the bus model's property {} does not hold: {}", self.test, first.property, first.observed))
    }
}

/// Puts an oracle for `test` into the world, unless it has one.
pub fn ensure_oracle(world: &mut World, test: &str) {
    if world.observer.is_none() {
        world.observer = Some(Box::new(Oracle::new(test)));
    }
}
