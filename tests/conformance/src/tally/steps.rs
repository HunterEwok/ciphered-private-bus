// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the counts of a run are made of: the messages under way, with their senders, what each device shows of
//! itself and of the others (`cpb_core_get_state`, `cpb_core_get_peer`), and what happened between two looks at the
//! world.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::Destination;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_core_state, cpb_message_kind, cpb_peer_state, cpb_role, cpb_status};

use crate::observe::own_announcement;
use crate::states::message_kind;

/// What a device shows of another one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PeerLook {
    /// The boot count of the session it holds of it; 0 if it holds none.
    pub(super) boot_count: u32,
    pub(super) may_send_to: bool,
    pub(super) may_receive_from: bool,
    /// It holds the display name of it.
    pub(super) has_a_name: bool,
}

/// What a device shows of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Look {
    pub(super) reference: Vec<u8>,
    pub(super) role: cpb_role,
    pub(super) boot_count: u32,
    /// The epoch and the number of its group state.
    pub(super) group_state: (u16, u32),
    /// The key reference of the host that its group state names.
    pub(super) host: Option<Vec<u8>>,
    pub(super) peers: BTreeMap<Vec<u8>, PeerLook>,
}

fn reference_of(key: &cpb_sys::cpb_key_reference) -> Vec<u8> {
    key.bytes.get(..usize::from(key.length)).unwrap_or_default().to_vec()
}

impl Look {
    fn new(state: &cpb_core_state, peers: impl IntoIterator<Item = cpb_peer_state>) -> Self {
        let mut host = None;
        let mut shown = |peer: cpb_peer_state| {
            if peer.is_host {
                host = Some(reference_of(&peer.device));
            }
            let look = PeerLook {
                boot_count: peer.boot_count,
                may_send_to: peer.may_send_to,
                may_receive_from: peer.may_receive_from,
                has_a_name: peer.display_name.length != 0,
            };
            (reference_of(&peer.device), look)
        };
        let peers = peers.into_iter().map(&mut shown).collect();
        Self {
            reference: reference_of(&state.device),
            role: state.role,
            boot_count: state.boot_count,
            group_state: (state.epoch, state.group_state_number),
            host,
            peers,
        }
    }

    pub(super) const fn is_host(&self) -> bool {
        matches!(
            self.role,
            cpb_role::CPB_ROLE_HOST
                | cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
                | cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE
        )
    }

    /// Whether it takes part in a group: it is in one or on its way there, and has not stopped.
    pub(super) const fn takes_part(&self) -> bool {
        !matches!(self.role, cpb_role::CPB_ROLE_OUTSIDE | cpb_role::CPB_ROLE_STOPPED)
    }
}

/// What the device at `position` shows; none without power or before its core has a state to show.
fn look_at(world: &mut World, position: usize) -> Option<Look> {
    let device = world.devices.get_mut(position)?;
    if !device.gives_a_state() {
        return None;
    }
    let state = device.state().ok()?;
    let peers: Vec<cpb_peer_state> = (0..state.peer_count)
        .filter_map(|place| device.peer(place).ok().filter(|(call, _)| call.is_ok()).map(|(_, peer)| peer))
        .collect();
    Some(Look::new(&state, peers))
}

/// A message that a device put in flight.
#[derive(Clone, Debug)]
pub(super) struct Message {
    /// Its kind, or 0 for one that is not in the format.
    pub(super) kind: u32,
    /// The core device that sent it, if one did.
    pub(super) from: Option<usize>,
    /// The key reference of its sender, a captured one too.
    pub(super) sender: Option<Vec<u8>>,
    /// The key reference it is for, if it is for one device.
    pub(super) to: Option<Vec<u8>>,
    /// It holds an addressed session announcement of its sender.
    pub(super) is_an_answer: bool,
}

impl Message {
    fn of(world: &World, envelope: &Envelope, looks: &[Option<Look>]) -> Self {
        let (from, sender) = match envelope.from {
            Participant::Device(device) => {
                let look = looks.get(device).and_then(Option::as_ref);
                (Some(device), look.map(|look| look.reference.clone()))
            }
            Participant::Captured(place) => (None, world.captured.get(place).map(|slot| slot.key_reference.clone())),
            _ => (None, None),
        };
        let to = match &envelope.destination {
            Destination::Device { key_reference, .. } => Some(key_reference.clone()),
            _ => None,
        };
        let own = sender.as_ref().and_then(|reference| own_announcement(&envelope.bytes, reference));
        Self {
            kind: message_kind(&envelope.bytes).map_or(0, |kind| kind.0),
            from,
            to,
            is_an_answer: own == Some(cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT),
            sender,
        }
    }
}

/// Something that happened to a core device, or that the network did with its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Act {
    /// It was given a message with this number.
    Given {
        to: usize,
        id: u64,
        is_taken: bool,
    },
    /// The network lost one.
    Lost {
        id: u64,
    },
    /// It put one in flight.
    Sent {
        from: usize,
        id: u64,
    },
    PowerLost {
        device: usize,
    },
    Called {
        device: usize,
        function: &'static str,
        status: cpb_status,
    },
    /// A store request was answered.
    Stored {
        device: usize,
        kind: u32,
        written: bool,
    },
}

/// What the world went through since it was last looked at.
#[derive(Debug, Default)]
pub(super) struct Steps {
    read: usize,
    seen: usize,
    pub(super) looks: Vec<Option<Look>>,
    pub(super) messages: BTreeMap<u64, Message>,
    /// The kind of the record of each store request, by the device and the number of the request.
    asked: BTreeMap<(usize, u32), u32>,
}

/// What came of one look at the world.
#[derive(Debug, Default)]
pub(super) struct Step {
    /// Where in the history it begins.
    pub(super) from: usize,
    pub(super) acts: Vec<Act>,
    /// The copies the network made, each with the message it is of.
    pub(super) copies: Vec<(u64, u64)>,
}

impl Steps {
    /// From here on; what came before is not read.
    pub(super) fn begin(world: &mut World) -> Self {
        let looks = (0..world.devices.len()).map(|device| look_at(world, device)).collect();
        Self { read: world.mark(), seen: world.seen.len(), looks, ..Self::default() }
    }

    /// Looks at the world after a step; the looks are then those of now.
    pub(super) fn next(&mut self, world: &mut World) -> Step {
        let from = self.read;
        let touched: BTreeSet<usize> = world
            .history
            .get(from..)
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| match entry.participant {
                Participant::Device(device) => Some(device),
                _ => None,
            })
            .collect();
        // The key reference of a device does not change, so that of a new one is known from now on.
        self.looks.resize(world.devices.len(), None);
        let now: Vec<(usize, Option<Look>)> =
            touched.into_iter().map(|device| (device, look_at(world, device))).collect();
        for (device, look) in &now {
            if let Some(place) = self.looks.get_mut(*device).filter(|place| place.is_none()) {
                place.clone_from(look);
            }
        }
        for envelope in world.seen.get(self.seen..).unwrap_or_default() {
            self.messages.insert(envelope.id, Message::of(world, envelope, &self.looks));
        }
        self.seen = world.seen.len();
        let mut step = Step { from, ..Step::default() };
        for entry in world.history.get(from..).unwrap_or_default() {
            self.read_entry(entry, &mut step);
        }
        self.read = world.mark();
        for (device, look) in now {
            if let Some(place) = self.looks.get_mut(device) {
                *place = look;
            }
        }
        step
    }

    fn read_entry(&mut self, entry: &Entry, step: &mut Step) {
        match (entry.participant, &entry.happening) {
            (_, Happening::Dropped { id }) => step.acts.push(Act::Lost { id: *id }),
            (_, Happening::Repeated { id, copied }) => {
                if let Some(message) = self.messages.get(copied).cloned() {
                    self.messages.insert(*id, message);
                }
                step.copies.push((*id, *copied));
            }
            (Participant::Device(device), happening) => step.acts.extend(match happening {
                Happening::Delivered { id, call } => Some(Act::Given { to: device, id: *id, is_taken: call.is_ok() }),
                Happening::Sent { id, .. } => Some(Act::Sent { from: device, id: *id }),
                Happening::PowerLost => Some(Act::PowerLost { device }),
                Happening::Call(call) => Some(Act::Called { device, function: call.function, status: call.status }),
                Happening::StoreAsked { store_id, name, .. } => {
                    self.asked.insert((device, *store_id), name.kind);
                    None
                }
                Happening::Stored { store_id, written } => {
                    self.asked.remove(&(device, *store_id)).map(|kind| Act::Stored { device, kind, written: *written })
                }
                _ => None,
            }),
            _ => {}
        }
    }

    /// What the device at `position` shows, if it takes part in a group.
    pub(super) fn look(&self, position: usize) -> Option<&Look> {
        self.looks.get(position)?.as_ref().filter(|look| look.takes_part())
    }
}
