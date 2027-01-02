// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Every transfer that ends before its last packet is told once (api.md 3.3, 6.1, A.2): a device reports
//! `CPB_EVENT_TRANSFER_ENDED` of each transfer that it has open before `CPB_EVENT_SESSION_STARTED` of its next session
//! and before `CPB_EVENT_STOPPED`, of none twice, and nothing after it has stopped.
//!
//! An application can be slow: an event that it takes now may be older than its last command. So only the transfers
//! that were open when it had taken every event have to end before the next session, while none can be opened after a
//! stop. A transfer whose last packet was sent or came may end without a word, and so may one that comes in once every
//! packet up to the limit of the receiver came.
//!
//! A layer above the core, such as the application protocols, opens transfers of its own with calls that the history
//! does not hold. So of a device with one, a transfer that it sends may end though none was seen to open, but each
//! number once until the numbers begin again: with a session of either side and with a group state (api.md 6.1).

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::Participant;
use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::world::{Entry, Happening, TransferStep};
use cpb_sys::{cpb_event_kind, cpb_transfer_direction};

use crate::owed::Finding;

const SECTION: &str = "api.md 3.3, 6.1, 6.2, A.2";
/// In the numbers of `CPB_EVENT_TRANSFER_OPENED`: the declared length.
const OPENED_LENGTH: usize = 0;
/// In the same numbers: the limit of the receiver, above which it accepts no packet.
const OPENED_LIMIT: usize = 1;
/// In the numbers of `CPB_EVENT_PACKET_ACCEPTED`: whether the packet is marked last.
const ACCEPTED_END: usize = 1;

/// A transfer as one device names it: the other device, its own side and the number. Each session numbers anew.
type Name = (Vec<u8>, u32, u32);

/// The transfers of one name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Named {
    /// Begun, and neither ended nor at their last packet.
    open: usize,
    /// At their last packet.
    whole: usize,
    /// Of the open ones, those that were open when the application had taken every event.
    due: usize,
    /// The data packets still to come of one that comes in.
    missing: u64,
}

impl Named {
    /// One of the open ones is open no longer; false if there was none.
    fn closes(&mut self) -> bool {
        let was_open = self.open > 0;
        self.open = self.open.saturating_sub(1);
        self.due = self.due.saturating_sub(1);
        was_open
    }

    fn comes_to_its_last_packet(&mut self) {
        if self.closes() {
            self.whole = self.whole.saturating_add(1);
        }
    }

    /// Its end is told; false if none of the name is left to end.
    fn ends(&mut self) -> bool {
        let was_whole = self.whole > 0;
        if self.closes() {
            return true;
        }
        self.whole = self.whole.saturating_sub(1);
        was_whole
    }
}

/// What one device has open since its core began.
#[derive(Clone, Debug, Default)]
struct Device {
    transfers: BTreeMap<Name, Named>,
    has_stopped: bool,
    /// A layer above the core opens transfers too.
    has_a_layer: bool,
    /// The transfers that it sent and whose end was told, since their numbers last began again.
    ended: BTreeSet<Name>,
}

impl Device {
    /// What the event says otherwise than the text.
    fn reports(&mut self, event: &Event) -> Option<(&'static str, String)> {
        if self.has_stopped {
            return Some((
                "a device that has reported CPB_EVENT_STOPPED reports nothing more",
                format!("{:?}", event.kind),
            ));
        }
        match event.kind {
            cpb_event_kind::CPB_EVENT_SESSION_STARTED => {
                self.ended.clear();
                let untold: usize = self.transfers.values().map(|named| named.due).sum();
                (untold > 0).then(|| {
                    (
                        "a device reports CPB_EVENT_TRANSFER_ENDED of every transfer of its session before \
                         CPB_EVENT_SESSION_STARTED of the next one",
                        format!("{untold} ends not reported"),
                    )
                })
            }
            cpb_event_kind::CPB_EVENT_STOPPED => {
                self.has_stopped = true;
                let untold: usize = self.transfers.values().map(|named| named.open).sum();
                (untold > 0).then(|| {
                    (
                        "a device that stops for good reports CPB_EVENT_TRANSFER_ENDED of every transfer that it has \
                         open before CPB_EVENT_STOPPED",
                        format!("{untold} ends not reported"),
                    )
                })
            }
            cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED => {
                self.ended.clear();
                None
            }
            cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED => {
                if let EventDetail::Device { device, .. } = &event.detail {
                    self.ended.retain(|(peer, ..)| peer != device);
                }
                None
            }
            _ => self.reports_of_a_transfer(event),
        }
    }

    fn reports_of_a_transfer(&mut self, event: &Event) -> Option<(&'static str, String)> {
        let EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } = &event.detail else {
            return None;
        };
        let name = (peer.clone(), *direction, *transfer_number);
        let is_of_the_layer = event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED
            && *direction == cpb_transfer_direction::CPB_TRANSFER_OUTGOING.0
            && self.ended.insert(name.clone())
            && self.has_a_layer;
        let named = self.transfers.entry(name).or_default();
        let number = |place: usize| numbers.get(place).copied().unwrap_or_default();
        match event.kind {
            cpb_event_kind::CPB_EVENT_TRANSFER_OPENED => {
                named.open = named.open.saturating_add(1);
                named.missing = number(OPENED_LENGTH).min(number(OPENED_LIMIT));
            }
            cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED => {
                named.missing = named.missing.saturating_sub(1);
                if number(ACCEPTED_END) != 0 || named.missing == 0 {
                    named.comes_to_its_last_packet();
                }
            }
            cpb_event_kind::CPB_EVENT_TRANSFER_ENDED if !named.ends() && !is_of_the_layer => {
                return Some((
                    "a device reports CPB_EVENT_TRANSFER_ENDED once, and only of a transfer that was open",
                    format!("the end of transfer {transfer_number}, direction {direction}, which is not open"),
                ));
            }
            _ => {}
        }
        None
    }

    fn commands(&mut self, receiver: &[u8], number: u32, step: TransferStep) {
        let name = (receiver.to_vec(), cpb_transfer_direction::CPB_TRANSFER_OUTGOING.0, number);
        let named = self.transfers.entry(name).or_default();
        match step {
            TransferStep::Opened => named.open = named.open.saturating_add(1),
            TransferStep::LastPacketSent => named.comes_to_its_last_packet(),
            TransferStep::Cancelled => {
                let _ = named.closes();
            }
        }
    }
}

/// The oracle's memory of the transfers of every device whose core it saw begin.
#[derive(Clone, Debug, Default)]
pub struct EndsTold {
    devices: BTreeMap<usize, Device>,
    first: Option<Finding>,
}

impl EndsTold {
    /// Looks at the `entries` of a step.
    pub fn sees(&mut self, entries: &[Entry]) {
        for entry in entries {
            let Participant::Device(position) = entry.participant else { continue };
            match &entry.happening {
                Happening::Places(_) => {
                    self.devices.insert(position, Device::default());
                }
                Happening::PowerLost => self.forgets(position),
                Happening::Layer(_) => {
                    if let Some(device) = self.devices.get_mut(&position) {
                        device.has_a_layer = true;
                    }
                }
                Happening::Event(event) => {
                    let wrong = self.devices.get_mut(&position).and_then(|device| device.reports(event));
                    if let (None, Some((expected, observed))) = (&self.first, wrong) {
                        let observed = format!("device {position}: {observed}");
                        self.first = Some(Finding { section: SECTION, expected, observed });
                    }
                }
                Happening::OutgoingTransfer { receiver, number, step } => {
                    if let Some(device) = self.devices.get_mut(&position) {
                        device.commands(receiver, *number, *step);
                    }
                }
                _ => {}
            }
        }
    }

    /// The application of a device has taken every event.
    pub fn rests(&mut self, device: usize) {
        for named in self.devices.get_mut(&device).into_iter().flat_map(|device| device.transfers.values_mut()) {
            named.due = named.open;
        }
    }

    /// Forgets a device whose core is gone.
    pub fn forgets(&mut self, device: usize) {
        self.devices.remove(&device);
    }

    /// What a device first did otherwise than the text says, once.
    pub fn finding(&mut self) -> Option<Finding> {
        self.first.take()
    }
}

#[cfg(test)]
mod tests {
    use cpb_simulator::Participant;
    use cpb_simulator::interface::{Event, EventDetail};
    use cpb_simulator::world::{Entry, Happening, TransferStep};
    use cpb_sys::{cpb_event_kind, cpb_transfer_direction};

    use super::EndsTold;

    const DEVICE: usize = 0;
    const PEER: &[u8] = b"peer";
    const NUMBER: u32 = 1;
    const PLACES: u32 = 8;
    /// The length of a transfer that comes in.
    const TWO_PACKETS: u64 = 2;

    fn entry(happening: Happening) -> Entry {
        Entry { time: 0, participant: Participant::Device(DEVICE), happening }
    }

    fn step(step: TransferStep) -> Entry {
        entry(Happening::OutgoingTransfer { receiver: PEER.to_vec(), number: NUMBER, step })
    }

    fn of_transfer(kind: cpb_event_kind, direction: cpb_transfer_direction, numbers: &[u64]) -> Entry {
        let detail = EventDetail::Transfer {
            peer: PEER.to_vec(),
            direction: direction.0,
            transfer_number: NUMBER,
            numbers: numbers.to_vec(),
            payload: Vec::new(),
        };
        entry(Happening::Event(Event { kind, state_version: 0, detail }))
    }

    fn plain(kind: cpb_event_kind) -> Entry {
        entry(Happening::Event(Event { kind, state_version: 0, detail: EventDetail::None }))
    }

    fn ended() -> Entry {
        of_transfer(cpb_event_kind::CPB_EVENT_TRANSFER_ENDED, cpb_transfer_direction::CPB_TRANSFER_OUTGOING, &[0])
    }

    /// Whether the oracle finds nothing wrong, with a rest after the first `before` entries.
    fn is_right(entries: &[Entry], before: usize) -> bool {
        let mut told = EndsTold::default();
        told.sees(&[entry(Happening::Places(PLACES))]);
        let (first, later) = entries.split_at(before);
        told.sees(first);
        told.rests(DEVICE);
        told.sees(later);
        told.finding().is_none()
    }

    #[test]
    fn an_open_transfer_ends_once_before_a_stop() {
        let stopped = || plain(cpb_event_kind::CPB_EVENT_STOPPED);
        assert!(is_right(&[step(TransferStep::Opened), ended(), stopped()], 1));
        assert!(!is_right(&[step(TransferStep::Opened), stopped()], 1));
        assert!(!is_right(&[step(TransferStep::Opened), ended(), ended()], 1));
        assert!(!is_right(&[step(TransferStep::Opened), stopped(), ended()], 1));
        assert!(!is_right(&[stopped(), plain(cpb_event_kind::CPB_EVENT_READY)], 1));
    }

    #[test]
    fn a_transfer_of_the_layer_above_ends_once_in_a_session() {
        let layer = || entry(Happening::Layer(String::new()));
        let started = || plain(cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        assert!(!is_right(&[ended()], 0), "no layer and no transfer");
        assert!(is_right(&[layer(), ended(), started(), ended()], 1), "one in each session");
        let changed = || plain(cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        assert!(is_right(&[layer(), changed(), ended(), changed(), ended()], 1), "one in each group state");
        let restarted = |peer: &[u8]| {
            let detail = EventDetail::Device { device: peer.to_vec(), display_name: Vec::new(), suspended: false };
            let kind = cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED;
            entry(Happening::Event(Event { kind, state_version: 0, detail }))
        };
        assert!(is_right(&[layer(), ended(), restarted(PEER), ended()], 1), "one in each session of the other side");
        assert!(!is_right(&[layer(), ended(), restarted(b"another"), ended()], 1), "another device began a session");
        assert!(!is_right(&[layer(), ended(), ended()], 1), "told twice");
        assert!(!is_right(&[layer(), step(TransferStep::Opened), ended(), ended()], 1), "one of the application");
    }

    #[test]
    fn a_transfer_given_up_or_at_its_last_packet_needs_no_end() {
        for last in [TransferStep::LastPacketSent, TransferStep::Cancelled] {
            assert!(is_right(&[step(TransferStep::Opened), step(last), plain(cpb_event_kind::CPB_EVENT_STOPPED)], 2));
        }
    }

    #[test]
    fn a_transfer_opened_while_events_wait_may_belong_to_the_next_session() {
        let started = || plain(cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        assert!(!is_right(&[step(TransferStep::Opened), started()], 1));
        assert!(is_right(&[step(TransferStep::Opened), started()], 0));
    }

    #[test]
    fn a_transfer_that_comes_in_is_open_until_it_is_whole() {
        let incoming = cpb_transfer_direction::CPB_TRANSFER_INCOMING;
        let opened = || of_transfer(cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, incoming, &[TWO_PACKETS, TWO_PACKETS]);
        let accepted = |number: u64| of_transfer(cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED, incoming, &[number, 0]);
        let stopped = || plain(cpb_event_kind::CPB_EVENT_STOPPED);
        assert!(!is_right(&[opened(), accepted(1), stopped()], 2));
        assert!(is_right(&[opened(), accepted(1), accepted(TWO_PACKETS), stopped()], 2));
    }
}
