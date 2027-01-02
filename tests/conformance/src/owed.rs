// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device has to take. The oracle of the bus model says what a device must not do, and a device that
//! discards every packet keeps to all of that. This part of it holds a device to the rows of the text that say
//! "takes it": a setup packet or a data packet of an honest sender, given for the first time and unchanged, is
//! accepted (`CPB_EVENT_TRANSFER_OPENED`, `CPB_EVENT_PACKET_ACCEPTED`), in whatever order the network brings
//! it (format 9.5, 9.13, C.3).
//!
//! A packet is owed only where the interface shows that every condition of the text holds:
//!
//! - both devices are in the sessions in which the packet was sent, and one of them has opened a packet of the
//!   other in their pipe, so that both hold its keys (format 7.2, 10.2);
//! - both hold a group state certificate of the same group state, and none holds the other back (6.7, 7.3);
//! - the receiver has the line of the sender without a line packet, since one of the two is the host, or has
//!   taken a packet of a transfer of that sender before in that group state (7.4, 7.5, 9.13);
//! - the receiver did not take the same packet before from another message: it takes each once (9.5);
//! - the receiver has room for one more transfer, whatever became of those before, and its application raised no
//!   threshold and changed no limit (9.5; api.md 6.1, 6.2).

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::device::Call;
use cpb_simulator::interface::{Event, EventDetail};
use cpb_simulator::world::{Entry, Happening, SETUP_PACKET_NUMBER, TransferPacket};
use cpb_simulator::{Participant, World};
use cpb_sys::{
    cpb_event_kind, cpb_record_kind, cpb_status, cpb_stop_reason, cpb_transfer_direction, cpb_transfer_end_reason,
};

/// The functions that send in a transfer; a device that a step only sent with is where it was before.
const OPEN_TRANSFER: &str = "cpb_core_open_transfer";
const SENDING: [&str; 2] = [OPEN_TRANSFER, "cpb_core_send_data"];
/// The function that starts a device.
const START_SESSION: &str = "cpb_core_start_session";
const HANDLE_TIMEOUT: &str = "cpb_core_handle_timeout";
/// The call with which the application answers a store request.
pub(crate) const CONFIRM_STORE: &str = "cpb_core_confirm_store";
/// The functions by which an application changes what its core accepts.
const CHANGING: [&str; 3] = ["cpb_core_forget_transfers", "cpb_core_forget_packets", "cpb_core_set_receive_limit"];
/// The events after which the transfers of a device, its pipes or its certificate are no longer those before.
const ENDING: [cpb_event_kind; 4] = [
    cpb_event_kind::CPB_EVENT_SESSION_STARTED,
    cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
    cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
    cpb_event_kind::CPB_EVENT_STOPPED,
];
/// In the numbers of `CPB_EVENT_TRANSFER_OPENED`: the declared length, then the receiver's limit.
const OPENED_LENGTH: usize = 0;
const OPENED_LIMIT: usize = 1;
/// In the numbers of `CPB_EVENT_PACKET_ACCEPTED`: the packet number.
const ACCEPTED_NUMBER: usize = 0;
/// In the numbers of `CPB_EVENT_TRANSFER_ENDED`: why it ended.
const ENDED_REASON: usize = 0;

/// What a snapshot shows of another device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerShown {
    /// The boot count of the session held of it.
    pub boot_count: u32,
    /// It is the host.
    pub is_host: bool,
    /// It is suspended, its key is revoked or known to be copied.
    pub is_held_back: bool,
}

/// What a snapshot shows of a device that is a group member or the host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// Its key reference.
    pub reference: Vec<u8>,
    /// The boot count of its session.
    pub boot_count: u32,
    /// It is the host.
    pub is_host: bool,
    /// Its epoch, and the number of the group state it holds.
    pub group_state: (u16, u32),
    /// It holds a group state certificate of that group state.
    pub is_ready: bool,
    /// The devices whose sessions it holds.
    pub peers: BTreeMap<Vec<u8>, PeerShown>,
    /// When it is next told the time.
    pub deadline: Option<u64>,
    /// The host suspended it, it waits for its application, or its application takes or gives more than the
    /// test says.
    pub is_held_up: bool,
    /// The transfers it has room for.
    pub places: usize,
    /// The packet numbers of a transfer it remembers.
    pub window: u64,
}

/// One session of a device: its key reference and the boot count.
type Session = (Vec<u8>, u32);

/// The two sessions of a pipe, in the order of the key references.
fn pipe(one: Session, other: Session) -> (Session, Session) {
    if one <= other { (one, other) } else { (other, one) }
}

/// Where the sender of a packet stood when it sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sent {
    packet: TransferPacket,
    sender: Session,
    receiver: Session,
    group_state: (u16, u32),
    is_host_among_them: bool,
}

/// A transfer whose setup packet a device took.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Taken {
    sender_boot_count: u32,
    /// No packet above this number is accepted.
    limit: u64,
    /// The data packets accepted, by their numbers.
    packets: BTreeSet<u64>,
    /// A key revocation ended it, and it does not go on once the host lifts the revocation (format 6.7).
    has_ended: bool,
}

impl Taken {
    /// The highest packet number accepted.
    fn highest(&self) -> u64 {
        self.packets.last().copied().unwrap_or_default()
    }
}

/// What a device took since its session, its group state or its power last ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Transfers {
    /// The transfers taken, by the key reference of the sender and the transfer number.
    taken: BTreeMap<(Vec<u8>, u32), Taken>,
    /// How many it opened itself.
    opened: usize,
    /// Its application raised a threshold or changed a limit.
    is_changed: bool,
    /// The devices whose keys it reported revoked.
    revoked: BTreeSet<Vec<u8>>,
}

/// What a device did otherwise than the text says with a message it was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The section.
    pub section: &'static str,
    /// What the text expects.
    pub expected: &'static str,
    /// What the device did.
    pub observed: String,
}

/// The packets devices owe to take, from the start of a run.
#[derive(Clone, Debug, Default)]
pub struct Owed {
    before: BTreeMap<usize, Shown>,
    now: BTreeMap<usize, Shown>,
    sent: BTreeMap<u64, Sent>,
    /// The number of the message after the last one looked for in `World::transfer_packets`.
    next_message: u64,
    /// The numbers of the copies the network made, with the message each is a copy of.
    copies: BTreeMap<u64, u64>,
    given: BTreeSet<(usize, u64)>,
    pipes: BTreeSet<(Session, Session)>,
    transfers: BTreeMap<usize, Transfers>,
    /// The devices whose session ended and that have not begun another.
    without_a_session: BTreeSet<usize>,
    count: usize,
    /// How many of the other packets given to an honest device each condition kept from being owed.
    reasons: BTreeMap<&'static str, usize>,
}

impl Owed {
    /// How many packets a device had to take so far.
    #[must_use]
    pub fn count(&self) -> usize {
        self.count
    }

    /// The first condition that did not show, for each packet given that no device had to take: how many packets
    /// each condition kept from being owed.
    #[must_use]
    pub fn not_owed(&self) -> &BTreeMap<&'static str, usize> {
        &self.reasons
    }

    /// What each device showed before this step, and what it shows after it.
    #[must_use]
    pub fn snapshots(&self) -> (&BTreeMap<usize, Shown>, &BTreeMap<usize, Shown>) {
        (&self.before, &self.now)
    }

    /// The snapshots of the step before stay, and those of this one follow.
    pub fn begin_snapshots(&mut self) {
        self.before = std::mem::take(&mut self.now);
    }

    /// What `device` shows after this step, unless it is no group member and no host.
    pub fn shows(&mut self, device: usize, shown: Shown) {
        self.now.insert(device, shown);
    }

    /// Looks at the `entries` of a step, after its snapshots; `is_honest` tells the devices whose keys no
    /// adversary holds.
    pub fn after_step(
        &mut self,
        world: &World,
        entries: &[Entry],
        is_honest: impl Fn(usize) -> bool,
    ) -> Option<Finding> {
        let mut first = None;
        let mut busy = BTreeSet::new();
        for (place, entry) in entries.iter().enumerate() {
            if let Happening::Repeated { id, copied } = entry.happening {
                let original = self.copies.get(&copied).copied().unwrap_or(copied);
                self.copies.insert(id, original);
            }
            let Participant::Device(device) = entry.participant else { continue };
            if let Happening::Delivered { id, .. } = &entry.happening {
                let after = entries.get(place.saturating_add(1)..).unwrap_or_default();
                let is_alone = !busy.contains(&device) && is_honest(device);
                let not_taken = self.given(world, (device, *id), entry, after, is_alone);
                first = first.or(not_taken);
            }
            if matches!(entry.happening, Happening::Delivered { .. } | Happening::Call(_) | Happening::PowerLost) {
                busy.insert(device);
            }
            self.transfers_of(device, entry);
        }
        self.keep_pipes(entries, &busy);
        self.keep_sent(world, entries, is_honest);
        first
    }

    /// A message given to a device: what is not as the text says, if the device had to take it.
    fn given(
        &mut self,
        world: &World,
        (device, message): (usize, u64),
        entry: &Entry,
        after: &[Entry],
        is_alone: bool,
    ) -> Option<Finding> {
        let original = self.copies.get(&message).copied().unwrap_or(message);
        let sent = self.sent.get(&original)?.clone();
        let is_first = self.given.insert((device, original));
        let is_unchanged = !world.changed.contains(&message) && !world.changed.contains(&original);
        let reason = if is_first && is_unchanged && is_alone {
            self.why_not_owed(device, &sent, entry.time)
        } else {
            Some("given again, changed or beside another step")
        };
        if let Some(reason) = reason {
            let packets = self.reasons.entry(reason).or_default();
            *packets = packets.saturating_add(1);
            return None;
        }
        self.count = self.count.saturating_add(1);
        let participant = entry.participant;
        let followed = what_followed(after, participant);
        if followed.iter().any(|later| takes(&later.happening, &sent)) {
            return None;
        }
        let TransferPacket { sender, transfer_number, packet_number, .. } = sent.packet;
        let status = match &entry.happening {
            Happening::Delivered { call, .. } => format!("{:?}", call.status),
            _ => String::new(),
        };
        let checks: Vec<_> = followed
            .iter()
            .filter_map(|later| match &later.happening {
                Happening::Log(log) => Some(log.check),
                _ => None,
            })
            .collect();
        let (what, expected) = if packet_number == SETUP_PACKET_NUMBER {
            (
                "the setup packet".to_owned(),
                "a device takes a setup packet that a sender its group state permits sent to its session in the group \
                 state both hold, whichever packets came before it: CPB_EVENT_TRANSFER_OPENED",
            )
        } else {
            (
                format!("data packet {packet_number}"),
                "a device takes each data packet of a transfer whose setup packet it took, within the length and its \
                 limit, in any order: CPB_EVENT_PACKET_ACCEPTED",
            )
        };
        let observed = format!(
            "device {device} did not take {what} of transfer {transfer_number} of device {sender}, message \
             {original}: {status}, checks {checks:?}"
        );
        Some(Finding { section: "format 9.5, 9.13, C.3", expected, observed })
    }

    /// The first condition that the interface does not show of `device`, as it was after the step before: with
    /// none, it has to take the packet.
    fn why_not_owed(&self, device: usize, sent: &Sent, time: u64) -> Option<&'static str> {
        let (Some(before), Some(now)) = (self.before.get(&device), self.now.get(&device)) else {
            return Some("the receiver is in no group");
        };
        let sender = before.peers.get(&sent.sender.0).filter(|peer| peer.boot_count == sent.sender.1);
        let is_same_session = before.reference == sent.receiver.0
            && before.boot_count == sent.receiver.1
            && now.boot_count == before.boot_count;
        let of_the_devices = [
            // The write of the next boot count failed: the snapshot still shows the session before (api.md 5.2).
            (!self.without_a_session.contains(&device), "the receiver began no session after the last one"),
            (is_same_session, "another session of the receiver"),
            (before.deadline.is_none_or(|deadline| deadline > time), "a deadline of the receiver has come"),
            (sender.is_some(), "the receiver holds another session of the sender, or none"),
            (sender.is_none_or(|peer| !peer.is_held_back), "the sender is held back"),
            (before.is_ready, "the receiver has no certificate"),
            (
                // An application can grow slow between the step before and the delivery.
                !before.is_held_up && !now.is_held_up,
                "the receiver is suspended or waits for its application",
            ),
            (before.group_state == sent.group_state, "the two hold different group states"),
            (self.pipes.contains(&pipe(sent.sender.clone(), sent.receiver.clone())), "no packet opened in the pipe"),
        ];
        if let Some((_, reason)) = of_the_devices.into_iter().find(|(is_shown, _)| !is_shown) {
            return Some(reason);
        }
        let none = Transfers::default();
        let transfers = self.transfers.get(&device).unwrap_or(&none);
        let of_the_sender = |sender: &[u8], taken: &Taken| {
            sender == sent.sender.0.as_slice() && taken.sender_boot_count == sent.sender.1
        };
        let holds_the_line =
            sent.is_host_among_them || transfers.taken.iter().any(|((sender, _), taken)| of_the_sender(sender, taken));
        let number = u64::from(sent.packet.packet_number);
        let key = (sent.sender.0.clone(), sent.packet.transfer_number);
        let is_setup = sent.packet.packet_number == SETUP_PACKET_NUMBER;
        let has_a_place = transfers.taken.len().saturating_add(transfers.opened) < before.places;
        let is_within = |taken: &Taken| {
            !taken.has_ended
                && taken.sender_boot_count == sent.sender.1
                && number <= taken.limit
                && number.saturating_add(before.window) > taken.highest()
        };
        // The same packet may come once more in another message (format 9.5).
        let was_taken = transfers.taken.get(&key).is_some_and(|taken| {
            taken.sender_boot_count == sent.sender.1 && (is_setup || taken.packets.contains(&number))
        });
        let of_the_transfer = [
            (!was_taken, "the receiver took this packet before"),
            (!transfers.is_changed, "the application of the receiver changed what it takes"),
            (holds_the_line, "the receiver may lack the line of the sender"),
            (!is_setup || has_a_place, "the receiver may have no place"),
            (
                is_setup || transfers.taken.get(&key).is_some_and(is_within),
                "no setup packet taken before, a transfer ended by a key revocation or a number outside the limits",
            ),
        ];
        of_the_transfer.into_iter().find(|(is_shown, _)| !is_shown).map(|(_, reason)| reason)
    }

    /// What an entry of the history changes in the transfers of a device.
    fn transfers_of(&mut self, device: usize, entry: &Entry) {
        let shown = self.now.get(&device).cloned().unwrap_or_default();
        if announces_a_session(&entry.happening) {
            self.without_a_session.remove(&device);
        } else if begins_a_session(&entry.happening) {
            self.without_a_session.insert(device);
        }
        let is_ending = begins_a_session(&entry.happening)
            || matches!(&entry.happening, Happening::Event(event) if ENDING.contains(&event.kind));
        if is_ending {
            self.transfers.remove(&device);
            let known = self.before.get(&device).map_or(&shown.reference, |before| &before.reference);
            self.pipes.retain(|(one, other)| one.0 != *known && other.0 != *known);
            return;
        }
        let transfers = self.transfers.entry(device).or_default();
        match &entry.happening {
            Happening::Call(call) if call.function == OPEN_TRANSFER && call.is_ok() => {
                transfers.opened = transfers.opened.saturating_add(1);
            }
            Happening::Call(call) if CHANGING.contains(&call.function) => transfers.is_changed = true,
            Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED => {
                // A device whose own key is revoked takes no packet.
                if let EventDetail::Device { device: revoked, suspended, .. } = &event.detail {
                    transfers.is_changed |= *revoked == shown.reference;
                    if *suspended {
                        transfers.revoked.insert(revoked.clone());
                    }
                }
            }
            Happening::Event(event) => {
                let EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } = &event.detail else {
                    return;
                };
                if *direction != cpb_transfer_direction::CPB_TRANSFER_INCOMING.0 {
                    return;
                }
                let key = (peer.clone(), *transfer_number);
                let number = |place: usize| numbers.get(place).copied().unwrap_or_default();
                if event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED {
                    let sender_boot_count = shown.peers.get(peer).map(|peer| peer.boot_count).unwrap_or_default();
                    let limit = number(OPENED_LENGTH).min(number(OPENED_LIMIT));
                    let taken = Taken { sender_boot_count, limit, packets: BTreeSet::new(), has_ended: false };
                    transfers.taken.insert(key, taken);
                } else if event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED {
                    if let Some(taken) = transfers.taken.get_mut(&key) {
                        taken.packets.insert(number(ACCEPTED_NUMBER));
                    }
                } else if event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_ENDED {
                    let revoked = cpb_transfer_end_reason::CPB_TRANSFER_END_PEER_KEY_REVOKED.0;
                    let is_by_a_revocation =
                        number(ENDED_REASON) == u64::from(revoked) && transfers.revoked.contains(peer);
                    if let Some(taken) = transfers.taken.get_mut(&key).filter(|_| is_by_a_revocation) {
                        taken.has_ended = true;
                    }
                }
            }
            _ => {}
        }
    }

    /// The pipes in which devices opened a packet in this step.
    fn keep_pipes(&mut self, entries: &[Entry], busy: &BTreeSet<usize>) {
        for device in busy {
            self.keep_pipes_of(entries, *device);
        }
    }

    /// The pipe in which a device opened a packet in this step: the certificate that made it ready, or a packet of
    /// a transfer. Only of a device that was given one message, and began no session after it, does the snapshot
    /// after the step tell between which sessions.
    fn keep_pipes_of(&mut self, entries: &[Entry], device: usize) {
        let own = || entries.iter().filter(|entry| entry.participant == Participant::Device(device));
        let deliveries = own().filter(|entry| matches!(entry.happening, Happening::Delivered { .. })).count();
        let has_begun_again = own().any(|entry| begins_a_session(&entry.happening));
        let is_told = deliveries == 1 && !has_begun_again;
        let Some(shown) = self.now.get(&device).filter(|shown| shown.is_ready && is_told) else {
            return;
        };
        for entry in entries.iter().filter(|entry| entry.participant == Participant::Device(device)) {
            let Happening::Event(event) = &entry.happening else { continue };
            let sender = match &event.detail {
                _ if event.kind == cpb_event_kind::CPB_EVENT_READY => shown.peers.iter().find(|(_, peer)| peer.is_host),
                EventDetail::Transfer { peer, direction, .. }
                    if *direction == cpb_transfer_direction::CPB_TRANSFER_INCOMING.0
                        && [cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED]
                            .contains(&event.kind) =>
                {
                    shown.peers.get_key_value(peer)
                }
                _ => None,
            };
            if let Some((reference, peer)) = sender {
                let own = (shown.reference.clone(), shown.boot_count);
                self.pipes.insert(pipe(own, (reference.clone(), peer.boot_count)));
            }
        }
    }

    /// The packets of transfers sent in this step, with where their senders stand: a sender that did anything
    /// else in the step may have moved since.
    fn keep_sent(&mut self, world: &World, entries: &[Entry], is_honest: impl Fn(usize) -> bool) {
        for (id, packet) in world.transfer_packets.range(self.next_message..) {
            self.next_message = id.saturating_add(1);
            let has_only_sent = entries
                .iter()
                .filter(|entry| entry.participant == Participant::Device(packet.sender))
                .all(|entry| match &entry.happening {
                    Happening::Call(call) => SENDING.contains(&call.function),
                    Happening::Delivered { .. } | Happening::PowerLost => false,
                    _ => true,
                });
            let Some(shown) = self.now.get(&packet.sender).filter(|_| has_only_sent && is_honest(packet.sender)) else {
                continue;
            };
            let Some(receiver) = shown.peers.get(&packet.receiver) else { continue };
            let sent = Sent {
                packet: packet.clone(),
                sender: (shown.reference.clone(), shown.boot_count),
                receiver: (packet.receiver.clone(), receiver.boot_count),
                group_state: shown.group_state,
                is_host_among_them: receiver.is_host || shown.is_host,
            };
            self.sent.insert(*id, sent);
        }
    }
}

/// What `participant` did with a message, from the entries `after` that of its delivery: all until it is given
/// the next one, called or without power.
#[must_use]
pub fn what_followed(after: &[Entry], participant: Participant) -> Vec<&Entry> {
    let of_the_delivery = |later: &&Entry| {
        later.participant != participant
            || !matches!(later.happening, Happening::Delivered { .. } | Happening::Call(_) | Happening::PowerLost)
    };
    after.iter().take_while(of_the_delivery).filter(|later| later.participant == participant).collect()
}

/// Why a device has stopped, if `entry` shows that it has, with what `after` holds of the history after it. It shows
/// it by `CPB_EVENT_STOPPED`, and after a power loss before that event also earlier: a device stores why it stops
/// before it reports it, a former host then first deletes its host records, and every function that would act in the
/// group gives `CPB_STATUS_STOPPED` after a restart too (api.md 3.3, 7.4). That it was removed, or that a device that
/// is not the host took the group closure, shows in the records it starts from. That its own key is copied, or that
/// its boot count can grow no more, does not: a record of evidence may be about another device, and the names of the
/// records tell no boot count. A start, or the end of a session lifetime, that gives `CPB_STATUS_STOPPED` then shows it
/// if the event follows. So does any other call: each that is given the time ends a session whose lifetime has ended
/// and begins the next, for which the boot count may have no number left (api.md 4.2).
#[must_use]
pub fn reason_of_a_stop(entry: &Entry, after: &[Entry]) -> Option<cpb_stop_reason> {
    match &entry.happening {
        Happening::Event(event) => reason_told_by(event),
        Happening::RecordsHeld(records) => {
            let holds = |kind: cpb_record_kind| records.iter().any(|(name, _)| name.kind == kind.0);
            if holds(cpb_record_kind::CPB_RECORD_REMOVED) {
                Some(cpb_stop_reason::CPB_STOP_REMOVED)
            } else if holds(cpb_record_kind::CPB_RECORD_GROUP_CLOSURE)
                && !holds(cpb_record_kind::CPB_RECORD_HOSTED_GROUP)
            {
                Some(cpb_stop_reason::CPB_STOP_GROUP_CLOSED)
            } else {
                None
            }
        }
        Happening::Call(call) if is_a_stopped_start(call) => stop_told_after_a_start(entry.participant, after),
        Happening::Call(call) if call.status == cpb_status::CPB_STATUS_STOPPED => {
            stop_told_after_a_command(entry.participant, after)
        }
        _ => None,
    }
}

fn reason_told_by(event: &Event) -> Option<cpb_stop_reason> {
    match event.detail {
        EventDetail::Stopped { reason } => Some(cpb_stop_reason(reason)),
        _ => None,
    }
}

/// Whether `call` was to begin a session, at a start or at the end of the lifetime of the one before, and the device
/// has none left or had stopped.
fn is_a_stopped_start(call: &Call) -> bool {
    [START_SESSION, HANDLE_TIMEOUT].contains(&call.function) && call.status == cpb_status::CPB_STATUS_STOPPED
}

/// The reason in the `CPB_EVENT_STOPPED` that follows a start with `CPB_STATUS_STOPPED`, after the deletions the
/// device still had to ask for and any further power loss, if it sent nothing before and no other start of it gave
/// another status.
fn stop_told_after_a_start(participant: Participant, after: &[Entry]) -> Option<cpb_stop_reason> {
    let goes_on = |happening: &Happening| match happening {
        Happening::Sent { .. } => true,
        Happening::Call(call) => call.function == START_SESSION && !is_a_stopped_start(call),
        _ => false,
    };
    after
        .iter()
        .filter(|later| later.participant == participant)
        .take_while(|later| !goes_on(&later.happening))
        .find_map(|later| match &later.happening {
            Happening::Event(event) => reason_told_by(event),
            _ => None,
        })
}

/// That the boot count can grow no more, if the `CPB_EVENT_STOPPED` with it follows a command with `CPB_STATUS_STOPPED`
/// and the device did nothing in the group before. For any other reason a device has stopped before the command. Its
/// application may take the event late, and confirms what the core had asked to store.
fn stop_told_after_a_command(participant: Participant, after: &[Entry]) -> Option<cpb_stop_reason> {
    let goes_on = |happening: &Happening| match happening {
        Happening::Sent { .. } | Happening::PowerLost => true,
        Happening::Call(call) => call.function != CONFIRM_STORE && call.status != cpb_status::CPB_STATUS_STOPPED,
        _ => false,
    };
    let of_the_device = after.iter().filter(|later| later.participant == participant);
    let mut until_it_goes_on = of_the_device.take_while(|later| !goes_on(&later.happening));
    let told = until_it_goes_on.find_map(|later| match &later.happening {
        Happening::Event(event) => reason_told_by(event),
        _ => None,
    });
    told.filter(|reason| *reason == cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED)
}

/// Whether the session of a device ends or another begins with a happening. Its session ends before it asks for the
/// write of the next boot count, and stays ended if that write fails (format 7.1; api.md 5.2).
fn begins_a_session(happening: &Happening) -> bool {
    match happening {
        Happening::PowerLost => true,
        Happening::StoreAsked { name, record: Some(_), .. } => {
            name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0
        }
        happening => announces_a_session(happening),
    }
}

/// Whether a happening tells that a session of a device has begun.
fn announces_a_session(happening: &Happening) -> bool {
    matches!(happening, Happening::Event(event) if event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED)
}

/// Whether a happening is the event of the packet `sent`.
fn takes(happening: &Happening, sent: &Sent) -> bool {
    let Happening::Event(event) = happening else {
        return false;
    };
    let EventDetail::Transfer { peer, direction, transfer_number, numbers, .. } = &event.detail else {
        return false;
    };
    let is_of_the_transfer = *peer == sent.sender.0
        && *direction == cpb_transfer_direction::CPB_TRANSFER_INCOMING.0
        && *transfer_number == sent.packet.transfer_number;
    let is_of_the_packet = if sent.packet.packet_number == SETUP_PACKET_NUMBER {
        event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED
    } else {
        event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED
            && numbers.get(ACCEPTED_NUMBER) == Some(&u64::from(sent.packet.packet_number))
    };
    is_of_the_transfer && is_of_the_packet
}

#[cfg(test)]
mod tests {
    use cpb_simulator::device::Call;
    use cpb_simulator::interface::{Destination, Event};
    use cpb_simulator::storage::RecordName;
    use cpb_simulator::world::RecordMark;
    use cpb_simulator::{Envelope, World};
    use cpb_sys::{cpb_record_kind, cpb_status, cpb_stop_reason};

    use super::{
        BTreeMap, CONFIRM_STORE, Entry, EventDetail, Happening, OPEN_TRANSFER, Owed, Participant, PeerShown, Shown,
        TransferPacket, cpb_event_kind, cpb_transfer_direction, cpb_transfer_end_reason, reason_of_a_stop,
    };

    const HOST: usize = 0;
    const MEMBER: usize = 1;
    const OTHER: usize = 2;
    const REFERENCES: [&[u8]; 3] = [b"host", b"member", b"other"];
    const BOOT_COUNT: u32 = 3;
    const TRANSFER: u32 = 1;
    const LENGTH: u64 = 5;
    const PLACES: usize = 2;
    const WINDOW: u64 = 2;
    const TIME: u64 = 100;

    /// A run of a host and two group members, each ready and with the sessions of the others.
    struct Run {
        world: World,
        owed: Owed,
        shown: BTreeMap<usize, Shown>,
    }

    fn reference(device: usize) -> Vec<u8> {
        REFERENCES.get(device).copied().unwrap_or_default().to_vec()
    }

    fn of(device: usize, happening: Happening) -> Entry {
        Entry { time: TIME, participant: Participant::Device(device), happening }
    }

    fn event(device: usize, kind: cpb_event_kind, detail: EventDetail) -> Entry {
        of(device, Happening::Event(Event { kind, state_version: 0, detail }))
    }

    fn delivered(device: usize, id: u64) -> Entry {
        let call = Call { function: "cpb_core_receive", status: cpb_status::CPB_STATUS_DISCARDED };
        of(device, Happening::Delivered { id, call })
    }

    const MARK: RecordMark = RecordMark { length: 1, hash: 1 };

    fn call(device: usize, function: &'static str, status: cpb_status) -> Entry {
        of(device, Happening::Call(Call { function, status }))
    }

    fn told(device: usize, reason: cpb_stop_reason) -> Entry {
        event(device, cpb_event_kind::CPB_EVENT_STOPPED, EventDetail::Stopped { reason: reason.0 })
    }

    fn starts_from(kinds: &[cpb_record_kind]) -> Entry {
        let named = |kind: &cpb_record_kind| (RecordName { kind: kind.0, index: 0 }, MARK);
        of(MEMBER, Happening::RecordsHeld(kinds.iter().map(named).collect()))
    }

    /// The records a device starts from show that it was removed, and that it took the group closure unless it is
    /// the host; a record of evidence does not show about which device it is.
    #[test]
    fn the_records_of_a_start_show_a_stop() {
        let (removed, closed) = (cpb_stop_reason::CPB_STOP_REMOVED, cpb_stop_reason::CPB_STOP_GROUP_CLOSED);
        let closure = cpb_record_kind::CPB_RECORD_GROUP_CLOSURE;
        let hosted = cpb_record_kind::CPB_RECORD_HOSTED_GROUP;
        let shown = |kinds: &[cpb_record_kind]| reason_of_a_stop(&starts_from(kinds), &[]);
        assert_eq!(shown(&[hosted, cpb_record_kind::CPB_RECORD_REMOVED]), Some(removed));
        assert_eq!(shown(&[cpb_record_kind::CPB_RECORD_GROUP, closure]), Some(closed));
        assert_eq!(shown(&[hosted, closure]), None);
        assert_eq!(shown(&[cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE]), None);
        assert_eq!(shown(&[]), None);
    }

    /// The report of a stop may follow its start only after deletions and one more power loss. It does not count
    /// after a message of the device, after a start that went well, or if another device makes it.
    #[test]
    fn a_stopped_start_counts_if_the_report_follows() {
        let copied = cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED;
        let start = |status| call(MEMBER, super::START_SESSION, status);
        let (stopped, ok) = (cpb_status::CPB_STATUS_STOPPED, cpb_status::CPB_STATUS_OK);
        let shown = |after: &[Entry]| reason_of_a_stop(&start(stopped), after);
        let confirmed = || call(MEMBER, CONFIRM_STORE, ok);
        let lost = || of(MEMBER, Happening::PowerLost);
        let sent = |device| of(device, Happening::Sent { id: 0, length: 1 });
        assert_eq!(shown(&[told(MEMBER, copied)]), Some(copied));
        assert_eq!(shown(&[confirmed(), lost(), start(stopped), confirmed(), told(MEMBER, copied)]), Some(copied));
        assert_eq!(shown(&[sent(OTHER), told(MEMBER, copied)]), Some(copied));
        assert_eq!(shown(&[confirmed(), lost()]), None);
        assert_eq!(shown(&[sent(MEMBER), told(MEMBER, copied)]), None);
        assert_eq!(shown(&[lost(), start(ok), told(MEMBER, copied)]), None);
        assert_eq!(shown(&[told(OTHER, copied)]), None);
        assert_eq!(reason_of_a_stop(&start(ok), &[told(MEMBER, copied)]), None);
        assert_eq!(reason_of_a_stop(&confirmed(), &[told(MEMBER, copied)]), None);
    }

    /// A command can stop the device itself: the report follows, before the device does anything more in the group.
    #[test]
    fn a_command_that_stops_the_device_counts_if_the_report_follows() {
        let used_up = cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED;
        let (stopped, ok) = (cpb_status::CPB_STATUS_STOPPED, cpb_status::CPB_STATUS_OK);
        let opens = |status| call(MEMBER, OPEN_TRANSFER, status);
        let shown = |after: &[Entry]| reason_of_a_stop(&opens(stopped), after);
        let confirmed = || call(MEMBER, CONFIRM_STORE, ok);
        assert_eq!(shown(&[told(MEMBER, used_up)]), Some(used_up));
        assert_eq!(shown(&[confirmed(), opens(stopped), told(MEMBER, used_up)]), Some(used_up));
        assert_eq!(shown(&[]), None);
        assert_eq!(shown(&[told(OTHER, used_up)]), None);
        assert_eq!(shown(&[opens(ok), told(MEMBER, used_up)]), None);
        assert_eq!(shown(&[of(MEMBER, Happening::Sent { id: 0, length: 1 }), told(MEMBER, used_up)]), None);
        assert_eq!(shown(&[of(MEMBER, Happening::PowerLost), told(MEMBER, used_up)]), None);
    }

    fn of_transfer(device: usize, sender: usize, kind: cpb_event_kind, numbers: Vec<u64>) -> Entry {
        let detail = EventDetail::Transfer {
            peer: reference(sender),
            direction: cpb_transfer_direction::CPB_TRANSFER_INCOMING.0,
            transfer_number: TRANSFER,
            numbers,
            payload: Vec::new(),
        };
        event(device, kind, detail)
    }

    fn opened(device: usize, sender: usize) -> Entry {
        of_transfer(device, sender, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED, vec![LENGTH, LENGTH])
    }

    fn accepted(device: usize, sender: usize, number: u64) -> Entry {
        of_transfer(device, sender, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED, vec![number, 0])
    }

    impl Run {
        fn new() -> Self {
            let shown = |device: usize| {
                let others = [HOST, MEMBER, OTHER].into_iter().filter(|other| *other != device);
                let peer = |other| PeerShown { boot_count: BOOT_COUNT, is_host: other == HOST, is_held_back: false };
                Shown {
                    reference: reference(device),
                    boot_count: BOOT_COUNT,
                    is_host: device == HOST,
                    group_state: (0, 1),
                    is_ready: true,
                    peers: others.map(|other| (reference(other), peer(other))).collect(),
                    places: PLACES,
                    window: WINDOW,
                    ..Shown::default()
                }
            };
            let shown = [HOST, MEMBER, OTHER].map(|device| (device, shown(device))).into();
            Self { world: World::new(0), owed: Owed::default(), shown }
        }

        /// A run in which the certificate of the host made `MEMBER` ready.
        fn with_a_certificate() -> Self {
            let mut run = Self::new();
            let certificate =
                [delivered(MEMBER, u64::MAX), event(MEMBER, cpb_event_kind::CPB_EVENT_READY, EventDetail::None)];
            assert!(run.keeps(&certificate));
            run
        }

        /// Whether nothing that a device had to take was left out in a step.
        fn keeps(&mut self, entries: &[Entry]) -> bool {
            self.owed.begin_snapshots();
            for (device, shown) in &self.shown {
                self.owed.shows(*device, shown.clone());
            }
            self.owed.after_step(&self.world, entries, |_| true).is_none()
        }

        /// `sender` sends the packet `packet_number` as message `id`.
        fn sends(&mut self, id: u64, pair: (usize, usize), packet_number: u32) {
            self.sends_in(TRANSFER, id, pair, packet_number);
        }

        /// The same in another transfer.
        fn sends_in(&mut self, transfer: u32, id: u64, (sender, receiver): (usize, usize), packet_number: u32) {
            let packet = TransferPacket {
                sender,
                receiver: reference(receiver),
                transfer_number: transfer,
                packet_number,
                is_last: false,
            };
            self.world.transfer_packets.insert(id, packet);
            self.world.seen.push(Envelope {
                id,
                from: Participant::Device(sender),
                from_address: Vec::new(),
                destination: Destination::Device { key_reference: reference(receiver), address: Vec::new() },
                bytes: Vec::new(),
                sent_at: TIME,
            });
            let call = Call { function: OPEN_TRANSFER, status: cpb_status::CPB_STATUS_OK };
            assert!(self.keeps(&[of(sender, Happening::Call(call))]));
        }

        fn shown(&mut self, device: usize) -> &mut Shown {
            self.shown.entry(device).or_default()
        }
    }

    #[test]
    fn a_setup_packet_the_host_discards_is_seen() {
        for (after, is_kept) in
            [(vec![], false), (vec![opened(HOST, MEMBER)], true), (vec![opened(HOST, OTHER)], false)]
        {
            let mut run = Run::with_a_certificate();
            run.sends(1, (MEMBER, HOST), 0);
            let entries: Vec<Entry> = [delivered(HOST, 1)].into_iter().chain(after).collect();
            assert_eq!(run.keeps(&entries), is_kept);
            assert_eq!(run.owed.count(), 1);
        }
    }

    #[test]
    fn a_packet_is_owed_only_while_every_condition_shows() {
        type Changes = fn(&mut Run);
        let changes: [(&str, Changes); 8] = [
            ("another group state", |run| run.shown(HOST).group_state = (0, 2)),
            ("another session", |run| run.shown(HOST).boot_count += 1),
            ("an ended session of the sender", |run| {
                run.shown(HOST).peers.entry(reference(MEMBER)).or_default().boot_count += 1;
            }),
            ("a suspended sender", |run| {
                run.shown(HOST).peers.entry(reference(MEMBER)).or_default().is_held_back = true;
            }),
            ("no certificate", |run| run.shown(HOST).is_ready = false),
            ("records on their way", |run| run.shown(HOST).is_held_up = true),
            ("no places", |run| run.shown(HOST).places = 0),
            ("a deadline that has come", |run| run.shown(HOST).deadline = Some(TIME)),
        ];
        for (name, change) in changes {
            let mut run = Run::with_a_certificate();
            run.sends(1, (MEMBER, HOST), 0);
            change(&mut run);
            assert!(run.keeps(&[]), "{name}");
            assert!(run.keeps(&[delivered(HOST, 1)]), "{name}");
            assert_eq!(run.owed.count(), 0, "{name}");
            assert_eq!(run.owed.not_owed().values().sum::<usize>(), 1, "{name}");
        }
    }

    #[test]
    fn a_packet_that_no_opened_pipe_or_a_changed_message_brings_is_not_owed() {
        let mut run = Run::new();
        run.sends(1, (MEMBER, HOST), 0);
        assert!(run.keeps(&[delivered(HOST, 1)]));
        let mut run = Run::with_a_certificate();
        run.sends(1, (MEMBER, HOST), 0);
        run.world.changed.insert(1);
        assert!(run.keeps(&[delivered(HOST, 1)]));
        let mut run = Run::with_a_certificate();
        run.sends(1, (MEMBER, HOST), 0);
        assert!(run.keeps(&[event(HOST, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED, EventDetail::None)]));
        assert!(run.keeps(&[delivered(HOST, 1)]));
    }

    /// The session of a device is over once it asks for the write of the next boot count, whatever comes of it.
    #[test]
    fn a_packet_is_not_owed_once_the_receiver_asks_for_its_next_boot_count() {
        for (kind, is_owed) in
            [(cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED, false), (cpb_record_kind::CPB_RECORD_GROUP, true)]
        {
            let mut run = Run::with_a_certificate();
            run.sends(1, (MEMBER, HOST), 0);
            run.sends(2, (MEMBER, HOST), 1);
            assert!(run.keeps(&[delivered(HOST, 1), opened(HOST, MEMBER)]));
            let name = RecordName { kind: kind.0, index: 0 };
            let record = Some(RecordMark { length: 1, hash: 1 });
            let write = of(HOST, Happening::StoreAsked { store_id: 1, name, record });
            assert!(run.keeps(&[write, of(HOST, Happening::Stored { store_id: 1, written: false })]));
            assert_eq!(run.keeps(&[delivered(HOST, 2)]), !is_owed, "{kind:?}");
        }
    }

    /// A group member that opens a packet of the host in their pipe shows the keys of the host as they were: a host whose
    /// session ended without another has none left, and takes packets again once it reports the next session.
    #[test]
    fn a_packet_is_not_owed_by_a_receiver_without_a_session() {
        for (next, is_owed) in [(None, false), (Some(cpb_event_kind::CPB_EVENT_SESSION_STARTED), true)] {
            let mut run = Run::new();
            let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
            let write = of(HOST, Happening::StoreAsked { store_id: 1, name, record: Some(MARK) });
            let stored = of(HOST, Happening::Stored { store_id: 1, written: is_owed });
            let begun = next.map(|kind| event(HOST, kind, EventDetail::None));
            assert!(run.keeps(&[write, stored].into_iter().chain(begun).collect::<Vec<_>>()));
            let ready = event(MEMBER, cpb_event_kind::CPB_EVENT_READY, EventDetail::None);
            assert!(run.keeps(&[delivered(MEMBER, u64::MAX), ready]));
            run.sends(1, (MEMBER, HOST), 0);
            assert_eq!(run.keeps(&[delivered(HOST, 1)]), !is_owed);
        }
    }

    /// A key revocation ends the transfers of the device, also when the host lifts it; a transfer that ended although
    /// no revocation was reported still owes its packets, and so does one opened after the revocation.
    #[test]
    fn a_data_packet_of_a_transfer_that_a_revocation_ended_is_not_owed() {
        let revocation = |suspended: bool| {
            let kind = cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED;
            event(HOST, kind, EventDetail::Device { device: reference(MEMBER), suspended, display_name: Vec::new() })
        };
        let reason = u64::from(cpb_transfer_end_reason::CPB_TRANSFER_END_PEER_KEY_REVOKED.0);
        let ended = || of_transfer(HOST, MEMBER, cpb_event_kind::CPB_EVENT_TRANSFER_ENDED, vec![reason]);
        for (changes, is_owed) in
            [(vec![revocation(true), ended(), revocation(false)], false), (vec![ended()], true), (vec![], true)]
        {
            let mut run = Run::with_a_certificate();
            run.sends(1, (MEMBER, HOST), 0);
            assert!(run.keeps(&[delivered(HOST, 1), opened(HOST, MEMBER)]));
            assert!(run.keeps(&changes));
            run.sends(2, (MEMBER, HOST), 1);
            assert_eq!(run.keeps(&[delivered(HOST, 2)]), !is_owed);
            run.sends_in(TRANSFER + 1, 3, (MEMBER, HOST), 0);
            assert!(!run.keeps(&[delivered(HOST, 3)]));
        }
    }

    #[test]
    fn what_another_device_did_in_the_step_hides_no_opened_pipe() {
        for (with_it, count) in [(HOST, 1), (MEMBER, 0)] {
            let call = Call { function: "cpb_core_draft_begin", status: cpb_status::CPB_STATUS_OK };
            let certificate = event(MEMBER, cpb_event_kind::CPB_EVENT_READY, EventDetail::None);
            let mut entries = vec![of(HOST, Happening::Call(call)), delivered(MEMBER, u64::MAX), certificate];
            if with_it == MEMBER {
                entries.push(delivered(MEMBER, u64::MAX - 1));
            }
            let mut run = Run::new();
            assert!(run.keeps(&entries));
            run.sends(1, (MEMBER, HOST), 0);
            assert!(run.keeps(&[delivered(HOST, 1), opened(HOST, MEMBER)]));
            assert_eq!(run.owed.count(), count);
        }
    }

    #[test]
    fn a_packet_is_owed_once_and_a_copy_counts_as_the_packet() {
        let mut run = Run::with_a_certificate();
        run.sends(1, (MEMBER, HOST), 0);
        let copied = Entry {
            time: TIME,
            participant: Participant::Attacker,
            happening: Happening::Repeated { id: 9, copied: 1 },
        };
        assert!(run.keeps(&[copied, delivered(HOST, 9), opened(HOST, MEMBER)]));
        assert!(run.keeps(&[delivered(HOST, 1)]));
        assert_eq!(run.owed.count(), 1);
    }

    /// The device takes the packet of the first message, and discards the same one in another.
    #[test]
    fn a_packet_taken_before_from_another_message_is_not_owed() {
        let mut run = Run::with_a_certificate();
        for (number, taken) in [(0, opened(HOST, MEMBER)), (1, accepted(HOST, MEMBER, 1))] {
            let id = u64::from(number) * 2;
            run.sends(id, (MEMBER, HOST), number);
            run.sends(id + 1, (MEMBER, HOST), number);
            assert!(run.keeps(&[delivered(HOST, id), taken]));
            assert!(run.keeps(&[delivered(HOST, id + 1)]));
        }
        assert_eq!(run.owed.count(), 2);
        run.sends(4, (MEMBER, HOST), 2);
        assert!(!run.keeps(&[delivered(HOST, 4)]));
    }

    #[test]
    fn a_member_owes_another_member_a_setup_packet_once_it_took_one() {
        let mut run = Run::new();
        run.sends(1, (OTHER, MEMBER), 0);
        assert!(run.keeps(&[delivered(MEMBER, 1)]));
        run.sends(2, (OTHER, MEMBER), 0);
        assert!(run.keeps(&[delivered(MEMBER, 2), opened(MEMBER, OTHER)]));
        run.sends_in(TRANSFER + 1, 3, (OTHER, MEMBER), 0);
        assert!(!run.keeps(&[delivered(MEMBER, 3)]));
        assert_eq!(run.owed.count(), 1);
    }

    #[test]
    fn data_packets_are_owed_in_any_order_within_the_window() {
        let mut run = Run::with_a_certificate();
        for number in 0..=4 {
            run.sends(u64::from(number), (MEMBER, HOST), number);
        }
        // Data before its setup packet.
        assert!(run.keeps(&[delivered(HOST, 1)]));
        assert!(run.keeps(&[delivered(HOST, 0), opened(HOST, MEMBER)]));
        assert!(run.keeps(&[delivered(HOST, 4), accepted(HOST, MEMBER, 4)]));
        assert!(!run.keeps(&[delivered(HOST, 3)]));
        // Below the window that ends with packet 4.
        assert!(run.keeps(&[delivered(HOST, 2)]));
    }
}
