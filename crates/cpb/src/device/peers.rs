// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The devices whose sessions the core holds (format 7.2, 7.5; `api.md` 4.1, 5.3).
//!
//! A device holds at most one session of each other device (format 7.5). For each it keeps, in a
//! slot of its table of peers: the key reference of the device, what the group state says of the
//! two, the boot count and session reference of the session it holds, and the pipe between that
//! session and its own (format 7.2): its own addressed session announcement to it, the shared
//! secrets of the two encapsulations until the keys of the pipe are derived (format 10.2), and those
//! keys. The bytes too long for the slot (the session public key of the other device, the two
//! secrets, the own encapsulation, and the display name once checked) lie in the area of bytes of the
//! peers, at the place of the slot. The own encapsulation and the signature of the own addressed
//! announcement stay until a packet of the other device opens, to send the same announcement again.
//! Its transport addresses, most recent first, lie in a table of their own, `max_addresses_per_peer`
//! entries for each slot.

use zeroize::Zeroize;

use super::Core;
use super::group::{HeldGroup, OWN_TAIL, with_tails};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::messages::{addressed_announcement_length, session_announcement_length};
use super::name_packets::{NameHash, NamesOwed};
use super::transmit::TransportAddress;
use crate::codec::{CipherSuite, LineIndex, MAX_DISPLAY_NAME_LENGTH, Number, PacketKind};
use crate::crypto::SuiteCrypto;
use crate::crypto::schedule::{PacketKeyInput, PacketKeys, ScheduleError};
use crate::limits::{FailedOpenCounter, SealCounter};
use crate::status::Status;

/// The longest shared secret of an encapsulation, Nss, in every suite (a test checks each).
pub(crate) const MAX_SHARED_SECRET_LENGTH: usize = 64;

/// Bytes the core keeps for one peer in `suite`, apart from its slot: the session public key of
/// the other device (Nks), the secret each side encapsulated (Nss each), the own encapsulation (Nenc),
/// the display name and the announcement of the session held, which it may send back
/// (format 5, 7.2, 7.3, 10.2).
#[must_use]
pub(crate) fn peer_bytes_length(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    [
        lengths.session_key,
        lengths.shared_secret,
        lengths.shared_secret,
        lengths.encapsulation,
        MAX_DISPLAY_NAME_LENGTH,
        held_announcement_room(suite),
    ]
    .into_iter()
    .fold(0, usize::saturating_add)
}

/// Bytes the core keeps for the announcement of a session it holds, as it came: the longer of
/// the two announcements of this minor version and the longest tail (format 3.3, 7.3).
#[must_use]
pub(crate) fn held_announcement_room(suite: CipherSuite) -> usize {
    with_tails(addressed_announcement_length(suite).max(session_announcement_length(suite)), OWN_TAIL)
}

/// The bytes of one peer, split by use.
pub(super) struct PeerBytes<'a> {
    /// The session public key of the session held.
    pub(super) session_key: &'a mut [u8],
    /// The secret this device encapsulated to that session.
    pub(super) own_secret: &'a mut [u8],
    /// The secret the other device encapsulated to the own session.
    pub(super) their_secret: &'a mut [u8],
    /// The own encapsulation, as long as the own addressed session announcement may be sent.
    pub(super) own_encapsulation: &'a mut [u8],
    /// The display name, once checked.
    pub(super) display_name: &'a mut [u8],
    /// The announcement of the session held, as it came.
    pub(super) announcement: &'a mut [u8],
}

/// The bytes of the peer in slot `slot` of the area `area`, for the group suite `suite`; `None`
/// if the area is too short, which the plan of the memory never makes it.
pub(super) fn peer_bytes(area: &mut [u8], suite: CipherSuite, slot: usize) -> Option<PeerBytes<'_>> {
    let stride = peer_bytes_length(suite);
    let start = stride.checked_mul(slot)?;
    let bytes = area.get_mut(start..start.checked_add(stride)?)?;
    let lengths = suite.lengths();
    let (session_key, rest) = bytes.split_at_mut_checked(lengths.session_key)?;
    let (own_secret, rest) = rest.split_at_mut_checked(lengths.shared_secret)?;
    let (their_secret, rest) = rest.split_at_mut_checked(lengths.shared_secret)?;
    let (own_encapsulation, rest) = rest.split_at_mut_checked(lengths.encapsulation)?;
    let (display_name, announcement) = rest.split_at_mut_checked(MAX_DISPLAY_NAME_LENGTH)?;
    Some(PeerBytes { session_key, own_secret, their_secret, own_encapsulation, display_name, announcement })
}

/// The place in `area` of the signature of the own addressed session announcement to the device of
/// slot `slot`, for the group suite `suite`; `None` if the area is too short, which the plan of the
/// memory never makes it.
pub(super) fn answer_signature(area: &mut [u8], suite: CipherSuite, slot: usize) -> Option<&mut [u8]> {
    let length = suite.lengths().device_signature;
    let start = length.checked_mul(slot)?;
    area.get_mut(start..start.checked_add(length)?)
}

/// One part of the bytes of a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerPart {
    /// The secret this device encapsulated.
    OwnSecret,
    /// The secret the other device encapsulated.
    TheirSecret,
    /// The own encapsulation.
    OwnEncapsulation,
    /// The display name, its first `length` bytes.
    DisplayName {
        /// The length of the name.
        length: usize,
    },
    /// The announcement of the session held, its first `length` bytes.
    Announcement {
        /// The length of the announcement.
        length: usize,
    },
}

/// The part `part` of the bytes of the peer in slot `slot`, to read.
pub(super) fn peer_part(area: &[u8], suite: CipherSuite, slot: usize, part: PeerPart) -> Option<&[u8]> {
    let lengths = suite.lengths();
    let fields = [
        lengths.session_key,
        lengths.shared_secret,
        lengths.shared_secret,
        lengths.encapsulation,
        MAX_DISPLAY_NAME_LENGTH,
    ];
    let (index, length) = match part {
        PeerPart::OwnSecret => (1, lengths.shared_secret),
        PeerPart::TheirSecret => (2, lengths.shared_secret),
        PeerPart::OwnEncapsulation => (3, lengths.encapsulation),
        PeerPart::DisplayName { length } => (4, length.min(MAX_DISPLAY_NAME_LENGTH)),
        PeerPart::Announcement { length } => (5, length.min(held_announcement_room(suite))),
    };
    let before = fields.get(..index)?.iter().try_fold(0_usize, |sum, field| sum.checked_add(*field))?;
    let start = peer_bytes_length(suite).checked_mul(slot)?.checked_add(before)?;
    area.get(start..start.checked_add(length)?)
}

/// One transport address of a peer and when the core last accepted a message from it there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressSlot {
    address: TransportAddress,
    last_received: u64,
}

/// Where the own addressed session announcement of a pipe stands (format 7.2: made once for
/// each pipe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// To be made.
    Owed,
    /// Being made: the core holds the encapsulation and waits for the signature or for the area
    /// of messages lent.
    Making,
    /// Made and signed.
    Made,
    /// The application cancelled its signature: no answer in this pipe (`api.md` 5.4).
    Cancelled,
}

/// What is kept of the own addressed session announcement once it is signed (format 7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum KeptAnswer {
    /// Nothing: it is not sent yet, or a packet of the pipe opened, which shows that the device took it.
    #[default]
    Nothing,
    /// Its encapsulation and signature, to send the same announcement again: the device may have
    /// discarded it, holding another group state or not knowing its host yet.
    Kept,
    /// The same, to be sent now: again, or for the first time after the key of the device was revoked while
    /// it waited to be sent.
    Again,
}

/// Which group state a device showed its host with the line beside its announcement (format 7.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum GroupStateShown {
    /// It announced no session to a host yet.
    #[default]
    None,
    /// That of the host.
    Hosted,
    /// Another one, or none: it may not know this device as its host yet (format 7.4).
    Other,
}

/// Where the `HostLine` of a host to a session that did not show the group state of the host stands:
/// one for each session (format 7.4, 11.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum HostLineAnswer {
    /// The session showed the group state of the host.
    #[default]
    NotOwed,
    /// To be sent, once the host has issued a group state certificate for a group state whose epoch is
    /// not before that of the session.
    Owed,
    /// Sent.
    Sent,
}

/// The kinds of packet without a number of their own that a pair exchange carries, each with
/// its place in [`ReceiveKey::taken`] (format 9.12).
pub(super) const ONCE_KINDS: [PacketKind; 4] =
    [PacketKind::UpdateUnavailable, PacketKind::StateRequest, PacketKind::Line, PacketKind::Evidence];

/// The key of the direction from the other device, with what the receiver counts under it.
#[derive(Debug)]
pub(super) struct ReceiveKey {
    /// The key, IV and key pointer.
    pub(super) keys: PacketKeys,
    /// The packets that failed to open under it (format 9.10).
    pub(super) failed: FailedOpenCounter,
    /// For each kind of [`ONCE_KINDS`], the sequence number of the last packet of it taken
    /// (format 9.12).
    pub(super) taken: [Option<u64>; ONCE_KINDS.len()],
}

/// The keys of the two directions of a pipe (format 10.2).
#[derive(Debug)]
pub(super) struct PipeKeys {
    /// From this device to the other.
    pub(super) send: PacketKeys,
    /// What the sender counts under it (format 9.2).
    pub(super) sealed: SealCounter,
    /// From the other device to this one, until it reaches Nfail and is dropped (format 9.10).
    pub(super) receive: Option<ReceiveKey>,
}

impl PipeKeys {
    /// The place of the keys of a pipe of `suite`, in which each direction is then derived: what is moved
    /// leaves a copy behind that nothing erases (format 7.2).
    pub(super) const fn underived(suite: CipherSuite) -> Self {
        Self { send: PacketKeys::underived(suite), sealed: SealCounter::new(suite), receive: None }
    }

    /// Derives the keys of both directions: to the other device with `sending`, from it with `receiving`.
    ///
    /// # Errors
    ///
    /// As [`PacketKeys::derive_in_place`].
    pub(super) fn derive_in_place(
        &mut self,
        crypto: &dyn SuiteCrypto,
        sending: &PacketKeyInput<'_>,
        receiving: &PacketKeyInput<'_>,
    ) -> Result<(), ScheduleError> {
        self.send.derive_in_place(crypto, sending)?;
        let suite = crypto.suite();
        let receive = self.receive.insert(ReceiveKey {
            keys: PacketKeys::underived(suite),
            failed: FailedOpenCounter::new(suite),
            taken: [None; ONCE_KINDS.len()],
        });
        receive.keys.derive_in_place(crypto, receiving)
    }
}

/// The pipe between the own session and the session held of a peer (format 7.2).
#[derive(Debug)]
pub(super) struct Pipe {
    /// The own addressed session announcement.
    pub(super) answer: Answer,
    /// The own secret is in the bytes of the peer.
    pub(super) own_secret: bool,
    /// The secret of the other device is in the bytes of the peer.
    pub(super) their_secret: bool,
    /// `RefHash("CPB encapsulation reference", encapsulation)` of the own encapsulation, its first
    /// Nh bytes.
    pub(super) own_encapsulation: [u8; MAX_HASH_LENGTH],
    /// The same of the encapsulation of the other device.
    pub(super) their_encapsulation: [u8; MAX_HASH_LENGTH],
    /// The keys, once both secrets are held.
    pub(super) keys: Option<PipeKeys>,
    /// What is kept of the own addressed session announcement once it is sent.
    pub(super) kept_answer: KeptAnswer,
    /// The threshold of the transfer numbers of the other device in this pipe (goal 4).
    pub(super) transfer_threshold: u32,
}

impl Pipe {
    /// A pipe that begins: the own answer is owed.
    pub(super) const fn new() -> Self {
        Self {
            answer: Answer::Owed,
            own_secret: false,
            their_secret: false,
            own_encapsulation: [0; MAX_HASH_LENGTH],
            their_encapsulation: [0; MAX_HASH_LENGTH],
            keys: None,
            kept_answer: KeptAnswer::Nothing,
            transfer_threshold: 0,
        }
    }

    /// Has the own addressed session announcement sent again, if it was sent and is still kept.
    pub(super) const fn send_again(&mut self) {
        if matches!(self.kept_answer, KeptAnswer::Kept) {
            self.kept_answer = KeptAnswer::Again;
        }
    }
}

/// What the group state says of another device and this one (format 6.1, 6.2; goal 7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerLink {
    /// It is the host of the group state held.
    pub is_host: bool,
    /// The group state permits this device to send transfers to it.
    pub may_send_to: bool,
    /// The group state permits it to send transfers to this device.
    pub may_receive_from: bool,
}

impl PeerLink {
    /// Whether the two devices exchange packets: one of them is the host, or a permission links
    /// them (format 7.2).
    pub(super) const fn lets_packets_pass(self) -> bool {
        self.is_host || self.may_send_to || self.may_receive_from
    }
}

/// What keeps this device from another (`api.md` 5.3; goals 8, 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerMarks {
    /// The group state certificate held suspends it (format 6.7).
    pub suspended: bool,
    /// The group state certificate held revokes its key (format 6.7).
    pub key_revoked: bool,
    /// The core checked evidence that its key is copied (format 7.3).
    pub key_copied: bool,
}

/// What the events said last of a device, of what the group state certificate in force says of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct MarksReported {
    /// Whether it is suspended.
    pub(super) suspended: bool,
    /// Whether its key is revoked.
    pub(super) key_revoked: bool,
}

/// What became of the display name of a device in its session and the group state held (format 9.15).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum NameReport {
    /// No display name packet brought it.
    #[default]
    NotTaken,
    /// It is taken, and the events have still to say it.
    Owed,
    /// The events said it: it is reported once.
    Done,
}

impl PeerMarks {
    /// Whether the core exchanges nothing with the device: it keeps its key as copied (format 7.3), or the
    /// group state certificate held revokes it (format 6.7).
    pub(super) const fn keep_away(self) -> bool {
        self.key_copied || self.key_revoked
    }
}

/// What the core holds of one other device.
#[derive(Debug)]
pub(super) struct Peer {
    /// Its key reference.
    pub(super) device: KeyReference,
    /// The epoch of its session, over whose Group both sessions are signed and the keys of the pipe
    /// derived: the one held or, for a host, an earlier one it serves (format 7.1).
    pub(super) epoch: u16,
    /// Its line index in the group state held.
    pub(super) line_index: Option<LineIndex>,
    /// What the group state says of it and this device.
    pub(super) link: PeerLink,
    /// The boot count of its session held.
    pub(super) boot_count: Number,
    /// The session reference of that session.
    pub(super) session: KeyReference,
    /// When the core last accepted a message from it.
    pub(super) last_received: u64,
    /// How many of its addresses the core remembers.
    pub(super) address_count: usize,
    /// The length of its display name in its bytes, once checked.
    pub(super) display_name: Option<usize>,
    /// `display_name_hash` of the last line of it that the core took, whichever message brought it. While
    /// the place of the device is not known, it is of a group state before.
    pub(super) name_hash: Option<NameHash>,
    /// Whether its name came in a display name packet, and the event of it.
    pub(super) name_report: NameReport,
    /// The display name packets owed to it in this pipe.
    pub(super) names_owed: NamesOwed,
    /// The length of the announcement of its session in its bytes (format 7.3).
    pub(super) announcement_length: usize,
    /// Its line in the group state held came in a line packet of this session (format 9.13).
    pub(super) line_held: bool,
    /// A later group state is held whose line of it is not taken yet: its index, the permissions
    /// and the marks are not known, and the pipe carries only line packets (format 7.2, 9.13).
    pub(super) place_unknown: bool,
    /// The own line packets owed to it in this pipe (format 9.13).
    pub(super) lines_owed: u8,
    /// The own line packets sent to it in this pipe.
    pub(super) lines_sent: u8,
    /// Host: the latest group state certificate is owed to it in a certificate packet (format
    /// 9.6).
    pub(super) certificate_owed: bool,
    /// Host: a group state update packet is owed to it, from the group state number it named in
    /// its state request (format 9.7, 9.11).
    pub(super) update_owed: Option<Number>,
    /// Host: the device was bootstrapped, and no packet of it shows yet that it holds a group state that
    /// names it. It is given one in a group state update packet (format 9.9), as from the group state of
    /// this number (see [`Self::owe_certificate`]).
    pub(super) unnamed_from: Option<Number>,
    /// Host: evidence packets are owed to it after the certificate it was sent, about the copied
    /// keys from this slot of the table of copied keys on (format 9.14).
    pub(super) evidence_from: Option<usize>,
    /// Host after the group closure: the epoch whose owner key update, or whose group closure, it is
    /// sent next (format 6.6).
    pub(super) closing_from: Option<u16>,
    /// Host: which group state the last line its session was announced beside is of.
    pub(super) shown: GroupStateShown,
    /// Host: the `HostLine` that answers an announcement of this session beside such a line.
    pub(super) host_line: HostLineAnswer,
    /// What keeps this device from it.
    pub(super) marks: PeerMarks,
    /// Group member: what the events said of those last.
    pub(super) reported: MarksReported,
    /// The pipe with that session.
    pub(super) pipe: Pipe,
}

impl Peer {
    /// The length of its display name held if a line with `name_hash` has that name.
    pub(super) fn name_under(&self, name_hash: Option<NameHash>) -> Option<usize> {
        self.display_name.filter(|_| name_hash.is_some() && self.name_hash == name_hash)
    }

    /// Holds `name_hash` as that of its line: a name with another hash is its name no more.
    pub(super) fn hold_name_hash(&mut self, name_hash: NameHash) {
        self.display_name = self.name_under(Some(name_hash));
        self.name_hash = Some(name_hash);
    }

    /// Whether it may get the own line of the group state `held` (format 9.13): in the epoch of that group
    /// state, the host at once, and any other device once the core sends `to_any_member` and holds its line.
    pub(super) fn may_get_line(&self, held: &HeldGroup, to_any_member: bool) -> bool {
        self.epoch == held.state_epoch && (self.link.is_host || (to_any_member && !self.place_unknown))
    }

    /// Owes it the own line of the group state just taken.
    pub(super) fn owe_line_anew(&mut self) {
        self.lines_sent = 0;
        self.lines_owed = u8::from(self.pipe.keys.is_some());
        self.names_owed = NamesOwed::default();
    }

    /// Whether the events have still to say something of the device: of its marks or of its display name.
    pub(super) const fn owes_report(&self) -> bool {
        matches!(self.name_report, NameReport::Owed)
            || self.marks.suspended != self.reported.suspended
            || self.marks.key_revoked != self.reported.key_revoked
    }
}

/// One entry of the table of peers: a device whose session the core holds, or nothing.
#[derive(Debug, Default)]
pub struct PeerSlot {
    pub(super) peer: Option<Peer>,
}

/// One device whose session the core holds, as `cpb_core_get_peer` gives it (`cpb_peer_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerState<'a> {
    /// The device.
    pub device: KeyReference,
    /// What the group state the core holds says of it and this device.
    pub link: PeerLink,
    /// What keeps this device from it.
    pub marks: PeerMarks,
    /// Its display name, once checked; empty before.
    pub display_name: &'a [u8],
    /// The boot count of its session the core holds; `None` without one.
    pub boot_count: Option<Number>,
    /// When the core last accepted a message from it.
    pub last_received: u64,
    /// The transport addresses the core remembers for it.
    pub address_count: u32,
}

impl Core<'_> {
    /// The slot of the peer `device`, if the core holds a session of it.
    pub(super) fn peer_slot(&self, device: &[u8]) -> Option<usize> {
        self.peer_table.iter().position(|slot| slot.peer.as_ref().is_some_and(|peer| peer.device.as_bytes() == device))
    }

    /// A free slot of the table of peers.
    pub(super) fn free_peer_slot(&self) -> Option<usize> {
        self.peer_table.iter().position(|slot| slot.peer.is_none())
    }

    /// The number of devices whose sessions the core holds.
    #[must_use]
    pub fn peer_count(&self) -> u32 {
        let count = self.peer_table.iter().filter(|slot| slot.peer.is_some()).count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// The addresses of slot `slot`.
    fn addresses_of(&mut self, slot: usize) -> Option<&mut [AddressSlot]> {
        let per_peer = usize::try_from(self.config.limits().max_addresses_per_peer).ok()?;
        let start = slot.checked_mul(per_peer)?;
        self.address_table.get_mut(start..start.checked_add(per_peer)?)
    }

    /// Puts `from` first among the addresses of slot `slot`, at time `now` (`api.md` 4.1: most
    /// recent first); the oldest goes when all are taken. An empty address is none: only the
    /// time of the last message changes.
    pub(super) fn remember_address(&mut self, slot: usize, from: &TransportAddress, now: u64) {
        if from.length() == 0 {
            if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
                peer.last_received = now;
            }
            return;
        }
        let Some(addresses) = self.addresses_of(slot) else { return };
        let used = addresses.iter().take_while(|entry| entry.address.length() > 0).count();
        let place = addresses.iter().take(used).position(|entry| entry.address == *from);
        let end = match place {
            Some(place) => place,
            None => used.min(addresses.len().saturating_sub(1)),
        };
        if let Some(moved) = addresses.get_mut(..=end) {
            moved.rotate_right(1);
        }
        if let Some(first) = addresses.first_mut() {
            *first = AddressSlot { address: *from, last_received: now };
        }
        let count = addresses.iter().take_while(|entry| entry.address.length() > 0).count();
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.address_count = count;
            peer.last_received = now;
        }
    }

    /// The most recent address of slot `slot`; empty if none.
    pub(super) fn latest_address(&mut self, slot: usize) -> TransportAddress {
        self.addresses_of(slot)
            .and_then(|addresses| addresses.first())
            .map_or(TransportAddress::EMPTY, |entry| entry.address)
    }

    /// Erases the encapsulation and the signature of the own addressed session announcement of slot
    /// `slot`: it is not sent again.
    pub(super) fn drop_kept_answer(&mut self, slot: usize) {
        let Some(group) = self.group else { return };
        if let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, slot) {
            bytes.own_encapsulation.zeroize();
        }
        if let Some(signature) = answer_signature(self.areas.answer_signatures, group.suite, slot) {
            signature.zeroize();
        }
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.kept_answer = KeptAnswer::Nothing;
        }
    }

    /// Erases the secrets of the pipe of slot `slot` and what is kept of the own answer.
    pub(super) fn erase_pipe_secrets(&mut self, slot: usize) {
        self.drop_kept_answer(slot);
        let Some(group) = self.group else { return };
        if let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, slot) {
            bytes.own_secret.zeroize();
            bytes.their_secret.zeroize();
        }
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe.own_secret = false;
            peer.pipe.their_secret = false;
        }
    }

    /// Ends the pipe of slot `slot` (format 7.2): its keys and secrets are erased, and the own
    /// answer is owed again for the next pipe.
    pub(super) fn end_pipe(&mut self, slot: usize) {
        self.drop_long_packet_of(slot);
        // The rest of a packet sealed as it is lent is not sealed under a key that ends.
        if self.transmit.as_ref().is_some_and(|lending| lending.is_sealed_for(slot)) {
            self.transmit = None;
        }
        self.erase_pipe_secrets(slot);
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.pipe = Pipe::new();
            peer.line_held = false;
            // A name that no event has said yet goes on waiting for room.
            if peer.name_report == NameReport::Done {
                peer.name_report = NameReport::NotTaken;
            }
            peer.lines_owed = 0;
            peer.lines_sent = 0;
            peer.names_owed = NamesOwed::default();
            // What the host owed in the pipe: a new pipe asks again.
            peer.update_owed = None;
            peer.evidence_from = None;
        }
        if self.answering.is_some_and(|answering| answering.slot == slot) {
            self.answering = None;
        }
    }

    /// Ends every pipe, when the own session ends (format 7.1, 7.2).
    pub(super) fn end_pipes(&mut self) {
        for slot in 0..self.peer_table.len() {
            if self.peer_table.get(slot).is_some_and(|entry| entry.peer.is_some()) {
                self.end_pipe(slot);
            }
        }
        self.answering = None;
    }

    /// Forgets the display name and the addresses of the device of slot `slot`, and when it was
    /// last heard.
    pub(super) fn forget_contact(&mut self, slot: usize) {
        if let Some(group) = self.group
            && let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, slot)
        {
            bytes.display_name.zeroize();
        }
        if let Some(addresses) = self.addresses_of(slot) {
            addresses.fill(AddressSlot::default());
        }
        if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
            peer.display_name = None;
            peer.address_count = 0;
            peer.last_received = 0;
        }
    }

    /// Forgets the peer of slot `slot`, its bytes and its addresses.
    pub(super) fn forget_peer(&mut self, slot: usize) {
        self.end_pipe(slot);
        if let Some(group) = self.group
            && let Some(bytes) = peer_bytes(self.areas.peer_bytes, group.suite, slot)
        {
            bytes.session_key.zeroize();
            bytes.announcement.zeroize();
        }
        self.forget_contact(slot);
        if let Some(entry) = self.peer_table.get_mut(slot) {
            entry.peer = None;
        }
    }

    /// Forgets every peer.
    pub(super) fn forget_peers(&mut self) {
        for slot in 0..self.peer_table.len() {
            self.forget_peer(slot);
        }
        self.areas.peer_bytes.zeroize();
    }

    /// The device at `position`, from 0 to `peer_count` - 1 (`cpb_core_get_peer`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a position at or past `peer_count`;
    /// `CPB_STATUS_WRONG_STATE` after [`Core::wipe`] or a refused record.
    pub fn peer(&self, position: u32) -> Result<PeerState<'_>, Status> {
        if !self.serves() {
            return Err(Status::WrongState);
        }
        let position = usize::try_from(position).map_err(|_| Status::InvalidArgument)?;
        let (slot, peer) = self
            .peer_table
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| entry.peer.as_ref().map(|peer| (slot, peer)))
            .nth(position)
            .ok_or(Status::InvalidArgument)?;
        let display_name = match (self.group, peer.display_name) {
            (Some(group), Some(length)) => {
                peer_part(self.areas.peer_bytes, group.suite, slot, PeerPart::DisplayName { length })
                    .ok_or(Status::Internal)?
            }
            _ => &[],
        };
        Ok(PeerState {
            device: peer.device,
            link: peer.link,
            marks: peer.marks,
            display_name,
            // The announcement of a copied key is held, but no session goes with it (format 7.3).
            boot_count: (!peer.marks.key_copied).then_some(peer.boot_count),
            last_received: peer.last_received,
            address_count: u32::try_from(peer.address_count).map_err(|_| Status::Internal)?,
        })
    }

    /// The display name of `device` the core holds, checked against its line; empty if none
    /// (`CPB_EVENT_PEER_DISPLAY_NAME`).
    #[must_use]
    pub fn peer_display_name(&self, device: &KeyReference) -> &[u8] {
        let Some(group) = self.group else { return &[] };
        let Some(slot) = self.peer_slot(device.as_bytes()) else { return &[] };
        let length = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).and_then(|peer| peer.display_name);
        length
            .and_then(|length| peer_part(self.areas.peer_bytes, group.suite, slot, PeerPart::DisplayName { length }))
            .unwrap_or(&[])
    }

    /// The address at `position` of the device `device`, most recent first, and when the core last
    /// accepted a message from it there (`cpb_core_get_peer_address`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a device whose session the core does not hold or a
    /// position at or past its `address_count`; `CPB_STATUS_WRONG_STATE` after
    /// [`Core::wipe`] or a refused record.
    pub fn peer_address(&self, device: &[u8], position: u32) -> Result<(TransportAddress, u64), Status> {
        if !self.serves() {
            return Err(Status::WrongState);
        }
        let slot = self.peer_slot(device).ok_or(Status::InvalidArgument)?;
        let count =
            self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map_or(0, |peer| peer.address_count);
        let position = usize::try_from(position).map_err(|_| Status::InvalidArgument)?;
        if position >= count {
            return Err(Status::InvalidArgument);
        }
        let per_peer = usize::try_from(self.config.limits().max_addresses_per_peer).map_err(|_| Status::Internal)?;
        let index = slot.checked_mul(per_peer).and_then(|start| start.checked_add(position)).ok_or(Status::Internal)?;
        let entry = self.address_table.get(index).ok_or(Status::Internal)?;
        Ok((entry.address, entry.last_received))
    }
}
