// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host keeps of the epochs before the one it holds (format 7.1, 13.3): the latest owner key
//! updates, with which it brings a group member that fell behind to its epoch, and the Group of
//! each earlier epoch in which it was the host, over which it still answers the group members of
//! that epoch.
//!
//! A device that may host keeps the updates it takes as a group member too. The updates kept are of
//! consecutive epochs, up to the epoch held, at most `kept_owner_key_updates`. Each has a place in
//! an area with one place more than that number, so that the next update is kept, and written,
//! before the earliest is dropped: the place of an update is its epoch modulo the number of places.
//!
//! The records follow one at a time. The record of an update that came on its own is written before
//! the Group it reaches; those of updates that came with a group state follow it. When the
//! earliest update is dropped, the Group of its epoch is written first if the device was the host
//! in it, then the epoch of the oldest update kept, and last the records of the updates dropped are
//! deleted. A loss of power at any point leaves records that the next start reads: it takes the
//! updates that lead without a gap to the Group held, from the oldest one kept on, and deletes the
//! ones before.

use super::Core;
use super::config::{Config, Limits};
use super::epoch::is_next_owner_key;
use super::failure::{Failure, here};
use super::group::{
    HeldGroup, TAIL_ALLOWANCE, close, decode_group, encode_group_record, group_length, group_record_length, internal,
    open, place, refused, refused_set, state_group, with_header,
};
use super::names::{RecordKind, Rule};
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal, current_form};
use super::session::held_group;
use super::store::StoreContent;
use crate::codec::{CipherSuite, Element, Group, MESSAGE_HEADER_LENGTH, OwnerKeyUpdate, Reader, Sink, SliceWriter};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The form of `CPB_RECORD_OWNER_KEY_UPDATE` that this library writes.
pub const OWNER_KEY_UPDATE_FORM: u16 = 1;
/// The form of `CPB_RECORD_OLDEST_KEPT_EPOCH` that this library writes.
pub const OLDEST_KEPT_EPOCH_FORM: u16 = 1;
/// The form of `CPB_RECORD_HOSTED_GROUP` that this library writes.
pub const HOSTED_GROUP_FORM: u16 = 1;

/// Bytes of `epoch`.
const EPOCH_LENGTH: usize = 2;
/// Bytes of the record of the epoch of the oldest update kept, in its form 1.
pub const OLDEST_KEPT_EPOCH_LENGTH: usize = RECORD_HEADER_LENGTH + EPOCH_LENGTH;
/// Bytes of the length a place begins with; 0 in a free one.
const PLACE_LENGTH: usize = 4;
/// Bytes of `was_host`.
const WAS_HOST_LENGTH: usize = 1;
/// `was_host` of an update taken as a group member.
const WAS_MEMBER: u8 = 0;
/// `was_host` of an update taken as the host.
const WAS_HOST: u8 = 1;
/// The places beside those of the updates kept: that of the update being taken.
const PLACES_BESIDE: usize = 1;

/// The names of the records in the places of their fields.
const OWNER_KEY_UPDATE_RECORD: &str = "OwnerKeyUpdateRecord";
const OLDEST_KEPT_EPOCH_RECORD: &str = "OldestKeptEpochRecord";

/// The section of what the host keeps of earlier epochs.
const SECTION_KEPT: &core::ffi::CStr = c"format 13.3";

/// Bytes of the longest `OwnerKeyUpdate` of `suite` a host keeps: that of this minor version and the
/// tail allowance (format 6.5, 13.4).
pub(super) fn longest_kept_update(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    // `cipher_suite`, and that of `new_owner_key`.
    let suites = size_of::<u16>().saturating_add(size_of::<u16>());
    [suites, group_length(suite), lengths.owner_key, lengths.hash, lengths.owner_signature, TAIL_ALLOWANCE]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add)
}

/// Bytes of the longest record of an owner key update of `suite` that a host of `members` lines
/// keeps; 0 for a device that never hosts.
#[must_use]
pub fn longest_update_record(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { with_header(longest_kept_update(suite)).saturating_add(WAS_HOST_LENGTH) }
}

/// Bytes of the area in which a host of `members` lines puts the parts of a message of `suite` with
/// owner key updates together: the longest part, or the longest such message with `limits` if it is
/// shorter, which is `longest` bytes without its updates and can have one of every place: an update
/// beyond the number kept goes only once its record is written.
#[must_use]
pub fn message_part_length(suite: CipherSuite, limits: &Limits, members: u16, longest: usize) -> usize {
    if members == 0 {
        return 0;
    }
    let most = usize::try_from(limits.max_message_part).unwrap_or(usize::MAX);
    let updates = update_places(limits).unwrap_or(usize::MAX);
    updates.saturating_mul(longest_kept_update(suite)).saturating_add(longest).min(most)
}

/// The places of the updates kept with `limits`, if they fit the addresses of this platform.
fn update_places(limits: &Limits) -> Option<usize> {
    usize::try_from(limits.kept_owner_key_updates).ok()?.checked_add(PLACES_BESIDE)
}

/// Bytes of the area of the owner key updates kept with `limits`, each record up to `longest` bytes; 0
/// for a device that never hosts, whose `longest` is 0. `None` if they do not fit the addresses
/// of this platform.
#[must_use]
pub fn kept_updates_length(limits: &Limits, longest: usize) -> Option<usize> {
    if longest == 0 {
        return Some(0);
    }
    update_places(limits)?.checked_mul(longest.checked_add(PLACE_LENGTH)?)
}

/// Bytes of the area of the Groups of earlier epochs kept with `limits`, each record of up to
/// `longest` bytes; as [`kept_updates_length`].
#[must_use]
pub fn hosted_groups_length(limits: &Limits, longest: usize) -> Option<usize> {
    if longest == 0 {
        return Some(0);
    }
    usize::try_from(limits.max_hosted_epochs).ok()?.checked_mul(longest.checked_add(PLACE_LENGTH)?)
}

/// Bytes of the record of the Group of an epoch in which a host of `suite` was the host; 0 for a
/// device that never hosts.
#[must_use]
pub fn hosted_group_record_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { group_record_length(suite) }
}

/// An owner key update kept, as read from its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct KeptUpdate<'a> {
    /// The cipher suite.
    pub(super) suite: CipherSuite,
    /// Whether the device was the host in the epoch the update leaves.
    pub(super) was_host: bool,
    /// The whole `OwnerKeyUpdate` message as it came.
    pub(super) message: &'a [u8],
    /// The message read.
    pub(super) update: OwnerKeyUpdate<'a>,
}

/// Reads the record of an owner key update kept whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for an update that is malformed, longer than a host keeps, or
/// followed by other bytes, or a mark that is none.
pub(super) fn decode_kept_update<'a>(bytes: &'a [u8], config: &Config) -> Result<KeptUpdate<'a>, RecordRefusal> {
    let (mut reader, suite) = open(bytes, OWNER_KEY_UPDATE_RECORD, config)?;
    let was_host = match reader.u8(place(OWNER_KEY_UPDATE_RECORD, "was_host")).map_err(refused)? {
        WAS_MEMBER => false,
        WAS_HOST => true,
        _ => return Err(RecordRefusal::invalid("was_host")),
    };
    let message = reader.take_rest();
    if message.len() > longest_kept_update(suite) {
        return Err(RecordRefusal::invalid("owner_key_update"));
    }
    let mut fields = Reader::new(message);
    let update = OwnerKeyUpdate::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok(KeptUpdate { suite, was_host, message, update })
}

/// Reads the record of the epoch of the oldest update kept whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_INVALID_RECORD` for a length other than that of the fields.
pub(super) fn decode_oldest_kept_epoch(bytes: &[u8]) -> Result<u16, RecordRefusal> {
    let mut reader = Reader::new(bytes);
    reader.bytes(RECORD_HEADER_LENGTH, place(OLDEST_KEPT_EPOCH_RECORD, "header")).map_err(refused)?;
    let epoch = reader.u16(place(OLDEST_KEPT_EPOCH_RECORD, "epoch")).map_err(refused)?;
    close(&reader)?;
    Ok(epoch)
}

/// Writes the record of the epoch `epoch` of the oldest update kept into `out`.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, a defect.
pub(super) fn encode_oldest_kept_epoch(epoch: u16, out: &mut [u8]) -> Result<usize, Status> {
    let kind = RecordKind::OldestKeptEpoch;
    let form = current_form(kind).ok_or(Status::Internal)?;
    let kind = u16::try_from(kind.value()).map_err(|_| Status::Internal)?;
    let mut writer = SliceWriter::new(out);
    let field = |name| place(OLDEST_KEPT_EPOCH_RECORD, name);
    writer.put(&kind.to_be_bytes(), field("header")).map_err(|_| Status::Internal)?;
    writer.put(&form.to_be_bytes(), field("header")).map_err(|_| Status::Internal)?;
    writer.put(&epoch.to_be_bytes(), field("epoch")).map_err(|_| Status::Internal)?;
    Ok(writer.written())
}

/// Places of records of one length in an area: each a length, 0 in a free place, and the record.
#[derive(Clone, Copy, Debug)]
struct Places<'a> {
    area: &'a [u8],
    stride: usize,
}

impl<'a> Places<'a> {
    /// The places of `area`, `count` of them.
    fn new(area: &'a [u8], count: usize) -> Option<Self> {
        let stride = area.len().checked_div(count).filter(|stride| *stride > PLACE_LENGTH)?;
        Some(Self { area, stride })
    }

    /// The record in the place `index`, if there is one.
    fn record(&self, index: usize) -> Option<&'a [u8]> {
        let start = index.checked_mul(self.stride)?;
        let (length, record) =
            self.area.get(start..start.checked_add(self.stride)?)?.split_first_chunk::<PLACE_LENGTH>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok().filter(|length| *length > 0)?;
        record.get(..length)
    }
}

/// The first free one of the `count` places of `area`.
fn free_place(area: &[u8], count: usize) -> Option<usize> {
    let places = Places::new(area, count)?;
    (0..count).find(|index| places.record(*index).is_none())
}

/// Puts the record `write` writes, and how many bytes it gives, into the place `index` of `count`
/// places of `area`; the place is free if it gives none.
fn put_record<E>(
    area: &mut [u8],
    count: usize,
    index: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
) -> Option<Result<(), E>> {
    let stride = area.len().checked_div(count)?;
    let start = index.checked_mul(stride)?;
    let (length_bytes, record) =
        area.get_mut(start..start.checked_add(stride)?)?.split_first_chunk_mut::<PLACE_LENGTH>()?;
    *length_bytes = [0; PLACE_LENGTH];
    let length = match write(record) {
        Ok(length) => length,
        Err(error) => return Some(Err(error)),
    };
    *length_bytes = u32::try_from(length).ok()?.to_be_bytes();
    Some(Ok(()))
}

/// A run of consecutive epochs, from `from` on and before `end`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Epochs {
    pub(super) from: u32,
    pub(super) end: u32,
}

impl Epochs {
    /// Whether it has `epoch`.
    pub(super) const fn has(self, epoch: u32) -> bool {
        self.from <= epoch && epoch < self.end
    }

    /// Whether it has none.
    pub(super) const fn is_empty(self) -> bool {
        self.from >= self.end
    }

    /// How many it has.
    pub(super) const fn count(self) -> u32 {
        self.end.saturating_sub(self.from)
    }
}

/// Which updates of earlier epochs the core keeps, and which of their records are written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KeptEpochs {
    /// The epochs of the updates kept: none, or up to the epoch held.
    kept: Epochs,
    /// The end of the epochs of the updates followed so far of a message being taken or of the
    /// update being written: `kept.end` if there is none.
    reached: u32,
    /// The end of the epochs, from `kept.from` on, of the updates whose record is written.
    stored: u32,
    /// The epoch in the record of the oldest one, once it is confirmed or given back.
    oldest: Option<u32>,
    /// The epochs of the updates dropped whose records are to be deleted.
    dropped: Epochs,
    /// While records are given back: how many are of `dropped`, whose bounds they widen.
    dropped_given: u32,
    /// The epoch dropped in which the device was the host, whose Group is to be written.
    group_owed: Option<u32>,
    /// The epoch whose Group is no longer kept and whose record is to be deleted.
    group_dropped: Option<u32>,
    /// A record of these failed: the rest waits for the next session or the next update.
    waits: bool,
}

/// Which Groups the core can check a signature over: that of the epoch it holds and, for a host,
/// those of the earlier epochs it serves (format 7.1).
#[derive(Clone, Copy, Debug)]
pub(super) struct ServedEpochs {
    /// The length of the record of the Group held.
    held: Option<usize>,
    /// Which updates are kept.
    kept: KeptEpochs,
    /// Whether the core serves group members of earlier epochs: the host of its group state does.
    serves: bool,
}

impl ServedEpochs {
    /// The same with the areas of the core they are in, borrowed apart from its others: that of the
    /// Group held, of the updates kept and of the Groups of earlier epochs.
    pub(super) const fn among<'a>(
        self,
        held: &'a [u8],
        updates: &'a [u8],
        groups: &'a [u8],
        config: &'a Config,
    ) -> ServedGroups<'a> {
        ServedGroups { epochs: self, held, updates, groups, config }
    }
}

/// The Groups of [`ServedEpochs`], read from the areas they are in.
#[derive(Clone, Copy, Debug)]
pub(super) struct ServedGroups<'a> {
    epochs: ServedEpochs,
    held: &'a [u8],
    updates: &'a [u8],
    groups: &'a [u8],
    config: &'a Config,
}

impl<'a> ServedGroups<'a> {
    /// The Group of `epoch`, if the core serves that epoch.
    pub(super) fn group(&self, epoch: u16) -> Result<Option<Group<'a>>, Failure> {
        let held = held_group(self.held, self.epochs.held, self.config)?;
        if held.epoch == epoch {
            return Ok(Some(held));
        }
        if !self.epochs.serves {
            return Ok(None);
        }
        if let Some(kept) = self.update(epoch) {
            return Ok(Some(kept.update.group));
        }
        Ok(hosted_group(self.groups, epoch, self.config))
    }

    /// The update kept that leaves `epoch`.
    pub(super) fn update(&self, epoch: u16) -> Option<KeptUpdate<'a>> {
        self.epochs.kept.kept.has(u32::from(epoch)).then_some(())?;
        kept_update(self.updates, u32::from(epoch), self.config)
    }

    /// The message of the update that leaves `epoch`, in its place also after it was dropped: a message
    /// being lent keeps it there.
    pub(super) fn lent_update(&self, epoch: u32) -> Option<&'a [u8]> {
        kept_update(self.updates, epoch, self.config).map(|kept| kept.message)
    }
}

/// The update that leaves `epoch` in its place of `area`, if the place holds that one.
fn kept_update<'a>(area: &'a [u8], epoch: u32, config: &Config) -> Option<KeptUpdate<'a>> {
    let places = update_places(config.limits())?;
    let index = usize::try_from(epoch).ok()?.checked_rem(places)?;
    let kept = decode_kept_update(Places::new(area, places)?.record(index)?, config).ok()?;
    (u32::from(kept.update.group.epoch) == epoch).then_some(kept)
}

/// The Groups of earlier epochs in their places in `area`, each with its place.
fn hosted_groups<'a>(area: &'a [u8], config: &'a Config) -> impl Iterator<Item = (usize, CipherSuite, Group<'a>)> {
    let count = usize::try_from(config.limits().max_hosted_epochs).unwrap_or(0);
    let places = Places::new(area, count);
    (0..count).filter_map(move |index| {
        let (suite, group) = decode_group(places?.record(index)?, config).ok()?;
        Some((index, suite, group))
    })
}

/// The Group of `epoch` among those of earlier epochs in `area`.
fn hosted_group<'a>(area: &'a [u8], epoch: u16, config: &'a Config) -> Option<Group<'a>> {
    hosted_groups(area, config).map(|(_, _, group)| group).find(|group| group.epoch == epoch)
}

impl StoreContent {
    /// Whether it is a record of what is kept of earlier epochs, or the deletion of one.
    const fn is_of_kept_epochs(&self) -> bool {
        matches!(
            self,
            Self::KeptUpdate { .. }
                | Self::OldestKeptEpoch { .. }
                | Self::HostedGroup { .. }
                | Self::DeleteKeptUpdate { .. }
                | Self::DeleteHostedGroup { .. }
                | Self::DeleteOldestKeptEpoch
                | Self::DeleteIssuedCertificate
                | Self::DeleteFullGroupState
        )
    }
}

impl KeptEpochs {
    /// Drops the updates before `from`, and has the records of those written deleted. Records
    /// that do not follow the ones still to be deleted stay, and no start of the device takes them.
    fn drop_before(&mut self, from: u32) {
        let written = Epochs { from: self.kept.from, end: self.stored.min(from) };
        if !written.is_empty() {
            if self.dropped.is_empty() {
                self.dropped = written;
            } else if self.dropped.end == written.from {
                self.dropped.end = written.end;
            }
        }
        self.kept.from = from;
        self.stored = self.stored.max(from);
    }

    /// Has the record given back of the update that leaves `epoch`, which is not kept, deleted, if it
    /// is one of a row of such records.
    fn drop_given(&mut self, epoch: u32) {
        let end = epoch.saturating_add(1);
        self.dropped = if self.dropped_given == 0 {
            Epochs { from: epoch, end }
        } else {
            Epochs { from: self.dropped.from.min(epoch), end: self.dropped.end.max(end) }
        };
        self.dropped_given = self.dropped_given.saturating_add(1);
    }
}

impl Core<'_> {
    /// Which epochs the core serves.
    pub(super) fn served_epochs(&self) -> ServedEpochs {
        ServedEpochs {
            held: self.group_records.group,
            kept: self.kept,
            serves: self.group.is_some_and(|held| held.is_host()),
        }
    }

    /// The Groups the core serves.
    pub(super) fn served_groups(&self) -> ServedGroups<'_> {
        let areas = &self.areas;
        self.served_epochs().among(areas.group, areas.kept_updates, areas.hosted_groups, &self.config)
    }

    /// Whether the core can bring a group member of `epoch` to its own: it holds every owner key
    /// update from that epoch on (format 7.4, 9.7).
    pub(super) fn can_bring_from(&self, epoch: u16) -> bool {
        let epoch = u32::from(epoch);
        self.group.is_some_and(|held| u32::from(held.epoch) == epoch) || self.kept.kept.has(epoch)
    }

    /// The epoch of the session of slot `slot`.
    pub(super) fn peer_epoch(&self, slot: usize) -> Option<u16> {
        self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).map(|peer| peer.epoch)
    }

    /// Whether the core has places for owner key updates: a device that may host does.
    const fn keeps_updates(&self) -> bool {
        !self.areas.kept_updates.is_empty()
    }

    /// Whether the core keeps an owner key update it takes. Where the configuration allows none, a host
    /// still does until the Group of its epoch is written (format 13.3). A former host does not while it
    /// deletes those it kept.
    fn keeps_next_update(&self) -> bool {
        self.keeps_updates()
            && !self.former_host.deletes()
            && (self.config.limits().kept_owner_key_updates > 0 || self.group.is_some_and(|held| held.is_host()))
    }

    /// Whether the update of `length` bytes that leaves `epoch` has a place at a host: it is no longer
    /// than one, and its place is not that of an update kept, which is dropped only once the Group
    /// of its epoch is written, or of one being lent.
    pub(super) fn has_place_for_update(&self, epoch: u16, length: usize) -> bool {
        let count = update_places(self.config.limits()).and_then(|places| u32::try_from(places).ok());
        self.group.is_some_and(|held| length <= longest_kept_update(held.suite))
            && count.is_some_and(|count| {
                u32::from(epoch).checked_sub(count).is_none_or(|earlier| {
                    !self.kept.kept.has(earlier)
                        && !self.transmit.as_ref().is_some_and(|lending| lending.lends(earlier))
                })
            })
    }

    /// Keeps `message`, the owner key update that leaves `epoch` and passed its checks, as a candidate
    /// beside the updates kept; the one in its place goes. A group member keeps no update longer than a
    /// place, and none before it then.
    pub(super) fn keep_update(&mut self, epoch: u16, message: &[u8]) -> Result<(), Failure> {
        let (Some(held), true) = (self.group, self.keeps_next_update()) else { return Ok(()) };
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        let left = u32::from(epoch);
        let next = left.saturating_add(1);
        if self.kept.reached != left {
            return Err(internal(here!()));
        }
        self.kept.reached = next;
        if message.len() > longest_kept_update(held.suite) {
            self.drop_updates_before(next);
            return Ok(());
        }
        let places = update_places(self.config.limits()).ok_or_else(|| internal(here!()))?;
        let count = u32::try_from(places).map_err(|_| internal(here!()))?;
        self.drop_updates_before(self.kept.kept.from.max(next.saturating_sub(count)));
        let index =
            usize::try_from(left).ok().and_then(|epoch| epoch.checked_rem(places)).ok_or_else(|| internal(here!()))?;
        let mark = if held.is_host() { WAS_HOST } else { WAS_MEMBER };
        put_record(self.areas.kept_updates, places, index, |out| {
            encode_group_record(
                RecordKind::OwnerKeyUpdate,
                held.suite,
                &|sink| {
                    sink.put(&[mark], place(OWNER_KEY_UPDATE_RECORD, "was_host"))?;
                    sink.put(message, place(OWNER_KEY_UPDATE_RECORD, "owner_key_update"))
                },
                out,
            )
        })
        .ok_or_else(|| internal(here!()))?
        .map_err(|_| internal(here!()))
    }

    /// Drops the updates kept before `from`; a record of one still queued is not written.
    pub(super) fn drop_updates_before(&mut self, from: u32) {
        self.kept.drop_before(from);
        self.store.unqueue(
            self.store_table,
            |content| matches!(content, StoreContent::KeptUpdate { epoch } if u32::from(*epoch) < from),
        );
    }

    /// The updates followed lead no further: those of the message dropped are kept no more.
    pub(super) fn drop_followed_updates(&mut self) {
        let end = self.kept.kept.end;
        self.kept.reached = end;
        self.kept.kept.from = self.kept.kept.from.min(end);
        self.kept.stored = self.kept.stored.min(end);
    }

    /// The core moved into `epoch`: the updates followed are kept, if they lead there.
    pub(super) fn keep_followed_updates(&mut self, epoch: u16) {
        let epoch = u32::from(epoch);
        if self.kept.reached != epoch {
            self.drop_updates_before(epoch);
            self.kept.reached = epoch;
        }
        self.kept.kept.end = epoch;
    }

    /// Whether the update that leaves the epoch held, taken on its own, is written, or none is kept.
    pub(super) fn followed_update_stored(&self) -> bool {
        !self.keeps_next_update() || self.kept.stored >= self.kept.reached
    }

    /// Lets the records that wait after a failure be tried again.
    pub(super) const fn retry_kept_records(&mut self) {
        self.kept.waits = false;
    }

    /// Writes the next record of what is kept of earlier epochs, one at a time (see [`self`]).
    pub(super) fn advance_kept(&mut self) -> Result<(), Failure> {
        let Some(held) = self.group.filter(|_| self.keeps_updates() && !self.kept.waits) else { return Ok(()) };
        if self.store.holds(self.store_table, StoreContent::is_of_kept_epochs)
            || !self.store.has_room(self.store_table, 1)
        {
            return Ok(());
        }
        if self.kept.group_owed.is_none() {
            self.drop_earliest_update(held)?;
        }
        let kept = self.kept;
        // The update taken on its own is written before the core moves; those of a message with a
        // group state once the core holds that.
        let end = if self.pending_epoch.is_some() { kept.reached } else { kept.kept.end };
        let content = if kept.stored < end {
            StoreContent::KeptUpdate { epoch: epoch_of(kept.stored)? }
        } else if let Some(epoch) = kept.group_owed {
            StoreContent::HostedGroup { epoch: epoch_of(epoch)? }
        } else if kept.oldest != Some(kept.kept.from) && !(kept.kept.is_empty() && kept.dropped.is_empty()) {
            StoreContent::OldestKeptEpoch { epoch: epoch_of(kept.kept.from)? }
        } else if !kept.dropped.is_empty() {
            StoreContent::DeleteKeptUpdate { epoch: epoch_of(kept.dropped.from)? }
        } else if let Some(epoch) = kept.group_dropped {
            StoreContent::DeleteHostedGroup { epoch: epoch_of(epoch)? }
        } else if let Some(content) = self.next_host_deletion() {
            content
        } else {
            return Ok(());
        };
        self.queue_record(content)?;
        Ok(())
    }

    /// Drops the earliest update kept beyond the number the configuration allows; the Group of its
    /// epoch stays if the device was the host in it (format 13.3).
    fn drop_earliest_update(&mut self, held: HeldGroup) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        while self.kept.kept.count() > self.config.limits().kept_owner_key_updates {
            let earliest = self.kept.kept.from;
            let kept = kept_update(self.areas.kept_updates, earliest, &self.config).ok_or_else(|| internal(here!()))?;
            let was_host = kept.was_host;
            if was_host && !self.keep_hosted_group(held.suite, earliest)? {
                return Ok(());
            }
            self.drop_updates_before(earliest.saturating_add(1));
            self.step(SECTION_KEPT, here!());
            if self.kept.group_owed.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Keeps the Group of `epoch`, which the update kept of that epoch names, among those of earlier
    /// epochs, in place of the earliest if every place is taken; false while the record of one that
    /// went before is not deleted yet.
    fn keep_hosted_group(&mut self, suite: CipherSuite, epoch: u32) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        let count = usize::try_from(self.config.limits().max_hosted_epochs).map_err(|_| internal(here!()))?;
        if count == 0 {
            return Ok(true);
        }
        let index = if let Some(free) = free_place(self.areas.hosted_groups, count) {
            free
        } else {
            if self.kept.group_dropped.is_some() {
                return Ok(false);
            }
            let (index, earliest) = hosted_groups(self.areas.hosted_groups, &self.config)
                .map(|(index, _, group)| (index, group.epoch))
                .min_by_key(|(_, epoch)| *epoch)
                .ok_or_else(|| internal(here!()))?;
            self.kept.group_dropped = Some(u32::from(earliest));
            index
        };
        let kept = kept_update(self.areas.kept_updates, epoch, &self.config).ok_or_else(|| internal(here!()))?;
        let group = kept.update.group;
        put_record(self.areas.hosted_groups, count, index, |out| {
            encode_group_record(RecordKind::HostedGroup, suite, &|sink| group.write(suite, sink), out)
        })
        .ok_or_else(|| internal(here!()))?
        .map_err(|_| internal(here!()))?;
        self.kept.group_owed = Some(epoch);
        Ok(true)
    }

    /// Writes the record of `content`, one of those of earlier epochs, into the area of records lent;
    /// its length.
    pub(super) fn write_kept_record(&mut self, content: StoreContent) -> Result<usize, Status> {
        let out = &mut *self.areas.record_out;
        let record = match content {
            StoreContent::OldestKeptEpoch { epoch } => return encode_oldest_kept_epoch(epoch, out),
            StoreContent::KeptUpdate { epoch } => {
                let places = update_places(self.config.limits()).ok_or(Status::Internal)?;
                let index = usize::from(epoch).checked_rem(places).ok_or(Status::Internal)?;
                Places::new(self.areas.kept_updates, places).and_then(|places| places.record(index))
            }
            StoreContent::HostedGroup { epoch } => {
                let (index, ..) = hosted_groups(self.areas.hosted_groups, &self.config)
                    .find(|(_, _, group)| group.epoch == epoch)
                    .ok_or(Status::Internal)?;
                let count = usize::try_from(self.config.limits().max_hosted_epochs).map_err(|_| Status::Internal)?;
                Places::new(self.areas.hosted_groups, count).and_then(|places| places.record(index))
            }
            // A deletion has no bytes.
            _ => return Ok(0),
        }
        .ok_or(Status::Internal)?;
        out.get_mut(..record.len()).ok_or(Status::Internal)?.copy_from_slice(record);
        Ok(record.len())
    }

    /// Takes the confirmation of `content`, a record of what is kept of earlier epochs or the deletion
    /// of one. After a failure the rest waits; an owner key update taken on its own whose record
    /// failed is dropped, and may come again.
    pub(super) fn kept_record_stored(&mut self, content: StoreContent, written: bool) {
        if !written {
            self.kept.waits = true;
            if self.pending_epoch.is_some() && matches!(content, StoreContent::KeptUpdate { .. }) {
                self.drop_next_group();
            }
            return;
        }
        let kept = &mut self.kept;
        match content {
            StoreContent::KeptUpdate { epoch } => {
                let epoch = u32::from(epoch);
                if kept.stored == epoch {
                    kept.stored = epoch.saturating_add(1);
                } else if epoch < kept.kept.from && (kept.dropped.is_empty() || kept.dropped.end == epoch) {
                    // Dropped while its record was written.
                    let from = if kept.dropped.is_empty() { epoch } else { kept.dropped.from };
                    kept.dropped = Epochs { from, end: epoch.saturating_add(1) };
                }
            }
            StoreContent::OldestKeptEpoch { epoch } => kept.oldest = Some(u32::from(epoch)),
            StoreContent::HostedGroup { .. } => kept.group_owed = None,
            StoreContent::DeleteKeptUpdate { epoch } => kept.dropped.from = u32::from(epoch).saturating_add(1),
            StoreContent::DeleteHostedGroup { epoch } => {
                kept.group_dropped = None;
                self.erase_hosted_group(epoch);
            }
            StoreContent::DeleteOldestKeptEpoch => kept.oldest = None,
            _ => self.host_record_deleted(content),
        }
    }

    /// Erases the Group of `epoch` in its place, if it is still there: a former host deletes the record
    /// of each it keeps.
    fn erase_hosted_group(&mut self, epoch: u16) {
        let found = hosted_groups(self.areas.hosted_groups, &self.config).find(|(_, _, group)| group.epoch == epoch);
        let (Some((index, ..)), Ok(count)) = (found, usize::try_from(self.config.limits().max_hosted_epochs)) else {
            return;
        };
        // An empty record leaves its place free.
        let _: Option<Result<(), Failure>> = put_record(self.areas.hosted_groups, count, index, |_| Ok(0));
    }

    /// The next record to delete, of those a former host has of earlier epochs after the owner key
    /// updates: a Group it keeps, then the epoch of the oldest update.
    pub(super) fn next_kept_deletion(&self) -> Option<StoreContent> {
        let group = hosted_groups(self.areas.hosted_groups, &self.config).next();
        group
            .map(|(_, _, group)| StoreContent::DeleteHostedGroup { epoch: group.epoch })
            .or_else(|| self.kept.oldest.map(|_| StoreContent::DeleteOldestKeptEpoch))
    }

    // ---------------------------------------------------------------------------------------
    // Records given back (`api.md` 5.2).

    /// Takes the record of `length` bytes given back of `kind`, one of those of earlier epochs, of
    /// `index`: the epoch, but for the epoch of the oldest update.
    pub(super) fn load_kept_record(
        &mut self,
        kind: RecordKind,
        index: u32,
        length: usize,
    ) -> Result<(), RecordRefusal> {
        let areas = &mut self.areas;
        let bytes = areas.record_in.get(..length).ok_or(RecordRefusal::invalid("length"))?;
        match kind {
            RecordKind::OwnerKeyUpdate => {
                let kept = decode_kept_update(bytes, &self.config)?;
                if u32::from(kept.update.group.epoch) != index {
                    return Err(RecordRefusal::invalid("record_index"));
                }
                let places = update_places(self.config.limits()).ok_or(RecordRefusal::invalid("length"))?;
                let place = usize::try_from(index).ok().and_then(|epoch| epoch.checked_rem(places));
                let place = place.ok_or(RecordRefusal::invalid("record_index"))?;
                // Of two updates of one place the later one is kept.
                let before = Places::new(areas.kept_updates, places)
                    .and_then(|places| places.record(place))
                    .and_then(|record| decode_kept_update(record, &self.config).ok())
                    .map(|before| u32::from(before.update.group.epoch));
                match before {
                    Some(before) if before == index => return Err(RecordRefusal::invalid("record_index")),
                    Some(before) if before > index => {
                        self.kept.drop_given(index);
                        return Ok(());
                    }
                    Some(before) => self.kept.drop_given(before),
                    None => {}
                }
                copy_record(areas.kept_updates, places, place, bytes)
            }
            RecordKind::HostedGroup => {
                let (_, group) = decode_group(bytes, &self.config)?;
                if u32::from(group.epoch) != index {
                    return Err(RecordRefusal::invalid("record_index"));
                }
                if hosted_group(areas.hosted_groups, group.epoch, &self.config).is_some() {
                    return Err(RecordRefusal::invalid("record_index"));
                }
                let count = usize::try_from(self.config.limits().max_hosted_epochs)
                    .map_err(|_| RecordRefusal::invalid("length"))?;
                let free = free_place(areas.hosted_groups, count);
                // Of more Groups than the configuration keeps, the latest are kept.
                let earliest = hosted_groups(areas.hosted_groups, &self.config)
                    .map(|(at, _, group)| (at, group.epoch))
                    .min_by_key(|(_, epoch)| *epoch)
                    .filter(|(_, epoch)| *epoch < group.epoch)
                    .map(|(at, _)| at);
                let Some(place) = free.or(earliest) else { return Ok(()) };
                copy_record(areas.hosted_groups, count, place, bytes)
            }
            _ => {
                if self.kept.oldest.is_some() {
                    return Err(RecordRefusal::invalid("record_index"));
                }
                self.kept.oldest = Some(u32::from(decode_oldest_kept_epoch(bytes)?));
                Ok(())
            }
        }
    }

    /// Takes what was given back of earlier epochs with the Group `held` (see [`self`]): the updates
    /// that lead to it without a gap, none before the oldest one kept. Each names the Group the one
    /// before it reaches, and its new owner key is the one that Group names (format 6.5); their
    /// signatures were checked when they were taken.
    pub(super) fn take_kept_epochs(&mut self, held: &HeldGroup) -> Result<(), Failure> {
        if !self.keeps_updates() {
            return Ok(());
        }
        let crypto = suite_crypto(held.suite).ok_or_else(|| internal(here!()))?;
        let end = u32::from(held.epoch);
        let oldest = self.kept.oldest.unwrap_or(0);
        let mut from = end;
        let mut reached = held_group(self.areas.group, self.group_records.group, &self.config)?;
        while let Some(before) = from.checked_sub(1).filter(|before| *before >= oldest) {
            let Some(kept) = kept_update(self.areas.kept_updates, before, &self.config) else { break };
            if kept.suite != held.suite {
                return Err(refused_set(Rule::CipherSuite, here!()));
            }
            let update = &kept.update;
            if update.new_owner_key.owner_key != reached.owner_key
                || update.next_owner_key_hash != reached.next_owner_key_hash
                || !is_next_owner_key(crypto, &update.group, reached.owner_key)?
            {
                return Err(refused_set(Rule::NextOwnerKey, here!()));
            }
            // The group state held is of the Group of its epoch.
            if update.group.epoch == held.state_epoch
                && update.group != state_group(self.areas.group_state, self.group_records.group_state, &self.config)?
            {
                return Err(refused_set(Rule::Epoch, here!()));
            }
            reached = update.group;
            from = before;
        }
        if hosted_groups(self.areas.hosted_groups, &self.config).any(|(_, suite, _)| suite != held.suite) {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        self.kept.kept = Epochs { from, end };
        self.kept.reached = end;
        self.kept.stored = end;
        // The updates before those kept are to be deleted.
        let places = update_places(self.config.limits()).ok_or_else(|| internal(here!()))?;
        for place in 0..places {
            let epoch = Places::new(self.areas.kept_updates, places)
                .and_then(|places| places.record(place))
                .and_then(|record| decode_kept_update(record, &self.config).ok())
                .map(|kept| u32::from(kept.update.group.epoch));
            if let Some(epoch) = epoch.filter(|epoch| *epoch < from) {
                self.kept.drop_given(epoch);
            }
        }
        // Records with a gap between them were left by no loss of power: they stay.
        if self.kept.dropped.count() != self.kept.dropped_given {
            self.kept.dropped = Epochs::default();
        }
        self.kept.dropped_given = 0;
        Ok(())
    }
}

/// Copies `record` into the place `index` of `count` places of `area`.
fn copy_record(area: &mut [u8], count: usize, index: usize, record: &[u8]) -> Result<(), RecordRefusal> {
    put_record(area, count, index, |out| {
        out.get_mut(..record.len()).ok_or(RecordRefusal::invalid("length"))?.copy_from_slice(record);
        Ok(record.len())
    })
    .ok_or(RecordRefusal::invalid("length"))?
}

/// The epoch of a number below 2^16, as every epoch is.
fn epoch_of(epoch: u32) -> Result<u16, Failure> {
    u16::try_from(epoch).map_err(|_| Failure::new(Status::Internal, SECTION_KEPT, here!()))
}
