// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host keeps of the epochs it was the host in (format 7.1, 13.3): the latest owner key
//! updates, with which it brings a group member that fell behind to its epoch, and the Group of
//! each earlier epoch in which it was the host, over which it still answers the group members of
//! that epoch.
//!
//! A group member keeps none of it: it takes the updates it needs from others. The updates kept are
//! of consecutive epochs, up to the epoch held, at most `kept_owner_key_updates`. Each has a place in
//! an area with one place more than that number: the place of an update is its epoch modulo the
//! number of places.
//!
//! The Group of the epoch in which the device is the host has a record too. It is what makes the
//! device the host after a restart: a former host, which holds the Group of a later epoch, has no such
//! record of that epoch.
//!
//! The records follow one at a time. When the earliest update is dropped, the Group of its epoch is
//! written first if the device was the host in it, then the epoch of the oldest update kept, and
//! last the records of the updates dropped are deleted. A loss of power at any point leaves records
//! that the next start reads: it takes the updates that lead without a gap to the Group held, from
//! the oldest one kept on, and deletes the ones before.
//!
//! When every place of a Group is taken, the one that makes room for another is the earliest one whose
//! owner key update is kept, since that update names it and brings it back when it is dropped, or else
//! the earliest. Its record is deleted after the record of the other is written. A loss of power
//! between the two leaves one record more than there are places: the next start sets the latest
//! Group aside, which is the one held, until it knows the updates given back, and then has the same
//! Group make room for it.

use super::config::{Config, Limits};
use super::epoch::is_recovery_key;
use super::failure::{Failure, here};
use super::group::{
    OWN_TAIL, close, decode_group, encode_group_record, group_length, group_record_length, internal, open, place,
    refused, refused_set, state_group, with_header, with_tails,
};
use super::host_part::HostPart;
use super::names::{RecordKind, Rule};
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal, current_form};
use super::session::held_group;
use super::store::{StoreContent, StoreQueue};
use super::{Core, RecordLength};
use crate::codec::{CipherSuite, Element, Group, MESSAGE_HEADER_LENGTH, OwnerKeyUpdate, Reader, Sink, SliceWriter};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The form of `CPB_RECORD_OWNER_KEY_UPDATE` that this library writes.
pub(crate) const OWNER_KEY_UPDATE_FORM: u16 = 1;
/// The form of `CPB_RECORD_OLDEST_KEPT_EPOCH` that this library writes.
pub(crate) const OLDEST_KEPT_EPOCH_FORM: u16 = 1;
/// The form of `CPB_RECORD_HOSTED_GROUP` that this library writes.
pub(crate) const HOSTED_GROUP_FORM: u16 = 1;

/// Bytes of the length a place begins with; 0 in a free one.
const PLACE_LENGTH: usize = 4;
/// Bytes of `origin`.
const ORIGIN_LENGTH: usize = 1;
/// `origin` of an update taken in a group copy.
const FROM_COPY: u8 = 0;
/// `origin` of an update made on the device as the host of its group.
const MADE_AS_HOST: u8 = 1;
/// `origin` of an update made on the device while it was not the host of its group.
const MADE_BEFORE_HOSTING: u8 = 2;
/// The places beside those of the updates kept: that of the update being taken.
const PLACES_BESIDE: usize = 1;
/// The places beside those of the Groups of earlier epochs: that of the epoch the device is the host in.
const GROUPS_BESIDE: usize = 1;

/// The names of the records in the places of their fields.
const OWNER_KEY_UPDATE_RECORD: &str = "OwnerKeyUpdateRecord";
const OLDEST_KEPT_EPOCH_RECORD: &str = "OldestKeptEpochRecord";

/// The section of what the host keeps of earlier epochs.
const SECTION_KEPT: &core::ffi::CStr = c"format 13.3";

/// Bytes of the longest `OwnerKeyUpdate` of `suite` a host keeps: that of this minor version and the
/// longest tail (format 3.3, 6.5, 13.4).
pub(super) fn longest_kept_update(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    // `cipher_suite`, and that of `confirming_key`.
    let suites = size_of::<u16>().saturating_add(size_of::<u16>());
    let length = [suites, group_length(suite), lengths.owner_key, lengths.hash, lengths.owner_signature]
        .into_iter()
        .fold(MESSAGE_HEADER_LENGTH, usize::saturating_add);
    with_tails(length, OWN_TAIL)
}

/// Bytes of the longest record of an owner key update of `suite` that a host of `members` lines
/// keeps; 0 for a device that never hosts.
#[must_use]
pub(crate) fn longest_update_record(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { with_header(longest_kept_update(suite)).saturating_add(ORIGIN_LENGTH) }
}

/// Bytes of the area in which a host of `members` lines puts the parts of a message of `suite` with
/// owner key updates together: the longest part, or the longest such message with `limits` if it is
/// shorter, which is `longest` bytes without its updates and can have one of every place: an update
/// beyond the number kept goes only once its record is written.
#[must_use]
pub(crate) fn message_part_length(suite: CipherSuite, limits: &Limits, members: u16, longest: usize) -> usize {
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
pub(crate) fn kept_updates_length(limits: &Limits, longest: usize) -> Option<usize> {
    if longest == 0 {
        return Some(0);
    }
    update_places(limits)?.checked_mul(longest.checked_add(PLACE_LENGTH)?)
}

/// The places of the Groups kept with `limits` of the epochs the device is or was the host in, if they
/// fit the addresses of this platform.
pub(super) fn group_places(limits: &Limits) -> Option<usize> {
    usize::try_from(limits.max_hosted_epochs).ok()?.checked_add(GROUPS_BESIDE)
}

/// Bytes of the area of the Groups kept with `limits`, each record of up to `longest` bytes; as
/// [`kept_updates_length`].
#[must_use]
pub(crate) fn hosted_groups_length(limits: &Limits, longest: usize) -> Option<usize> {
    if longest == 0 {
        return Some(0);
    }
    group_places(limits)?.checked_mul(longest.checked_add(PLACE_LENGTH)?)
}

/// Bytes of the record of the Group of an epoch in which a host of `suite` was the host; 0 for a
/// device that never hosts.
#[must_use]
pub(crate) fn hosted_group_record_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { group_record_length(suite) }
}

/// Where an owner key update kept comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    /// It was taken in a group copy.
    Copy,
    /// It was made on this device, the host of its group in the epoch the update leaves.
    MadeAsHost,
    /// It was made on this device, which was not the host of its group in the epoch the update leaves: a
    /// group member, a new device, or a host without a group state.
    MadeBeforeHosting,
}

impl Origin {
    /// That of an update made on this device, the host of its group in the epoch the update leaves if
    /// `was_host`.
    pub(super) const fn of_made(was_host: bool) -> Self {
        if was_host { Self::MadeAsHost } else { Self::MadeBeforeHosting }
    }
}

/// An owner key update kept, as read from its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct KeptUpdate<'a> {
    /// The cipher suite.
    pub(super) suite: CipherSuite,
    /// Where the update comes from.
    pub(super) origin: Origin,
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
    let origin = match reader.u8(place(OWNER_KEY_UPDATE_RECORD, "origin")).map_err(refused)? {
        FROM_COPY => Origin::Copy,
        MADE_AS_HOST => Origin::MadeAsHost,
        MADE_BEFORE_HOSTING => Origin::MadeBeforeHosting,
        _ => return Err(RecordRefusal::invalid("origin")),
    };
    let message = reader.take_rest();
    let mut fields = Reader::new(message);
    let update = OwnerKeyUpdate::read(&mut fields, suite).map_err(refused)?;
    close(&fields)?;
    Ok(KeptUpdate { suite, origin, message, update })
}

/// Writes the record of the owner key update `message`, which comes from `origin`, into `out`; its
/// length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short, a defect.
pub(super) fn encode_kept_update(
    suite: CipherSuite,
    origin: Origin,
    message: &[u8],
    out: &mut [u8],
) -> Result<usize, Status> {
    let mark = match origin {
        Origin::Copy => FROM_COPY,
        Origin::MadeAsHost => MADE_AS_HOST,
        Origin::MadeBeforeHosting => MADE_BEFORE_HOSTING,
    };
    encode_group_record(
        RecordKind::OwnerKeyUpdate,
        suite,
        &|sink| {
            sink.put(&[mark], place(OWNER_KEY_UPDATE_RECORD, "origin"))?;
            sink.put(message, place(OWNER_KEY_UPDATE_RECORD, "owner_key_update"))
        },
        out,
    )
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

/// The mark of `epoch` among those of a row of epochs not longer than the number of marks.
fn mark_of(epoch: u32) -> u64 {
    1_u64.rotate_left(epoch)
}

/// Which updates of earlier epochs the core keeps, and which of their records are written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KeptEpochs {
    /// The epochs of the updates kept: none, or up to the epoch held.
    kept: Epochs,
    /// The epoch in the record of the oldest one, once it is confirmed or given back.
    oldest: Option<u32>,
    /// The epochs of the updates dropped whose records are to be deleted.
    dropped: Epochs,
    /// While records are given back: how many are of `dropped`, whose bounds they widen.
    dropped_given: u32,
    /// While records are given back: which these are, each a bit at its epoch modulo the number of bits.
    dropped_marks: u64,
    /// The epoch dropped in which the device was the host, whose Group is to be written.
    group_owed: Option<u32>,
    /// The epoch whose Group is no longer kept and whose record is to be deleted.
    group_dropped: Option<u32>,
    /// While records are given back: the epoch of the latest Group, for which no place was free.
    group_aside: Option<u32>,
    /// A record of these failed: the rest waits for the next session or the next update.
    waits: bool,
}

/// Which Groups the core can check a signature over: that of the epoch it holds and, for a host,
/// those of the earlier epochs it serves (format 7.1).
#[derive(Clone, Copy, Debug)]
pub(super) struct ServedEpochs {
    /// The length of the record of the Group held.
    held: Option<RecordLength>,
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
    decode_kept_update(update_record(area, epoch, config)?, config).ok()
}

/// The record of the update that leaves `epoch` in its place of `area`, if the place holds that one.
pub(super) fn update_record<'a>(area: &'a [u8], epoch: u32, config: &Config) -> Option<&'a [u8]> {
    HostPart::OF_THIS_BUILD?;
    let places = update_places(config.limits())?;
    let index = usize::try_from(epoch).ok()?.checked_rem(places)?;
    let record = Places::new(area, places)?.record(index)?;
    let kept = decode_kept_update(record, config).ok()?;
    (u32::from(kept.update.group.epoch) == epoch).then_some(record)
}

/// The message, read, of the update that leaves `epoch` in its place of `area`, if the place holds that
/// one.
pub(super) fn update_message<'a>(area: &'a [u8], epoch: u32, config: &Config) -> Option<OwnerKeyUpdate<'a>> {
    kept_update(area, epoch, config).map(|kept| kept.update)
}

/// Puts the update `message` that leaves `epoch` and comes from `origin` into its place of `area`.
pub(super) fn put_update(
    area: &mut [u8],
    epoch: u32,
    (suite, origin, message): (CipherSuite, Origin, &[u8]),
    config: &Config,
) -> Result<(), Failure> {
    let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
    let places = update_places(config.limits()).ok_or_else(|| internal(here!()))?;
    let index = usize::try_from(epoch).ok().and_then(|epoch| epoch.checked_rem(places));
    let index = index.ok_or_else(|| internal(here!()))?;
    put_record(area, places, index, |out| encode_kept_update(suite, origin, message, out))
        .ok_or_else(|| internal(here!()))?
        .map_err(|_| internal(here!()))
}

/// The Groups of the epochs the device is or was the host in, in their places in `area`, each with its
/// place.
fn hosted_groups<'a>(area: &'a [u8], config: &'a Config) -> impl Iterator<Item = (usize, CipherSuite, Group<'a>)> {
    let count = HostPart::OF_THIS_BUILD.and(group_places(config.limits())).unwrap_or(0);
    let places = Places::new(area, count);
    (0..count).filter_map(move |index| {
        let (suite, group) = decode_group(places?.record(index)?, config).ok()?;
        Some((index, suite, group))
    })
}

/// The Group of `epoch` among those in `area`.
fn hosted_group<'a>(area: &'a [u8], epoch: u16, config: &'a Config) -> Option<Group<'a>> {
    hosted_groups(area, config).map(|(_, _, group)| group).find(|group| group.epoch == epoch)
}

impl StoreContent {
    /// Whether it is a record of what is kept of earlier epochs, or the deletion of one.
    const fn is_of_kept_epochs(&self) -> bool {
        matches!(
            self,
            Self::OldestKeptEpoch { .. }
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
    /// Drops the updates before `from`, and has their records deleted. Records that do not follow the
    /// ones still to be deleted stay, and no start of the device takes them.
    pub(super) fn drop_before(&mut self, from: u32) {
        let dropped = Epochs { from: self.kept.from, end: self.kept.end.min(from) };
        if self.dropped.is_empty() {
            self.dropped = dropped;
        } else if self.dropped.end == dropped.from {
            self.dropped.end = dropped.end;
        }
        self.kept.from = from;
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
        self.dropped_marks |= mark_of(epoch);
    }

    /// Whether the record of the update that leaves `epoch` was given back and is one of those not kept. In a
    /// row with gaps longer than the marks an epoch given may pass for one that was not.
    fn was_dropped_given(&self, epoch: u32) -> bool {
        let has_gaps = self.dropped.count() != self.dropped_given;
        let is_marked = self.dropped.count() <= u64::BITS && self.dropped_marks & mark_of(epoch) != 0;
        self.dropped_given != 0 && self.dropped.has(epoch) && (!has_gaps || is_marked)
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

    /// The epoch of the Group from which the device came to host its group by owner key updates made on
    /// it, if the update that leaves that epoch is kept: the Group of the group copy it took, unless more
    /// updates were made than it keeps. Every update from that epoch on was made on this device, however
    /// many before it was the host of its group and however many after (format 7.4).
    pub(super) fn last_epoch_not_hosted(&self) -> Option<u16> {
        let served = self.served_groups();
        let Epochs { from, end } = self.kept.kept;
        (from..end)
            .rev()
            .map_while(|epoch| served.update(u16::try_from(epoch).ok()?))
            .skip_while(|kept| kept.origin == Origin::MadeAsHost)
            .take_while(|kept| kept.origin == Origin::MadeBeforeHosting)
            .last()
            .map(|kept| kept.update.group.epoch)
    }

    /// Whether the device is or was the host in `epoch`, as its records tell.
    pub(super) fn hosts_epoch(&self, epoch: u16) -> bool {
        hosted_group(self.areas.hosted_groups, epoch, &self.config).is_some()
            || self.kept.group_aside == Some(u32::from(epoch))
    }

    /// Whether the core has a record of an epoch in which it is or was the host.
    pub(super) fn has_hosted(&self) -> bool {
        hosted_groups(self.areas.hosted_groups, &self.config).next().is_some()
    }

    /// Whether the core has places for owner key updates: a device that may host does.
    const fn keeps_updates(&self) -> bool {
        !self.areas.kept_updates.is_empty()
    }

    /// The epochs of the updates kept.
    pub(super) const fn kept_range(&self) -> Epochs {
        self.kept.kept
    }

    /// Whether no record of what is kept of earlier epochs waits to be written or deleted, but for those
    /// of a former host.
    pub(super) fn kept_is_settled(&self) -> bool {
        self.kept.group_owed.is_none()
            && self.kept.dropped.is_empty()
            && self.kept.group_dropped.is_none()
            && !StoreQueue::holds(self.store_table, StoreContent::is_of_kept_epochs)
    }

    /// The updates kept, whether or not the core serves the epochs they leave.
    pub(super) fn kept_updates(&self) -> ServedGroups<'_> {
        self.served_groups()
    }

    /// Keeps the owner key update made on this device, which leaves `epoch`, whose record is written: it
    /// is the latest one (format 11.4). The device was the host of its group in that epoch if `was_host`.
    pub(super) fn keep_made_update(&mut self, suite: CipherSuite, epoch: u16, was_host: bool) -> Result<(), Failure> {
        let origin = Origin::of_made(was_host);
        // The update is read from another area of the core.
        let area = core::mem::take(&mut self.areas.kept_updates);
        let from = u32::from(epoch);
        let kept = self
            .approved_update()
            .and_then(|update| put_update(area, from, (suite, origin, update.message), &self.config));
        self.areas.kept_updates = area;
        kept?;
        let end = from.saturating_add(1);
        self.kept.kept =
            if self.kept.kept.is_empty() { Epochs { from, end } } else { Epochs { end, ..self.kept.kept } };
        Ok(())
    }

    /// Keeps the updates `updates` of the group copy taken, whose records are written, in place of those of
    /// the copy before (format 11.5).
    pub(super) fn keep_copied_updates(&mut self, updates: Epochs) {
        self.areas.kept_updates.swap_with_slice(self.areas.copy_updates);
        self.areas.copy_updates.fill(0);
        let before = self.kept.kept;
        if !before.is_empty() {
            self.kept.drop_before(updates.from);
        }
        self.kept.kept = updates;
    }

    /// The core is the host in `epoch`, whose Group it holds: that Group gets a record, after which a
    /// start of the device takes it for the host. If every place is taken, another Group makes room (see
    /// [`self`]).
    pub(super) fn host_epoch(&mut self, suite: CipherSuite, epoch: u16) -> Result<(), Failure> {
        let kept = self.kept.kept;
        if self.place_held_group(suite, epoch, kept)? {
            self.kept.group_owed = Some(u32::from(epoch));
        }
        Ok(())
    }

    /// The same while the records given back are taken, before the updates among them are: the device is a
    /// host by its last change, of which the record of the Group of `epoch` was not written.
    pub(super) fn host_given_epoch(&mut self, suite: CipherSuite, epoch: u16) -> Result<(), Failure> {
        let kept = self.given_epochs_to(u32::from(epoch));
        if self.place_held_group(suite, epoch, kept)? {
            self.kept.group_owed = Some(u32::from(epoch));
        }
        Ok(())
    }

    /// Gives the Group set aside while the records were given back its place: it is the Group held, and
    /// the one that makes room for it is the one whose record a loss of power left (see [`self`]). The
    /// record of a Group that is not the one held is deleted: the library leaves none.
    pub(super) fn place_group_aside(&mut self) -> Result<(), Failure> {
        let Some(aside) = self.kept.group_aside.take() else { return Ok(()) };
        let held = self.group_records.group.and_then(|length| length.record_in(self.areas.group));
        let held = held.and_then(|record| decode_group(record, &self.config).ok());
        let Some((suite, group)) = held.filter(|(_, group)| u32::from(group.epoch) == aside) else {
            self.kept.group_dropped = Some(aside);
            return Ok(());
        };
        let (epoch, kept) = (group.epoch, self.given_epochs_to(aside));
        self.place_held_group(suite, epoch, kept).map(|_| ())
    }

    /// Has the record of the Group set aside while the records were given back deleted, at a device that is the
    /// host no longer.
    pub(super) const fn drop_group_aside(&mut self) {
        if let Some(aside) = self.kept.group_aside.take() {
            self.kept.group_dropped = Some(aside);
        }
    }

    /// The epochs of the updates given back that lead to `end` without a gap, none before the oldest one
    /// kept: those a start takes, before it has checked them.
    fn given_epochs_to(&self, end: u32) -> Epochs {
        let oldest = self.kept.oldest.unwrap_or(0);
        let has_update = |epoch: &u32| kept_update(self.areas.kept_updates, *epoch, &self.config).is_some();
        let from = (oldest..end).rev().take_while(has_update).last().unwrap_or(end);
        Epochs { from, end }
    }

    /// Puts the Group held, of `epoch`, among those the device is or was the host in; `kept` are the epochs
    /// of the updates kept. If every place is taken, another Group makes room (see [`self`]). False if it
    /// is among them already.
    fn place_held_group(&mut self, suite: CipherSuite, epoch: u16, kept: Epochs) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        if hosted_group(self.areas.hosted_groups, epoch, &self.config).is_some() {
            return Ok(false);
        }
        let count = group_places(self.config.limits()).ok_or_else(|| internal(here!()))?;
        let index = self.group_place(count, kept)?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        put_record(self.areas.hosted_groups, count, index, |out| {
            encode_group_record(RecordKind::HostedGroup, suite, &|sink| group.write(suite, sink), out)
        })
        .ok_or_else(|| internal(here!()))?
        .map_err(|_| internal(here!()))?;
        Ok(true)
    }

    /// A place for one more Group among `count`: a free one, or that of the Group that makes room (see
    /// [`self`]), whose record is to be deleted; `kept` are the epochs of the updates kept.
    fn group_place(&mut self, count: usize, kept: Epochs) -> Result<usize, Failure> {
        if let Some(free) = free_place(self.areas.hosted_groups, count) {
            return Ok(free);
        }
        let (index, replaced) = hosted_groups(self.areas.hosted_groups, &self.config)
            .map(|(index, _, group)| (index, group.epoch))
            .min_by_key(|(_, epoch)| (!kept.has(u32::from(*epoch)), *epoch))
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_KEPT, here!()))?;
        self.kept.group_dropped = Some(u32::from(replaced));
        Ok(index)
    }

    /// Drops every update kept, those of a group copy that is dropped, and those given back that lead to no
    /// Group.
    pub(super) fn drop_every_update(&mut self) {
        // Those given back that share a place are dropped as they come.
        let only_given = self.kept.dropped.is_empty() || self.kept.dropped_given != 0;
        if self.kept.kept.is_empty() && only_given {
            self.drop_given_updates(u32::MAX);
            let end = self.kept.dropped.end;
            self.kept.kept = Epochs { from: end, end };
        } else {
            let end = self.kept.kept.end;
            self.kept.drop_before(end);
        }
    }

    /// Whether a record of an update or of the epoch of the oldest one was given back or is kept.
    pub(super) fn has_given_kept_records(&self) -> bool {
        self.kept.oldest.is_some() || self.given_updates().next().is_some()
    }

    /// The epochs left by the updates in the area.
    fn given_updates(&self) -> impl Iterator<Item = u32> + '_ {
        let count = update_places(self.config.limits()).unwrap_or(0);
        let places = Places::new(self.areas.kept_updates, count);
        (0..count).filter_map(move |place| {
            let kept = decode_kept_update(places?.record(place)?, &self.config).ok()?;
            Some(u32::from(kept.update.group.epoch))
        })
    }

    /// Whether the device left `epoch` as its host, as the update kept of it says.
    pub(super) fn left_as_host(&self, epoch: u16) -> bool {
        kept_update(self.areas.kept_updates, u32::from(epoch), &self.config)
            .is_some_and(|kept| kept.origin == Origin::MadeAsHost)
    }

    /// Has the records given back of the updates before `from` deleted.
    fn drop_given_updates(&mut self, from: u32) {
        let count = update_places(self.config.limits()).unwrap_or(0);
        for place in 0..count {
            let epoch = Places::new(self.areas.kept_updates, count)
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
        self.kept.dropped_marks = 0;
    }

    /// Whether the record of the epoch of the oldest update is written.
    pub(super) const fn has_oldest_epoch(&self) -> bool {
        self.kept.oldest.is_some()
    }

    /// The record of the epoch of the oldest update is deleted.
    pub(super) const fn oldest_epoch_deleted(&mut self) {
        self.kept.oldest = None;
    }

    /// Lets the records that wait after a failure be tried again.
    pub(super) const fn retry_kept_records(&mut self) {
        self.kept.waits = false;
    }

    /// Writes the next record of what is kept of earlier epochs, one at a time (see [`self`]).
    pub(super) fn advance_kept(&mut self) -> Result<(), Failure> {
        if !self.keeps_updates() || self.kept.waits || !self.may_delete_records_of_a_host() {
            return Ok(());
        }
        if StoreQueue::holds(self.store_table, StoreContent::is_of_kept_epochs)
            || !StoreQueue::has_room(self.store_table, 1)
        {
            return Ok(());
        }
        // A device outside any group only deletes what is left of a group copy.
        if let Some(suite) = self.managed_suite().filter(|_| self.kept.group_owed.is_none()) {
            self.drop_earliest_update(suite)?;
        }
        let kept = self.kept;
        let content = if let Some(epoch) = kept.group_owed {
            StoreContent::HostedGroup { epoch: epoch_of(epoch)? }
        } else if kept.oldest != Some(kept.kept.from)
            && !(kept.kept.is_empty() && kept.dropped.is_empty())
            // A device that is to stop only deletes.
            && !self.ends_after_deletions()
        {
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

    /// Whether records of a host or of earlier epochs are still to be deleted, and none failed.
    pub(super) fn deletes_kept_records(&self) -> bool {
        self.keeps_updates() && !self.kept.waits && (!self.kept_is_settled() || self.next_host_deletion().is_some())
    }

    /// Drops the earliest update kept beyond the number the configuration allows; the Group of its
    /// epoch stays if the device was the host in it (format 13.3).
    fn drop_earliest_update(&mut self, suite: CipherSuite) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        while self.kept.kept.count() > self.config.limits().kept_owner_key_updates {
            let earliest = self.kept.kept.from;
            let kept = kept_update(self.areas.kept_updates, earliest, &self.config).ok_or_else(|| internal(here!()))?;
            let was_host = kept.origin == Origin::MadeAsHost;
            if was_host && !self.keep_hosted_group(suite, earliest)? {
                return Ok(());
            }
            self.kept.drop_before(earliest.saturating_add(1));
            self.step(SECTION_KEPT, here!());
            if self.kept.group_owed.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Keeps the Group of `epoch`, which the update kept of that epoch names, among those of earlier
    /// epochs, in place of another if every place is taken (see [`self`]); false while the record of one
    /// that made room before is not deleted yet.
    fn keep_hosted_group(&mut self, suite: CipherSuite, epoch: u32) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_KEPT, location);
        if self.config.limits().max_hosted_epochs == 0
            || hosted_group(self.areas.hosted_groups, epoch_of(epoch)?, &self.config).is_some()
        {
            return Ok(true);
        }
        let count = group_places(self.config.limits()).ok_or_else(|| internal(here!()))?;
        if free_place(self.areas.hosted_groups, count).is_none() && self.kept.group_dropped.is_some() {
            return Ok(false);
        }
        let index = self.group_place(count, self.kept.kept)?;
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
            StoreContent::HostedGroup { epoch } => {
                let (index, ..) = hosted_groups(self.areas.hosted_groups, &self.config)
                    .find(|(_, _, group)| group.epoch == epoch)
                    .ok_or(Status::Internal)?;
                let count = group_places(self.config.limits()).ok_or(Status::Internal)?;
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
    /// of one. After a failure the rest waits.
    pub(super) fn kept_record_stored(&mut self, content: StoreContent, written: bool) {
        if !written {
            self.kept.waits = true;
            return;
        }
        let kept = &mut self.kept;
        match content {
            StoreContent::OldestKeptEpoch { epoch } => kept.oldest = Some(u32::from(epoch)),
            StoreContent::HostedGroup { .. } => kept.group_owed = None,
            StoreContent::DeleteKeptUpdate { epoch } => kept.dropped.from = u32::from(epoch).saturating_add(1),
            StoreContent::DeleteHostedGroup { epoch } => {
                kept.group_dropped = None;
                self.erase_hosted_group(epoch);
                self.hosted_group_deleted();
            }
            StoreContent::DeleteOldestKeptEpoch => kept.oldest = None,
            _ => self.host_record_deleted(content),
        }
    }

    /// Erases the Group of `epoch` in its place, if it is still there: a former host deletes the record
    /// of each it keeps.
    fn erase_hosted_group(&mut self, epoch: u16) {
        let found = hosted_groups(self.areas.hosted_groups, &self.config).find(|(_, _, group)| group.epoch == epoch);
        let (Some((index, ..)), Some(count)) = (found, group_places(self.config.limits())) else { return };
        // An empty record leaves its place free.
        let _: Option<Result<(), Failure>> = put_record(self.areas.hosted_groups, count, index, |_| Ok(0));
    }

    /// The deletion of the record of the epoch of the oldest update, if there is one.
    pub(super) fn oldest_epoch_deletion(&self) -> Option<StoreContent> {
        self.kept.oldest.map(|_| StoreContent::DeleteOldestKeptEpoch)
    }

    /// The deletion of the record of the next Group kept, if there is one.
    pub(super) fn hosted_group_deletion(&self) -> Option<StoreContent> {
        hosted_groups(self.areas.hosted_groups, &self.config)
            .next()
            .map(|(_, _, group)| StoreContent::DeleteHostedGroup { epoch: group.epoch })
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
        HostPart::OF_THIS_BUILD.ok_or(RecordRefusal { status: Status::NotBuilt, field: "kind" })?;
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
                    Some(before) if before == index || self.kept.was_dropped_given(index) => {
                        return Err(RecordRefusal::invalid("record_index"));
                    }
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
                if hosted_group(areas.hosted_groups, group.epoch, &self.config).is_some()
                    || [self.kept.group_aside, self.kept.group_dropped].contains(&Some(index))
                {
                    return Err(RecordRefusal::invalid("record_index"));
                }
                let count = group_places(self.config.limits()).ok_or(RecordRefusal::invalid("length"))?;
                let free = free_place(areas.hosted_groups, count);
                let given = || hosted_groups(areas.hosted_groups, &self.config).map(|(at, _, group)| (at, group.epoch));
                let (latest, earliest) =
                    (given().max_by_key(|(_, epoch)| *epoch), given().min_by_key(|(_, epoch)| *epoch));
                let place = match (free, latest, earliest.filter(|(_, epoch)| *epoch < group.epoch)) {
                    (Some(free), ..) => free,
                    // A loss of power left one Group more than there are places: the latest one is set aside
                    // until the updates given back are known (see [`self`]).
                    (None, Some((at, latest)), _) if self.kept.group_aside.is_none() => {
                        if latest < group.epoch {
                            self.kept.group_aside = Some(index);
                            return Ok(());
                        }
                        self.kept.group_aside = Some(u32::from(latest));
                        at
                    }
                    // The library leaves no more of them. Of more, the latest are kept, and the record of one
                    // that is not is deleted.
                    (None, _, Some((at, epoch))) => {
                        self.kept.group_dropped = Some(u32::from(epoch));
                        at
                    }
                    (None, ..) => {
                        self.kept.group_dropped = Some(index);
                        return Ok(());
                    }
                };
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

    /// Takes what was given back of earlier epochs with the Group held, of `epoch` (see [`self`]): the updates
    /// that lead to it without a gap, none before the oldest one kept. Each names the Group the one
    /// before it reaches, and its new owner key is the one that Group names (format 6.5); their
    /// signatures were checked when they were taken. The one that leaves `state_epoch`, that of the group
    /// state held, names its Group.
    pub(super) fn take_kept_epochs(
        &mut self,
        suite: CipherSuite,
        epoch: u16,
        state_epoch: Option<u16>,
    ) -> Result<(), Failure> {
        if !self.keeps_updates() {
            return Ok(());
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let end = u32::from(epoch);
        let oldest = self.kept.oldest.unwrap_or(0);
        let mut from = end;
        let mut reached = held_group(self.areas.group, self.group_records.group, &self.config)?;
        while let Some(before) = from.checked_sub(1).filter(|before| *before >= oldest) {
            let Some(kept) = kept_update(self.areas.kept_updates, before, &self.config) else { break };
            if kept.suite != suite {
                return Err(refused_set(Rule::CipherSuite, here!()));
            }
            let update = &kept.update;
            if update.confirming_key.public_key != reached.confirming_key
                || update.recovery_key_hash != reached.recovery_key_hash
                || !is_recovery_key(crypto, &update.group, reached.confirming_key)?
            {
                return Err(refused_set(Rule::RecoveryKey, here!()));
            }
            // The group state held is of the Group of its epoch.
            if Some(update.group.epoch) == state_epoch
                && update.group != state_group(self.areas.group_state, self.group_records.group_state, &self.config)?
            {
                return Err(refused_set(Rule::Epoch, here!()));
            }
            reached = update.group;
            from = before;
        }
        if hosted_groups(self.areas.hosted_groups, &self.config).any(|(_, given, _)| given != suite) {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        self.kept.kept = Epochs { from, end };
        // The updates before those kept are to be deleted.
        self.drop_given_updates(from);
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
