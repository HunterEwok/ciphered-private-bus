// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The core takes a group copy from the application, part by part (format 11.5, 11.6).
//!
//! A copy is as long as every owner key update of its group and a full group state together, so no area
//! holds it whole. Each message in it is put together as its parts come: an owner key update is checked
//! and kept beside those of the core, only the last ones that the core would keep; the full group state
//! and the recovery key proof wait side by side for the checks that need them all. Nothing the core
//! holds changes before the last check, and then the copy is a change like any other the group owner makes
//! (see [`super::manage_records`]).
//!
//! The first check that fails is remembered and refuses the copy with its last part; a copy that cannot be
//! read is refused by the rule of reading it breaks.

use super::approved::{encode_recovery_key_proof, longest_recovery_key_proof, proof_place};
use super::failure::{Failure, SECTION_LIMITS, SECTION_PARTS, here};
use super::group::{
    encode_group_record, group_state_length, line_count_place, owner_key_confirmation_length, with_header,
};
use super::group_copy::COPY_PREFIX_LENGTH;
use super::host::{
    check_lines, decode_full_group_state, hosted_keys_length, hosted_members, longest_full_group_state_taken,
};
use super::host_part::HostPart;
use super::kept::{Epochs, Origin, longest_kept_update, put_update, update_message};
use super::manage::{Change, Step, Subject};
use super::manage_records::Leftover;
use super::names::{RecordKind, Rule};
use super::receive::{check_header, rule_of};
use super::store::{StoreContent, StoreQueue};
use super::{Core, Phase};
use crate::codec::{
    CipherSuite, DecodeError, Element, FullGroupState, Group, MAX_OWNER_KEY_UPDATE_ELEMENTS, MAX_TAIL_LENGTH,
    MESSAGE_HEADER_LENGTH, MessageKind, OWN_MINOR_VERSION, OwnerKeyUpdate, Place, Reader, RecoveryKeyProof, Sink,
    is_later_minor_version, read_message_header, split_signature,
};
use crate::crypto::{Signer, suite_crypto};
use crate::limits::next_epoch;
use crate::signed::{verify_group_state, verify_signed};
use crate::status::Status;

/// The section of the group copy.
const SECTION_COPY: &core::ffi::CStr = c"format 11.5";
/// The section of the recovery key proof.
const SECTION_PROOF: &core::ffi::CStr = c"format 6.9";
/// Where the length of the list of owner key updates begins in a copy.
const LIST_PLACE: usize = COPY_PREFIX_LENGTH - size_of::<u32>();
/// The full group state in its record.
const FULL_GROUP_STATE: Place = Place::new("full group state record", "full_group_state", "11.5");

/// What of a group copy comes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Its header, its cipher suite and the length of its owner key updates.
    Prefix,
    /// An owner key update.
    Update,
    /// The full group state.
    FullGroupState,
    /// The recovery key proof.
    Proof,
    /// What a later minor version puts after them.
    Tail,
}

/// Why a copy is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refused {
    status: Status,
    rule: Rule,
    section: &'static core::ffi::CStr,
    location: &'static core::ffi::CStr,
}

impl Refused {
    /// A copy that does not pass a check.
    const fn by(rule: Rule, location: &'static core::ffi::CStr) -> Self {
        Self { status: Status::Discarded, rule, section: SECTION_COPY, location }
    }

    /// A copy that breaks a rule of reading, or has a message with a tail longer than any may have.
    const fn unreadable(error: &DecodeError, location: &'static core::ffi::CStr) -> Self {
        match rule_of(error) {
            Rule::Capacity => Self::beyond_limits(location),
            rule => Self::by(rule, location),
        }
    }

    /// A copy beyond the limits of the core.
    const fn beyond_limits(location: &'static core::ffi::CStr) -> Self {
        Self { status: Status::Capacity, rule: Rule::Capacity, section: SECTION_LIMITS, location }
    }

    /// The failure of the call.
    const fn failure(self) -> Failure {
        Failure::new(self.status, self.section, self.location).with_rule(self.rule)
    }
}

/// A group copy whose parts come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IncomingCopy {
    /// Bytes of the whole copy.
    length: u64,
    /// Bytes of it that came.
    received: u64,
    /// Bytes of it before the message being read.
    before: u64,
    /// What comes next.
    stage: Stage,
    /// Bytes held of it.
    held: usize,
    /// Bytes of the list of owner key updates that are to come.
    list_left: u64,
    /// How many updates came.
    updates: usize,
    /// The epochs of the updates that passed their checks.
    links: Epochs,
    /// Whether one of them begins at the Group the core holds.
    leads_from_held: bool,
    /// The minor version of the copy.
    minor_version: u8,
    /// Bytes of the record of its full group state.
    state_length: usize,
    /// Bytes of the record of its recovery key proof.
    proof_length: usize,
    /// The first check it failed; it is read on.
    failed: Option<Refused>,
    /// It is read no further.
    dropped: Option<Refused>,
    /// Only a device that is to become the host takes one.
    part: HostPart,
}

impl IncomingCopy {
    /// A copy of `length` bytes of which none came.
    const fn new(part: HostPart, length: u64) -> Self {
        Self {
            length,
            received: 0,
            before: 0,
            stage: Stage::Prefix,
            held: 0,
            list_left: 0,
            updates: 0,
            links: Epochs { from: 0, end: 0 },
            leads_from_held: false,
            minor_version: OWN_MINOR_VERSION,
            state_length: 0,
            proof_length: 0,
            failed: None,
            dropped: None,
            part,
        }
    }

    /// Remembers the first check it failed.
    fn fail(&mut self, refused: Refused) {
        self.failed = self.failed.or(Some(refused));
    }
}

/// Bytes of a buffer as a length on the wire.
fn wide(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_COPY, location)
}

/// Bytes of a full group state of `whole` bytes, longer than the longest of `members` lines with every tail,
/// that tell why it is; `held` are those that came. It is read as far as the header of its display names. With
/// more lines it is beyond the limits of the core, and so it is if a message in it is of a later minor version,
/// whose tail is then longer than any may be (format 3.3); otherwise it has bytes that belong to no field.
fn long_state_wanted(held: &[u8], suite: CipherSuite, whole: u64, members: u16) -> Result<usize, Refused> {
    let malformed = |location| Refused::by(Rule::Malformed, location);
    let from = |place: usize| held.get(place..).unwrap_or(&[]);
    let line_count_at = MESSAGE_HEADER_LENGTH.saturating_add(line_count_place(suite));
    let line_count_end = line_count_at.saturating_add(size_of::<u16>());
    if held.len() < line_count_end {
        return Ok(line_count_end);
    }
    let left = whole.saturating_sub(wide(MESSAGE_HEADER_LENGTH));
    let group_state = message_of_long_state(from(MESSAGE_HEADER_LENGTH), MessageKind::GroupState, left)?;
    // Its owner key confirmation, the first field, may be longer in a later minor version too.
    let left = group_state.saturating_sub(wide(MESSAGE_HEADER_LENGTH));
    let confirmation_at = MESSAGE_HEADER_LENGTH.saturating_add(MESSAGE_HEADER_LENGTH);
    let confirmation = message_of_long_state(from(confirmation_at), MessageKind::OwnerKeyConfirmation, left)?;
    let lengths = (group_state, confirmation);
    if lengths != (wide(group_state_length(suite)), wide(owner_key_confirmation_length(suite))) {
        return Err(malformed(here!()));
    }
    let line_count = from(line_count_at).first_chunk().map(|bytes| u16::from_be_bytes(*bytes));
    if line_count.is_none_or(|count| count > members) {
        return Err(Refused::beyond_limits(here!()));
    }
    // The list of lines, and the display names after it.
    let list_at = MESSAGE_HEADER_LENGTH.saturating_add(group_state_length(suite));
    let lines_at = list_at.saturating_add(size_of::<u32>());
    if held.len() < lines_at {
        return Ok(lines_at);
    }
    let lines = from(list_at).first_chunk().and_then(|bytes| usize::try_from(u32::from_be_bytes(*bytes)).ok());
    let names_at = lines_at.saturating_add(lines.unwrap_or(usize::MAX));
    let names_header_end = names_at.saturating_add(MESSAGE_HEADER_LENGTH);
    if names_header_end > longest_full_group_state_taken(suite, members) {
        return Err(malformed(here!()));
    }
    if held.len() < names_header_end {
        return Ok(names_header_end);
    }
    message_of_long_state(from(names_at), MessageKind::DisplayNames, whole.saturating_sub(wide(names_at)))?;
    Err(malformed(here!()))
}

/// The length of the message of `kind` that begins `bytes`, in a full group state longer than the core has room
/// for, of which `left` bytes are left from there on.
fn message_of_long_state(bytes: &[u8], kind: MessageKind, left: u64) -> Result<u64, Refused> {
    let header = read_message_header(bytes).map_err(|error| Refused::unreadable(&error, here!()))?;
    if header.kind != kind {
        return Err(Refused::by(Rule::Malformed, here!()));
    }
    let length = header.length.map_or(0, u64::from).saturating_add(wide(MESSAGE_HEADER_LENGTH));
    if length > left {
        return Err(Refused::by(Rule::Length, here!()));
    }
    if is_later_minor_version(header.minor_version) {
        return Err(Refused::beyond_limits(here!()));
    }
    Ok(length)
}

impl Core<'_> {
    /// Gives a device that is to become the host one part of a group copy, parts in order
    /// (`cpb_core_take_group_copy`; format 11.5, 11.6): `bytes` at `offset` of the copy of `copy_length`
    /// bytes. A part at 0 begins a copy anew.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` on a host, on a host without a group state, while the core holds something
    ///   approved and not yet taken or writes or deletes records of another change of the group, before
    ///   the first session of a device in a group, and without a device key; `CPB_STATUS_STOPPED` once
    ///   stopped. The core keeps the parts it has, and takes this one when it is given again.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for a part out of order or past the end of the copy, for a recovery
    ///   key that is not Nko bytes, and for another one than with the parts before.
    /// - With the last part: `CPB_STATUS_DISCARDED` for a copy that cannot be read or fails a check, which
    ///   the log record names; `CPB_STATUS_CAPACITY` for one beyond the limits of the core: with more
    ///   lines than it hosts, a group state older than the owner key updates it keeps, or more bytes of a
    ///   later minor version than it has room for. The core takes nothing of it.
    pub fn take_group_copy(
        &mut self,
        now: u64,
        copy_length: u64,
        offset: u64,
        bytes: &[u8],
        recovery_key: &[u8],
    ) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.take_copy_part(copy_length, offset, bytes, recovery_key);
            core.finish_management(result)
        })
    }

    /// Checks that the core can take a group copy now; the suite of its device key.
    fn check_takes_copy(&mut self) -> Result<CipherSuite, Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_COPY, location);
        self.check_going(SECTION_COPY)?;
        let key = self.device_key.filter(|_| self.loading.is_none() && self.given_removal().is_none());
        let key = key.ok_or_else(|| refuse(Status::WrongState, here!()))?;
        // The records of a group are taken with the first session.
        let given = self.phase == Phase::Loading && self.group_records.group.is_some();
        let is_host = self.group.is_some_and(|held| held.is_host()) || self.management.without_state.is_some();
        let is_busy = self.management.has_change()
            || self.deletes_leftovers()
            || self.former_host.deletes()
            || self.writes_group_change()
            || StoreQueue::holds(self.store_table, StoreContent::is_managed);
        if given || is_host || is_busy {
            return Err(refuse(Status::WrongState, here!()));
        }
        if hosted_members(self.config.limits()) == 0 {
            return Err(Failure::new(Status::Capacity, SECTION_LIMITS, here!()));
        }
        Ok(key.suite)
    }

    fn take_copy_part(
        &mut self,
        copy_length: u64,
        offset: u64,
        bytes: &[u8],
        recovery_key: &[u8],
    ) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_PARTS, location);
        let part = HostPart::required(here!())?;
        let suite = self.check_takes_copy()?;
        if recovery_key.len() != suite.lengths().owner_key {
            return Err(invalid(here!()));
        }
        let end = offset.checked_add(wide(bytes.len())).filter(|end| *end <= copy_length);
        let end = end.ok_or_else(|| invalid(here!()))?;
        let key = self.areas.given_key.get_mut(..recovery_key.len()).ok_or_else(|| internal(here!()))?;
        let mut copy = if offset == 0 {
            key.copy_from_slice(recovery_key);
            // No update of a copy before, which was refused or never came whole, is kept with this one.
            self.areas.copy_updates.fill(0);
            IncomingCopy::new(part, copy_length)
        } else {
            let same = |copy: &IncomingCopy| copy.length == copy_length && copy.received == offset;
            let copy = self.management.incoming.filter(same).filter(|_| *key == *recovery_key);
            copy.ok_or_else(|| invalid(here!()))?
        };
        self.read_copy(&mut copy, suite, bytes)?;
        copy.received = end;
        if end < copy_length {
            self.management.incoming = Some(copy);
            self.step(SECTION_COPY, here!());
            return Ok(());
        }
        self.management.incoming = None;
        if copy.dropped.is_none() && copy.stage != Stage::Tail {
            copy.dropped = Some(Refused::by(Rule::Length, here!()));
        }
        // What cannot be read comes first (format 3.5); the limits of the device come after the links.
        let unreadable = copy.dropped.filter(|refused| refused.status != Status::Capacity);
        if let Some(refused) = unreadable.or(copy.failed).or(copy.dropped) {
            return Err(refused.failure());
        }
        self.take_whole_copy(&copy, suite)
    }

    // ---------------------------------------------------------------------------------------
    // Reading.

    /// Reads the next `bytes` of `copy`, each message in it as soon as it is whole.
    fn read_copy(&mut self, copy: &mut IncomingCopy, suite: CipherSuite, bytes: &[u8]) -> Result<(), Failure> {
        let mut left = bytes;
        while !left.is_empty() && copy.dropped.is_none() {
            if copy.stage == Stage::Tail {
                // Only a later minor version has more fields, and as many as a tail holds (format 3.3).
                if !is_later_minor_version(copy.minor_version) {
                    copy.dropped = Some(Refused::by(Rule::Malformed, here!()));
                } else if copy.length.saturating_sub(copy.before) > wide(MAX_TAIL_LENGTH) {
                    copy.dropped = Some(Refused::beyond_limits(here!()));
                }
                return Ok(());
            }
            // A message whose header is refused is dropped below, once that is whole.
            let wanted = self.wanted_of_copy(copy, suite)?.unwrap_or(0);
            let needed = wanted.saturating_sub(copy.held).min(left.len());
            let (taken, rest) = left.split_at_checked(needed).ok_or_else(|| internal(here!()))?;
            let target_end = copy.held.saturating_add(needed);
            let target = self.areas.owner_scratch.get_mut(copy.held..target_end);
            if copy.stage == Stage::FullGroupState {
                let start = with_header(copy.held);
                let target = self.areas.approved.get_mut(start..with_header(target_end));
                target.ok_or_else(|| internal(here!()))?.copy_from_slice(taken);
            } else {
                target.ok_or_else(|| internal(here!()))?.copy_from_slice(taken);
            }
            copy.held = target_end;
            left = rest;
            // The header of a message, which gives its length, may just have come whole.
            match self.wanted_of_copy(copy, suite)? {
                Err(refused) => copy.dropped = Some(refused),
                Ok(wanted) if wanted == copy.held => {
                    if let Err(refused) = self.read_copied_message(copy, suite)? {
                        copy.dropped = Some(refused);
                    }
                    copy.before = copy.before.saturating_add(wide(copy.held));
                    copy.held = 0;
                }
                Ok(_) => {}
            }
        }
        Ok(())
    }

    /// Bytes of the message that `copy` is being read in, as far as they are known: those of its header, and
    /// then all of them. One that runs past what is left of the copy, or of its list, is refused by its
    /// length (format 3.5).
    fn wanted_of_copy(&self, copy: &IncomingCopy, suite: CipherSuite) -> Result<Result<usize, Refused>, Failure> {
        let (kind, longest) = match copy.stage {
            Stage::Prefix => return Ok(Ok(COPY_PREFIX_LENGTH)),
            Stage::Tail => return Ok(Ok(0)),
            Stage::Update => (MessageKind::OwnerKeyUpdate, longest_kept_update(suite)),
            Stage::FullGroupState => (
                MessageKind::FullGroupState,
                longest_full_group_state_taken(suite, hosted_members(self.config.limits())),
            ),
            Stage::Proof => (MessageKind::RecoveryKeyProof, longest_recovery_key_proof(suite)),
        };
        if copy.held < MESSAGE_HEADER_LENGTH {
            return Ok(Ok(MESSAGE_HEADER_LENGTH));
        }
        let header = if copy.stage == Stage::FullGroupState {
            self.areas.approved.get(with_header(0)..with_header(MESSAGE_HEADER_LENGTH))
        } else {
            self.areas.owner_scratch.get(..MESSAGE_HEADER_LENGTH)
        };
        let header = match read_message_header(header.ok_or_else(|| internal(here!()))?) {
            Ok(header) if header.kind == kind => header,
            Ok(_) => return Ok(Err(Refused::by(Rule::Malformed, here!()))),
            Err(error) => return Ok(Err(Refused::unreadable(&error, here!()))),
        };
        let content = header.length.map_or(0, u64::from);
        let whole = content.saturating_add(wide(MESSAGE_HEADER_LENGTH));
        let left = copy.length.saturating_sub(copy.before);
        let room = if copy.stage == Stage::Update { copy.list_left } else { left };
        if whole > room {
            return Ok(Err(Refused::by(Rule::Length, here!())));
        }
        if let Some(whole) = usize::try_from(whole).ok().filter(|whole| *whole <= longest) {
            return Ok(Ok(whole));
        }
        // Only tails longer than any may be make a message longer than what the core has room for (format 3.3).
        if is_later_minor_version(header.minor_version) {
            return Ok(Err(Refused::beyond_limits(here!())));
        }
        if copy.stage == Stage::FullGroupState {
            return self.wanted_of_long_state(copy, suite, whole);
        }
        Ok(Err(Refused::by(Rule::Malformed, here!())))
    }

    /// Bytes of a full group state longer than the longest the core hosts, of `whole` bytes, that tell why it
    /// is, as [`long_state_wanted`] says.
    fn wanted_of_long_state(
        &self,
        copy: &IncomingCopy,
        suite: CipherSuite,
        whole: u64,
    ) -> Result<Result<usize, Refused>, Failure> {
        let held = self.areas.approved.get(with_header(0)..with_header(copy.held)).ok_or_else(|| internal(here!()))?;
        Ok(long_state_wanted(held, suite, whole, hosted_members(self.config.limits())))
    }

    /// Reads the message of `copy` that came whole, and goes on to the next.
    fn read_copied_message(
        &mut self,
        copy: &mut IncomingCopy,
        suite: CipherSuite,
    ) -> Result<Result<(), Refused>, Failure> {
        match copy.stage {
            Stage::Prefix => self.read_copy_prefix(copy, suite),
            Stage::Update => self.read_copied_update(copy, suite),
            Stage::FullGroupState => self.read_copied_state(copy, suite),
            Stage::Proof => self.read_copied_proof(copy, suite),
            Stage::Tail => Ok(Ok(())),
        }
    }

    /// Reads the header and the suite of `copy`; its first check (format 11.5).
    fn read_copy_prefix(&self, copy: &mut IncomingCopy, suite: CipherSuite) -> Result<Result<(), Refused>, Failure> {
        let prefix = self.areas.owner_scratch.get(..COPY_PREFIX_LENGTH).ok_or_else(|| internal(here!()))?;
        if let Err(rule) = check_header(prefix, copy.length) {
            return Ok(Err(Refused::by(rule, here!())));
        }
        match read_message_header(prefix) {
            Ok(header) if header.kind == MessageKind::GroupCopy => copy.minor_version = header.minor_version,
            _ => return Ok(Err(Refused::by(Rule::Malformed, here!()))),
        }
        let named = prefix.get(MESSAGE_HEADER_LENGTH..LIST_PLACE).and_then(|bytes| bytes.try_into().ok());
        if named.map(u16::from_be_bytes) != Some(suite.value()) {
            return Ok(Err(Refused::by(Rule::CipherSuite, here!())));
        }
        let list = prefix.get(LIST_PLACE..).and_then(|bytes| bytes.try_into().ok()).map(u32::from_be_bytes);
        copy.list_left = u64::from(list.ok_or_else(|| internal(here!()))?);
        if copy.list_left > copy.length.saturating_sub(wide(COPY_PREFIX_LENGTH)) {
            return Ok(Err(Refused::by(Rule::Malformed, here!())));
        }
        copy.stage = if copy.list_left == 0 { Stage::FullGroupState } else { Stage::Update };
        Ok(Ok(()))
    }

    /// Reads the owner key update that follows of `copy`, follows it from the one before it, and keeps it (format
    /// 11.5, check 2).
    fn read_copied_update(
        &mut self,
        copy: &mut IncomingCopy,
        suite: CipherSuite,
    ) -> Result<Result<(), Refused>, Failure> {
        let message = self.areas.owner_scratch.get(..copy.held).ok_or_else(|| internal(here!()))?;
        let link = match OwnerKeyUpdate::read(&mut Reader::new(message), suite) {
            Ok(link) => link,
            Err(error) => return Ok(Err(Refused::unreadable(&error, here!()))),
        };
        copy.updates = copy.updates.saturating_add(1);
        if copy.updates > MAX_OWNER_KEY_UPDATE_ELEMENTS {
            return Ok(Err(Refused::by(Rule::Malformed, here!())));
        }
        copy.list_left = copy.list_left.saturating_sub(wide(copy.held));
        if copy.list_left == 0 {
            copy.stage = Stage::FullGroupState;
        }
        if copy.failed.is_some() {
            return Ok(Ok(()));
        }
        if let Err(rule) = self.follow_copied(copy, &link, message, suite)? {
            copy.fail(Refused::by(rule, here!()));
            return Ok(Ok(()));
        }
        let epoch = u32::from(link.group.epoch);
        if copy.links.is_empty() {
            copy.links.from = epoch;
        }
        copy.links.end = epoch.saturating_add(1);
        // The links lead from the Group held if one of them is of it (format 11.5, check 5).
        copy.leads_from_held |= self.group.is_some() && self.managed_group()? == link.group;
        put_update(self.areas.copy_updates, epoch, (suite, Origin::Copy, message), &self.config)?;
        Ok(Ok(()))
    }

    /// Checks that `link`, whose bytes are `message`, leads on from the update of `copy` before it, and that
    /// the Group it leaves does not name its own confirming key, the key the link would reveal, as its
    /// recovery key (format 6.5): the Group that the first link leaves was checked by no link before it.
    fn follow_copied(
        &self,
        copy: &IncomingCopy,
        link: &OwnerKeyUpdate<'_>,
        message: &[u8],
        suite: CipherSuite,
    ) -> Result<Result<(), Rule>, Failure> {
        if !copy.links.is_empty() && self.reached_by_copy(copy)? != Some(link.group) {
            return Ok(Err(Rule::Epoch));
        }
        if link.confirming_key.public_key == link.group.confirming_key {
            return Ok(Err(Rule::RecoveryKey));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let (to_be_signed, _) =
            split_signature(message, suite.lengths().owner_signature).map_err(|_| internal(here!()))?;
        Ok(super::epoch::follow_link(crypto, &link.group, link, to_be_signed).map(|_| ()))
    }

    /// The Group that the last update of `copy` reaches; `None` without one.
    fn reached_by_copy(&self, copy: &IncomingCopy) -> Result<Option<Group<'_>>, Failure> {
        let Some(last) = copy.links.end.checked_sub(1).filter(|_| !copy.links.is_empty()) else { return Ok(None) };
        let update = update_message(self.areas.copy_updates, last, &self.config).ok_or_else(|| internal(here!()))?;
        Ok(Some(Group {
            confirming_key: update.confirming_key.public_key,
            epoch: next_epoch(update.group.epoch).map_err(|_| internal(here!()))?,
            recovery_key_hash: update.recovery_key_hash,
        }))
    }

    /// Reads the full group state of `copy`, whose bytes lie in its record.
    fn read_copied_state(
        &mut self,
        copy: &mut IncomingCopy,
        suite: CipherSuite,
    ) -> Result<Result<(), Refused>, Failure> {
        let record_length = with_header(copy.held);
        let message = self.areas.approved.get(with_header(0)..record_length).ok_or_else(|| internal(here!()))?;
        if let Err(error) = FullGroupState::read(&mut Reader::new(message), suite) {
            return Ok(Err(Refused::unreadable(&error, here!())));
        }
        let header = |sink: &mut dyn Sink| sink.put(&[], FULL_GROUP_STATE);
        encode_group_record(RecordKind::FullGroupState, suite, &header, self.areas.approved)
            .map_err(|_| internal(here!()))?;
        // The group state may have more lines than the core hosts.
        let record = self.areas.approved.get(..record_length).ok_or_else(|| internal(here!()))?;
        if decode_full_group_state(record, &self.config).is_err() {
            return Ok(Err(Refused::beyond_limits(here!())));
        }
        copy.state_length = record_length;
        copy.stage = Stage::Proof;
        Ok(Ok(()))
    }

    /// Reads the recovery key proof of `copy` and writes its record after that of the full group state.
    fn read_copied_proof(
        &mut self,
        copy: &mut IncomingCopy,
        suite: CipherSuite,
    ) -> Result<Result<(), Refused>, Failure> {
        let areas = &mut self.areas;
        let message = areas.owner_scratch.get(..copy.held).ok_or_else(|| internal(here!()))?;
        if let Err(error) = RecoveryKeyProof::read(&mut Reader::new(message), suite) {
            return Ok(Err(Refused::unreadable(&error, here!())));
        }
        let out = areas.approved.get_mut(copy.state_length..).ok_or_else(|| internal(here!()))?;
        let write = |sink: &mut dyn Sink| sink.put(message, proof_place());
        copy.proof_length = encode_recovery_key_proof(suite, false, &write, out).map_err(|_| internal(here!()))?;
        copy.stage = Stage::Tail;
        Ok(Ok(()))
    }

    // ---------------------------------------------------------------------------------------
    // The checks that need the whole copy.

    /// Makes the change of the whole `copy`, once it passes the checks of format 11.5 that are left.
    fn take_whole_copy(&mut self, copy: &IncomingCopy, suite: CipherSuite) -> Result<(), Failure> {
        // The index of keys is built while the copy is read from the areas of the core.
        let keys = core::mem::take(&mut self.areas.owner_scratch);
        let checked = self.check_copy(copy, suite, keys);
        self.areas.owner_scratch = keys;
        let moves = checked?;
        self.drop_held_copy();
        let kept = self.config.limits().kept_owner_key_updates;
        let updates = Epochs { from: copy.links.from.max(copy.links.end.saturating_sub(kept)), end: copy.links.end };
        let subject = Subject::Copy { updates, moves, proof_length: copy.proof_length };
        self.management.change = Some(Change::at(copy.part, subject, Step::Taking(0), copy.state_length));
        self.step(SECTION_COPY, here!());
        Ok(())
    }

    /// Checks 2 to 6 of format 11.5; whether the core moves to the latest Group of `copy`.
    fn check_copy(&self, copy: &IncomingCopy, suite: CipherSuite, keys: &mut [u8]) -> Result<bool, Failure> {
        let refused = |rule, location| Err(Refused::by(rule, location).failure());
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let owner_signature = suite.lengths().owner_signature;
        let record = self.areas.approved.get(..copy.state_length).ok_or_else(|| internal(here!()))?;
        let (_, full, state_bytes) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        let state = &full.group_state;
        let latest = self.reached_by_copy(copy)?.unwrap_or(state.group());

        // The updates lead to the Group of the full group state, or on from it.
        let state_epoch = u32::from(state.group().epoch);
        if copy.links.has(state_epoch) {
            match update_message(self.areas.copy_updates, state_epoch, &self.config) {
                Some(link) if link.group == state.group() => {}
                Some(_) => return refused(Rule::Epoch, here!()),
                // The core keeps too few updates to lead on from this group state.
                None => return Err(Refused::beyond_limits(here!()).failure()),
            }
        } else if latest != state.group() {
            return refused(Rule::Epoch, here!());
        }
        let kept = self.config.limits().kept_owner_key_updates;
        let is_led_from = state_epoch >= copy.links.end.saturating_sub(kept);
        if !is_led_from || state.line_count > hosted_members(self.config.limits()) {
            return Err(Refused::beyond_limits(here!()).failure());
        }

        // Its owner key may differ from that of the group state the device holds, which the copy does not
        // replace (format 11.5, check 3).
        if verify_group_state(crypto, state, state_bytes).is_err() {
            return refused(Rule::Signature, here!());
        }
        let index = hosted_keys_length(suite, hosted_members(self.config.limits()));
        let index = keys.get_mut(..index).ok_or_else(|| internal(here!()))?;
        if let Err(failure) = check_lines(crypto, &full, index) {
            if failure.status == Status::Internal {
                return Err(failure);
            }
            return refused(failure.rule, here!());
        }

        let proof = super::approved::decode_recovery_key_proof(
            copy.state_length
                .checked_add(copy.proof_length)
                .and_then(|end| self.areas.approved.get(copy.state_length..end))
                .ok_or_else(|| internal(here!()))?,
            &self.config,
        )
        .map_err(|_| internal(here!()))?;
        let next_key = self.areas.given_key.get(..suite.lengths().owner_key).ok_or_else(|| internal(here!()))?;
        let (to_be_signed, signature) =
            split_signature(proof.message, owner_signature).map_err(|_| internal(here!()))?;
        let refused_proof =
            |rule, location| Err(Refused { section: SECTION_PROOF, ..Refused::by(rule, location) }.failure());
        if proof.proof.group != latest || !super::epoch::is_recovery_key(crypto, &latest, next_key)? {
            return refused_proof(Rule::RecoveryKey, here!());
        }
        // The recovery key of a Group is not its confirming key (format 6.5).
        if *next_key == *latest.confirming_key {
            return refused(Rule::RecoveryKey, here!());
        }
        if verify_signed(crypto, Signer::Owner, next_key, &latest, to_be_signed, signature).is_err() {
            return refused_proof(Rule::Signature, here!());
        }

        let Some(held) = self.group else { return Ok(true) };
        let moves = self.managed_group()? != latest;
        if moves && !copy.leads_from_held {
            return refused(Rule::Epoch, here!());
        }
        let later = (state.group().epoch, state.group_state_number) > (held.state_epoch, held.group_state_number);
        // A device that no group state it held named was not removed by a group state without its line.
        if later && !self.is_bootstrapped() {
            let own = self.device_public_key().ok_or_else(|| internal(here!()))?;
            let names_own_key =
                |line: Result<crate::codec::GroupStateLine<'_>, _>| line.is_ok_and(|line| line.member_key == own);
            if !full.lines.iter().any(names_own_key) {
                return refused(Rule::LineNotHeld, here!());
            }
        }
        Ok(moves)
    }

    /// Drops the group copy a group member holds, in whose place another comes.
    fn drop_held_copy(&mut self) {
        if self.management.proof.take().is_none() {
            return;
        }
        self.group_records.full_group_state = None;
        self.drop_every_update();
        self.management.leftovers.add(Leftover::FullGroupState, true);
        self.management.leftovers.add(Leftover::OldestEpoch, true);
        self.management.leftovers.add(Leftover::Proof, true);
    }
}
