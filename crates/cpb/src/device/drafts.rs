// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The draft of the next group state, which the group owner changes on the host and then approves
//! (format 11.3; `api.md` 8.3), and the full group state made from it.
//!
//! A draft is only in memory: the display name of the group, the application data hash, and an entry
//! for each line, of one length, with the device key, the display name and the receivers as the bits of
//! a bitmap, so that a permission changes in place whatever form the group state will write the set in
//! (format 5). A name that comes from the group state before keeps its salt, so its hash stays; a name
//! the group owner sets gets a new salt from the generator when the draft is approved.

use super::failure::{Failure, SECTION_LIMITS, here};
use super::group::{encode_group_record, reference, with_header};
use super::host::{bit_of, decode_full_group_state, hosted_members, roots_of, set_bit};
use super::host_part::HostPart;
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::manage::{Change, Manager};
use super::names::RecordKind;
use super::session::held_group;
use super::{Core, RecordLength};
use crate::codec::{
    CipherSuite, DisplayName, Element, EncodeError, EncodeProblem, FIRST_GROUP_STATE_NUMBER, GroupState, LineIndex,
    MAX_DISPLAY_NAME_LENGTH, MESSAGE_HEADER_LENGTH, MIN_SESSION_LIFETIME, NewLine, Number, OWN_MINOR_VERSION,
    OwnerKeyConfirmation, Place, RefHashValue, SALT_LENGTH, SaltedName, Sink, bitmap_length, label,
    write_new_full_group_state,
};
use crate::crypto::suite_crypto;
use crate::limits::next_group_state_number;
use crate::status::Status;

/// The section of the drafts.
const SECTION_DRAFT: &core::ffi::CStr = c"api 8.3";
/// The section of the numbers of group states.
const SECTION_STATE_NUMBER: &core::ffi::CStr = c"format 6.1";

/// The place of the display name hash of a line.
const NAME_HASH_PLACE: Place = Place::new("GroupStateLine", "display_name_hash", "6.2");

/// The offset of the `GroupState` in the record of an approved group state: after the header of the
/// record and that of the `FullGroupState`.
const FULL_GROUP_STATE_OFFSET: usize = with_header(MESSAGE_HEADER_LENGTH);

/// Bytes of the mark a display name begins with.
const NAME_MARK: usize = 1;
/// The mark of no name.
const NO_NAME: u8 = 0;
/// The mark of a name that waits for its salt.
const UNSALTED_NAME: u8 = 1;
/// The mark of a name with its salt.
const SALTED_NAME: u8 = 2;
/// Bytes of the length of a display name.
const NAME_LENGTH: usize = 1;
/// Bytes of a display name in the draft: its mark, its salt, its length and the longest name.
pub(super) const NAME_ROOM: usize = NAME_MARK + SALT_LENGTH + NAME_LENGTH + MAX_DISPLAY_NAME_LENGTH;

/// Bytes of the entry of a line of `suite` in a draft of up to `members` lines.
fn entry_length(suite: CipherSuite, members: u16) -> usize {
    NAME_ROOM.saturating_add(suite.lengths().device_key).saturating_add(bitmap_length(members))
}

/// Where the application data hash of a draft of `suite` lies in its area: after the display name of the
/// group, before the entries.
pub(super) fn data_hash_range(suite: CipherSuite) -> core::ops::Range<usize> {
    NAME_ROOM..NAME_ROOM.saturating_add(suite.lengths().hash)
}

/// Bytes of the area of a draft of up to `members` lines of `suite`: the display name of the group, the
/// application data hash and the entries; 0 for a device that never hosts.
#[must_use]
pub(super) fn draft_length(suite: CipherSuite, members: u16) -> usize {
    if members == 0 {
        return 0;
    }
    entry_length(suite, members).saturating_mul(usize::from(members)).saturating_add(data_hash_range(suite).end)
}

/// What the core keeps of a draft beside its area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Draft {
    /// The number of lines.
    pub(super) line_count: u16,
    /// How many of them, from the first one on, the draft began with: each line after them is that of a
    /// new device, or of this device itself.
    begun_with: u16,
    /// The maximum session lifetime, once set.
    pub(super) lifetime: Option<u32>,
}

/// The parts of one entry.
struct Entry<'a> {
    name: &'a mut [u8],
    key: &'a mut [u8],
    receivers: &'a mut [u8],
}

/// The entries of a draft in their area.
struct Entries<'a> {
    bytes: &'a mut [u8],
    suite: CipherSuite,
    length: usize,
}

impl<'a> Entries<'a> {
    /// The display name of the group and the entries of a draft in `area`.
    fn split(area: &'a mut [u8], suite: CipherSuite, members: u16) -> Option<(&'a mut [u8], Self)> {
        let (head, bytes) = area.split_at_mut_checked(data_hash_range(suite).end)?;
        let group_name = head.get_mut(..NAME_ROOM)?;
        Some((group_name, Self { bytes, suite, length: entry_length(suite, members) }))
    }

    /// The entry of `line`.
    fn entry(&mut self, line: LineIndex) -> Option<Entry<'_>> {
        let start = usize::from(line).checked_mul(self.length)?;
        let entry = self.bytes.get_mut(start..start.checked_add(self.length)?)?;
        let (name, rest) = entry.split_at_mut_checked(NAME_ROOM)?;
        let (key, receivers) = rest.split_at_mut_checked(self.suite.lengths().device_key)?;
        Some(Entry { name, key, receivers })
    }

    /// Moves the lines after `line` of `line_count` up by one and erases the last entry, with the
    /// permissions to that line.
    fn remove(&mut self, line: LineIndex, line_count: u16) -> Option<()> {
        let start = usize::from(line).checked_mul(self.length)?;
        let end = usize::from(line_count).checked_mul(self.length)?;
        let next = start.checked_add(self.length)?;
        let last = end.checked_sub(self.length)?;
        self.bytes.get(..end)?;
        self.bytes.copy_within(next..end, start);
        self.bytes.get_mut(last..end)?.fill(0);
        for index in LineIndex::all_of(line_count.checked_sub(1)?) {
            let receivers = self.entry(index)?.receivers;
            for bit in LineIndex::all_of(line_count).filter(|bit| *bit >= line) {
                let next = bit.next().is_some_and(|next| next.is_below(line_count) && bit_of(receivers, next));
                set_bit(receivers, bit, next)?;
            }
        }
        Some(())
    }
}

/// The lines of a draft whose names all have their salts, as a group state has them.
pub(super) struct Lines<'a> {
    bytes: &'a [u8],
    suite: CipherSuite,
    length: usize,
}

impl<'a> Lines<'a> {
    /// The lines of the draft in `area`.
    pub(super) fn split(area: &'a [u8], suite: CipherSuite, members: u16) -> Option<Self> {
        Some(Self { bytes: area.get(data_hash_range(suite).end..)?, suite, length: entry_length(suite, members) })
    }

    /// The line of index `line`.
    pub(super) fn line(&self, line: LineIndex) -> Option<NewLine<'a>> {
        let start = usize::from(line).checked_mul(self.length)?;
        let entry = self.bytes.get(start..start.checked_add(self.length)?)?;
        let (name, rest) = entry.split_at_checked(NAME_ROOM)?;
        let (member_key, permissions) = rest.split_at_checked(self.suite.lengths().device_key)?;
        Some(NewLine { member_key, permissions, name: name_in(name)? })
    }
}

/// Puts `name` with its salt, or without one yet, into its room.
fn put_name(room: &mut [u8], salt: Option<&[u8]>, name: &[u8]) -> Option<()> {
    let (mark, rest) = room.split_first_mut()?;
    let (salt_room, rest) = rest.split_at_mut_checked(SALT_LENGTH)?;
    let (length, bytes) = rest.split_first_mut()?;
    bytes.fill(0);
    bytes.get_mut(..name.len())?.copy_from_slice(name);
    *length = u8::try_from(name.len()).ok()?;
    if let Some(salt) = salt {
        salt_room.copy_from_slice(salt);
        *mark = SALTED_NAME;
    } else {
        salt_room.fill(0);
        *mark = UNSALTED_NAME;
    }
    Some(())
}

/// The name in its room, with a salt of zeros if it has none yet; `None` without a name.
pub(super) fn name_in(room: &[u8]) -> Option<SaltedName<'_>> {
    let (mark, rest) = room.split_first()?;
    let (salt, rest) = rest.split_at_checked(SALT_LENGTH)?;
    let (length, bytes) = rest.split_first()?;
    if *mark == NO_NAME {
        return None;
    }
    Some(SaltedName { salt, name: DisplayName(bytes.get(..usize::from(*length))?) })
}

/// Gives the name in `room` its salt from `random`, if the name waits for one: it has one only once the
/// generator gave it.
fn salt_name(room: &mut [u8], random: &mut super::random::RandomSource) -> Result<(), super::random::NotReady> {
    let Some((mark, rest)) = room.split_first_mut() else { return Ok(()) };
    if *mark != UNSALTED_NAME {
        return Ok(());
    }
    let Some(salt) = rest.get_mut(..SALT_LENGTH) else { return Ok(()) };
    random.fill(salt)?;
    *mark = SALTED_NAME;
    Ok(())
}

/// Whether `name` is a display name: UTF-8, of a length a display name has (format 5).
fn is_display_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= MAX_DISPLAY_NAME_LENGTH && core::str::from_utf8(name).is_ok()
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The calls (`api.md` 8.3).

    /// Begins a draft of the next group state (`cpb_core_draft_begin`): the lines, permissions, display
    /// names, session lifetime and application data hash of the group state the core hosts, or of the one
    /// in the group copy it took; empty on a device that created the group, with zeros for the application
    /// data hash. A draft begun before is dropped.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` while something the group owner approved is not taken yet, after a
    /// group copy until the group owner updates the owner key, and after the group closure;
    /// `CPB_STATUS_NOT_HOST` on a device that neither hosts the group nor is to; `CPB_STATUS_STOPPED` once
    /// stopped.
    pub fn draft_begin(&mut self) -> Result<(), Status> {
        self.call(|core| {
            let result = core.begin_draft();
            core.finish(result)
        })
    }

    fn begin_draft(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        self.manager(SECTION_DRAFT)?;
        let suite = self.drafting_suite()?;
        let from = self.drafted_from_length();
        let members = hosted_members(self.config.limits());
        self.management.draft = None;
        self.areas.draft.fill(0);
        let mut draft = Draft::default();
        if let Some(length) = from {
            let record = self.areas.full_group_state.get(..length).ok_or_else(|| internal(here!()))?;
            // Read and checked when the core took it.
            let (_, full, _) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
            let (group_name, mut entries) =
                Entries::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
            let name = full.display_names.group_name;
            put_name(group_name, Some(name.salt), name.name.0).ok_or_else(|| internal(here!()))?;
            let line_count = full.group_state.line_count;
            for ((line, name), index) in
                full.lines.iter().zip(&full.display_names.member_names).zip(LineIndex::all_of(line_count))
            {
                let (line, name) = (line.map_err(|_| internal(here!()))?, name.map_err(|_| internal(here!()))?);
                let entry = entries.entry(index).ok_or_else(|| internal(here!()))?;
                entry.key.copy_from_slice(line.member_key);
                put_name(entry.name, Some(name.salt), name.name.0).ok_or_else(|| internal(here!()))?;
                for receiver in line.permissions.indexes() {
                    set_bit(entry.receivers, receiver, true).ok_or_else(|| internal(here!()))?;
                }
            }
            self.areas
                .draft
                .get_mut(data_hash_range(suite))
                .ok_or_else(|| internal(here!()))?
                .copy_from_slice(full.group_state.application_data_hash);
            draft = Draft { line_count, begun_with: line_count, lifetime: Some(full.group_state.max_session_lifetime) };
        }
        self.management.draft = Some(draft);
        self.step(SECTION_DRAFT, here!());
        Ok(())
    }

    /// Adds a line after the last one for a new device whose admission request has `code_number`, or
    /// without one for this device itself, with the display name `name`; its line index
    /// (`cpb_core_draft_add_member`).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_begin`], and `CPB_STATUS_WRONG_STATE` without a draft;
    /// `CPB_STATUS_INVALID_ARGUMENT` for a code number of no admission request, a device that has a line,
    /// or bytes that are no display name; `CPB_STATUS_CAPACITY` for one line more than the core hosts.
    pub fn draft_add_member(&mut self, code_number: Option<&[u8]>, name: &[u8]) -> Result<LineIndex, Status> {
        self.call(|core| {
            let result = core.add_draft_line(code_number, name);
            core.finish(result)
        })
    }

    fn add_draft_line(&mut self, code_number: Option<&[u8]>, name: &[u8]) -> Result<LineIndex, Failure> {
        let (suite, mut draft) = self.open_draft()?;
        // The key of the line is read from another area of the core.
        let area = core::mem::take(&mut self.areas.draft);
        let added = self.write_draft_line((suite, draft), code_number, name, area);
        self.areas.draft = area;
        let line = added?;
        draft.line_count = draft.line_count.saturating_add(1);
        self.management.draft = Some(draft);
        self.step(SECTION_DRAFT, here!());
        Ok(line)
    }

    /// Writes the line that [`Self::draft_add_member`] adds to the draft in `area`; its index.
    fn write_draft_line(
        &self,
        (suite, draft): (CipherSuite, Draft),
        code_number: Option<&[u8]>,
        name: &[u8],
        area: &mut [u8],
    ) -> Result<LineIndex, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_DRAFT, location);
        if !is_display_name(name) {
            return Err(invalid(here!()));
        }
        let members = hosted_members(self.config.limits());
        let key = match code_number {
            Some(code_number) => self.admission_request_of(code_number).map(|request| request.device_key),
            None => self.areas.device_public.get(..suite.lengths().device_key),
        };
        let key = key.ok_or_else(|| invalid(here!()))?;
        let (_, mut entries) = Entries::split(area, suite, members).ok_or_else(|| internal(here!()))?;
        for line in LineIndex::all_of(draft.line_count) {
            if entries.entry(line).ok_or_else(|| internal(here!()))?.key == key {
                return Err(invalid(here!()));
            }
        }
        let line = LineIndex::new(draft.line_count).filter(|line| line.is_below(members));
        let line = line.ok_or_else(|| Failure::new(Status::Capacity, SECTION_LIMITS, here!()))?;
        let entry = entries.entry(line).ok_or_else(|| internal(here!()))?;
        entry.key.copy_from_slice(key);
        put_name(entry.name, None, name).ok_or_else(|| internal(here!()))?;
        Ok(line)
    }

    /// Removes the line of `device` with every permission to it and from it; the lines after it move up
    /// by one (`cpb_core_draft_remove_member`).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for a device without a line, and for
    /// this device, the host of the draft.
    pub fn draft_remove_member(&mut self, device: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.remove_draft_line(device);
            core.finish(result)
        })
    }

    fn remove_draft_line(&mut self, device: &[u8]) -> Result<(), Failure> {
        let (suite, draft) = self.open_draft()?;
        let line = self.draft_line_of(device)?;
        if self.device_reference() == KeyReference::new(device) {
            return Err(Failure::new(Status::InvalidArgument, SECTION_DRAFT, here!()));
        }
        self.take_line_out(suite, draft, line)
    }

    /// Removes from the draft, if there is one, the line of the new device `device`, whom the group owner
    /// refuses: such a line stands in a draft only while the core holds the admission request of its device
    /// (`cpb_core_drop_admission_request`). It does so also while an owner key update is being approved.
    pub(super) fn remove_refused_device(&mut self, device: &KeyReference) -> Result<(), Failure> {
        match self.line_added_for(device)? {
            Some((suite, draft, line)) => self.take_line_out(suite, draft, line),
            None => Ok(()),
        }
    }

    /// Whether the draft, open or being approved, adds a line for the new device `device`.
    pub(super) fn draft_adds(&self, device: &KeyReference) -> Result<bool, Failure> {
        Ok(self.line_added_for(device)?.is_some())
    }

    /// The draft and the line it adds for the new device `device`, if there is one.
    fn line_added_for(&self, device: &KeyReference) -> Result<Option<(CipherSuite, Draft, LineIndex)>, Failure> {
        let Some(draft) = self.management.draft else { return Ok(None) };
        let suite = self.managed_suite().ok_or_else(|| Failure::new(Status::Internal, SECTION_DRAFT, here!()))?;
        let line = self.line_in_draft(suite, draft, device.as_bytes())?;
        Ok(line.filter(|line| !line.is_below(draft.begun_with)).map(|line| (suite, draft, line)))
    }

    /// Takes `line` out of `draft`, with every permission to it and from it.
    fn take_line_out(&mut self, suite: CipherSuite, mut draft: Draft, line: LineIndex) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let members = hosted_members(self.config.limits());
        let (_, mut entries) = Entries::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        entries.remove(line, draft.line_count).ok_or_else(|| internal(here!()))?;
        draft.line_count = draft.line_count.saturating_sub(1);
        if line.is_below(draft.begun_with) {
            draft.begun_with = draft.begun_with.saturating_sub(1);
        }
        self.management.draft = Some(draft);
        self.step(SECTION_DRAFT, here!());
        Ok(())
    }

    /// The line index of `device` in the draft (`cpb_core_draft_find_member`).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for a device without a line.
    pub fn draft_find_member(&self, device: &[u8]) -> Result<LineIndex, Status> {
        self.draft_line_of(device).map_err(|failure| failure.status)
    }

    /// Allows or forbids the device of `sender` to send transfers to the `count` lines from
    /// `first_receiver` on (`cpb_core_draft_set_permissions`). A range may span the line of the sender,
    /// which needs no permission to itself; neither does this device, the host, which sends to every
    /// group member without one (format 6.2).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for lines the draft does not have.
    pub fn draft_set_permissions(
        &mut self,
        sender: u16,
        first_receiver: u16,
        count: u16,
        allowed: bool,
    ) -> Result<(), Status> {
        self.call(|core| {
            let result = core.set_draft_permissions(sender, first_receiver, count, allowed);
            core.finish(result)
        })
    }

    fn set_draft_permissions(
        &mut self,
        sender: u16,
        first_receiver: u16,
        count: u16,
        allowed: bool,
    ) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let (suite, draft) = self.open_draft()?;
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_DRAFT, location);
        let sender = LineIndex::new(sender).filter(|sender| sender.is_below(draft.line_count));
        let sender = sender.ok_or_else(|| invalid(here!()))?;
        let end = first_receiver.checked_add(count).filter(|end| *end <= draft.line_count);
        let end = end.ok_or_else(|| invalid(here!()))?;
        let members = hosted_members(self.config.limits());
        let (_, mut entries) = Entries::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        let receivers = entries.entry(sender).ok_or_else(|| internal(here!()))?.receivers;
        let range = first_receiver..end;
        for receiver in LineIndex::all_of(end).filter(|line| range.contains(&line.get()) && *line != sender) {
            set_bit(receivers, receiver, allowed).ok_or_else(|| internal(here!()))?;
        }
        self.step(SECTION_DRAFT, here!());
        Ok(())
    }

    /// Sets the maximum session lifetime of the group (`cpb_core_draft_set_session_lifetime`; goal 8).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for 0 seconds.
    pub fn draft_set_session_lifetime(&mut self, seconds: u32) -> Result<(), Status> {
        self.call(|core| {
            let result = core.open_draft().and_then(|(_, draft)| {
                if seconds < MIN_SESSION_LIFETIME {
                    return Err(Failure::new(Status::InvalidArgument, SECTION_DRAFT, here!()));
                }
                Ok(Draft { lifetime: Some(seconds), ..draft })
            });
            let draft = core.finish(result)?;
            core.management.draft = Some(draft);
            core.step(SECTION_DRAFT, here!());
            Ok(())
        })
    }

    /// Sets the display name of the group (`cpb_core_draft_set_group_name`; goal 2).
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for bytes that are no display name.
    pub fn draft_set_group_name(&mut self, name: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.open_draft().and_then(|_| {
                if !is_display_name(name) {
                    return Err(Failure::new(Status::InvalidArgument, SECTION_DRAFT, here!()));
                }
                core.areas
                    .draft
                    .get_mut(..NAME_ROOM)
                    .and_then(|room| put_name(room, None, name))
                    .ok_or_else(|| Failure::new(Status::Internal, SECTION_DRAFT, here!()))
            });
            core.finish(result)?;
            core.step(SECTION_DRAFT, here!());
            Ok(())
        })
    }

    /// Sets the application data hash of the group state (`cpb_core_draft_set_application_data_hash`;
    /// format 5): any value, Nh zero bytes for no such data.
    ///
    /// # Errors
    ///
    /// As [`Self::draft_add_member`]; `CPB_STATUS_INVALID_ARGUMENT` for a length other than Nh of the
    /// cipher suite of the group.
    pub fn draft_set_application_data_hash(&mut self, hash: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.open_draft().and_then(|(suite, _)| {
                if hash.len() != suite.lengths().hash {
                    return Err(Failure::new(Status::InvalidArgument, SECTION_DRAFT, here!()));
                }
                core.areas
                    .draft
                    .get_mut(data_hash_range(suite))
                    .map(|room| room.copy_from_slice(hash))
                    .ok_or_else(|| Failure::new(Status::Internal, SECTION_DRAFT, here!()))
            });
            core.finish(result)?;
            core.step(SECTION_DRAFT, here!());
            Ok(())
        })
    }

    // ---------------------------------------------------------------------------------------
    // The draft and the full group state made from it.

    /// The cipher suite of the group whose next group state may be drafted now.
    fn drafting_suite(&self) -> Result<CipherSuite, Failure> {
        let wrong_state = |location| Failure::new(Status::WrongState, SECTION_DRAFT, location);
        let suite = match self.manager_now(SECTION_DRAFT)? {
            Manager::Host { suite } | Manager::WithoutState { suite, own_epoch: true } => suite,
            Manager::WithoutState { own_epoch: false, .. } | Manager::MemberWithCopy { .. } => {
                return Err(wrong_state(here!()));
            }
        };
        if self.management.has_change() {
            return Err(wrong_state(here!()));
        }
        Ok(suite)
    }

    /// The draft, for a call that reads or changes it.
    pub(super) fn open_draft(&self) -> Result<(CipherSuite, Draft), Failure> {
        let suite = self.drafting_suite()?;
        let draft = self.management.draft;
        draft.map(|draft| (suite, draft)).ok_or_else(|| Failure::new(Status::WrongState, SECTION_DRAFT, here!()))
    }

    /// The line of `device` in the draft.
    fn draft_line_of(&self, device: &[u8]) -> Result<LineIndex, Failure> {
        let (suite, draft) = self.open_draft()?;
        let line = self.line_in_draft(suite, draft, device)?;
        line.ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_DRAFT, here!()))
    }

    /// The line of `device` in `draft`, if it has one.
    fn line_in_draft(&self, suite: CipherSuite, draft: Draft, device: &[u8]) -> Result<Option<LineIndex>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let members = hosted_members(self.config.limits());
        let lines = Lines::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        for line in LineIndex::all_of(draft.line_count) {
            let key = lines.line(line).ok_or_else(|| internal(here!()))?.member_key;
            let mut hash = [0; MAX_HASH_LENGTH];
            reference(crypto, label::KEY_REFERENCE, RefHashValue::Bytes(key), &mut hash)?;
            if hash.get(..suite.lengths().hash) == Some(device) {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    /// Checks that the draft can be approved (`cpb_core_approve_draft`): it has a line of this device, a
    /// session lifetime and the display name of the group, and the epoch has a number for it.
    pub(super) fn check_draft_complete(&mut self) -> Result<(), Failure> {
        let (suite, draft) = self.open_draft()?;
        let named = self.areas.draft.get(..NAME_ROOM).and_then(name_in).is_some();
        let own_line = self.own_draft_line(suite, draft)?;
        if own_line.is_none() || draft.lifetime.is_none() || !named {
            return Err(Failure::new(Status::WrongState, SECTION_DRAFT, here!()));
        }
        self.next_state_number()?;
        Ok(())
    }

    /// The line of this device in `draft`, if it has one.
    fn own_draft_line(&mut self, suite: CipherSuite, draft: Draft) -> Result<Option<LineIndex>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let own_key = self.areas.device_public.get(..suite.lengths().device_key).ok_or_else(|| internal(here!()))?;
        let members = hosted_members(self.config.limits());
        let (_, mut entries) = Entries::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        for line in LineIndex::all_of(draft.line_count) {
            if entries.entry(line).ok_or_else(|| internal(here!()))?.key == own_key {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    /// The number of the next group state (format 6.1): the first one of its epoch, or the one after the
    /// group state the core hosts.
    fn next_state_number(&self) -> Result<Number, Failure> {
        match self.group.filter(|held| !held.waits_for_state()) {
            Some(held) => next_group_state_number(held.group_state_number)
                .map_err(|_| Failure::new(Status::NumberExhausted, SECTION_STATE_NUMBER, here!())),
            None => Ok(FIRST_GROUP_STATE_NUMBER),
        }
    }

    /// The group state from which a draft is made: the one the core hosts, or that of the group copy it
    /// took; `None` on a device that has none.
    pub(super) fn state_drafted_from(&self) -> Result<Option<GroupState<'_>>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let Some(length) = self.drafted_from_length() else { return Ok(None) };
        let record = self.areas.full_group_state.get(..length).ok_or_else(|| internal(here!()))?;
        // Read and checked when the core took it.
        let (_, full, _) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        Ok(Some(full.group_state))
    }

    /// Bytes of the record of the full group state from which a draft is made.
    pub(super) fn drafted_from_length(&self) -> Option<usize> {
        match self.hosted {
            Some(hosted) => Some(hosted.record_length),
            None => self.group_records.full_group_state.map(RecordLength::get),
        }
    }

    /// Writes the full group state of the draft, with its number and without its signatures, as an
    /// approved change into its area; the change that waits for them. The names that wait for a salt get
    /// one: the generator gives bytes. The first group state of an epoch gets the owner key confirmation of
    /// the owner key given with the approval, which waits for its signature too; a later one carries that
    /// of the group state the core hosts (format 11.3).
    pub(super) fn write_drafted_state(&mut self) -> Result<Change, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_DRAFT, location);
        let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
        let draft = self.management.draft.ok_or_else(|| internal(here!()))?;
        let number = self.next_state_number()?;
        let host = self.own_draft_line(suite, draft)?.ok_or_else(|| internal(here!()))?;
        let max_session_lifetime = draft.lifetime.ok_or_else(|| internal(here!()))?;
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let members = hosted_members(self.config.limits());
        let from = self.drafted_from_length();
        let areas = &mut self.areas;
        let (group_name, mut entries) = Entries::split(areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        let not_made = |not_ready: super::random::NotReady| not_ready.failure(here!());
        salt_name(group_name, &mut self.random).map_err(not_made)?;
        for line in LineIndex::all_of(draft.line_count) {
            let entry = entries.entry(line).ok_or_else(|| internal(here!()))?;
            salt_name(entry.name, &mut self.random).map_err(not_made)?;
            if line == host {
                entry.receivers.fill(0);
            }
        }
        let lengths = suite.lengths();
        let group = held_group(areas.group, self.group_records.group, &self.config)?;
        let group_name = areas.draft.get(..NAME_ROOM).and_then(name_in).ok_or_else(|| internal(here!()))?;
        // The owner signature is room, and the roots are zeros, until they are known.
        let signature = areas.owner_scratch.get(..lengths.owner_signature).ok_or_else(|| internal(here!()))?;
        let mut name_hash = [0; MAX_HASH_LENGTH];
        let name = RefHashValue::Written(&|sink| group_name.write(suite, sink));
        reference(crypto, label::GROUP_NAME, name, &mut name_hash)?;
        let no_hash = [0; MAX_HASH_LENGTH];
        let no_hash = no_hash.get(..lengths.hash).ok_or_else(|| internal(here!()))?;
        let approved = &mut *areas.approved;
        // The group state of the epoch that the core hosts, if this is not the first approval of the epoch.
        let hosted = match from {
            Some(length) => {
                let record = areas.full_group_state.get(..length).ok_or_else(|| internal(here!()))?;
                let (_, full, _) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
                Some(full.group_state).filter(|state| state.group().epoch == group.epoch)
            }
            None => None,
        };
        let confirms = hosted.is_none();
        let owner_key_confirmation = match hosted {
            Some(state) => state.owner_key_confirmation,
            None => OwnerKeyConfirmation {
                minor_version: OWN_MINOR_VERSION,
                cipher_suite: suite,
                group,
                owner_key: areas.given_key.get(..lengths.owner_key).ok_or_else(|| internal(here!()))?,
                tail: &[],
                confirming_signature: signature,
            },
        };
        let unsigned = GroupState {
            minor_version: OWN_MINOR_VERSION,
            owner_key_confirmation,
            group_state_number: number,
            host,
            max_session_lifetime,
            group_name_hash: name_hash.get(..lengths.hash).ok_or_else(|| internal(here!()))?,
            application_data_hash: areas.draft.get(data_hash_range(suite)).ok_or_else(|| internal(here!()))?,
            line_count: draft.line_count,
            root: no_hash,
            key_root: no_hash,
            tail: &[],
            owner_signature: signature,
        };
        let lines = Lines::split(areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
        let hash_name = |name: &SaltedName<'_>, sink: &mut dyn Sink| {
            let mut hash = [0; MAX_HASH_LENGTH];
            let value = RefHashValue::Written(&|sink| name.write(suite, sink));
            let hashed = reference(crypto, label::DISPLAY_NAME, value, &mut hash).ok();
            let hash = hashed.and_then(|()| hash.get(..lengths.hash));
            sink.put(hash.ok_or(EncodeError::new(EncodeProblem::ValueOutOfRange, NAME_HASH_PLACE))?, NAME_HASH_PLACE)
        };
        let length = encode_group_record(
            RecordKind::ApprovedChange,
            suite,
            &|sink| write_new_full_group_state(sink, &unsigned, &group_name, &|line| lines.line(line), &hash_name),
            approved,
        )
        .map_err(|_| internal(here!()))?;
        // The roots are those of the lines as they are written.
        let record = approved.get(..length).ok_or_else(|| internal(here!()))?;
        let (_, full, state) = decode_full_group_state(record, &self.config).map_err(|_| internal(here!()))?;
        let signed_length = state.len().checked_sub(lengths.owner_signature).ok_or_else(|| internal(here!()))?;
        let (root, key_root) = roots_of(crypto, &full, areas.owner_scratch)?.ok_or_else(|| internal(here!()))?;
        // The last fields before the signature (format 6.1).
        let roots = [root.as_bytes(), key_root.as_bytes()];
        let end = FULL_GROUP_STATE_OFFSET.checked_add(signed_length).ok_or_else(|| internal(here!()))?;
        let mut at = end.checked_sub(roots.iter().map(|root| root.len()).sum()).ok_or_else(|| internal(here!()))?;
        for root in roots {
            let next = at.checked_add(root.len()).ok_or_else(|| internal(here!()))?;
            approved.get_mut(at..next).ok_or_else(|| internal(here!()))?.copy_from_slice(root);
            at = next;
        }
        Ok(Change::signing_state(HostPart::required(here!())?, length, confirms))
    }
}
