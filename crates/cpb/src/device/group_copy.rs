// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group copy that the core gives the application with each change the group owner approved (format
//! 11.5): the `GroupCopy` message whole, with nothing before it.
//!
//! It is as long as every owner key update kept and a full group state together, so no area holds it:
//! it is put together part by part from the areas that hold its messages, which do not change
//! while it is lent.

use super::Core;
use super::approved::{ApprovedChange, decode_recovery_key_proof};
use super::config::Limits;
use super::epoch::follow_link;
use super::failure::{Failure, here};
use super::group::with_header;
use super::host::decode_full_group_state;
use super::kept::Epochs;
use super::manage::{Change, Manager, Subject};
use super::names::Rule;
use crate::codec::{Group, MESSAGE_HEADER_LENGTH, MessageKind, OwnerKeyUpdate, message_header_bytes, split_signature};
use crate::status::Status;

/// The section of the group copy.
const SECTION_COPY: &core::ffi::CStr = c"format 11.5";

/// Bytes of `cipher_suite`.
const SUITE_LENGTH: usize = size_of::<u16>();
/// Bytes of the length of `owner_key_updates`.
const LIST_LENGTH: usize = size_of::<u32>();
/// Bytes of the copy before its owner key updates.
pub(super) const COPY_PREFIX_LENGTH: usize = MESSAGE_HEADER_LENGTH + SUITE_LENGTH + LIST_LENGTH;

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_COPY, location)
}

/// The messages of a group copy.
struct CopyMessages<'a> {
    /// The epochs of the updates kept that go into it.
    kept: Epochs,
    /// The update approved, which is its last one.
    approved_update: Option<&'a [u8]>,
    full_group_state: &'a [u8],
    recovery_key_proof: &'a [u8],
}

/// The most owner key updates after the full group state a device holds, the next one counted, with which
/// `manager` still makes that next one. A device that took a group copy and made no update yet makes the
/// one that begins its own epoch up to the number a device of these limits keeps; any other device stops
/// one short of it, which leaves that update its place in the group copy (format 11.6).
fn most_updates_after_state(manager: Manager, limits: &Limits) -> u32 {
    let kept = limits.kept_owner_key_updates;
    match manager {
        Manager::MemberWithCopy { .. } | Manager::WithoutState { own_epoch: false, .. } => kept,
        Manager::Host { .. } | Manager::WithoutState { own_epoch: true, .. } => {
            kept.saturating_sub(UPDATE_OF_A_NEW_HOST)
        }
    }
}

/// The owner key update a device that takes a group copy makes to become the host.
const UPDATE_OF_A_NEW_HOST: u32 = 1;

impl Core<'_> {
    /// The messages of the group copy of the change being made.
    fn copy_messages(&self) -> Result<CopyMessages<'_>, Failure> {
        let kept = self.kept_range();
        match self.approved_change()? {
            ApprovedChange::GroupState { message, .. } => {
                let length = self.management.proof.ok_or_else(|| internal(here!()))?.length;
                let record = self.areas.recovery_key_proof.get(..length).ok_or_else(|| internal(here!()))?;
                let proof = decode_recovery_key_proof(record, &self.config).map_err(|_| internal(here!()))?;
                Ok(CopyMessages {
                    kept,
                    approved_update: None,
                    full_group_state: message,
                    recovery_key_proof: proof.message,
                })
            }
            ApprovedChange::OwnerKeyUpdate(update) => {
                let record = self.full_state_record()?;
                Ok(CopyMessages {
                    kept,
                    approved_update: Some(update.message),
                    full_group_state: record.get(with_header(0)..).ok_or_else(|| internal(here!()))?,
                    recovery_key_proof: update.proof_message,
                })
            }
        }
    }

    /// The record of the full group state the core holds: the one it hosts or that of a group copy.
    pub(super) fn full_state_record(&self) -> Result<&[u8], Failure> {
        let length = self.group_records.full_group_state;
        length.and_then(|length| length.record_in(self.areas.full_group_state)).ok_or_else(|| internal(here!()))
    }

    /// Whether the device makes one more owner key update (format 11.6, 13.3). The core keeps every update
    /// between its full group state and the Group it holds, and with the new one they are no more than
    /// `most_updates_after_state` allows, so that a device of these limits takes the group copy made with it
    /// and can lead from that group state to the Group the update reaches (format 11.5, check 2).
    pub(super) fn has_room_for_update(&self, manager: Manager) -> Result<bool, Failure> {
        let (_, full, _) =
            decode_full_group_state(self.full_state_record()?, &self.config).map_err(|_| internal(here!()))?;
        let from = u32::from(full.group_state.group().epoch);
        let held = u32::from(self.managed_group()?.epoch);
        let after_update = held.saturating_sub(from).saturating_add(1);
        let all_kept = from == held || self.kept_range().has(from);
        Ok(all_kept && after_update <= most_updates_after_state(manager, self.config.limits()))
    }

    /// Gives each piece of the group copy to `take`, in order.
    fn for_each_piece(&self, take: &mut dyn FnMut(&[u8]) -> Result<(), Failure>) -> Result<(), Failure> {
        let messages = self.copy_messages()?;
        let served = self.kept_updates();
        let update = |epoch: u32| served.lent_update(epoch).ok_or_else(|| internal(here!()));
        let too_long = |location| internal(location);
        let mut list = messages.approved_update.map_or(0, <[u8]>::len);
        for epoch in messages.kept.from..messages.kept.end {
            list = list.checked_add(update(epoch)?.len()).ok_or_else(|| too_long(here!()))?;
        }
        let suite = self.managed_suite().ok_or_else(|| internal(here!()))?;
        let body =
            [SUITE_LENGTH, LIST_LENGTH, list, messages.full_group_state.len(), messages.recovery_key_proof.len()]
                .into_iter()
                .try_fold(0_usize, usize::checked_add)
                .and_then(|length| u32::try_from(length).ok())
                .ok_or_else(|| too_long(here!()))?;
        take(&message_header_bytes(MessageKind::GroupCopy, body))?;
        take(&suite.value().to_be_bytes())?;
        take(&u32::try_from(list).map_err(|_| too_long(here!()))?.to_be_bytes())?;
        for epoch in messages.kept.from..messages.kept.end {
            take(update(epoch)?)?;
        }
        if let Some(update) = messages.approved_update {
            take(update)?;
        }
        take(messages.full_group_state)?;
        take(messages.recovery_key_proof)
    }

    /// Bytes of the group copy of the change being made.
    pub(super) fn group_copy_length(&self) -> Result<usize, Failure> {
        let mut length = 0_usize;
        self.for_each_piece(&mut |piece| {
            length = length.checked_add(piece.len()).ok_or_else(|| internal(here!()))?;
            Ok(())
        })?;
        Ok(length)
    }

    /// Writes the bytes of the group copy from `start` to `end` to the start of the area of records lent.
    pub(super) fn write_copy_part(&mut self, start: usize, end: usize) -> Result<(), Failure> {
        // The part is written from the other areas of the core.
        let out = core::mem::take(&mut self.areas.record_out);
        let mut at = 0_usize;
        let written = self.for_each_piece(&mut |piece| {
            let piece_end = at.checked_add(piece.len()).ok_or_else(|| internal(here!()))?;
            let (from, to) = (at.max(start), piece_end.min(end));
            if from < to {
                let source = from.checked_sub(at).zip(to.checked_sub(at)).and_then(|(from, to)| piece.get(from..to));
                let target = from.checked_sub(start).zip(to.checked_sub(start));
                let target = target.and_then(|(from, to)| out.get_mut(from..to));
                let (source, target) = source.zip(target).ok_or_else(|| internal(here!()))?;
                target.copy_from_slice(source);
            }
            at = piece_end;
            Ok(())
        });
        self.areas.record_out = out;
        written
    }

    /// The Group that `change` reaches.
    pub(super) fn group_reached(&self, change: Change) -> Result<Group<'_>, Failure> {
        let areas = &self.areas;
        let record = match change.subject {
            Subject::Creation => areas.recovery_key_proof.get(..change.length),
            Subject::Copy { proof_length, .. } => {
                change.length.checked_add(proof_length).and_then(|end| areas.approved.get(change.length..end))
            }
            Subject::GroupState => return self.managed_group(),
            Subject::OwnerKeyUpdate => return Ok(self.approved_update()?.proof.group),
        };
        let record = record.ok_or_else(|| internal(here!()))?;
        decode_recovery_key_proof(record, &self.config).map(|kept| kept.proof.group).map_err(|_| internal(here!()))
    }

    /// Whether the owner key update `update`, whose whole message is `message`, is the one approved on this
    /// device, which the core takes only in its order (format 11.4). It is, if it reaches the same Group from
    /// the same one: a signature the group owner made again over these fields differs, and makes no other update.
    ///
    /// # Errors
    ///
    /// The check that an update with these fields fails: the group owner did not sign it.
    pub(super) fn is_approved_update(&self, update: &OwnerKeyUpdate<'_>, message: &[u8]) -> Result<bool, Rule> {
        let change = self.management.change.filter(|change| change.is_approved());
        let Some(approved) = change.and_then(|_| self.approved_update().ok()) else { return Ok(false) };
        if approved.message == message {
            return Ok(true);
        }
        let has_its_fields = approved.update.group == update.group
            && approved.update.confirming_key.public_key == update.confirming_key.public_key
            && approved.update.recovery_key_hash == update.recovery_key_hash;
        if !has_its_fields {
            return Ok(false);
        }
        let (suite, crypto) = self.group_crypto().map_err(|_| Rule::None)?;
        let (to_be_signed, _) =
            split_signature(message, suite.lengths().owner_signature).map_err(|_| Rule::Malformed)?;
        follow_link(crypto, &approved.update.group, update, to_be_signed).map(|_| true)
    }
}
