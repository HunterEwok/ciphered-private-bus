// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records of a bootstrapped device after a restart (goal 2; `api.md` 5.2; C.1, bootstrapped
//! device).
//!
//! `CPB_RECORD_SHOWN_GROUP_STATE` is written before the records of the group state shown and deleted
//! once a group state names the device, so it tells what the records given back are:
//!
//! | Records given back | The device |
//! | --- | --- |
//! | no `CPB_RECORD_SHOWN_GROUP_STATE` | is a group member, or outside any group |
//! | it, and a whole set with an own line | is a group member; the record is deleted |
//! | it, and the group state of its number, the line of the host and the Group | is bootstrapped |
//! | it, and less | is a new device: its bootstrapping did not end |

use super::bootstrap::NO_LINE;
use super::bootstrap_exchange::internal;
use super::failure::{Failure, here};
use super::group::{self, HeldGroup, refused_set};
use super::log::MAX_HASH_LENGTH;
use super::manage_records::Leftover;
use super::names::Rule;
use super::session::held_group;
use super::store::StoreContent;
use super::{Core, DeviceKey, GroupRecordLengths, NEXT_INDEX, ONLY_INDEX};
use crate::codec::{RefHashValue, label, split_signature};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::verify_signed;

/// Where `CPB_RECORD_SHOWN_GROUP_STATE` stands in nonvolatile memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ShownRecord {
    /// There is none.
    #[default]
    None,
    /// It is written.
    Held,
    /// Its deletion is queued.
    Deleting,
    /// Its deletion failed: it is tried again in the next session.
    DeletionFailed,
}

impl Core<'_> {
    /// Takes the records given back of a device that was shown the group state numbered `number` and has
    /// no whole set of records with an own line: the group of a bootstrapped device, or none.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_RECORD`, naming the rule broken, for a whole set that is not that of a
    /// bootstrapped device: records of another suite, a group state whose signature does not verify, a
    /// line that is not that of its host or does not lead to its root.
    pub(super) fn take_shown_set(&mut self, key: DeviceKey, number: u32) -> Result<Option<HeldGroup>, Failure> {
        // The records shown are of the second generation; the first may hold the beginning of the set
        // of a group member.
        if self.held_index != NEXT_INDEX {
            self.areas.swap_generations();
            self.group_records.swap_generations();
            self.held_index = NEXT_INDEX;
        }
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_own_line = None;
        self.group_records.next_host_line = None;
        if !self.shown_set_is_whole(number)? {
            // It may have been given a group copy since, which it did not take whole either.
            let approved = self.group_records.approved_change.is_some();
            self.drop_given_copy();
            self.management.leftovers.add(Leftover::Approved, approved);
            self.areas.erase_group();
            self.group_records = GroupRecordLengths::default();
            self.held_index = ONLY_INDEX;
            return Ok(None);
        }
        self.check_shown_set(key)?;
        self.shown_group().map(Some)
    }

    /// Whether the Group, the group state numbered `number` and the line of the host that it was shown
    /// with are all there.
    fn shown_set_is_whole(&self, number: u32) -> Result<bool, Failure> {
        let lengths = self.group_records;
        let (Some(group), Some(state), Some(line)) = (lengths.group, lengths.group_state, lengths.host_line) else {
            return Ok(false);
        };
        // Each was read alone when it was given back.
        let refused = |_| internal(here!());
        let group = held_group(self.areas.group, Some(group), &self.config)?;
        let state = self.areas.group_state.get(..state).ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(state, &self.config).map_err(refused)?;
        let line = self.areas.host_line.get(..line).ok_or_else(|| internal(here!()))?;
        let line = group::decode_host_line(line, &self.config).map_err(refused)?;
        // The Group is written last: one of an earlier epoch is left from a bootstrapping before.
        Ok(state.state.group_state_number == number
            && line.generation == state.generation
            && state.state.group.epoch <= group.epoch)
    }

    /// Checks the records of a bootstrapped device together, as those of a group member are (format 6.2,
    /// 6.5, 9.9).
    fn check_shown_set(&self, key: DeviceKey) -> Result<(), Failure> {
        let lengths = self.group_records;
        let refused = |_| internal(here!());
        let record = lengths.group.and_then(|length| self.areas.group.get(..length));
        let (suite, group) =
            group::decode_group(record.ok_or_else(|| internal(here!()))?, &self.config).map_err(refused)?;
        let record = lengths.group_state.and_then(|length| self.areas.group_state.get(..length));
        let state =
            group::decode_group_state(record.ok_or_else(|| internal(here!()))?, &self.config).map_err(refused)?;
        let record = lengths.host_line.and_then(|length| self.areas.host_line.get(..length));
        let host = group::decode_host_line(record.ok_or_else(|| internal(here!()))?, &self.config).map_err(refused)?;
        if [suite, state.suite, host.suite].iter().any(|named| *named != key.suite) {
            return Err(refused_set(Rule::CipherSuite, here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let of_state = state.state.group;
        group::check_follows_state(crypto, &of_state, &group)?;
        let (to_be_signed, signature) = split_signature(state.message, suite.lengths().owner_signature)
            .map_err(|_| refused_set(Rule::Length, here!()))?;
        verify_signed(crypto, Signer::Owner, of_state.owner_key, &of_state, to_be_signed, signature)
            .map_err(|_| refused_set(Rule::Signature, here!()))?;
        if host.line.line.proof.line_index != state.state.host {
            return Err(refused_set(Rule::Host, here!()));
        }
        host.line.line.line.check_host_line().map_err(|_| refused_set(Rule::Malformed, here!()))?;
        if !group::line_leads_to_root(crypto, &host.line, &state.state)? {
            return Err(refused_set(Rule::InclusionProof, here!()));
        }
        Ok(())
    }

    /// The group of a bootstrapped device: of the Group and the group state in their areas, which name
    /// no line of it.
    pub(super) fn shown_group(&self) -> Result<HeldGroup, Failure> {
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        let record = self
            .group_records
            .group_state
            .and_then(|length| self.areas.group_state.get(..length))
            .and_then(|record| group::decode_group_state(record, &self.config).ok())
            .ok_or_else(|| internal(here!()))?;
        let (suite, state) = (record.suite, record.state);
        let (to_be_signed, _) =
            split_signature(record.message, suite.lengths().owner_signature).map_err(|_| internal(here!()))?;
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let mut group_state_hash = [0; MAX_HASH_LENGTH];
        group::reference(crypto, label::GROUP_STATE, RefHashValue::Bytes(to_be_signed), &mut group_state_hash)?;
        Ok(HeldGroup {
            suite,
            epoch: group.epoch,
            state_epoch: state.group.epoch,
            group_state_number: state.group_state_number,
            host: state.host,
            line_count: state.line_count,
            own_index: NO_LINE,
            max_session_lifetime: state.max_session_lifetime,
            group_state_hash,
            certificate: None,
            generation: record.generation,
            names: false,
            own_name: false,
            hosts: false,
        })
    }

    /// Deletes `CPB_RECORD_SHOWN_GROUP_STATE` once a group state names the device, or once it is a host
    /// without a group state: its records are written then, and tell by themselves what it is.
    pub(super) fn advance_shown_record(&mut self) -> Result<(), Failure> {
        let named = self.group.is_some() && !self.is_bootstrapped() || self.management.without_state.is_some();
        if named && self.shown_record == ShownRecord::Held && self.store.has_room(self.store_table, 1) {
            self.queue_record(StoreContent::DeleteShownGroupState)?;
            self.shown_record = ShownRecord::Deleting;
        }
        Ok(())
    }

    /// Takes the confirmation of that deletion.
    pub(super) fn shown_record_deleted(&mut self, written: bool) {
        self.shown_record = if written { ShownRecord::None } else { ShownRecord::DeletionFailed };
    }

    /// Has a deletion that failed tried again, when a session begins.
    pub(super) fn retry_shown_record(&mut self) {
        if self.shown_record == ShownRecord::DeletionFailed {
            self.shown_record = ShownRecord::Held;
        }
    }
}
