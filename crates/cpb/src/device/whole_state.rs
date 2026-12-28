// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group state that the core holds with all its lines, or the draft, as the application reads it
//! (`cpb_core_get_group_state`, `cpb_core_get_group_state_line`; `api.md` 8.3; format 6.1 to 6.4): the group
//! state that the host holds, that of the group copy a device took to become the host, or the draft of the
//! next one. Reading changes nothing and asks for no record. A group member that took no group copy holds
//! only its own line and that of the host, so it has no group state to read here.

use super::Core;
use super::drafts::{Draft, Lines, NAME_ROOM, data_hash_range, name_in};
use super::failure::{Failure, here};
use super::group::{ApplicationDataHash, held_data_hash, reference};
use super::host::{decode_full_group_state, hosted_members};
use super::host_part::HostPart;
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::GroupStateSource;
use super::{Phase, manage::Manager};
use crate::codec::{CipherSuite, FullGroupState, RefHashValue, label};
use crate::crypto::{SuiteCrypto, suite_crypto};
use crate::status::Status;

/// The section of the reading of a group state.
const SECTION_READING: &core::ffi::CStr = c"api 8.3";

/// The number the interface gives for a draft, which has none yet.
const NO_GROUP_STATE_NUMBER: u32 = 0;

/// A group state with all its lines, or the draft (`cpb_group_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WholeGroupState<'a> {
    /// Its epoch; for the draft, the epoch the core holds.
    pub epoch: u16,
    /// Its number; 0 for the draft, which has none yet.
    pub group_state_number: u32,
    /// Its application data hash.
    pub application_data_hash: ApplicationDataHash,
    /// The display name of the group; empty in a draft that has none yet.
    pub group_name: &'a [u8],
    /// The number of its lines.
    pub line_count: u16,
}

/// One line of such a group state (`cpb_group_state_line`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WholeStateLine<'a> {
    /// The key reference of the device.
    pub device: KeyReference,
    /// Its display name.
    pub display_name: &'a [u8],
    /// It is the host of this group state; in the draft, this device.
    pub is_host: bool,
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_READING, location)
}

/// The key reference of the device key `key` (format 10.4).
fn key_reference(crypto: &dyn SuiteCrypto, key: &[u8]) -> Result<KeyReference, Failure> {
    let mut hash = [0; MAX_HASH_LENGTH];
    reference(crypto, label::KEY_REFERENCE, RefHashValue::Bytes(key), &mut hash)?;
    let hash = hash.get(..crypto.suite().lengths().hash).ok_or_else(|| internal(here!()))?;
    KeyReference::new(hash).ok_or_else(|| internal(here!()))
}

impl Core<'_> {
    /// The group state `source` names (`cpb_core_get_group_state`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` if the core does not hold that group state: a group member that took no
    /// group copy, a device that hosts no group state yet, a device that is the host and has no copy apart
    /// from the group state it hosts, a core without a draft or whose draft is being approved, and a core
    /// that has not yet taken the records given back to it; `CPB_STATUS_STOPPED` once stopped.
    pub fn whole_group_state(&self, source: GroupStateSource) -> Result<WholeGroupState<'_>, Status> {
        self.read_whole_state(source).map_err(|failure| failure.status)
    }

    /// The line at `line_index` of the group state `source` names (`cpb_core_get_group_state_line`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_EMPTY` past the last line; otherwise as [`Self::whole_group_state`].
    pub fn whole_group_state_line(
        &self,
        source: GroupStateSource,
        line_index: u16,
    ) -> Result<WholeStateLine<'_>, Status> {
        self.read_whole_line(source, line_index).map_err(|failure| failure.status)
    }

    fn read_whole_state(&self, source: GroupStateSource) -> Result<WholeGroupState<'_>, Failure> {
        HostPart::required(here!())?;
        if source == GroupStateSource::Draft {
            let (suite, draft) = self.shown_draft()?;
            let area = &*self.areas.draft;
            let hash = area.get(data_hash_range(suite)).ok_or_else(|| internal(here!()))?;
            let group_name = area.get(..NAME_ROOM).and_then(name_in).map_or(&[][..], |name| name.name.0);
            return Ok(WholeGroupState {
                epoch: self.managed_group()?.epoch,
                group_state_number: NO_GROUP_STATE_NUMBER,
                application_data_hash: ApplicationDataHash::new(hash).ok_or_else(|| internal(here!()))?,
                group_name,
                line_count: draft.line_count,
            });
        }
        let full = self.held_whole_state(source)?;
        let state = &full.group_state;
        Ok(WholeGroupState {
            epoch: state.group().epoch,
            group_state_number: state.group_state_number,
            application_data_hash: held_data_hash(state)?,
            group_name: full.display_names.group_name.name.0,
            line_count: state.line_count,
        })
    }

    fn read_whole_line(&self, source: GroupStateSource, line_index: u16) -> Result<WholeStateLine<'_>, Failure> {
        HostPart::required(here!())?;
        let empty = |location| Failure::new(Status::Empty, SECTION_READING, location);
        if source == GroupStateSource::Draft {
            let (suite, draft) = self.shown_draft()?;
            if line_index >= draft.line_count {
                return Err(empty(here!()));
            }
            let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
            let members = hosted_members(self.config.limits());
            let lines = Lines::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
            let line = lines.line(line_index).ok_or_else(|| internal(here!()))?;
            return Ok(WholeStateLine {
                device: key_reference(crypto, line.member_key)?,
                display_name: line.name.name.0,
                // The host of a draft is this device (format 11.3).
                is_host: self.device_public_key() == Some(line.member_key),
            });
        }
        let full = self.held_whole_state(source)?;
        let suite = full.group_state.cipher_suite();
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        let mut lines = full.lines.iter().zip(&full.display_names.member_names);
        let (line, name) = lines.nth(usize::from(line_index)).ok_or_else(|| empty(here!()))?;
        // Read and checked when the core took it.
        let (line, name) = (line.map_err(|_| internal(here!()))?, name.map_err(|_| internal(here!()))?);
        Ok(WholeStateLine {
            device: key_reference(crypto, line.member_key)?,
            display_name: name.name.0,
            is_host: line_index == full.group_state.host,
        })
    }

    /// The draft, for a call that shows it: a device that may hold none holds none.
    fn shown_draft(&self) -> Result<(CipherSuite, Draft), Failure> {
        self.open_draft().map_err(|failure| match failure.status {
            Status::NotHost => Failure::new(Status::WrongState, SECTION_READING, here!()),
            _ => failure,
        })
    }

    /// The full group state `source` names, which is not the draft: the one the host holds, or that of the
    /// group copy of a device that is not the host.
    fn held_whole_state(&self, source: GroupStateSource) -> Result<FullGroupState<'_>, Failure> {
        let wrong_state = |location| Failure::new(Status::WrongState, SECTION_READING, location);
        self.check_going(SECTION_READING)?;
        // The records given back are checked before anything of them is shown.
        if self.phase == Phase::Loading && self.group_records.group.is_some() {
            return Err(wrong_state(here!()));
        }
        let length = match (source, self.hosted) {
            (GroupStateSource::Hosted, Some(hosted)) => Some(hosted.record_length),
            (GroupStateSource::Copy, None) => self.group_records.full_group_state.filter(|_| self.holds_shown_copy()),
            _ => None,
        };
        let length = length.ok_or_else(|| wrong_state(here!()))?;
        let record = self.areas.full_group_state.get(..length).ok_or_else(|| internal(here!()))?;
        decode_full_group_state(record, &self.config).map(|(_, full, _)| full).map_err(|_| internal(here!()))
    }

    /// Whether the device holds a group copy that it took to become the host: a group member with a copy,
    /// or a host without a group state.
    fn holds_shown_copy(&self) -> bool {
        matches!(self.manager_now(SECTION_READING), Ok(Manager::WithoutState { .. } | Manager::MemberWithCopy { .. }))
    }
}
