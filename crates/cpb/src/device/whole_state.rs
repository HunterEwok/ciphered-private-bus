// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group state that the core holds with all its lines, or the draft, as the application reads it
//! (`cpb_core_get_group_state`, `cpb_core_get_group_state_line`; `api.md` 8.3; format 6.1 to 6.4): the group
//! state that the host holds, that of the group copy a device took to become the host, or the draft of the
//! next one. Reading changes nothing and asks for no record. A group member that took no group copy holds
//! only its own line and that of the host, so it has no group state to read here.

use super::drafts::{Draft, Lines, NAME_ROOM, data_hash_range, name_in};
use super::failure::{Failure, here};
use super::group::{ApplicationDataHash, held_data_hash, reference};
use super::host::{bit_of, decode_full_group_state, hosted_members};
use super::host_part::HostPart;
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::names::GroupStateSource;
use super::{Core, RecordLength};
use super::{Phase, manage::Manager};
use crate::codec::{CipherSuite, FullGroupState, LineIndex, Number, RefHashValue, label};
use crate::crypto::{SuiteCrypto, suite_crypto};
use crate::status::Status;

/// The section of the reading of a group state.
const SECTION_READING: &core::ffi::CStr = c"api 8.3";

/// A group state with all its lines, or the draft (`cpb_group_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WholeGroupState<'a> {
    /// Its epoch; for the draft, the epoch the core holds.
    pub epoch: u16,
    /// Its number; `None` for the draft, which has none yet.
    pub group_state_number: Option<Number>,
    /// Its application data hash.
    pub application_data_hash: ApplicationDataHash,
    /// The display name of the group; empty in a draft that has none yet.
    pub group_name: &'a [u8],
    /// The number of its lines.
    pub line_count: u16,
    /// Its maximum session lifetime, in seconds; `None` in a draft that has none yet.
    pub max_session_lifetime: Option<u32>,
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

/// Receivers one after another that a group member may all send transfers to, or none of them
/// (`cpb_permission_run`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionRun {
    /// It may.
    pub allowed: bool,
    /// How many lines the run has, from the first receiver asked for on.
    pub receiver_count: u16,
}

/// The run from the line `first` on, below `line_count`, of the lines that `receivers` names in increasing order
/// or of those that it does not. The line `sender` itself is counted to the lines beside it: a device needs no
/// permission to itself.
pub(super) fn run_of(
    receivers: impl Iterator<Item = LineIndex>,
    sender: LineIndex,
    first: LineIndex,
    line_count: u16,
) -> PermissionRun {
    let mut receivers = receivers.skip_while(|receiver| *receiver < first).peekable();
    let mut allowed = None;
    let mut receiver_count = 0_u16;
    for line in (first.get()..line_count).filter_map(LineIndex::new) {
        let is_receiver = receivers.next_if_eq(&line).is_some();
        if line != sender && *allowed.get_or_insert(is_receiver) != is_receiver {
            break;
        }
        receiver_count = receiver_count.saturating_add(1);
    }
    PermissionRun { allowed: allowed.unwrap_or(false), receiver_count }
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

    /// Whether the device of the line `sender` may send transfers to the line `first_receiver` in the group state
    /// `source` names, and how many lines from that one on have the same answer (`cpb_core_get_permissions`). The
    /// host needs no permission and has none (format 6.2).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_EMPTY` for a line past the last one; otherwise as [`Self::whole_group_state`].
    pub fn permission_run(
        &self,
        source: GroupStateSource,
        sender: u16,
        first_receiver: u16,
    ) -> Result<PermissionRun, Status> {
        self.read_permission_run(source, [sender, first_receiver]).map_err(|failure| failure.status)
    }

    fn read_permission_run(&self, source: GroupStateSource, lines: [u16; 2]) -> Result<PermissionRun, Failure> {
        HostPart::required(here!())?;
        let lines_below = |line_count| -> Result<[LineIndex; 2], Failure> {
            let [sender, first] = lines.map(|line| LineIndex::new(line).filter(|line| line.is_below(line_count)));
            let both = sender.zip(first).ok_or_else(|| Failure::new(Status::Empty, SECTION_READING, here!()))?;
            Ok(both.into())
        };
        if source == GroupStateSource::Draft {
            let (suite, draft) = self.shown_draft()?;
            let [sender, first] = lines_below(draft.line_count)?;
            let members = hosted_members(self.config.limits());
            let drafted = Lines::split(self.areas.draft, suite, members).ok_or_else(|| internal(here!()))?;
            let line = drafted.line(sender).ok_or_else(|| internal(here!()))?;
            // What was set for the host of a draft, this device, is not signed (format 6.2).
            let is_host = self.device_public_key() == Some(line.member_key);
            let receivers =
                LineIndex::all_of(draft.line_count).filter(|receiver| !is_host && bit_of(line.permissions, *receiver));
            return Ok(run_of(receivers, sender, first, draft.line_count));
        }
        let full = self.held_whole_state(source)?;
        let line_count = full.group_state.line_count;
        let [sender, first] = lines_below(line_count)?;
        // Read and checked when the core took it.
        let line = full.lines.iter().nth(usize::from(sender)).ok_or_else(|| internal(here!()))?;
        let line = line.map_err(|_| internal(here!()))?;
        Ok(run_of(line.permissions.indexes(), sender, first, line_count))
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
                group_state_number: None,
                application_data_hash: ApplicationDataHash::new(hash).ok_or_else(|| internal(here!()))?,
                group_name,
                line_count: draft.line_count,
                max_session_lifetime: draft.lifetime,
            });
        }
        let full = self.held_whole_state(source)?;
        let state = &full.group_state;
        Ok(WholeGroupState {
            epoch: state.group().epoch,
            group_state_number: Some(state.group_state_number),
            application_data_hash: held_data_hash(state)?,
            group_name: full.display_names.group_name.name.0,
            line_count: state.line_count,
            max_session_lifetime: Some(state.max_session_lifetime),
        })
    }

    fn read_whole_line(&self, source: GroupStateSource, line_index: u16) -> Result<WholeStateLine<'_>, Failure> {
        HostPart::required(here!())?;
        let empty = |location| Failure::new(Status::Empty, SECTION_READING, location);
        if source == GroupStateSource::Draft {
            let (suite, draft) = self.shown_draft()?;
            let line_index = LineIndex::new(line_index).filter(|line| line.is_below(draft.line_count));
            let line_index = line_index.ok_or_else(|| empty(here!()))?;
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
            is_host: line_index == full.group_state.host.get(),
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
            (GroupStateSource::Copy, None) if self.holds_shown_copy() => {
                self.group_records.full_group_state.map(RecordLength::get)
            }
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
