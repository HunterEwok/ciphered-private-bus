// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The former host (format 7.4, 11.6; `api.md` 7.1): a host that takes a later group state of the
//! group owner that names another host stops being the host.
//!
//! The host takes such a group state as a group member does: its records are written first
//! ([`super::state`]), or the record of its removal ([`super::ending`]). Once they are, it reports
//! `CPB_EVENT_HOST_LOST` and holds from then on nothing of the group it hosted: it issues no group
//! state certificate and brings no group member to a later epoch. It then goes on as a group member,
//! or stops as removed.
//!
//! A former host that goes on deletes the records of a host, one at a time and in this order: the
//! owner key updates it kept, the Groups of the epochs in which it was the host, the epoch of the
//! oldest update, the group state certificate it issued last, and the full group state. While
//! the full group state is there beside the records of a later group state, a start of the device
//! finds that it is no longer the host and goes on with the deletion. Until it is over, the core
//! keeps no owner key update for the time when it may be the host again.

use super::Core;
use super::events::Event;
use super::failure::{Failure, here};
use super::group::HeldGroup;
use super::packets::CertificateHeld;
use super::store::StoreContent;

/// The section of the former host.
const SECTION_FORMER_HOST: &core::ffi::CStr = c"api 7.1";

/// Where a core that was the host stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Stage {
    /// It is what the group state it holds says.
    #[default]
    None,
    /// It reported that it is no longer the host, and is to take the group state that names another
    /// host, or to stop.
    Lost,
    /// It is a group member, and still has records of a host.
    Deleting,
}

/// What the core knows of the records of a host it has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FormerHost {
    /// Where it stands.
    stage: Stage,
    /// Whether it has the record of a group state certificate it issued.
    certificate_written: bool,
}

impl FormerHost {
    /// The records of a host given back: with a group state certificate it issued, if
    /// `certificate_written`; those of a former host, if `lost`.
    pub(super) const fn given(certificate_written: bool, lost: bool) -> Self {
        Self { stage: if lost { Stage::Deleting } else { Stage::None }, certificate_written }
    }

    /// Whether records of a host are still to be deleted.
    pub(super) const fn deletes(self) -> bool {
        matches!(self.stage, Stage::Deleting)
    }

    /// Notes that the record of a group state certificate issued is written.
    pub(super) const fn certificate_written(&mut self) {
        self.certificate_written = true;
    }
}

impl Core<'_> {
    /// Whether the core is the host of its group: not once it reported that it is no longer.
    pub(super) fn is_group_host(&self) -> bool {
        self.group.is_some_and(|held| held.is_host()) && self.former_host.stage != Stage::Lost
    }

    /// Before the core takes what makes it a group member or stops it: a host reports
    /// `CPB_EVENT_HOST_LOST` and drops what it holds of the group it hosted. False while the table of
    /// events has no room for that.
    pub(super) fn stop_hosting(&mut self) -> Result<bool, Failure> {
        if !self.is_group_host() {
            return Ok(true);
        }
        if !self.events.has_room(self.event_table) {
            return Ok(false);
        }
        self.report(Event::HostLost)?;
        self.former_host.stage = Stage::Lost;
        self.hosted = None;
        self.certificate = CertificateHeld::default();
        self.areas.erase_hosted();
        self.store.unqueue(self.store_table, |content| matches!(content, StoreContent::IssuedCertificate { .. }));
        // What is being sent, or waits to be, is of the host.
        self.transmit = None;
        self.clear_reply = None;
        self.step(SECTION_FORMER_HOST, here!());
        Ok(true)
    }

    /// The core holds the group state `held`, which names another host: a former host goes on as
    /// a group member of it. It forgets the sessions of earlier epochs, which only a host serves,
    /// hands the evidence it kept to the new host, and has the records of a host deleted.
    pub(super) fn go_on_as_member(&mut self, held: HeldGroup) {
        if self.former_host.stage != Stage::Lost {
            return;
        }
        self.former_host.stage = Stage::Deleting;
        for slot in 0..self.peer_table.len() {
            if self.peer_epoch(slot).is_some_and(|epoch| epoch != held.epoch) {
                self.forget_peer(slot);
            }
        }
        self.pass_evidence_on();
        self.drop_updates_before(u32::from(held.epoch));
        self.step(SECTION_FORMER_HOST, here!());
    }

    /// The next record of a host to delete, after those of the owner key updates; `None` for a core
    /// that has none, or while the record before it is being written.
    pub(super) fn next_host_deletion(&self) -> Option<StoreContent> {
        let issued = |content: &StoreContent| matches!(content, StoreContent::IssuedCertificate { .. });
        if !self.former_host.deletes() || self.store.holds(self.store_table, issued) {
            return None;
        }
        Some(self.next_kept_deletion().unwrap_or(if self.former_host.certificate_written {
            StoreContent::DeleteIssuedCertificate
        } else {
            StoreContent::DeleteFullGroupState
        }))
    }

    /// The record `content` of a host is deleted.
    pub(super) fn host_record_deleted(&mut self, content: StoreContent) {
        match content {
            StoreContent::DeleteIssuedCertificate => self.former_host.certificate_written = false,
            StoreContent::DeleteFullGroupState => self.former_host.stage = Stage::None,
            _ => {}
        }
    }
}
