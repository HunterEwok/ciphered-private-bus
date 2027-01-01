// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The host after the group closure (format 6.6; `api.md` 7.1; goal 10): it takes no group state,
//! `HostLine`, packet or other step of the group any more, also after a restart, and issues no group
//! state certificate. It announces its sessions, answers the announcements of the group members and
//! sends each session of theirs, in the clear, the owner key updates it keeps from the epoch of that
//! session on and then the group closure; one of an epoch from which it keeps them no more gets an
//! update unavailable packet in place of these (format 9.8).

use super::Core;
use super::bootstrap_codes::{CodeCloseReason, OpenCodes};
use super::ending::{decode_group_closure, longest_group_closure};
use super::events::Event;
use super::failure::{Failure, here};
use super::kept::longest_kept_update;
use super::peers::Peer;
use super::store::{StoreContent, StoreQueue};
use super::transmit::{Destination, Lending};
use crate::codec::CipherSuite;
use crate::status::Status;

/// The section of the group closure at the host.
const SECTION_HOST_CLOSURE: &core::ffi::CStr = c"format 6.6";

/// The records of the new session: the boot count.
const SESSION_RECORDS: usize = 1;

/// Bytes of the longest message that a host of `members` lines sends in the clear after the group
/// closure with `suite`: an owner key update kept, or the group closure; 0 for a device that never
/// hosts.
#[must_use]
pub(super) fn longest_closing_message(suite: CipherSuite, members: u16) -> usize {
    if members == 0 { 0 } else { longest_kept_update(suite).max(longest_group_closure(suite)) }
}

/// Whether the host took the group closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Closure {
    /// It did not, or the device is no host.
    NotTaken,
    /// It did, and only brings group members that fell behind to the last epoch.
    Taken,
}

impl Core<'_> {
    /// Whether the core is the host after the group closure, also as its record is given back.
    pub(super) const fn is_closed(&self) -> bool {
        matches!(self.closure, Closure::Taken)
    }

    /// The device is the host after the group closure from here on, as it takes the group closure or as
    /// the record of it is given back: it drops what a host does only in a group that is open (format
    /// 6.6). That is the certificate it was making, what the group owner approved on it and it has not
    /// taken (format 11.3, 11.4), a group closure the group owner began on it, an owner key update that
    /// has not gone to all devices, which the sessions of group members behind get from it, and every
    /// admission request: no device is bootstrapped or admitted any more.
    pub(super) fn take_closure_as_host(&mut self) {
        self.closure = Closure::Taken;
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.draft = None;
            hosted.next_owed = false;
            // Also one whose record is being written: it is not issued.
            hosted.signed = None;
        }
        StoreQueue::unqueue(self.store_table, |content| matches!(content, StoreContent::IssuedCertificate { .. }));
        self.drop_approved();
        self.drop_closure_begun();
        self.management.update_to_send = None;
        self.delete_admission_requests();
    }

    /// The host goes on after the group closure, whose record is written: it closes its bootstrapping codes and
    /// reports them, reports `CPB_EVENT_GROUP_CLOSED`, drops what it does only in a group that is open, and begins a new
    /// session; each session of a group member it holds is owed the group closure. False while the
    /// tables have no room for that.
    pub(super) fn close_as_host(&mut self) -> Result<bool, Failure> {
        self.close_every_code(CodeCloseReason::Revoked);
        // A code that was used is told of once its admission request ended.
        self.delete_admission_requests();
        self.report_closed_codes()?;
        if OpenCodes::has_closed(self.code_table) {
            return Ok(false);
        }
        // It reports `CPB_EVENT_GROUP_CLOSED`; the largest boot count has no session after it, and the
        // core stops (format 13.2).
        let room = self.events.room(self.event_table);
        if room < self.events_before_session() || !StoreQueue::has_room(self.store_table, SESSION_RECORDS) {
            return Ok(false);
        }
        self.take_closure_as_host();
        self.report(Event::GroupClosed)?;
        for slot in 0..self.peer_table.len() {
            let from = self.peer_epoch(slot).and_then(|epoch| self.closing_from(epoch));
            if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
                peer.closing_from = from;
            }
        }
        self.step(SECTION_HOST_CLOSURE, here!());
        match self.begin_session() {
            Err(failure) if failure.status == Status::Stopped => Ok(true),
            begun => begun.map(|()| true),
        }
    }

    /// The epoch from which a session of `epoch` is sent the owner key updates and the group closure
    /// after them; `None` before the group closure.
    pub(super) fn closing_from(&self, epoch: u16) -> Option<u16> {
        self.is_closed().then_some(epoch)
    }

    /// Writes the next message of the host after the group closure to a session of a group member into
    /// the area of messages lent: an owner key update, the group closure, or an update unavailable
    /// packet.
    pub(super) fn write_next_closing(&mut self) -> Result<Option<Lending>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_HOST_CLOSURE, location);
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let owed = |peer: &Peer| peer.closing_from.filter(|_| !peer.marks.key_copied);
        for slot in 0..self.peer_table.len() {
            let Some(epoch) = self.peer_table.get(slot).and_then(|entry| entry.peer.as_ref()).and_then(owed) else {
                continue;
            };
            let last = epoch >= held.epoch;
            let message = if last {
                let record = self.group_records.group_closure.and_then(|length| self.areas.group_closure.get(..length));
                let record = record.ok_or_else(|| internal(here!()))?;
                Some(decode_group_closure(record, &self.config).map_err(|_| internal(here!()))?.1)
            } else {
                let served = self.served_epochs().among(
                    self.areas.group,
                    self.areas.kept_updates,
                    self.areas.hosted_groups,
                    &self.config,
                );
                served.update(epoch).map(|kept| kept.message)
            };
            let length = message.map(|message| {
                let place = self.areas.message_out.get_mut(..message.len())?;
                place.copy_from_slice(message);
                Some(message.len())
            });
            let address = self.latest_address(slot);
            let peer = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut());
            let peer = peer.ok_or_else(|| internal(here!()))?;
            // Nothing follows an update it keeps no more.
            peer.closing_from = if last || length.is_none() { None } else { epoch.checked_add(1) };
            let device = peer.device;
            if let Some(length) = length {
                let length = length.ok_or_else(|| internal(here!()))?;
                self.step(SECTION_HOST_CLOSURE, here!());
                return Ok(Some(Lending::outliving_session((Destination::Device { device, address }, length))));
            }
        }
        // The certificate a host owes each pipe it makes has no place after the group closure; a session
        // of an epoch the host cannot bring on gets this packet once its pipe is made (format 9.8).
        let behind = |peer: &Peer| peer.certificate_owed && !self.can_bring_from(peer.epoch);
        let Some(slot) = self.sending_slot(behind) else { return Ok(None) };
        Ok(self.write_update_unavailable(slot)?.map(Lending::whole))
    }
}
