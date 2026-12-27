// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! How the group members learn of a new host (format 7.4, 7.5, 11): from the host itself, in a
//! `HostLine`, which anyone may deliver and which needs no session.
//!
//! 1. A device that was not the host before the group state it hosts sends each other group member
//!    one `HostLine` with that member's line, once the first group state certificate it issues for
//!    the group state is written. A loss of power ends this: it is not begun again.
//! 2. A host answers the announcement of a session beside a line of another group state than its own, or
//!    without a line, which may be that of a former host, with a `HostLine`, once for each session, and
//!    with its addressed session announcement as ever. The `HostLine` goes first; while the host has
//!    issued no certificate for its group state, or holds only a group state of an epoch before that of
//!    the session, which the member could not check, it is owed to the session. It goes once the host has
//!    both, unless the member shows its line in the host's group state before.
//!    The member may discard the addressed announcement, as it does not know its host yet; once it
//!    announces the same session beside its line in the host's group state, the host sends it the
//!    same bytes again.
//!
//! What is owed is kept in memory alone. A member owed or sent a `HostLine` for its session is not
//! told a second time as one of the other group members of a new host. A device whose key the host
//! revokes or keeps as copied gets no `HostLine`. The messages are written one at a time as the
//! application polls them, so that no table limits their number.

use super::Core;
use super::failure::{Failure, here};
use super::host::{LONGEST_PATH, LinePath, decode_full_group_state, proven_line_at};
use super::log::KeyReference;
use super::peers::{GroupStateShown, HostLineAnswer, KeptAnswer, Peer};
use super::transmit::{Destination, Lending, TransportAddress};
use crate::codec::{AnnouncementWithLine, HostLine, KeyAbsenceProof, List, OWN_MINOR_VERSION, SliceWriter};
use crate::status::Status;

/// The section of the `HostLine`.
const SECTION_HOST_LINE: &core::ffi::CStr = c"format 7.4";

impl Core<'_> {
    /// Whether the host may tell others of the group state it hosts: it issued a group state
    /// certificate for it, whose record is written (format 6.7).
    pub(super) fn has_issued(&self) -> bool {
        self.hosted.is_some_and(|hosted| hosted.issued.is_some())
    }

    /// Host: whether the line of `message` is one of the group state the host holds. The numbers of the
    /// group states of every epoch begin anew, so that a number alone does not tell (format 6.1, 7.5).
    pub(super) fn is_line_of_hosted(&self, message: &AnnouncementWithLine<'_>) -> Result<bool, Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let shown = (message.group_state_epoch, message.group_state_number);
        Ok(shown == (held.state_epoch, held.group_state_number) && self.leads_to_root(&message.line)?)
    }

    /// Whether `peer` can check a `HostLine` of the group state held: it holds the Group of the epoch of
    /// its session alone, to which no update leads back (format 7.4).
    fn can_check_hosted(&self, peer: &Peer) -> bool {
        self.group.is_some_and(|held| peer.epoch <= held.state_epoch)
    }

    /// Host: the session held of `device` was announced: beside a line of the group state the host
    /// holds if `shows_hosted`, which ends what is owed and makes the host send again the addressed
    /// session announcement the device may have discarded. Otherwise a `HostLine` is owed, once for the
    /// session, unless the device has shown such a line in this session before.
    pub(super) fn note_group_state_shown(&mut self, device: KeyReference, shows_hosted: bool) {
        let Some(slot) = self.peer_slot(device.as_bytes()) else { return };
        let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else { return };
        if shows_hosted {
            peer.shown = GroupStateShown::Hosted;
            if peer.host_line == HostLineAnswer::Owed {
                peer.host_line = HostLineAnswer::NotOwed;
            }
            if peer.pipe.kept_answer == KeptAnswer::Kept {
                peer.pipe.kept_answer = KeptAnswer::Again;
            }
            return;
        }
        // The same announcement may come without its line after it: the device holds what it showed, and is
        // owed nothing any more.
        if peer.shown == GroupStateShown::Hosted {
            return;
        }
        peer.shown = GroupStateShown::Other;
        if peer.host_line == HostLineAnswer::NotOwed {
            peer.host_line = HostLineAnswer::Owed;
        }
    }

    /// Host: writes the `HostLine` owed to a session that did not show the group state of the host, if
    /// one is that can check it and the host issued its certificate, into the area of messages lent.
    pub(super) fn write_owed_host_line(&mut self) -> Result<Option<Lending>, Failure> {
        if !self.has_issued() {
            return Ok(None);
        }
        while let Some(slot) = self.peer_table.iter().position(|entry| {
            let owed = entry.peer.as_ref().filter(|peer| peer.host_line == HostLineAnswer::Owed);
            owed.is_some_and(|peer| self.can_check_hosted(peer))
        }) {
            let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) else { break };
            peer.host_line = HostLineAnswer::Sent;
            let device = peer.device;
            if let Some(line) = self.hosted_line_of(device.as_bytes()).filter(|line| self.may_tell(*line, device))
                && let Some(sent) = self.write_host_line_to(line, device)?
            {
                return Ok(Some(sent));
            }
        }
        Ok(None)
    }

    /// Host: writes the `HostLine` to the next group member still to be told of its new host, if
    /// any, into the area of messages lent.
    pub(super) fn write_next_host_line(&mut self) -> Result<Option<Lending>, Failure> {
        let Some(held) = self.group else { return Ok(None) };
        while let Some(line) = self.hosted.and_then(|hosted| hosted.untold_from) {
            let next = line.checked_add(1).filter(|next| *next < held.line_count);
            if let Some(hosted) = self.hosted.as_mut() {
                hosted.untold_from = next;
            }
            let device = self
                .hosted_key_index()
                .and_then(|index| index.key_of_line(line))
                .and_then(KeyReference::new)
                .ok_or_else(|| internal(here!()))?;
            if line != held.host
                && !self.told_by_session(device)
                && self.may_tell(line, device)
                && let Some(sent) = self.write_host_line_to(line, device)?
            {
                return Ok(Some(sent));
            }
        }
        Ok(None)
    }

    /// Whether the session the host holds of `device` leaves nothing to tell it now: it was sent its
    /// `HostLine` already, or it is one it could not check, which is owed to the session instead unless
    /// that showed the group state of the host.
    fn told_by_session(&self, device: KeyReference) -> bool {
        self.peer_slot(device.as_bytes())
            .and_then(|slot| self.peer_table.get(slot))
            .and_then(|entry| entry.peer.as_ref())
            .is_some_and(|peer| peer.host_line == HostLineAnswer::Sent || !self.can_check_hosted(peer))
    }

    /// Whether the host sends `device` of line `line` a `HostLine`: neither does its certificate
    /// revoke its key nor does it keep that key as copied (format 6.7, 7.3).
    fn may_tell(&self, line: u16, device: KeyReference) -> bool {
        !self.hosted_marks_of(line).1 && !self.is_copied(device)
    }

    /// Writes the `HostLine` of the group state the host holds with line `line` of it, that of
    /// `device`, into the area of messages lent: to that device, at the address of its last message
    /// if the host holds a session of it. The owner key updates from the epoch of its session go with
    /// it, or else those made on this device since the group copy it became the host from; a device of an
    /// epoch from which the host no longer holds them gets nothing (format 7.4).
    fn write_host_line_to(&mut self, line: u16, device: KeyReference) -> Result<Option<Lending>, Failure> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let hosted = self.hosted.ok_or_else(|| internal(here!()))?;
        let (suite, crypto) = self.group_crypto()?;
        let (address, epoch) = match self.peer_slot(device.as_bytes()) {
            Some(slot) => (self.latest_address(slot), self.peer_epoch(slot).ok_or_else(|| internal(here!()))?),
            None => (TransportAddress::EMPTY, self.last_epoch_not_hosted().unwrap_or(held.state_epoch)),
        };
        let Some(links) = self.links_from(epoch)? else { return Ok(None) };
        let full_record = self.areas.full_group_state.get(..hosted.record_length).ok_or_else(|| internal(here!()))?;
        let (_, full, _) = decode_full_group_state(full_record, &self.config).map_err(|_| internal(here!()))?;
        let mut host_path: LinePath = [0; LONGEST_PATH];
        let mut own_path: LinePath = [0; LONGEST_PATH];
        let own_line = proven_line_at(crypto, &full, line, &mut own_path)?;
        let message = HostLine {
            minor_version: OWN_MINOR_VERSION,
            owner_key_updates: List::empty(suite),
            group_state: full.group_state,
            host_line: proven_line_at(crypto, &full, held.host, &mut host_path)?,
            own_line: List::empty(suite),
            own_absence: KeyAbsenceProof { neighbors: List::empty(suite) },
            tail: &[],
        };
        let mut writer = SliceWriter::new(self.areas.message_out);
        message.encode_with_own_line(&own_line, suite, &mut writer).map_err(|_| internal(here!()))?;
        let written = writer.written();
        let (length, chain) = self.put_links_in_host_line(written, links)?;
        self.step(SECTION_HOST_LINE, here!());
        Ok(Some(Lending::with_chain((Destination::Device { device, address }, length), chain)))
    }
}

/// A defect of the core.
const fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_HOST_LINE, location)
}
