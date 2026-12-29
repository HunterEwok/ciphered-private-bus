// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Copied keys (format 7.3, 9.14; `api.md` 5.3 and Appendix A.4).
//!
//! Evidence that the key of a device is copied is two session announcements of that device under
//! one boot count with different `session_key` fields, each signed with the device key. A group member
//! makes it from the session it holds and a second one of the same boot count, or takes it from
//! any device as a `CopiedKeyEvidence` message, or from the host in an evidence packet; it takes
//! only evidence about a key whose line it holds: its own, the host's, or that of a device whose
//! session it holds, and discards other evidence without checking it.
//!
//! The core keeps a slot for each copied key, `max_copied_keys` of them and one more for its own
//! key, which evidence about any other key never takes, and a place of
//! `held_evidence_room` bytes for each slot in its area of evidence, which holds the record of
//! the evidence whole, its header included, so that it is written and given back in its place.
//! The life of a slot at a group member:
//!
//! 1. Evidence about another device, made or taken from a device: its record is written; once it
//!    is stored, the core reports `CPB_EVENT_COPIED_KEY_EVIDENCE`, ends the pipe and the transfers
//!    with that device and takes nothing more from it; it then sends the evidence to the host,
//!    writes the record of the key reference alone, and deletes the record of the evidence.
//! 2. Evidence from the host, in an evidence packet: the record of the key reference is written
//!    at once, and the core then acts as above, without sending anything to the host.
//! 3. Evidence about its own key: its record is written, and once it is stored the core stops
//!    (format 9.8), also after a restart. An announcement under the own device key of the boot
//!    count of the own session with another `session_key`, or of a higher boot count, is such
//!    evidence together with the own announcement of that boot count; for a higher one the core
//!    first raises its boot count to it and announces a session with it (format 7.3), and it
//!    stops once that announcement is sent and the record is stored.
//!
//! A record that fails to be written frees its slot, and the evidence may come again.
//!
//! The host takes evidence about the key of any line of the group state it hosts, made or taken
//! from a device, and keeps its record: once it is stored, the host reports
//! `CPB_EVENT_COPIED_KEY_EVIDENCE`, ends the pipe and the transfers with that device, revokes its
//! line in the certificates it issues from then on, and after each certificate packet or group
//! state update packet sends the evidence to the receiver if it exchanges packets with that device
//! (format 9.14). After a restart the record given back revokes the line again.
//!
//! A host that keeps of a copied key only its key reference, from the time it was a group member,
//! revokes the line all the same, from its first certificate on, and sends no evidence: it has
//! none. Evidence about that key that comes later takes the slot of the reference and goes to the
//! members it concerns, though the line is revoked already; if its record fails to be written, the
//! reference stays.
//!
//! | Kind | Index | Form | Fields after `kind` (u16) and `form` (u16) | Length | Secret |
//! | --- | --- | --- | --- | --- | --- |
//! | `CPB_RECORD_COPIED_KEY_EVIDENCE` (9) | the slot | 1 | `cipher_suite` (u16) of the group; the `CopiedKeyEvidence` (format 7.3) as the core took or made it, its tail included | 6 + the evidence | no |
//! | `CPB_RECORD_COPIED_KEY_REFERENCE` (10) | the slot | 1 | `cipher_suite` (u16) of the group; `device`, Nh bytes, the key reference of the copied key | 6 + Nh | no |

use super::Core;
use super::events::Event;
use super::failure::{Failure, here};
use super::group::{self, TAIL_ALLOWANCE};
use super::log::KeyReference;
use super::messages::longest_copied_key_evidence;
use super::names::{RecordKind, Rule, StopReason};
use super::peers::{PeerPart, peer_part};
use super::receive::{Discard, MemberKey, Refusal};
use super::records::{RECORD_HEADER_LENGTH, RecordRefusal};
use super::session::{Announcing, held_group};
use super::store::{StoreContent, StoreQueue};
use super::transfers::EndReason;
use super::transmit::Destination;
use crate::codec::{
    AnnouncedSession, Announcement, AnyMessage, CipherSuite, CopiedKeyEvidence, Counter, Element,
    EvidencePacketContent, MESSAGE_HEADER_LENGTH, MessageKind, OWN_MAJOR_VERSION, OWN_MINOR_VERSION, PacketContent,
    Place, SessionAnnouncement, Sink, SliceWriter, label,
};
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::signed::verify_signed;
use crate::status::Status;

/// The section of copied key evidence.
const SECTION_EVIDENCE: &core::ffi::CStr = c"format 7.3";

/// The form of `CPB_RECORD_COPIED_KEY_EVIDENCE` that this library writes.
pub(crate) const EVIDENCE_FORM: u16 = 1;

/// The form of `CPB_RECORD_COPIED_KEY_REFERENCE` that this library writes.
pub(crate) const REFERENCE_FORM: u16 = 1;

/// Bytes of a cipher suite.
const SUITE_LENGTH: usize = 2;

/// Slots beside `max_copied_keys` for evidence about the own key, the last of the table: such
/// evidence always has its place, so that the device stops (format 7.3; goal 8).
pub(crate) const OWN_EVIDENCE_SLOTS: usize = 1;

/// Bytes of the fields of the two records before the evidence or the key reference: the header
/// and the cipher suite.
const FIXED_FIELDS: usize = RECORD_HEADER_LENGTH + SUITE_LENGTH;

/// The name of the record of the evidence in the places of its fields.
const EVIDENCE_RECORD: &str = "CopiedKeyEvidenceRecord";

/// The name of the record of the key reference in the places of its fields.
const REFERENCE_RECORD: &str = "CopiedKeyReferenceRecord";

/// Bytes of the place of one slot in the area of evidence for `suite`: the record of the longest
/// evidence of this minor version and [`TAIL_ALLOWANCE`] more (format 3.3, 13.4). Longer evidence
/// is not taken, and its log record names `CPB_CHECK_CAPACITY`.
#[must_use]
pub(crate) fn held_evidence_room(suite: CipherSuite) -> usize {
    FIXED_FIELDS.saturating_add(longest_copied_key_evidence(suite)).saturating_add(TAIL_ALLOWANCE)
}

/// Bytes of the longest record of a key reference.
pub(crate) const LONGEST_REFERENCE_RECORD: usize = FIXED_FIELDS + super::log::MAX_HASH_LENGTH;

/// Bytes of the record of a key reference of `suite`.
#[must_use]
pub(crate) fn reference_record_length(suite: CipherSuite) -> usize {
    FIXED_FIELDS.saturating_add(suite.lengths().hash)
}

/// One copied key the core keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopiedSlot {
    /// The key reference of the copied key; none in a free slot.
    device: KeyReference,
    /// Where the slot is in its life.
    state: CopiedState,
}

/// Where a slot is in its life (see the module).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CopiedState {
    /// No copied key.
    #[default]
    Free,
    /// The record of evidence about another device, `length` bytes in the place of the slot, is
    /// being written.
    StoringEvidence {
        /// The length of the record.
        length: usize,
        /// Whether the slot keeps the key reference already, which stays if the record fails.
        referenced: bool,
    },
    /// Writing that record failed: the evidence is kept, and the application is asked again.
    EvidenceNotStored {
        /// The length of the record.
        length: usize,
        /// Whether the slot keeps the key reference already.
        referenced: bool,
        /// Whether it waits for `cpb_core_handle_timeout` or a new session first.
        waits: bool,
    },
    /// The record of the key reference of evidence from the host is being written.
    StoringReference,
    /// Writing the record of a key reference failed, and the application is asked again.
    ReferenceNotStored {
        /// The length of the record of the evidence passed to the host; `None` for evidence from the host.
        passed: Option<usize>,
        /// Whether it waits for `cpb_core_handle_timeout` or a new session first.
        waits: bool,
    },
    /// Evidence about the own key waits for the own announcement of `boot_count`: the place of
    /// the slot holds the first `written` bytes of its record, up to the announcement received. Every
    /// session begun meanwhile has that boot count, until one is announced.
    AwaitingOwn {
        /// The boot count of the two announcements.
        boot_count: u32,
        /// The bytes of the record written.
        written: usize,
    },
    /// The evidence about the own key is whole, `length` bytes in the place of the slot, and its record
    /// is to be asked for: as the table of records has room, or once more after it failed.
    OwnWhole {
        /// The length of the record.
        length: usize,
        /// Whether it waits for `cpb_core_handle_timeout` or a new session first: the record failed.
        waits: bool,
    },
    /// The record of evidence about the own key, `length` bytes in the place of the slot, is
    /// being written.
    StoringOwn {
        /// The length of the record.
        length: usize,
    },
    /// Stored, to be reported and acted on once the table of events has room; then sent to the
    /// host if `to_host`.
    Acting {
        /// The length of the record of the evidence.
        length: usize,
        /// Whether the evidence goes to the host.
        to_host: bool,
    },
    /// Stored and acted on, to be sent to the host.
    ToHost {
        /// The length of the record of the evidence.
        length: usize,
        /// Whether it waits for an announcement of the host: evidence held since before a restart, or
        /// since the device was the host itself (format 7.3).
        waits: bool,
    },
    /// Sent to the host; the record of the key reference is being written.
    Passing {
        /// The length of the record of the evidence.
        length: usize,
    },
    /// Host: kept, with the line of the copied key revoked.
    HostKept {
        /// The length of the record.
        length: usize,
    },
    /// Both records were given back, or the evidence was passed to the host: the record of the
    /// evidence, of `length` bytes, is to be deleted, unless the core is the host of a line of
    /// that device.
    StaleEvidence {
        /// The length of the record of the evidence.
        length: usize,
        /// Whether it waits for `cpb_core_handle_timeout` or a new session first: the deletion failed.
        waits: bool,
    },
    /// The record of the evidence, of `length` bytes, is being deleted.
    Deleting {
        /// The length of the record of the evidence.
        length: usize,
    },
    /// Only the key reference is kept.
    Reference,
    /// Evidence about the own key, stored: the core stops.
    Own,
}

impl CopiedState {
    /// Whether the record of what it holds failed to be written, and waits to be asked for again.
    const fn waits(self) -> bool {
        matches!(
            self,
            Self::EvidenceNotStored { waits: true, .. }
                | Self::OwnWhole { waits: true, .. }
                | Self::ReferenceNotStored { waits: true, .. }
        )
    }

    /// Lets a write or a deletion that failed be asked for again.
    const fn retry(&mut self) {
        if let Self::EvidenceNotStored { waits, .. }
        | Self::OwnWhole { waits, .. }
        | Self::ReferenceNotStored { waits, .. }
        | Self::StaleEvidence { waits, .. } = self
        {
            *waits = false;
        }
    }
}

/// Whose key evidence is about, as the device that takes it sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum About {
    /// Its own key.
    Own,
    /// The key of the host or of a device whose session it holds.
    Held,
}

impl Core<'_> {
    /// Whether the core keeps the key of `device` as copied.
    pub(super) fn is_copied(&self, device: KeyReference) -> bool {
        device != KeyReference::NONE
            && self.copied_table.iter().any(|slot| slot.device == device && slot.state != CopiedState::Free)
    }

    /// The bytes of the place of slot `slot` in the area of evidence.
    fn evidence_place(&mut self, slot: usize) -> Option<&mut [u8]> {
        let stride = self.areas.evidence_stride;
        let start = stride.checked_mul(slot)?;
        self.areas.evidence.get_mut(start..start.checked_add(stride)?)
    }

    /// Takes the copied key evidence `evidence`, from the host in an evidence packet if
    /// `from_host`, as format 7.3 says: evidence about the own key stops the core once stored;
    /// evidence about the key of the host or of a device whose session the core holds is kept;
    /// any other is discarded without being checked.
    pub(super) fn take_copied_key_evidence(
        &mut self,
        evidence: &CopiedKeyEvidence<'_>,
        from_host: bool,
    ) -> Result<(), Refusal> {
        // The reader refused evidence of another suite than the group's (format 3.5).
        let device = self.reference(label::KEY_REFERENCE, evidence.device_key)?;
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_EVIDENCE, location).of(device));
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let hosting = self.hosted.is_some();
        let about = if device == own {
            About::Own
        } else if hosting {
            // The host takes evidence about the key of any line of its group state.
            if self.hosted_line_of(device.as_bytes()).is_none() {
                return Err(discard(Rule::LineNotHeld, here!()));
            }
            About::Held
        } else if self.held_host_reference()? == device || self.peer_slot(device.as_bytes()).is_some() {
            About::Held
        } else {
            return Err(discard(Rule::LineNotHeld, here!()));
        };
        let own_slot_taken = self
            .copied_table
            .get(self.own_copied_slot())
            .is_some_and(|slot| !matches!(slot.state, CopiedState::Free | CopiedState::AwaitingOwn { .. }));
        // The host takes evidence about a key whose reference alone it keeps, from the time it was
        // a group member, into the slot of that reference (format 7.3).
        let referenced = if hosting { self.referenced_slot(device) } else { None };
        // Evidence whose record failed is held whole already: the same key named once more asks for that
        // record at once.
        let not_stored = self.copied_table.iter().position(|entry| entry.device == device && entry.state.waits());
        let held_before = match about {
            _ if not_stored.is_some() => false,
            About::Own => own_slot_taken,
            About::Held if referenced.is_some() => self.copied_table.iter().enumerate().any(|(slot, entry)| {
                entry.device == device && entry.state != CopiedState::Free && Some(slot) != referenced
            }),
            About::Held => self.is_copied(device),
        };
        if held_before {
            return Err(discard(Rule::CopiedKey, here!()));
        }
        let (_, crypto) = self.group_crypto().map_err(|_| discard(Rule::None, here!()))?;
        check_evidence(crypto, self.areas.signature_content, evidence, device)
            .map_err(|rule| discard(rule, here!()))?;
        if let Some(slot) = not_stored {
            if let Some(entry) = self.copied_table.get_mut(slot) {
                entry.state.retry();
            }
            self.step(SECTION_EVIDENCE, here!());
            return Ok(());
        }
        match about {
            About::Own => self.keep_evidence(device, evidence, CopiedState::StoringOwn { length: 0 }, None),
            About::Held if from_host => self.keep_evidence(device, evidence, CopiedState::StoringReference, None),
            About::Held => self.keep_evidence(
                device,
                evidence,
                CopiedState::StoringEvidence { length: 0, referenced: referenced.is_some() },
                referenced,
            ),
        }
    }

    /// Has the writes and the deletions of records of copied keys that failed asked for again
    /// (`cpb_core_handle_timeout`, and when a session begins).
    pub(super) fn retry_evidence_records(&mut self) {
        for entry in self.copied_table.iter_mut() {
            entry.state.retry();
        }
    }

    /// Asks for the record of the evidence that slot `slot` holds whole, as the table of records has room; the
    /// slot is `asked` then.
    fn ask_for_evidence_record(&mut self, slot: usize, asked: CopiedState) {
        if self.queue_record(StoreContent::CopiedEvidence { slot }).is_ok()
            && let Some(entry) = self.copied_table.get_mut(slot)
        {
            entry.state = asked;
        }
    }

    /// At a stop: frees the slots of evidence about other keys whose record is not yet stored, but
    /// for the key reference one of them keeps.
    pub(super) fn drop_unstored_copies(&mut self) {
        for entry in self.copied_table.iter_mut() {
            match entry.state {
                CopiedState::StoringEvidence { referenced: true, .. }
                | CopiedState::EvidenceNotStored { referenced: true, .. } => entry.state = CopiedState::Reference,
                CopiedState::StoringEvidence { .. }
                | CopiedState::EvidenceNotStored { .. }
                | CopiedState::StoringReference
                | CopiedState::ReferenceNotStored { passed: None, .. } => *entry = CopiedSlot::default(),
                _ => {}
            }
        }
    }

    /// The slot that keeps of `device` its key reference and nothing else.
    fn referenced_slot(&self, device: KeyReference) -> Option<usize> {
        self.copied_table.iter().position(|slot| slot.device == device && slot.state == CopiedState::Reference)
    }

    /// Takes the evidence of an evidence packet from the host (format 9.14): as format 7.3 says,
    /// without sending it back to the host.
    pub(super) fn take_evidence_packet(&mut self, evidence: &CopiedKeyEvidence<'_>) -> Result<(), Refusal> {
        self.take_copied_key_evidence(evidence, true)
    }

    /// Makes copied key evidence from the announcement held of the session in peer slot `slot`
    /// and `announcement`, of the same device and boot count with another `session_key`, both
    /// checked with the key `member_key` over the Group held (format 7.3), and keeps it: the
    /// message is taken as the evidence it makes, not as a session.
    pub(super) fn evidence_from_sessions(
        &mut self,
        slot: usize,
        device: KeyReference,
        announcement: &Announcement<'_>,
        member_key: MemberKey<'_>,
    ) -> Result<(), Refusal> {
        self.make_evidence(slot, device, announcement, member_key)
    }

    /// Takes `announcement`, which names the own device `own` (format 7.3): one of the own
    /// session or an earlier one is discarded; one that verifies with the own device key and has
    /// the boot count of the own session with another `session_key`, or a higher boot count, is
    /// held as the first half of evidence about the own key, and a higher boot count raises the
    /// own one to it with a new session: the message is taken as that evidence.
    pub(super) fn take_own_announcement(
        &mut self,
        announcement: &Announcement<'_>,
        own: KeyReference,
    ) -> Result<(), Refusal> {
        self.hold_own_announcement(announcement, own)
    }

    /// The work of [`Self::take_own_announcement`].
    fn hold_own_announcement(&mut self, announcement: &Announcement<'_>, own: KeyReference) -> Result<(), Refusal> {
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_EVIDENCE, location).of(own));
        // The signature is checked over the Group of its epoch: the one held or, for a host, an earlier
        // one it serves (format 7.1).
        if self.served_groups().group(announcement.epoch())?.is_none() {
            return Err(discard(Rule::Epoch, here!()));
        }
        if !self.announcement_verifies(announcement, MemberKey::Own)? {
            return Err(discard(Rule::Signature, here!()));
        }
        let boot_count = announcement.boot_count();
        let received = self.reference(label::SESSION_REFERENCE, announcement.session_key())?;
        // A session whose boot count could not be written is none; a higher boot count is raised to then too.
        let own_boot_count = self.session.map_or(self.boot_count, |session| session.boot_count);
        match boot_count.cmp(&own_boot_count) {
            core::cmp::Ordering::Less => return Err(discard(Rule::Session, here!())),
            // The own announcement come back, or one of a session that has ended.
            core::cmp::Ordering::Equal if self.session.is_none_or(|session| received == session.reference) => {
                return Err(discard(Rule::Session, here!()));
            }
            _ => {}
        }
        if self.session.is_none() && self.awaited_boot_count().is_some() {
            // The evidence is held, and the boot count it waits for could not be written: once more.
            return if self.begin_session_if_possible()? { Ok(()) } else { Err(discard(Rule::Capacity, here!())) };
        }
        if self.copied_table.iter().any(|slot| slot.device == own && slot.state != CopiedState::Free) {
            return Err(discard(Rule::CopiedKey, here!()));
        }
        let capacity = || Refusal::Discard(Discard::new(Rule::Capacity, SECTION_EVIDENCE, here!()).of(own));
        let slot = self.own_copied_slot();
        let Ok(written) = self.write_own_evidence_start(slot, announcement) else { return Err(capacity()) };
        // The own half follows once its session is announced: evidence that could not be held
        // whole is refused now, before anything changes.
        let whole = written.checked_add(self.own_evidence_rest()?);
        if whole.is_none_or(|whole| whole > self.areas.evidence_stride) {
            return Err(capacity());
        }
        let entry = self.copied_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        *entry = CopiedSlot { device: own, state: CopiedState::AwaitingOwn { boot_count, written } };
        // The boot count is raised to that of the announcement, and a session announced with it (format
        // 7.3): the next session takes the boot count the evidence waits for.
        if boot_count > own_boot_count {
            match self.begin_session_if_possible() {
                Ok(true) => {}
                begun => {
                    self.free_own_slot();
                    return Err(begun.map_or_else(Refusal::from, |_| capacity()));
                }
            }
        }
        self.step(SECTION_EVIDENCE, here!());
        Ok(self.complete_own_evidence()?)
    }

    /// The boot count of the own session that evidence about the own key waits for, if no session was
    /// announced with it yet: the next session takes it too, so that the evidence is made whichever
    /// session is the first to be announced.
    pub(super) fn awaited_boot_count(&self) -> Option<u32> {
        let CopiedState::AwaitingOwn { boot_count, .. } = self.copied_table.get(self.own_copied_slot())?.state else {
            return None;
        };
        let announced = self.session.is_some_and(|session| {
            session.boot_count == boot_count && matches!(session.announcing, Announcing::Made { .. })
        });
        (!announced).then_some(boot_count)
    }

    /// The own session ends: evidence about the own key that waits for its `SessionAnnouncement` goes if
    /// the session was announced as that of a new device alone, since no other session takes its boot count.
    pub(super) fn end_awaited_session(&mut self) {
        let awaits = self
            .copied_table
            .get(self.own_copied_slot())
            .is_some_and(|slot| matches!(slot.state, CopiedState::AwaitingOwn { .. }));
        if awaits && self.awaited_boot_count().is_none() {
            self.free_own_slot();
        }
    }

    /// Frees the slot of evidence about the own key.
    fn free_own_slot(&mut self) {
        let slot = self.own_copied_slot();
        if let Some(entry) = self.copied_table.get_mut(slot) {
            *entry = CopiedSlot::default();
        }
    }

    /// Writes into the place of slot `slot` the record of evidence about the own key up to the
    /// first announcement, `received`; the header of the evidence is written once its length is
    /// known. Gives the bytes written.
    fn write_own_evidence_start(&mut self, slot: usize, received: &Announcement<'_>) -> Result<usize, Failure> {
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let kind = u16::try_from(RecordKind::CopiedKeyEvidence.value()).map_err(|_| internal(here!()))?;
        let config = self.config;
        let served = self.served_epochs();
        let areas = &mut self.areas;
        let group = served
            .among(areas.group, areas.kept_updates, areas.hosted_groups, &config)
            .group(received.epoch())?
            .ok_or_else(|| internal(here!()))?;
        let device_key = areas.device_public.get(..suite.lengths().device_key).ok_or_else(|| internal(here!()))?;
        let stride = areas.evidence_stride;
        let place = stride
            .checked_mul(slot)
            .and_then(|start| areas.evidence.get_mut(start..start.checked_add(stride)?))
            .ok_or_else(|| internal(here!()))?;
        let mut writer = SliceWriter::new(place);
        let header = [0; MESSAGE_HEADER_LENGTH];
        let parts: [(&[u8], &'static str); 6] = [
            (&kind.to_be_bytes(), "kind"),
            (&EVIDENCE_FORM.to_be_bytes(), "form"),
            (&suite.value().to_be_bytes(), "cipher_suite"),
            (&header, "header"),
            (&suite.value().to_be_bytes(), "evidence_cipher_suite"),
            (device_key, "device_key"),
        ];
        for (bytes, field) in parts {
            writer.put(bytes, place_of(field)).map_err(|_| internal(here!()))?;
        }
        group.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        received.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        Ok(writer.written())
    }

    /// The bytes the own half of evidence about the own key takes: the Group held and the own
    /// announcement, which has no tail (format 7.3).
    fn own_evidence_rest(&self) -> Result<usize, Failure> {
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let lengths = suite.lengths();
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let group = held_group(self.areas.group, self.group_records.group, &self.config)?;
        let announcement = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: own.as_bytes(),
            session_key: self.areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?,
            boot_count: 0,
            tail: &[],
            device_signature: self
                .areas
                .session_signature
                .get(..lengths.device_signature)
                .ok_or_else(|| internal(here!()))?,
        };
        let mut counter = Counter::new();
        group.write(suite, &mut counter).map_err(|_| internal(here!()))?;
        announcement.write(suite, &mut counter).map_err(|_| internal(here!()))?;
        Ok(counter.total())
    }

    /// Completes the record of evidence about the own key in slot `slot`, whose first `written`
    /// bytes are written, with the own announcement made: the Group held, the announcement and
    /// the header of the evidence. Gives the length of the record.
    fn finish_own_evidence(&mut self, slot: usize, written: usize) -> Result<usize, Failure> {
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let lengths = suite.lengths();
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let config = self.config;
        let records = self.group_records;
        let areas = &mut self.areas;
        let group = held_group(areas.group, records.group, &config)?;
        let announcement = SessionAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            epoch: group.epoch,
            device: own.as_bytes(),
            session_key: areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?,
            boot_count: session.boot_count,
            tail: &[],
            device_signature: areas
                .session_signature
                .get(..lengths.device_signature)
                .ok_or_else(|| internal(here!()))?,
        };
        let stride = areas.evidence_stride;
        let place = stride
            .checked_mul(slot)
            .and_then(|start| areas.evidence.get_mut(start..start.checked_add(stride)?))
            .ok_or_else(|| internal(here!()))?;
        let (front, rest) = place.split_at_mut_checked(written).ok_or_else(|| internal(here!()))?;
        let mut writer = SliceWriter::new(rest);
        group.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        announcement.write(suite, &mut writer).map_err(|_| internal(here!()))?;
        let total = written.checked_add(writer.written()).ok_or_else(|| internal(here!()))?;
        // The length of the evidence counts the bytes after its `length` field (format 3.1).
        let after_length = total.checked_sub(FIXED_FIELDS.saturating_add(MESSAGE_HEADER_LENGTH));
        let length = after_length.and_then(|length| u32::try_from(length).ok()).ok_or_else(|| internal(here!()))?;
        let header = front
            .get_mut(FIXED_FIELDS..FIXED_FIELDS.saturating_add(MESSAGE_HEADER_LENGTH))
            .ok_or_else(|| internal(here!()))?;
        let mut header_writer = SliceWriter::new(header);
        let fields: [(&[u8], &'static str); 4] = [
            (&[OWN_MAJOR_VERSION], "major_version"),
            (&[OWN_MINOR_VERSION], "minor_version"),
            (&[MessageKind::CopiedKeyEvidence.value()], "kind"),
            (&length.to_be_bytes(), "length"),
        ];
        for (bytes, field) in fields {
            header_writer.put(bytes, place_of(field)).map_err(|_| internal(here!()))?;
        }
        // The record is read back as a message before it is kept.
        let message = place.get(FIXED_FIELDS..total).ok_or_else(|| internal(here!()))?;
        match AnyMessage::decode(message, suite) {
            Ok(AnyMessage::CopiedKeyEvidence(_)) => Ok(total),
            _ => Err(internal(here!())),
        }
    }

    /// Writes the evidence of [`Self::evidence_from_sessions`] into a free slot and keeps it.
    fn make_evidence(
        &mut self,
        slot: usize,
        device: KeyReference,
        announcement: &Announcement<'_>,
        member_key: MemberKey<'_>,
    ) -> Result<(), Refusal> {
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let suite = held.suite;
        let capacity = || Refusal::Discard(Discard::new(Rule::Capacity, SECTION_EVIDENCE, here!()).of(device));
        let Some(place) = self.free_copied_slot() else { return Err(capacity()) };
        let length = self
            .peer_table
            .get(slot)
            .and_then(|entry| entry.peer.as_ref())
            .map(|peer| peer.announcement_length)
            .ok_or_else(|| internal(here!()))?;
        let hosted_length = self.hosted.map(|hosted| hosted.record_length);
        let config = self.config;
        let records = self.group_records;
        let served = self.served_epochs();
        let areas = &mut self.areas;
        let held_bytes = peer_part(areas.peer_bytes, suite, slot, PeerPart::Announcement { length })
            .ok_or_else(|| internal(here!()))?;
        let first = match AnyMessage::decode(held_bytes, suite) {
            Ok(AnyMessage::SessionAnnouncement(session)) => Announcement::Session(session),
            Ok(AnyMessage::AddressedSessionAnnouncement(addressed)) => Announcement::Addressed(addressed),
            _ => return Err(internal(here!()).into()),
        };
        // Each of the two stands beside the Group it is signed over; a device keeps its key in every
        // epoch (format 7.3).
        let served = served.among(areas.group, areas.kept_updates, areas.hosted_groups, &config);
        let (Some(first_group), Some(second_group)) =
            (served.group(first.epoch())?, served.group(announcement.epoch())?)
        else {
            return Err(Discard::new(Rule::Epoch, SECTION_EVIDENCE, here!()).of(device).into());
        };
        let host_line;
        let hosted;
        let device_key = match member_key {
            MemberKey::Given(key) => key,
            MemberKey::Own => return Err(internal(here!()).into()),
            MemberKey::HostLine => {
                let bytes = records.host_line.and_then(|length| areas.host_line.get(..length));
                let bytes = bytes.ok_or_else(|| internal(here!()))?;
                host_line = group::decode_host_line(bytes, &config).map_err(|_| internal(here!()))?.line;
                host_line.line.line.member_key
            }
            MemberKey::Hosted(line_index) => {
                let bytes = hosted_length.and_then(|length| areas.full_group_state.get(..length));
                let bytes = bytes.ok_or_else(|| internal(here!()))?;
                let (_, full, _) =
                    super::host::decode_full_group_state(bytes, &config).map_err(|_| internal(here!()))?;
                hosted = super::host::line_at(&full, line_index).ok_or_else(|| internal(here!()))?;
                hosted.member_key
            }
        };
        let evidence = CopiedKeyEvidence {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            device_key,
            first: AnnouncedSession { group: first_group, announcement: first },
            second: AnnouncedSession { group: second_group, announcement: *announcement },
            tail: &[],
        };
        let stride = areas.evidence_stride;
        let target = stride
            .checked_mul(place)
            .and_then(|start| areas.evidence.get_mut(start..start.checked_add(stride)?))
            .ok_or_else(|| internal(here!()))?;
        let Ok(length) = write_evidence_record(&evidence, suite, target) else { return Err(capacity()) };
        self.queue_copied(place, device, CopiedState::StoringEvidence { length, referenced: false })
    }

    /// The former host owes the evidence it kept to the host after it, as a group member does (format
    /// 7.3).
    pub(super) fn pass_evidence_on(&mut self) {
        for entry in self.copied_table.iter_mut() {
            if let CopiedState::HostKept { length } = entry.state {
                entry.state = CopiedState::ToHost { length, waits: true };
            }
        }
    }

    /// The core took an announcement of the host of the group state it holds: the evidence it has not
    /// sent to a host yet is sent to that one (format 7.3).
    pub(super) fn owe_evidence_to_host(&mut self) {
        for entry in self.copied_table.iter_mut() {
            if let CopiedState::ToHost { waits, .. } = &mut entry.state {
                *waits = false;
            }
        }
    }

    /// The place of slot `slot`, which the plan of the memory always gives.
    fn evidence_place_ref(&mut self, slot: usize) -> Result<&mut [u8], Failure> {
        self.evidence_place(slot).ok_or_else(|| internal(here!()))
    }

    /// The first free slot for evidence about another device.
    fn free_copied_slot(&self) -> Option<usize> {
        let own = self.own_copied_slot();
        self.copied_table.iter().take(own).position(|slot| slot.state == CopiedState::Free)
    }

    /// The other device whose key slot `slot` keeps as copied, by evidence or by its key reference
    /// alone; none in a free slot and in that of the own key.
    pub(super) fn copied_device(&self, slot: usize) -> Option<KeyReference> {
        let entry = self.copied_table.get(slot).filter(|_| slot != self.own_copied_slot())?;
        (entry.state != CopiedState::Free).then_some(entry.device)
    }

    /// The slot of evidence about the own key: the last.
    pub(super) fn own_copied_slot(&self) -> usize {
        self.copied_table.len().saturating_sub(OWN_EVIDENCE_SLOTS)
    }

    /// Keeps `evidence` about `device` in a free slot, beginning with `state`.
    fn keep_evidence(
        &mut self,
        device: KeyReference,
        evidence: &CopiedKeyEvidence<'_>,
        state: CopiedState,
        slot: Option<usize>,
    ) -> Result<(), Refusal> {
        let suite = self.group.ok_or_else(|| internal(here!()))?.suite;
        let capacity = || Refusal::Discard(Discard::new(Rule::Capacity, SECTION_EVIDENCE, here!()).of(device));
        // Evidence about the own key has its own slot, also while that slot waits for the own
        // announcement that would complete evidence made of one received (format 7.3).
        let slot = match slot {
            Some(slot) => slot,
            None if matches!(state, CopiedState::StoringOwn { .. }) => self.own_copied_slot(),
            None => self.free_copied_slot().ok_or_else(capacity)?,
        };
        // A member keeps of evidence from the host only the key reference: no tail matters.
        if state == CopiedState::StoringReference {
            return self.queue_copied(slot, device, state);
        }
        // Evidence with a tail longer than the place of a slot holds is not taken, and leaves what the place
        // holds as it is.
        let mut counter = Counter::new();
        evidence.write(suite, &mut counter).map_err(|_| internal(here!()))?;
        let whole = FIXED_FIELDS.checked_add(counter.total());
        if whole.is_none_or(|whole| whole > self.areas.evidence_stride) {
            return Err(capacity());
        }
        let Ok(length) = write_evidence_record(evidence, suite, self.evidence_place_ref(slot)?) else {
            return Err(capacity());
        };
        let state = match state {
            CopiedState::StoringEvidence { referenced, .. } => CopiedState::StoringEvidence { length, referenced },
            CopiedState::StoringOwn { .. } => {
                // The place may have held the half that waited for the own announcement.
                let entry = self.copied_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
                *entry = CopiedSlot { device, state: CopiedState::OwnWhole { length, waits: false } };
                self.step(SECTION_EVIDENCE, here!());
                return Ok(());
            }
            other => other,
        };
        self.queue_copied(slot, device, state)
    }

    /// Notes `device` in slot `slot` as `state` and queues the record that state writes.
    fn queue_copied(&mut self, slot: usize, device: KeyReference, state: CopiedState) -> Result<(), Refusal> {
        let content = match state {
            CopiedState::StoringReference => StoreContent::CopiedReference { slot },
            _ => StoreContent::CopiedEvidence { slot },
        };
        if self.queue_record(content).is_err() {
            return Err(Discard::new(Rule::Capacity, SECTION_EVIDENCE, here!()).of(device).into());
        }
        let entry = self.copied_table.get_mut(slot).ok_or_else(|| internal(here!()))?;
        *entry = CopiedSlot { device, state };
        self.step(SECTION_EVIDENCE, here!());
        Ok(())
    }

    /// Takes the confirmation of a record of slot `slot`: `content` says which.
    pub(super) fn copied_record_stored(&mut self, content: StoreContent, written: bool) {
        let (StoreContent::CopiedEvidence { slot }
        | StoreContent::CopiedReference { slot }
        | StoreContent::DeleteCopiedEvidence { slot }) = content
        else {
            return;
        };
        let Some(entry) = self.copied_table.get_mut(slot) else { return };
        entry.state = match (entry.state, written) {
            (CopiedState::StoringEvidence { length, .. }, true) => CopiedState::Acting { length, to_host: true },
            (CopiedState::StoringReference, true) => CopiedState::Acting { length: 0, to_host: false },
            (CopiedState::StoringOwn { .. }, true) => CopiedState::Own,
            (CopiedState::Deleting { .. }, true) => CopiedState::Reference,
            (CopiedState::Deleting { length }, false) => CopiedState::StaleEvidence { length, waits: true },
            // The evidence stays in its place, and its record is asked for again (`api.md` 5.2).
            (CopiedState::StoringEvidence { length, referenced }, false) => {
                CopiedState::EvidenceNotStored { length, referenced, waits: true }
            }
            (CopiedState::StoringOwn { length }, false) => CopiedState::OwnWhole { length, waits: true },
            (CopiedState::StoringReference, false) => CopiedState::ReferenceNotStored { passed: None, waits: true },
            // The key reference is kept; the record of the evidence goes.
            (CopiedState::Passing { length }, true) => CopiedState::StaleEvidence { length, waits: false },
            (CopiedState::Passing { length }, false) => {
                CopiedState::ReferenceNotStored { passed: Some(length), waits: true }
            }
            (state, _) => state,
        };
        if entry.state == CopiedState::Free {
            *entry = CopiedSlot::default();
        }
    }

    /// Acts on the evidence stored, once the table of events has room: the core stops on evidence
    /// about its own key; for another device it reports `CPB_EVENT_COPIED_KEY_EVIDENCE` and ends
    /// the pipe and the transfers with that device. A record of evidence passed to the host is
    /// deleted.
    pub(super) fn advance_copied(&mut self) -> Result<(), Failure> {
        for slot in 0..self.copied_table.len() {
            let Some(entry) = self.copied_table.get(slot).copied() else { continue };
            match entry.state {
                CopiedState::EvidenceNotStored { length, referenced, waits: false } => {
                    self.ask_for_evidence_record(slot, CopiedState::StoringEvidence { length, referenced });
                }
                CopiedState::OwnWhole { length, waits: false } => {
                    self.ask_for_evidence_record(slot, CopiedState::StoringOwn { length });
                }
                // The own announcement that completes the evidence is sent whole before the core
                // stops.
                CopiedState::Own
                    if self.events.has_room(self.event_table)
                        && !matches!(self.phase, super::Phase::Stopped(_))
                        && self.transmit.is_none()
                        && !self
                            .session
                            .is_some_and(|session| session.announcing == Announcing::Made { queued: true }) =>
                {
                    return self.stop(StopReason::OwnKeyCopied);
                }
                CopiedState::Acting { length, to_host } if self.events.has_room(self.event_table) => {
                    self.report(Event::CopiedKeyEvidence { device: entry.device })?;
                    self.drop_copied_session(entry.device);
                    self.delete_requests_of_copied_keys();
                    // A device that left the place of the host by an owner key update knows no other host
                    // yet (format 11.6).
                    let waits = self.group.is_some_and(|held| held.names_itself_host());
                    let state = if to_host { CopiedState::ToHost { length, waits } } else { CopiedState::Reference };
                    if let Some(entry) = self.copied_table.get_mut(slot) {
                        entry.state = state;
                    }
                }
                // The host keeps the evidence it takes or is given back, and revokes the line.
                CopiedState::ToHost { length, .. } if self.hosted.is_some() => {
                    self.host_keeps(slot, entry.device, length)?;
                }
                // The host keeps evidence about a line of its group state that it passed to an
                // earlier host as a group member.
                CopiedState::StaleEvidence { length, .. }
                    if self.hosted.is_some() && self.hosted_line_of(entry.device.as_bytes()).is_some() =>
                {
                    self.host_keeps(slot, entry.device, length)?;
                }
                // The group owner removed the device: the host keeps its key reference alone, as of any
                // device its group state does not name.
                CopiedState::HostKept { length }
                    if self.hosted.is_some() && self.hosted_line_of(entry.device.as_bytes()).is_none() =>
                {
                    self.host_keeps(slot, entry.device, length)?;
                }
                // The host revokes the line of a key it keeps as copied also when it has the key
                // reference alone.
                CopiedState::Reference if self.hosted.is_some() => {
                    if let Some(line) = self.hosted_line_of(entry.device.as_bytes()) {
                        self.revoke_copied_line(line)?;
                    }
                }
                CopiedState::ReferenceNotStored { passed, waits: false }
                    if self.queue_record(StoreContent::CopiedReference { slot }).is_ok() =>
                {
                    if let Some(entry) = self.copied_table.get_mut(slot) {
                        entry.state =
                            passed.map_or(CopiedState::StoringReference, |length| CopiedState::Passing { length });
                    }
                }
                CopiedState::StaleEvidence { length, waits: false }
                    if self.queue_record(StoreContent::DeleteCopiedEvidence { slot }).is_ok() =>
                {
                    if let Some(entry) = self.copied_table.get_mut(slot) {
                        entry.state = CopiedState::Deleting { length };
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Host: keeps the evidence of slot `slot` about `device`, `length` bytes: ends the pipe and the
    /// transfers with that device and revokes its line, and owes the evidence to the sessions it
    /// holds: those that have the certificate that revokes the line already get it at once, the
    /// others after that certificate (format 9.14); the record of a device the group state no longer
    /// names is deleted once the record of its key reference is written, as on a group member that
    /// passed the evidence on, so that the key stays copied after the next start too.
    fn host_keeps(&mut self, slot: usize, device: KeyReference, length: usize) -> Result<(), Failure> {
        if self.hosted_line_of(device.as_bytes()).is_none() && !StoreQueue::has_room(self.store_table, 1) {
            return Ok(());
        }
        self.drop_copied_session(device);
        // The host keeps the evidence while the device is in the group (`api.md` A.4).
        let state = if let Some(line) = self.hosted_line_of(device.as_bytes()) {
            self.revoke_copied_line(line)?;
            for entry in self.peer_table.iter_mut() {
                // A device it bootstrapped exchanges packets with no group member before a group state names it.
                if let Some(peer) = entry.peer.as_mut().filter(|peer| peer.is_named_with_keys()) {
                    peer.evidence_from = Some(peer.evidence_from.map_or(slot, |from| from.min(slot)));
                }
            }
            CopiedState::HostKept { length }
        } else {
            self.queue_record(StoreContent::CopiedReference { slot })?;
            CopiedState::Passing { length }
        };
        if let Some(entry) = self.copied_table.get_mut(slot) {
            entry.state = state;
        }
        self.step(SECTION_EVIDENCE, here!());
        Ok(())
    }

    /// Host: writes the next evidence packet owed into the area of messages lent (format 9.14):
    /// after a certificate, to its receiver, about each line the certificate revokes whose key
    /// the host keeps as copied and that the receiver exchanges packets with.
    pub(super) fn write_evidence_packet(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let Some(hosted) = self.hosted else { return Ok(None) };
        let Some(issued) = hosted.issued else { return Ok(None) };
        let (suite, crypto) = self.group_crypto()?;
        let held = self.group.ok_or_else(|| internal(here!()))?;
        while let Some(peer_slot) = self.sending_slot(|peer| peer.evidence_from.is_some()) {
            let peer = self.peer_table.get(peer_slot).and_then(|entry| entry.peer.as_ref());
            let (start, receiver) =
                peer.and_then(|peer| Some((peer.evidence_from?, peer.device))).ok_or_else(|| internal(here!()))?;
            // The receiver's line is the one of its key in the group state hosted. A device the host
            // bootstrapped, which that group state does not name, is owed no evidence: it exchanges packets
            // with no group member (format 9.4, 9.14).
            let next = match self.hosted_line_of(receiver.as_bytes()) {
                Some(line) => self.next_evidence_for(start, line, held.host, issued.record_length, suite)?,
                None => None,
            };
            let peer = self.peer_table.get_mut(peer_slot).and_then(|entry| entry.peer.as_mut());
            let peer = peer.ok_or_else(|| internal(here!()))?;
            let Some((slot, length)) = next else {
                peer.evidence_from = None;
                continue;
            };
            let device = peer.device;
            let address = self.latest_address(peer_slot);
            let peer = self.peer_table.get_mut(peer_slot).and_then(|entry| entry.peer.as_mut());
            let keys = peer.and_then(|peer| peer.pipe.keys.as_mut()).ok_or_else(|| internal(here!()))?;
            let stride = self.areas.evidence_stride;
            let message = stride
                .checked_mul(slot)
                .and_then(|start| self.areas.evidence.get(start.checked_add(FIXED_FIELDS)?..start.checked_add(length)?))
                .ok_or_else(|| internal(here!()))?;
            let Ok(AnyMessage::CopiedKeyEvidence(evidence)) = AnyMessage::decode(message, suite) else {
                return Err(internal(here!()));
            };
            let content = PacketContent::Evidence(EvidencePacketContent { evidence });
            let sealed = super::packets::seal_into(crypto, suite, keys, &content, self.areas.message_out)
                .map_err(|_| internal(here!()))?;
            if sealed.is_some()
                && let Some(peer) = self.peer_table.get_mut(peer_slot).and_then(|entry| entry.peer.as_mut())
            {
                peer.evidence_from = slot.checked_add(1);
            }
            return self.sent_or_renewed(sealed, device, address, c"format 9.14");
        }
        Ok(None)
    }

    /// Host: the first slot from `start` on whose evidence goes to the receiver at line
    /// `receiver_line`: kept, about a line revoked in the certificate issued, of
    /// `certificate_length` bytes, other than the receiver's and the host's `host_line`, that the
    /// receiver exchanges packets with. Gives the slot and the length of its record.
    fn next_evidence_for(
        &self,
        start: usize,
        receiver_line: u16,
        host_line: u16,
        certificate_length: usize,
        suite: CipherSuite,
    ) -> Result<Option<(usize, usize)>, Failure> {
        let record = self.areas.issued_certificate.get(..certificate_length).ok_or_else(|| internal(here!()))?;
        let message = record.get(group::with_header(0)..).ok_or_else(|| internal(here!()))?;
        let Ok(AnyMessage::GroupStateCertificate(certificate)) = AnyMessage::decode(message, suite) else {
            return Err(internal(here!()));
        };
        let full = self.hosted_full_group_state()?.ok_or_else(|| internal(here!()))?;
        let receiver = super::host::line_at(&full, receiver_line).ok_or_else(|| internal(here!()))?;
        for (slot, entry) in self.copied_table.iter().enumerate().skip(start) {
            let CopiedState::HostKept { length } = entry.state else { continue };
            let Some(line_index) = self.hosted_line_of(entry.device.as_bytes()) else { continue };
            if line_index == receiver_line || line_index == host_line || !certificate.revoked.contains(line_index) {
                continue;
            }
            let copied = super::host::line_at(&full, line_index).ok_or_else(|| internal(here!()))?;
            if receiver.permissions.contains(line_index) || copied.permissions.contains(receiver_line) {
                return Ok(Some((slot, length)));
            }
        }
        Ok(None)
    }

    /// Completes the evidence about the own key that waits for the own announcement, if that is signed
    /// now: from then on it needs neither the session nor the Group held. Its record is asked for as the
    /// table of records has room.
    pub(super) fn complete_own_evidence(&mut self) -> Result<(), Failure> {
        let slot = self.own_copied_slot();
        let Some(CopiedState::AwaitingOwn { boot_count, written }) = self.copied_table.get(slot).map(|slot| slot.state)
        else {
            return Ok(());
        };
        if self.session.is_none_or(|session| session.boot_count != boot_count) || !self.own_announcement_is_signed() {
            return Ok(());
        }
        let length = self.finish_own_evidence(slot, written)?;
        if let Some(entry) = self.copied_table.get_mut(slot) {
            entry.state = CopiedState::OwnWhole { length, waits: false };
        }
        self.step(SECTION_EVIDENCE, here!());
        Ok(())
    }

    /// Ends the pipe and the transfers with `device` and marks its session, if the core holds
    /// one, as that of a copied key: the core takes nothing more from it and sends it nothing (format 7.3).
    /// It stays in the list of devices with nothing of its session to show.
    fn drop_copied_session(&mut self, device: KeyReference) {
        self.end_transfers(Some(device), EndReason::PeerKeyCopied);
        self.drop_message_to(device);
        if let Some(slot) = self.peer_slot(device.as_bytes()) {
            self.end_pipe(slot);
            if let Some(peer) = self.peer_table.get_mut(slot).and_then(|entry| entry.peer.as_mut()) {
                peer.marks.key_copied = true;
            }
            self.forget_contact(slot);
        }
    }

    /// Writes the evidence owed to the host into the area of messages lent, to the host of the
    /// group state held, and queues the record of its key reference: its destination and length.
    pub(super) fn write_evidence_to_host(&mut self) -> Result<Option<(Destination, usize)>, Failure> {
        let owed = self.copied_table.iter().enumerate().find_map(|(slot, entry)| match entry.state {
            CopiedState::ToHost { length, waits: false } => Some((slot, length)),
            _ => None,
        });
        let Some((slot, length)) = owed else { return Ok(None) };
        // A host is to be a group member of another before it hands evidence on.
        if self.group.is_some_and(|held| held.is_host()) || !StoreQueue::has_room(self.store_table, 1) {
            return Ok(None);
        }
        let host = self.held_host_reference()?;
        let address = match self.peer_slot(host.as_bytes()) {
            Some(peer) => self.latest_address(peer),
            None => super::transmit::TransportAddress::EMPTY,
        };
        let message_length = length.checked_sub(FIXED_FIELDS).ok_or_else(|| internal(here!()))?;
        let stride = self.areas.evidence_stride;
        let start = stride.checked_mul(slot).and_then(|start| start.checked_add(FIXED_FIELDS));
        let source = start
            .and_then(|start| self.areas.evidence.get(start..start.checked_add(message_length)?))
            .ok_or_else(|| internal(here!()))?;
        self.areas.message_out.get_mut(..message_length).ok_or_else(|| internal(here!()))?.copy_from_slice(source);
        self.queue_record(StoreContent::CopiedReference { slot })?;
        if let Some(entry) = self.copied_table.get_mut(slot) {
            entry.state = CopiedState::Passing { length };
        }
        self.step(SECTION_EVIDENCE, here!());
        Ok(Some((Destination::Device { device: host, address }, message_length)))
    }

    /// Writes the record of the key reference of slot `slot` into the area of records lent: its
    /// length.
    pub(super) fn write_reference_record(&mut self, slot: usize) -> Result<usize, Status> {
        let suite = self.group.ok_or(Status::Internal)?.suite;
        let device = self.copied_table.get(slot).ok_or(Status::Internal)?.device;
        let kind = u16::try_from(RecordKind::CopiedKeyReference.value()).map_err(|_| Status::Internal)?;
        let mut writer = SliceWriter::new(self.areas.record_out);
        let parts: [(&[u8], &'static str); 4] = [
            (&kind.to_be_bytes(), "kind"),
            (&REFERENCE_FORM.to_be_bytes(), "form"),
            (&suite.value().to_be_bytes(), "cipher_suite"),
            (device.as_bytes(), "device"),
        ];
        for (bytes, field) in parts {
            writer.put(bytes, place(REFERENCE_RECORD, field)).map_err(|_| Status::Internal)?;
        }
        Ok(writer.written())
    }

    /// The record of the evidence of slot `slot`, in its place: its bytes.
    pub(super) fn evidence_record(&self, slot: usize) -> Option<&[u8]> {
        let (CopiedState::StoringEvidence { length, .. } | CopiedState::StoringOwn { length }) =
            self.copied_table.get(slot)?.state
        else {
            return None;
        };
        let start = self.areas.evidence_stride.checked_mul(slot)?;
        self.areas.evidence.get(start..start.checked_add(length)?)
    }

    /// Takes a record of copied key evidence given back into the place of slot `index`, of
    /// `length` bytes, whose header is checked (`api.md` 5.2): read as strictly as a message.
    pub(super) fn load_copied_evidence(&mut self, index: u32, length: usize) -> Result<(), RecordRefusal> {
        let slot = usize::try_from(index).map_err(|_| RecordRefusal::invalid("index"))?;
        let config = self.config;
        let stride = self.areas.evidence_stride;
        let areas = &mut self.areas;
        let place = slot
            .checked_mul(stride)
            .and_then(|start| areas.evidence.get(start..start.checked_add(stride)?))
            .ok_or(RecordRefusal::invalid("index"))?;
        let bytes = place.get(..length).ok_or(RecordRefusal::invalid("length"))?;
        let (reader, suite) = group::open(bytes, EVIDENCE_RECORD, &config)?;
        let evidence = match AnyMessage::decode(reader.peek_rest(), suite) {
            Ok(AnyMessage::CopiedKeyEvidence(evidence)) => evidence,
            Ok(_) => return Err(RecordRefusal::invalid("evidence")),
            Err(error) => return Err(RecordRefusal::invalid(error.place.field)),
        };
        let device = key_reference_in(suite, evidence.device_key).ok_or(RecordRefusal::invalid("device_key"))?;
        // Evidence is kept only once checked (format 7.3): a record that does not check is refused.
        let crypto = suite_crypto(suite).ok_or(RecordRefusal::invalid("cipher_suite"))?;
        check_evidence(crypto, areas.signature_content, &evidence, device)
            .map_err(|_| RecordRefusal::invalid("evidence"))?;
        self.note_loaded(slot, device, suite, CopiedState::ToHost { length, waits: true })
    }

    /// Takes a record of a copied key reference given back as slot `index`, whose header is
    /// checked.
    pub(super) fn load_copied_reference(&mut self, index: u32, bytes: &[u8]) -> Result<(), RecordRefusal> {
        let slot = usize::try_from(index).map_err(|_| RecordRefusal::invalid("index"))?;
        let config = self.config;
        let (mut reader, suite) = group::open(bytes, REFERENCE_RECORD, &config)?;
        let hash = suite.lengths().hash;
        let value = reader
            .bytes(hash, place(REFERENCE_RECORD, "device"))
            .map_err(|error| RecordRefusal::invalid(error.place.field))?;
        group::close(&reader)?;
        let device = KeyReference::new(value).ok_or(RecordRefusal::invalid("device"))?;
        self.note_loaded(slot, device, suite, CopiedState::Reference)
    }

    /// Notes a record of slot `slot` about `device` given back: the two records of one slot name
    /// one device, each comes once, and no other slot is about that device.
    fn note_loaded(
        &mut self,
        slot: usize,
        device: KeyReference,
        suite: CipherSuite,
        state: CopiedState,
    ) -> Result<(), RecordRefusal> {
        if self.copied_suite.is_some_and(|held| held != suite) {
            return Err(RecordRefusal::invalid("cipher_suite"));
        }
        let elsewhere = self
            .copied_table
            .iter()
            .enumerate()
            .any(|(other, entry)| other != slot && entry.state != CopiedState::Free && entry.device == device);
        if elsewhere {
            return Err(RecordRefusal::invalid("device"));
        }
        let entry = self.copied_table.get_mut(slot).ok_or(RecordRefusal::invalid("index"))?;
        let merged = match (entry.state, state) {
            (CopiedState::Free, state) => state,
            (CopiedState::ToHost { length, .. }, CopiedState::Reference)
            | (CopiedState::Reference, CopiedState::ToHost { length, .. })
                if entry.device == device =>
            {
                CopiedState::StaleEvidence { length, waits: false }
            }
            _ => return Err(RecordRefusal::invalid("index")),
        };
        *entry = CopiedSlot { device, state: merged };
        self.copied_suite = Some(suite);
        Ok(())
    }

    /// At the start of the first session, with the records of the group taken: the records of
    /// copied keys are of the suite of the group held, `suite`; whether one holds evidence about
    /// the own key, which stops the core.
    pub(super) fn check_copied_records(&mut self, suite: Option<CipherSuite>) -> Result<bool, Failure> {
        if self.copied_suite.is_some_and(|copied| Some(copied) != suite) {
            return Err(Failure::new(Status::InvalidRecord, SECTION_EVIDENCE, here!()));
        }
        let own = self.device_reference();
        // The slot of the own key holds only evidence about it.
        let own_slot = self.own_copied_slot();
        if self
            .copied_table
            .get(own_slot)
            .is_some_and(|entry| entry.state != CopiedState::Free && own.is_none_or(|own| own != entry.device))
        {
            return Err(Failure::new(Status::InvalidRecord, SECTION_EVIDENCE, here!()));
        }
        let mut own_copied = false;
        for entry in self.copied_table.iter_mut() {
            if own.is_some_and(|own| own == entry.device) && entry.state != CopiedState::Free {
                entry.state = CopiedState::Own;
                own_copied = true;
            }
        }
        Ok(own_copied)
    }
}

/// Writes the record of `evidence` of `suite` into the start of `place`: its length.
fn write_evidence_record(
    evidence: &CopiedKeyEvidence<'_>,
    suite: CipherSuite,
    place: &mut [u8],
) -> Result<usize, Failure> {
    let kind = u16::try_from(RecordKind::CopiedKeyEvidence.value()).map_err(|_| internal(here!()))?;
    let mut writer = SliceWriter::new(place);
    let parts: [(&[u8], &'static str); 3] = [
        (&kind.to_be_bytes(), "kind"),
        (&EVIDENCE_FORM.to_be_bytes(), "form"),
        (&suite.value().to_be_bytes(), "cipher_suite"),
    ];
    for (bytes, field) in parts {
        writer.put(bytes, place_of(field)).map_err(|_| internal(here!()))?;
    }
    evidence.write(suite, &mut writer).map_err(|_| internal(here!()))?;
    Ok(writer.written())
}

/// The place of a field of the record of the evidence.
const fn place_of(field: &'static str) -> Place {
    place(EVIDENCE_RECORD, field)
}

/// The place of `field` of `record`.
const fn place(record: &'static str, field: &'static str) -> Place {
    Place::new(record, field, "api 5.2")
}

/// The key reference of `device_key` in `suite`.
fn key_reference_in(suite: CipherSuite, device_key: &[u8]) -> Option<KeyReference> {
    let crypto = suite_crypto(suite)?;
    let mut hash = [0; super::log::MAX_HASH_LENGTH];
    let out = hash.get_mut(..suite.lengths().hash)?;
    let input = crate::codec::RefHashInput {
        label: label::KEY_REFERENCE,
        value: crate::codec::RefHashValue::Bytes(device_key),
    };
    crate::crypto::schedule::ref_hash(crypto, &input, out).ok()?;
    KeyReference::new(out)
}

/// A defect of the core.
fn internal(location: &'static core::ffi::CStr) -> Failure {
    Failure::new(Status::Internal, SECTION_EVIDENCE, location)
}

/// Checks that `evidence` about `device` is valid (format 7.3): both announcements name the device
/// and carry the epoch of the Group beside them, have the same boot count and different
/// `session_key` fields, and their signatures verify with the device key over that Group. The
/// content signed is written into `scratch`.
fn check_evidence(
    crypto: &'static dyn SuiteCrypto,
    scratch: &mut [u8],
    evidence: &CopiedKeyEvidence<'_>,
    device: KeyReference,
) -> Result<(), Rule> {
    let (first, second) = (&evidence.first, &evidence.second);
    for announced in [first, second] {
        if announced.announcement.device() != device.as_bytes() || announced.check_epoch().is_err() {
            return Err(Rule::Malformed);
        }
    }
    if first.announcement.boot_count() != second.announcement.boot_count()
        || first.announcement.session_key() == second.announcement.session_key()
    {
        return Err(Rule::Malformed);
    }
    for announced in [first, second] {
        match announced_session_verifies(crypto, scratch, announced, evidence.device_key) {
            Some(true) => {}
            Some(false) => return Err(Rule::Signature),
            None => return Err(Rule::Capacity),
        }
    }
    Ok(())
}

/// Whether the signature of `announced` verifies with `device_key` over its Group; the content
/// signed is written into `scratch`. `None` if that content, with a tail of a later minor
/// version, is longer than `scratch`: the core cannot check it.
fn announced_session_verifies(
    crypto: &'static dyn SuiteCrypto,
    scratch: &mut [u8],
    announced: &AnnouncedSession<'_>,
    device_key: &[u8],
) -> Option<bool> {
    let suite = crypto.suite();
    let mut writer = SliceWriter::new(scratch);
    let (written, signature) = match &announced.announcement {
        Announcement::Session(session) => (session.write_to_be_signed(suite, &mut writer), session.device_signature),
        Announcement::Addressed(addressed) => {
            (addressed.write_to_be_signed(suite, &mut writer), addressed.device_signature)
        }
    };
    written.ok()?;
    let length = writer.written();
    Some(scratch.get(..length).is_some_and(|to_be_signed| {
        verify_signed(crypto, Signer::Device, device_key, &announced.group, to_be_signed, signature).is_ok()
    }))
}
