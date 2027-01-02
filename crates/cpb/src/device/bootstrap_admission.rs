// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The admission requests of a host (format 8.5; `api.md` 8.3): what it holds about each device it
//! bootstrapped until the group owner decides.
//!
//! A request is made when the bootstrap acknowledgement comes, and kept as `CPB_RECORD_ADMISSION_REQUEST`
//! at the record index of its slot. Only once that record is written does the host report it, tell
//! the application that the code was used, and exchange session announcements with the device (format
//! 9.9). A record that could not be written is written again when the device repeats its
//! acknowledgement and when the next session of the host begins.
//!
//! | A request ends | By |
//! | --- | --- |
//! | the group owner refuses the device | `cpb_core_drop_admission_request` |
//! | a group state the host takes names the key of the device | `delete_admitted_requests` |
//! | the device is the host no longer | `delete_admission_requests` |
//!
//! The deletion of the record is written before the slot takes another request, so that no write and
//! no deletion of one record index wait at the same time. Until then a start of the device gives the request
//! back, so its code number stays taken: the host holds no two records of one number.
//!
//! A start tells the application of every request given back, whether or not it was told of it before.

use zeroize::Zeroize;

use super::Core;
use super::bootstrap_codes::{CodeCloseReason, OpenCodes};
use super::bootstrap_exchange::{exchange_view, internal};
use super::bootstrap_host::SECTION_COPIED;
use super::bootstrap_requests::{AdmissionRequest, decode_admission_request, encode_admission_request};
use super::events::{Event, lay_in_event_place};
use super::failure::{Failure, SECTION_RECORDS, here};
use super::group::HeldGroup;
use super::host_part::HostPart;
use super::log::KeyReference;
use super::names::Rule;
use super::peers::PeerLink;
use super::receive::{Discard, LineFacts, MemberKey, Refusal};
use super::records::RecordRefusal;
use super::store::{StoreContent, StoreQueue};
use super::transmit::TransportAddress;
use crate::codec::{Announcement, DisplayName, OWN_MINOR_VERSION, SessionAnnouncement};
use crate::status::Status;

/// The section of the admission requests.
const SECTION_REQUESTS: &core::ffi::CStr = c"format 8.5";

/// Where a request is on its way into nonvolatile memory and to the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestStage {
    /// Its record is to be written.
    WriteOwed,
    /// Its record is queued.
    Writing,
    /// Its record could not be written.
    WriteFailed,
    /// Its record is written; the application is to be told.
    Stored,
    /// The application was told.
    Reported,
}

/// One request; its bytes are in the area of admission requests, as its record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeldRequest {
    /// Its place in the order of bootstrapping. Records an earlier library wrote can give two requests one
    /// place: those stand in the order of their slots.
    order: u32,
    /// The key reference of the device.
    device: KeyReference,
    /// The slot of its code and its exchange, until the application is told of the request.
    code_slot: Option<usize>,
    stage: RequestStage,
    /// Only a host holds requests.
    _part: HostPart,
}

impl HeldRequest {
    /// Whether it is in nonvolatile memory.
    const fn is_stored(&self) -> bool {
        matches!(self.stage, RequestStage::Stored | RequestStage::Reported)
    }
}

/// Where the deletion of the record of a request that ended stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Deletion {
    /// There is no record to delete.
    #[default]
    None,
    /// It is to be queued.
    Owed,
    /// It is queued.
    Writing,
    /// It failed: it is asked for again later.
    Failed,
}

/// One entry of the table of admission requests.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestSlot {
    request: Option<HeldRequest>,
    deletion: Deletion,
    /// Bytes of the record in the place of the slot: that of the request, or of one that ended until its
    /// deletion is confirmed.
    record_length: usize,
}

impl RequestSlot {
    /// Whether it takes another request.
    const fn is_free(&self) -> bool {
        self.request.is_none() && matches!(self.deletion, Deletion::None)
    }

    /// Its request, if that is in nonvolatile memory.
    fn stored(&self) -> Option<&HeldRequest> {
        self.request.as_ref().filter(|request| request.is_stored())
    }
}

/// The place of the first request in the order of bootstrapping.
const FIRST_ORDER: u32 = 0;

/// The order of bootstrapping: the place in it of the next request. It is above that of every request the
/// host made or was given back since it started, also of one that ended, since the record of that one stays
/// in nonvolatile memory until its deletion is confirmed, and beyond a restart if it never is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RequestOrder {
    /// The place of the next request; `None` once the last place was given.
    next: Option<u32>,
}

impl Default for RequestOrder {
    fn default() -> Self {
        Self { next: Some(FIRST_ORDER) }
    }
}

impl RequestOrder {
    /// Notes that a request has the place `order`: the next one comes after it.
    fn note(&mut self, order: u32) {
        self.next = self.next.zip(order.checked_add(1)).map(|(next, after)| next.max(after));
    }
}

/// The place of slot `slot` in `area`, whose places are of `stride` bytes.
fn place(stride: usize, slot: usize) -> Option<core::ops::Range<usize>> {
    let start = stride.checked_mul(slot)?;
    Some(start..start.checked_add(stride)?)
}

impl Core<'_> {
    /// The slots of the table of admission requests.
    const fn request_slots(&self) -> core::ops::Range<usize> {
        0..self.request_table.len()
    }

    /// The request of slot `slot`.
    fn held_request(&self, slot: usize) -> Option<&HeldRequest> {
        self.request_table.get(slot)?.request.as_ref()
    }

    /// The request of slot `slot`, to change.
    fn held_request_mut(&mut self, slot: usize) -> Option<&mut HeldRequest> {
        self.request_table.get_mut(slot)?.request.as_mut()
    }

    /// Where the record of the request of slot `slot` is in the area of admission requests.
    fn request_place(&self, slot: usize) -> Option<core::ops::Range<usize>> {
        let length = self.request_table.get(slot).map(|entry| entry.record_length).filter(|length| *length > 0)?;
        let start = place(self.areas.request_stride, slot)?.start;
        Some(start..start.checked_add(length)?)
    }

    /// Writes the record of the request of slot `slot` into the area of records lent; gives its length.
    pub(super) fn write_request_record(&mut self, slot: usize) -> Result<usize, Status> {
        let place = self.request_place(slot).ok_or(Status::Internal)?;
        let out = self.areas.record_out.get_mut(..place.len()).ok_or(Status::Internal)?;
        out.copy_from_slice(self.areas.admission_requests.get(place).ok_or(Status::Internal)?);
        Ok(out.len())
    }

    /// What the record in the place of slot `slot` holds: that of its request, or of one that ended.
    fn read_record(&self, slot: usize) -> Option<AdmissionRequest<'_>> {
        decode_admission_request(self.areas.admission_requests.get(self.request_place(slot)?)?, &self.config).ok()
    }

    /// The request of slot `slot` as its record holds it.
    fn read_request(&self, slot: usize) -> Option<AdmissionRequest<'_>> {
        self.held_request(slot).and_then(|_| self.read_record(slot))
    }

    /// Whether the host holds an admission request with `code_number`, written or not, or the record of one
    /// that ended. The application names a request by its code number (`api.md` 8.3), so the host holds no two
    /// with one number, also after a start: what would make the second is refused, and its code stays open.
    pub(super) fn holds_request_with_number(&self, code_number: &[u8]) -> bool {
        self.request_slots()
            .any(|slot| self.read_record(slot).is_some_and(|request| request.code_number == code_number))
    }

    /// The slots of the exchanges, without that of `except`, that may still lead to an admission request.
    fn exchanges_before_request(&self, except: Option<usize>) -> impl Iterator<Item = usize> + '_ {
        self.exchange_slots().filter(move |slot| {
            Some(*slot) != except && self.exchange(*slot).is_some() && self.request_of_code(*slot).is_none()
        })
    }

    /// Whether the host can hold the admission request of `device`, whose exchange takes slot `taken`: each
    /// exchange that goes on with another device keeps a place for its request (format 8.5). One of a device
    /// that tried a short code and has been silent since keeps none. While `taken` is not known, whether it
    /// can hold one more at all.
    pub(super) fn has_room_for_request(&self, device: KeyReference, taken: Option<usize>) -> bool {
        let others = self.exchanges_before_request(taken).filter(|slot| {
            self.exchange(*slot).is_some_and(|exchange| exchange.device != device) && !self.is_abandoned(*slot)
        });
        let kept = taken.map_or(0, |_| others.count());
        let free = self.request_table.iter().filter(|entry| entry.is_free()).count();
        // After the last place in the order no request can be made.
        self.requests.next.is_some() && free > kept
    }

    /// Ends the exchanges of devices silent since they tried a short code, as far as the new device of slot
    /// `taken` needs the place for its request.
    pub(super) fn end_abandoned_exchanges(&mut self, taken: usize) {
        for slot in self.exchange_slots() {
            let free = self.request_table.iter().filter(|entry| entry.is_free()).count();
            if free > self.exchanges_before_request(Some(taken)).count() {
                return;
            }
            if slot != taken && self.is_abandoned(slot) {
                self.forget_unrequested_peer(slot);
                self.end_exchange(slot);
            }
        }
    }

    /// The slot of the request made with the code of slot `code_slot`, while the application is not
    /// told of it.
    fn request_of_code(&self, code_slot: usize) -> Option<usize> {
        self.request_slots()
            .find(|slot| self.held_request(*slot).is_some_and(|request| request.code_slot == Some(code_slot)))
    }

    /// The slot of the request of `device`, one whose record is written if `stored`.
    fn request_of_device(&self, device: KeyReference, stored: bool) -> Option<usize> {
        self.request_slots().find(|slot| {
            self.held_request(*slot).is_some_and(|request| request.device == device && (request.is_stored() || !stored))
        })
    }

    /// Whether an admission request of `device` is in nonvolatile memory: from then on the host
    /// exchanges session announcements with it (format 9.9).
    pub(super) fn holds_request_of(&self, device: KeyReference) -> bool {
        self.request_of_device(device, true).is_some()
    }

    // ---------------------------------------------------------------------------------------
    // From the acknowledgement to the request (format 8.5, 9.9).

    /// Whether the exchange of slot `slot` has its admission request already; a record of it that could
    /// not be written is written again.
    pub(super) fn retry_request_of_code(&mut self, slot: usize) -> bool {
        let Some(request) = self.request_of_code(slot).and_then(|slot| self.held_request_mut(slot)) else {
            return false;
        };
        if request.stage == RequestStage::WriteFailed {
            request.stage = RequestStage::WriteOwed;
        }
        true
    }

    /// Takes the first bootstrap acknowledgement that came in the exchange of slot `slot`, with the display
    /// name `name`: it makes the admission request and closes the code (format 9.9). One whose request would
    /// have the code number of a request held is discarded with `CPB_CHECK_ONCE`, and one that comes while the
    /// table of events has no room to tell of the request with `CPB_CHECK_CAPACITY`: its code stays open.
    pub(super) fn take_bootstrap_ack(&mut self, slot: usize, name: DisplayName<'_>) -> Result<(), Refusal> {
        let part = HostPart::required(here!())?;
        let (suite, _) = self.group_crypto()?;
        let exchange = self.exchange(slot).ok_or_else(|| internal(here!()))?;
        let (device, code_number) = (exchange.device, exchange.code_number);
        // The host holds no request of a device whose key it keeps as copied, also since it answered it.
        if self.is_copied(device) {
            return Err(Discard::new(Rule::CopiedKey, SECTION_COPIED, here!()).of(device).into());
        }
        // Two new devices can come to one code number: that of a short code is made from the salt, which
        // each of them chooses and sends in the clear (format 8.6).
        if self.holds_request_with_number(code_number.as_bytes()) {
            return Err(Discard::new(Rule::Once, SECTION_REQUESTS, here!()).of(device).into());
        }
        let discard = Discard::new(Rule::Capacity, SECTION_REQUESTS, here!()).of(device);
        if !self.events.has_room(self.event_table) {
            return Err(discard.into());
        }
        let free = self.request_table.iter().position(RequestSlot::is_free).ok_or(discard)?;
        let order = self.requests.next.ok_or(discard)?;
        let area = place(self.areas.request_stride, free)
            .and_then(|place| self.areas.admission_requests.get_mut(place))
            .ok_or_else(|| internal(here!()))?;
        let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
        let code = OpenCodes::get(self.code_table, slot).ok_or_else(|| internal(here!()))?;
        let request = AdmissionRequest {
            suite,
            order,
            code_number: code_number.as_bytes(),
            device_key: bytes.device_key,
            proposed_display_name: name,
            code_note: code.note(),
        };
        let length = encode_admission_request(&request, area).map_err(|_| internal(here!()))?;
        let entry = self.request_table.get_mut(free).ok_or_else(|| internal(here!()))?;
        entry.record_length = length;
        entry.request =
            Some(HeldRequest { order, device, code_slot: Some(slot), stage: RequestStage::WriteOwed, _part: part });
        self.requests.note(order);
        // The code served its one bootstrapping; the exchange goes on until the record is written.
        if !OpenCodes::close(self.code_table, slot, CodeCloseReason::Used, device) {
            return Err(internal(here!()).into());
        }
        self.step(SECTION_REQUESTS, here!());
        Ok(())
    }

    /// Goes on with the records of the requests: queues their writes and deletions as the table of
    /// records has room, and tells the application of each written one, in the order of
    /// bootstrapping.
    pub(super) fn advance_admission_requests(&mut self) -> Result<(), Failure> {
        for slot in self.request_slots() {
            let Some(entry) = self.request_table.get(slot).copied() else { continue };
            let write_owed = entry.request.is_some_and(|request| request.stage == RequestStage::WriteOwed);
            if entry.deletion != Deletion::Owed && !write_owed {
                continue;
            }
            if !StoreQueue::has_room(self.store_table, 1) {
                break;
            }
            if entry.deletion == Deletion::Owed {
                if self.store_has_request(slot) || !self.may_delete_records_of_a_host() {
                    continue;
                }
                self.queue_record(StoreContent::DeleteAdmissionRequest { slot })?;
                self.set_deletion(slot, Deletion::Writing);
            } else {
                self.queue_record(StoreContent::AdmissionRequest { slot })?;
                if let Some(request) = self.held_request_mut(slot) {
                    request.stage = RequestStage::Writing;
                }
            }
        }
        for _ in self.request_slots() {
            if !self.events.has_room(self.event_table) {
                return Ok(());
            }
            let next = self
                .request_table
                .iter()
                .enumerate()
                .filter_map(|(slot, entry)| entry.request.map(|request| (slot, request)))
                .filter(|(_, request)| request.stage == RequestStage::Stored)
                .min_by_key(|(_, request)| request.order);
            let Some((slot, request)) = next else { return Ok(()) };
            self.report_request(slot, &request)?;
        }
        Ok(())
    }

    /// Whether a record of slot `slot` waits to be written or confirmed.
    fn store_has_request(&self, slot: usize) -> bool {
        StoreQueue::holds(self.store_table, |content| *content == StoreContent::AdmissionRequest { slot })
    }

    /// Sets where the deletion of the record of slot `slot` stands.
    fn set_deletion(&mut self, slot: usize, deletion: Deletion) {
        if let Some(entry) = self.request_table.get_mut(slot) {
            entry.deletion = deletion;
        }
    }

    /// Tells the application of the request of slot `slot`, whose record is written, and exchanges
    /// session announcements with the device from now on (format 9.9).
    fn report_request(&mut self, slot: usize, request: &HeldRequest) -> Result<(), Failure> {
        let event_slot = self.events.next_slot(self.event_table).ok_or_else(|| internal(here!()))?;
        let place = self.request_place(slot).ok_or_else(|| internal(here!()))?;
        let record = self.areas.admission_requests.get(place).ok_or_else(|| internal(here!()))?;
        let read = decode_admission_request(record, &self.config).map_err(|_| internal(here!()))?;
        let code_number = KeyReference::new(read.code_number).ok_or_else(|| internal(here!()))?;
        let [name] = lay_in_event_place(self.areas.event_payloads, event_slot, [read.proposed_display_name.0])
            .ok_or_else(|| internal(here!()))?;
        self.report(Event::AdmissionRequestHeld { device: request.device, code_number, name })?;
        if let Some(code_slot) = request.code_slot {
            OpenCodes::request_reported(self.code_table, code_slot);
            self.greet_bootstrapped(code_slot)?;
            self.end_exchange(code_slot);
        }
        if let Some(request) = self.held_request_mut(slot) {
            request.stage = RequestStage::Reported;
            request.code_slot = None;
        }
        self.step(SECTION_REQUESTS, here!());
        Ok(())
    }

    /// Takes the confirmation of the record of the request of slot `slot`.
    pub(super) fn request_record_stored(&mut self, slot: usize, written: bool) {
        // Another stage: the request ended while its record was written, and the deletion follows.
        if let Some(request) = self.held_request_mut(slot).filter(|request| request.stage == RequestStage::Writing) {
            request.stage = if written { RequestStage::Stored } else { RequestStage::WriteFailed };
        }
    }

    /// Takes the confirmation of the deletion of the record of slot `slot`.
    pub(super) fn request_record_deleted(&mut self, slot: usize, written: bool) {
        self.set_deletion(slot, if written { Deletion::None } else { Deletion::Failed });
        if written {
            self.forget_request_record(slot);
        }
    }

    /// Erases the record in the place of slot `slot`, whose deletion is confirmed: its code number is free.
    fn forget_request_record(&mut self, slot: usize) {
        if let Some(area) =
            place(self.areas.request_stride, slot).and_then(|place| self.areas.admission_requests.get_mut(place))
        {
            area.zeroize();
        }
        if let Some(entry) = self.request_table.get_mut(slot) {
            entry.record_length = 0;
        }
    }

    /// Whether the core holds an admission request.
    pub(super) fn holds_requests(&self) -> bool {
        self.request_table.iter().any(|entry| entry.request.is_some())
    }

    /// Whether records of admission requests are still to be deleted, and none of these failed.
    pub(super) fn deletes_requests(&self) -> bool {
        self.request_table.iter().any(|entry| matches!(entry.deletion, Deletion::Owed | Deletion::Writing))
    }

    /// Has the writes and the deletions that failed asked for again.
    pub(super) fn retry_admission_requests(&mut self) {
        for entry in self.request_table.iter_mut() {
            if let Some(request) = entry.request.as_mut().filter(|request| request.stage == RequestStage::WriteFailed) {
                request.stage = RequestStage::WriteOwed;
            }
            if entry.deletion == Deletion::Failed {
                entry.deletion = Deletion::Owed;
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // The sessions of the devices bootstrapped (format 7.2, 8.5, 9.9).

    /// Holds the session of the device of the exchange of slot `slot`, unless it announced one already:
    /// the host owes it an addressed session announcement. Without a free entry of the table of
    /// peers the device is heard when it announces its session itself.
    fn greet_bootstrapped(&mut self, slot: usize) -> Result<(), Failure> {
        let Some(exchange) = self.exchange(slot) else { return Ok(()) };
        if self.peer_slot(exchange.device.as_bytes()).is_none() {
            let facts = LineFacts { line_index: None, link: PeerLink::default(), name_hash: None };
            self.hold_session_of_exchange(slot, facts)?;
        }
        Ok(())
    }

    /// Holds the session of the other device of the exchange of slot `slot` as that of a peer with
    /// `facts`, if the table of peers has a free entry: the own addressed session announcement is owed
    /// to it. The boot count of a message of the bootstrapping is neither remembered nor compared with one
    /// remembered: the message belongs to an open code (format 7.5).
    pub(super) fn hold_session_of_exchange(&mut self, slot: usize, facts: LineFacts) -> Result<(), Failure> {
        let (Some(exchange), Some(peer)) = (self.exchange(slot), self.free_peer_slot()) else { return Ok(()) };
        let (suite, _) = self.group_crypto()?;
        let held = self.group.ok_or_else(|| internal(here!()))?;
        let (device, session, boot_count, address) =
            (exchange.device, exchange.session, exchange.boot_count, exchange.address);
        // The area is taken out of the core while the session is read from it, and put back.
        let area = core::mem::take(&mut self.areas.exchange_bytes);
        let kept = match exchange_view(area, suite, slot) {
            None => Err(internal(here!())),
            Some(bytes) => {
                let announced = Announcement::Session(SessionAnnouncement {
                    minor_version: OWN_MINOR_VERSION,
                    epoch: held.epoch,
                    device: device.as_bytes(),
                    session_key: bytes.session_key,
                    boot_count,
                    tail: &[],
                    device_signature: &[],
                });
                self.keep_peer_session(peer, device, facts, session, &announced)
            }
        };
        self.areas.exchange_bytes = area;
        kept?;
        self.remember_address(peer, &address, self.time);
        Ok(())
    }

    /// Host: takes an announcement of a session of a device it bootstrapped and no group state it
    /// holds names, checked with the key of its admission request, or of its exchange until the
    /// request is written (format 8.5, 7.5). `None` if `device` is none of them.
    pub(super) fn take_bootstrapped_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &Announcement<'_>,
        device: KeyReference,
    ) -> Option<Result<(), Refusal>> {
        let facts = LineFacts { line_index: None, link: PeerLink::default(), name_hash: None };
        if let Some(slot) = self.request_of_device(device, false) {
            let area = core::mem::take(&mut self.areas.admission_requests);
            let request = self
                .request_place(slot)
                .and_then(|place| area.get(place))
                .and_then(|record| decode_admission_request(record, &self.config).ok())
                .map(|request| request.device_key);
            let taken = match request {
                Some(key) => self.take_checked_announcement(from, announcement, MemberKey::Given(key), facts, device),
                None => Err(internal(here!()).into()),
            };
            self.areas.admission_requests = area;
            return Some(taken);
        }
        let slot = self.exchange_slots().find(|slot| {
            self.exchange(*slot).is_some_and(|exchange| exchange.device == device && exchange.keys.is_some())
        })?;
        let (suite, _) = self.group_crypto().ok()?;
        let area = core::mem::take(&mut self.areas.exchange_bytes);
        let taken = match exchange_view(area, suite, slot) {
            Some(bytes) => {
                self.take_checked_announcement(from, announcement, MemberKey::Given(bytes.device_key), facts, device)
            }
            None => Err(internal(here!()).into()),
        };
        self.areas.exchange_bytes = area;
        Some(taken)
    }

    /// Whether the own answer owed to `peer` waits: a device this host bootstrapped is answered once its
    /// admission request is written (format 9.9).
    pub(super) fn answer_waits_for_request(&self, peer: &super::peers::Peer) -> bool {
        peer.is_bootstrapped() && !self.holds_request_of(peer.device)
    }

    /// Forgets the session of the device of the exchange of slot `slot`, if it announced one before
    /// its admission request was made and the exchange ends without one.
    pub(super) fn forget_unrequested_peer(&mut self, slot: usize) {
        let Some(device) = self.exchange(slot).map(|exchange| exchange.device) else { return };
        if self.request_of_device(device, false).is_none() {
            self.forget_bootstrapped_peer(device);
        }
    }

    /// The same of every exchange.
    pub(super) fn forget_unrequested_peers(&mut self) {
        for slot in self.exchange_slots() {
            self.forget_unrequested_peer(slot);
        }
    }

    /// Forgets the session of `device`, if no group state held names that device.
    fn forget_bootstrapped_peer(&mut self, device: KeyReference) {
        let slot = self.peer_slot(device.as_bytes()).filter(|slot| {
            self.peer_table
                .get(*slot)
                .and_then(|entry| entry.peer.as_ref())
                .is_some_and(super::peers::Peer::is_bootstrapped)
        });
        if let Some(slot) = slot {
            self.forget_peer(slot);
        }
    }

    // ---------------------------------------------------------------------------------------
    // What the group owner decides on (`api.md` 8.3; see [`super::requests`]).

    /// The slot of the stored request at `position` in the order of bootstrapping, from 0.
    pub(super) fn request_at(&self, position: u32) -> Option<usize> {
        let position = usize::try_from(position).ok()?;
        // Two records given back can have one place in the order: those stand by their slots.
        let mut last: Option<(u32, usize)> = None;
        for _ in 0..=position.min(self.request_table.len()) {
            let next = self
                .request_table
                .iter()
                .enumerate()
                .filter_map(|(slot, entry)| entry.stored().map(|request| (request.order, slot)))
                .filter(|next| last.is_none_or(|last| *next > last))
                .min();
            last = Some(next?);
        }
        last.map(|(_, slot)| slot)
    }

    /// What the application is given of the request of slot `slot`.
    pub(super) fn request_state(&self, slot: usize) -> Option<super::requests::AdmissionRequest<'_>> {
        let device = self.held_request(slot)?.device;
        let request = self.read_request(slot)?;
        Some(super::requests::AdmissionRequest {
            device,
            device_key: request.device_key,
            proposed_display_name: request.proposed_display_name.0,
            code_number: request.code_number,
            code_note: request.code_note,
        })
    }

    /// The slot of the stored request whose code number is `code_number`.
    pub(super) fn request_by_number(&self, code_number: &[u8]) -> Option<usize> {
        self.request_slots()
            .filter(|slot| self.request_table.get(*slot).is_some_and(|entry| entry.stored().is_some()))
            .find(|slot| self.read_request(*slot).is_some_and(|request| request.code_number == code_number))
    }

    /// Ends the request of slot `slot`: its record is deleted, and the session of its device forgotten
    /// if `forgets_session`.
    pub(super) fn delete_request(&mut self, slot: usize, forgets_session: bool) {
        let Some(entry) = self.request_table.get_mut(slot) else { return };
        let Some(request) = entry.request.take() else { return };
        entry.deletion = Deletion::Owed;
        StoreQueue::unqueue(self.store_table, |content| *content == StoreContent::AdmissionRequest { slot });
        if let Some(code_slot) = request.code_slot {
            OpenCodes::request_reported(self.code_table, code_slot);
            self.end_exchange(code_slot);
        }
        if forgets_session {
            self.forget_bootstrapped_peer(request.device);
        }
    }

    /// Deletes the admission requests of the devices that the group state the host holds names (format
    /// 8.5, 11.4), and ends every exchange with one of them that has none yet, such as one with another code,
    /// so that it leads to none. Their sessions stay: they take the place of their line.
    pub(super) fn delete_admitted_requests(&mut self) {
        if let Some(held) = self.group {
            self.delete_requests_admitted_in(held);
        }
        for slot in self.exchange_slots() {
            let device = self.exchange(slot).map(|exchange| exchange.device);
            if device.is_some_and(|device| self.hosted_line_of(device.as_bytes()).is_some()) {
                self.end_exchange(slot);
            }
        }
    }

    /// Deletes the admission requests of the devices that the group state of `held` names, which the host
    /// hosts.
    fn delete_requests_admitted_in(&mut self, held: HeldGroup) {
        for slot in self.request_slots() {
            let device = self.held_request(slot).map(|request| request.device);
            let line = device.and_then(|device| self.hosted_key_index_in(held)?.find(device.as_bytes()).ok());
            if line.is_some() {
                self.delete_request(slot, false);
            }
        }
    }

    /// Host: deletes the admission requests of the devices whose key it keeps as copied: it bootstraps none of
    /// them. Every exchange with such a device ends, also that of a bootstrapped device with its host: nothing
    /// more is sent to it (format 7.3).
    pub(super) fn delete_requests_of_copied_keys(&mut self) {
        for slot in self.request_slots() {
            if self.held_request(slot).is_some_and(|request| self.is_copied(request.device)) {
                self.delete_request(slot, false);
            }
        }
        for slot in self.exchange_slots() {
            if self.exchange(slot).is_some_and(|exchange| self.is_copied(exchange.device)) {
                self.end_exchange(slot);
            }
        }
    }

    /// Deletes every admission request with the session of its device, when the device is the host no longer,
    /// as they do not pass to the next one (format 8.5, 11.6), or once the group is closed (format 6.6).
    pub(super) fn delete_admission_requests(&mut self) {
        for slot in self.request_slots() {
            self.delete_request(slot, true);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The records given back (`api.md` 5.2).

    /// Where the record given back under `index` goes: the place of its slot.
    pub(super) fn loading_request(&self, index: u32) -> Option<usize> {
        let slot = usize::try_from(index).ok()?;
        self.request_table.get(slot)?.is_free().then_some(slot)
    }

    /// Takes the record of an admission request of `length` bytes given back under `index`, which is
    /// in the place of its slot.
    pub(super) fn load_admission_request(&mut self, index: u32, length: usize) -> Result<(), RecordRefusal> {
        let part = HostPart::OF_THIS_BUILD.ok_or(RecordRefusal { status: Status::NotBuilt, field: "kind" })?;
        let slot = self.loading_request(index).ok_or(RecordRefusal::invalid("index"))?;
        let record = place(self.areas.request_stride, slot)
            .and_then(|place| self.areas.admission_requests.get(place))
            .and_then(|place| place.get(..length))
            .ok_or(RecordRefusal::invalid("length"))?;
        let read = decode_admission_request(record, &self.config)?;
        let crypto = crate::crypto::suite_crypto(read.suite).ok_or(RecordRefusal::invalid("cipher_suite"))?;
        let device = super::bootstrap_checks::key_reference(crypto, read.device_key)
            .map_err(|_| RecordRefusal::invalid("device_key"))?;
        let request = HeldRequest {
            order: read.order,
            device,
            code_slot: None,
            // The application may not have been told of it: it is told of each after a start.
            stage: RequestStage::Stored,
            _part: part,
        };
        let entry = self.request_table.get_mut(slot).ok_or(RecordRefusal::invalid("index"))?;
        entry.record_length = length;
        entry.request = Some(request);
        self.requests.note(read.order);
        Ok(())
    }

    /// Checks the admission requests given back against `group`, the group of the first session, which the
    /// core does not hold yet: a host keeps those of its cipher suite that its group state does not name and
    /// whose key it does not keep as copied, and any other device deletes them. One that the group state
    /// names is the request of a group member whose record was not deleted before the restart (format 8.5).
    pub(super) fn take_admission_requests(&mut self, group: Option<HeldGroup>) -> Result<(), Failure> {
        let Some(held) = group.filter(|_| self.hosted.is_some()) else {
            self.delete_admission_requests();
            return Ok(());
        };
        let other_suite =
            self.request_slots().filter_map(|slot| self.read_request(slot)).any(|request| request.suite != held.suite);
        if other_suite {
            return Err(Failure::new(Status::InvalidRecord, SECTION_RECORDS, here!()).with_rule(Rule::CipherSuite));
        }
        self.delete_requests_admitted_in(held);
        self.delete_requests_of_copied_keys();
        self.delete_requests_of_one_number();
        Ok(())
    }

    /// Deletes of each two requests given back with one code number the one made earlier, which the later one
    /// shows to have ended, and both if they stand at one place in the order.
    fn delete_requests_of_one_number(&mut self) {
        for slot in self.request_slots() {
            let Some(order) = self.held_request(slot).map(|request| request.order) else { continue };
            let Some(number) = self.read_request(slot).and_then(|request| KeyReference::new(request.code_number))
            else {
                continue;
            };
            let same_number = |other: &usize| {
                *other != slot && self.read_record(*other).is_some_and(|read| read.code_number == number.as_bytes())
            };
            let is_ended = self
                .request_slots()
                .filter(same_number)
                .filter_map(|other| self.read_record(other))
                .any(|other| other.order >= order);
            if is_ended {
                self.delete_request(slot, false);
            }
        }
    }
}
