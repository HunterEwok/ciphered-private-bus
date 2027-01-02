// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The core of a device: its life from start to end (`api.md` 3), its records (5.2), its random
//! seed (2.5) and its log (9).
//!
//! The core holds no memory of its own: its tables are slices of the memory the application gives
//! ([`Tables`]), placed by [`config::MemoryPlan::layout`]. Every call checks the state of the core
//! first, then its arguments, then whether the tables have room, and changes nothing when it
//! fails. A call that returns anything other than `CPB_STATUS_OK` or `CPB_STATUS_EMPTY` queues a
//! log record that names its cause and keeps it as the last error (`api.md` 9.2).
//!
//! # Start
//!
//! 1. [`Core::new`] makes a core that holds nothing of a group.
//! 2. [`Core::add_entropy`] gives bytes of the platform's random source, at any time.
//! 3. [`Core::load_record`] gives back each record, in parts, before the session starts. A device
//!    without records makes its device key ([`Core::generate_device_key`]) or names one held
//!    outside ([`Core::set_external_device_key`]).
//! 4. [`Core::start_session`] raises the boot count and queues it with the random seed as one
//!    record.
//!
//! The application polls the records to write with [`Core::poll_store`] and confirms each with
//! [`Core::confirm_store`]. [`Core::wipe`] erases everything the core holds.

pub mod approved;
mod bootstrap;
pub mod bootstrap_admission;
pub mod bootstrap_checks;
pub mod bootstrap_codes;
mod bootstrap_device;
pub mod bootstrap_exchange;
mod bootstrap_host;
pub mod bootstrap_requests;
mod bootstrap_shown;
mod certify;
mod closure;
pub mod config;
pub mod copied;
mod drafts;
pub mod ending;
mod epoch;
pub mod events;
pub mod failure;
mod former_host;
pub mod group;
mod group_copy;
pub mod host;
mod host_part;
pub mod kept;
mod load_managed;
pub mod log;
mod long_message;
mod manage;
pub mod manage_records;
pub mod messages;
mod name_packets;
pub mod names;
mod new_host;
mod packets;
pub mod peers;
pub mod pipes;
pub mod random;
mod receive;
pub mod records;
mod removal;
pub mod requests;
mod sending_chain;
pub mod session;
pub mod short_code_device;
pub mod short_code_exchange;
mod short_code_host;
pub mod short_code_records;
mod state;
pub mod store;
mod take_certificate;
mod take_change;
mod take_copy;
pub mod taken_sessions;
pub mod transfers;
pub mod transmit;
mod waiting;
pub mod whole_state;
pub mod window;

// The tests of the core need a cipher suite and are built only with one (each file says so);
// `unit_no_suite` runs in every build.
#[cfg(test)]
mod unit_behind;
#[cfg(test)]
mod unit_bootstrap;
#[cfg(test)]
mod unit_bootstrap_checks;
#[cfg(test)]
mod unit_bootstrap_codes;
#[cfg(test)]
mod unit_bootstrap_ends;
#[cfg(test)]
mod unit_bootstrap_former;
#[cfg(test)]
mod unit_bootstrap_left;
#[cfg(test)]
mod unit_bootstrap_losses;
#[cfg(test)]
mod unit_bootstrap_managed;
#[cfg(test)]
mod unit_bootstrap_notes;
#[cfg(test)]
mod unit_bootstrap_refusals;
#[cfg(test)]
mod unit_bootstrap_repeats;
#[cfg(test)]
mod unit_bootstrap_requests;
#[cfg(test)]
mod unit_bootstrap_rows;
#[cfg(test)]
mod unit_bootstrap_shown;
#[cfg(test)]
mod unit_bootstrap_state;
#[cfg(test)]
mod unit_bootstrap_support;
#[cfg(test)]
mod unit_bootstrapped;
#[cfg(test)]
mod unit_certify;
#[cfg(test)]
mod unit_chain;
#[cfg(test)]
mod unit_closure;
#[cfg(test)]
mod unit_conflict;
#[cfg(test)]
mod unit_copied;
#[cfg(test)]
mod unit_core;
#[cfg(test)]
mod unit_data_hash;
#[cfg(test)]
mod unit_drafts;
#[cfg(test)]
mod unit_dropped_changes;
#[cfg(test)]
mod unit_ending;
#[cfg(test)]
mod unit_ending_restart;
#[cfg(test)]
mod unit_epoch;
#[cfg(test)]
mod unit_failure;
#[cfg(test)]
mod unit_former_host;
#[cfg(test)]
mod unit_group;
#[cfg(test)]
mod unit_group_support;
#[cfg(test)]
mod unit_host;
#[cfg(test)]
mod unit_interface_group;
#[cfg(test)]
mod unit_kept;
#[cfg(test)]
mod unit_load_managed;
#[cfg(test)]
mod unit_long_discarded;
#[cfg(test)]
mod unit_long_message;
#[cfg(test)]
mod unit_manage;
#[cfg(test)]
mod unit_manage_support;
#[cfg(test)]
mod unit_name_packets;
#[cfg(test)]
mod unit_new_host;
#[cfg(test)]
mod unit_new_state;
#[cfg(test)]
mod unit_no_suite;
#[cfg(test)]
mod unit_offer;
#[cfg(test)]
mod unit_owner_key;
#[cfg(test)]
mod unit_owner_update;
#[cfg(test)]
mod unit_owner_work;
#[cfg(test)]
mod unit_packet_numbers;
#[cfg(test)]
mod unit_packets;
#[cfg(test)]
mod unit_packets_support;
#[cfg(test)]
mod unit_parts_written;
#[cfg(test)]
mod unit_pipes;
#[cfg(test)]
mod unit_pipes_support;
#[cfg(test)]
mod unit_places_for_sessions;
#[cfg(test)]
mod unit_poll_round;
#[cfg(test)]
mod unit_reannounced;
#[cfg(test)]
mod unit_record_input;
#[cfg(test)]
mod unit_records;
#[cfg(test)]
mod unit_reference;
#[cfg(test)]
mod unit_removal;
#[cfg(test)]
mod unit_seed_waits;
#[cfg(test)]
mod unit_session;
#[cfg(test)]
mod unit_session_support;
#[cfg(test)]
mod unit_short_code;
#[cfg(test)]
mod unit_short_code_deletion;
#[cfg(test)]
mod unit_short_code_ends;
#[cfg(test)]
mod unit_short_code_records;
#[cfg(test)]
mod unit_short_code_refusals;
#[cfg(test)]
mod unit_short_code_repeats;
#[cfg(test)]
mod unit_short_code_state;
#[cfg(test)]
mod unit_short_code_support;
#[cfg(test)]
mod unit_signature_content;
#[cfg(test)]
mod unit_start_names;
#[cfg(test)]
mod unit_state;
#[cfg(test)]
mod unit_stop_transfers;
#[cfg(test)]
mod unit_support;
#[cfg(test)]
mod unit_tails;
#[cfg(test)]
mod unit_take_copy;
#[cfg(test)]
mod unit_taken_sessions;
#[cfg(test)]
mod unit_transfers;
#[cfg(test)]
mod unit_waiting;
#[cfg(test)]
mod unit_whole_state;
#[cfg(test)]
mod unit_window;

use core::mem::MaybeUninit;
use core::num::NonZeroUsize;

use zeroize::Zeroize;

use self::bootstrap_admission::RequestSlot;
use self::bootstrap_codes::{CodeSlot, OpenCodes};
use self::bootstrap_exchange::ExchangeSlot;
use self::config::{Config, MemoryPlan};
use self::copied::CopiedSlot;
use self::ending::{Ending, Removal};
use self::events::{Event, EventQueue, EventSlot};
use self::failure::{
    Failure, SECTION_DIAGNOSTICS, SECTION_END, SECTION_NUMBERS, SECTION_PARTS, SECTION_RANDOMNESS, SECTION_RECORDS,
    SECTION_REMOVAL, SECTION_START, SECTION_SUITES, here,
};
use self::group::NEXT_INDEX;
use self::group::{ApplicationDataHash, HeldGroup};
use self::host_part::HostPart;
use self::log::{CommandSubject, KeyReference, LogQueue, LogRecord};
use self::manage_records::ManagedRecord;
use self::names::{DiagnosticsMode, KeyLocation, LogLevel, RecordKind, Role, StopReason, StoreOperation};
use self::peers::{AddressSlot, PeerSlot};
use self::pipes::Answering;
use self::random::{NotReady, RandomSource};
use self::receive::Receiving;
use self::records::{DeviceKeyRecord, ONLY_INDEX, RECORD_HEADER_LENGTH, RecordHeader, RecordRefusal};
use self::session::{Announcing, OwnSession, Progress};
use self::store::{StoreContent, StoreQueue, StoreSlot};
use self::taken_sessions::TakenSessionSlot;
use self::transfers::{QueueSlot, TransferSlot, TransferState};
use self::transmit::Lending;
use crate::codec::{CipherSuite, Label, MessageKind, Number, RefHashInput, RefHashValue, label};
use crate::crypto::{CryptoError, MAX_KEY_CANDIDATES, Signer, SuiteCrypto, library_signer, suite_crypto};
use crate::stack::{self, LeftOnStack};
use crate::status::Status;

/// The tables of a core, in the memory the application gives (`api.md` 2.2). Their `Debug` shows nothing of it:
/// it may hold secrets of a core that was there before.
pub struct Tables<'m> {
    /// The records to store, `max_queued_outputs` entries.
    pub store: &'m mut [StoreSlot],
    /// The events, `max_queued_outputs` entries.
    pub events: &'m mut [EventSlot],
    /// The log records, `max_log_records` entries.
    pub log: &'m mut [LogRecord],
    /// The devices whose sessions the core holds, `max_peers` entries.
    pub peers: &'m mut [PeerSlot],
    /// Their transport addresses, `max_addresses_per_peer` entries for each.
    pub addresses: &'m mut [AddressSlot],
    /// The copied keys, `max_copied_keys` entries.
    pub copied: &'m mut [CopiedSlot],
    /// The devices whose sessions the core took in its own session, twice `max_peers` entries.
    pub taken_sessions: &'m mut [TakenSessionSlot],
    /// The transfers, `max_open_transfers` entries.
    pub transfers: &'m mut [TransferSlot],
    /// The outgoing data packets, `max_queued_packets` entries.
    pub queue: &'m mut [QueueSlot],
    /// The open bootstrapping codes, `max_bootstrapping_codes` entries.
    pub codes: &'m mut [CodeSlot],
    /// The bootstrapping exchanges, `max_bootstrapping_codes` entries, at least 1.
    pub exchanges: &'m mut [ExchangeSlot],
    /// The admission requests, `max_admission_requests` entries.
    pub requests: &'m mut [RequestSlot],
    /// The areas of bytes, [`config::ByteAreas::total`] bytes.
    pub bytes: &'m mut [u8],
}

impl core::fmt::Debug for Tables<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("Tables").finish_non_exhaustive()
    }
}

impl Tables<'_> {
    /// Refuses tables of other sizes than those of `plan`.
    fn check_sizes(&self, plan: &MemoryPlan) -> Result<(), Failure> {
        let too_small = |location| Failure::new(Status::MemoryTooSmall, failure::SECTION_MEMORY, location);
        let sizes = [
            (self.store.len(), plan.store_slots),
            (self.events.len(), plan.event_slots),
            (self.log.len(), plan.log_slots),
            (self.peers.len(), plan.peer_slots),
            (self.addresses.len(), plan.address_slots),
            (self.copied.len(), plan.copied_slots),
            (self.taken_sessions.len(), plan.taken_session_slots),
            (self.transfers.len(), plan.transfer_slots),
            (self.queue.len(), plan.queue_slots),
            (self.codes.len(), plan.code_slots),
            (self.exchanges.len(), plan.exchange_slots),
            (self.requests.len(), plan.request_slots),
            (self.bytes.len(), plan.areas.total()?),
        ];
        for (given, needed) in sizes {
            if given < needed {
                return Err(too_small(here!()));
            }
            if given > needed {
                return Err(Failure::new(Status::InvalidArgument, failure::SECTION_MEMORY, here!()));
            }
        }
        Ok(())
    }
}

/// The areas of bytes of a core. Their `Debug` shows none of them: many hold secrets.
struct Areas<'m> {
    record_in: &'m mut [u8],
    record_out: &'m mut [u8],
    device_candidate: &'m mut [u8],
    device_private: &'m mut [u8],
    device_public: &'m mut [u8],
    group: &'m mut [u8],
    /// The record of the Group of the next epoch, while it is being written.
    next_group: &'m mut [u8],
    group_state: &'m mut [u8],
    own_line: &'m mut [u8],
    host_line: &'m mut [u8],
    /// The records of the group state, the own line and the host's line of the other generation:
    /// given back under the other record index, or of a group state being taken until its record
    /// is confirmed (see [`group`]).
    next_group_state: &'m mut [u8],
    next_own_line: &'m mut [u8],
    next_host_line: &'m mut [u8],
    certificate_number: &'m mut [u8],
    /// The record of the group closure, once the core takes it.
    group_closure: &'m mut [u8],
    full_group_state: &'m mut [u8],
    /// Host: the owner key updates kept and the Groups of the earlier epochs served (see [`kept`]).
    kept_updates: &'m mut [u8],
    hosted_groups: &'m mut [u8],
    hosted_keys: &'m mut [u8],
    /// Host: what the group owner does on this device (see [`manage`]).
    approved: &'m mut [u8],
    recovery_key_proof: &'m mut [u8],
    given_key: &'m mut [u8],
    owner_closure: &'m mut [u8],
    draft: &'m mut [u8],
    owner_scratch: &'m mut [u8],
    copy_updates: &'m mut [u8],
    issued_certificate: &'m mut [u8],
    signed_certificate: &'m mut [u8],
    hosted_marks: &'m mut [u8],
    draft_marks: &'m mut [u8],
    signed_marks: &'m mut [u8],
    /// The bitmap of the lines the host reported as suspended last.
    reported_suspensions: &'m mut [u8],
    session_private: &'m mut [u8],
    session_public: &'m mut [u8],
    session_signature: &'m mut [u8],
    signature_content: &'m mut [u8],
    message_out: &'m mut [u8],
    message_part: &'m mut [u8],
    message_in: &'m mut [u8],
    /// The signature of the own addressed session announcement to the device of each slot of the table
    /// of peers, while it may have to be sent again.
    answer_signatures: &'m mut [u8],
    evidence: &'m mut [u8],
    /// Bytes of the place of one copied key in `evidence`.
    evidence_stride: usize,
    peer_bytes: &'m mut [u8],
    /// One whole group state certificate: that which came with a group state being taken, or the latest that
    /// came while the number of the one before was being written.
    certificate: &'m mut [u8],
    /// The bitmaps of the suspended and of the revoked lines of the group state certificate in force.
    marks_in_force: &'m mut [u8],
    /// The same of the one whose number is being stored.
    marks_being_stored: &'m mut [u8],
    windows: &'m mut [u8],
    queued_payloads: &'m mut [u8],
    event_payloads: &'m mut [u8],
    exchange_bytes: &'m mut [u8],
    /// New device: the code it began with, then the display name it proposes.
    own_code: &'m mut [u8],
    /// New device: the record of the registration of its short code (format 8.6).
    own_short_code: &'m mut [u8],
    /// Host: the record of each admission request, at the place of its slot.
    admission_requests: &'m mut [u8],
    /// Bytes of the place of one admission request.
    request_stride: usize,
}

/// The generation of the records of a group state and its lines whose lengths are `lengths` in the
/// areas `areas`, if they are whole: the group state, the own line and the host's line of one
/// generation, each line leading to the root of that group state, the host's at the index the group
/// state names (format 6.2; a host keeps the full group state instead, C.1). Records of one generation
/// that are of two group states, each left of a set that was not all written, are no whole set. Each
/// record was read alone when it was given back.
fn whole_generation(
    config: &Config,
    lengths: (Option<RecordLength>, Option<RecordLength>, Option<RecordLength>),
    areas: (&[u8], &[u8], &[u8]),
) -> Result<Option<u32>, Failure> {
    let records = (
        lengths.0.and_then(|length| length.record_in(areas.0)),
        lengths.1.and_then(|length| length.record_in(areas.1)),
        lengths.2.and_then(|length| length.record_in(areas.2)),
    );
    let (Some(state), Some(own), Some(host)) = records else { return Ok(None) };
    let read = (
        group::decode_group_state(state, config),
        group::decode_own_line(own, config),
        group::decode_host_line(host, config),
    );
    let (Ok(state), Ok(own), Ok(host)) = read else { return Ok(None) };
    let of_one = own.generation == state.generation
        && host.generation == state.generation
        && host.line.line.proof.line_index == state.state.host;
    let Some(crypto) = suite_crypto(state.suite).filter(|_| of_one) else { return Ok(None) };
    let whole = group::line_leads_to_root(crypto, &own.line, &state.state)?
        && group::line_leads_to_root(crypto, &host.line, &state.state)?;
    Ok(whole.then_some(state.generation))
}

/// The two equal halves of `area`.
fn halves(area: &mut [u8]) -> Option<(&mut [u8], &mut [u8])> {
    let half = area.len().checked_div(group::GENERATIONS)?;
    area.split_at_mut_checked(half)
}

/// The first parts of `bytes`, one of each of `lengths`, and the rest.
fn split_each<const PARTS: usize>(
    bytes: &mut [u8],
    lengths: [usize; PARTS],
) -> Option<([&mut [u8]; PARTS], &mut [u8])> {
    let mut rest = bytes;
    let mut parts = core::array::from_fn(|_| <&mut [u8]>::default());
    for (part, length) in parts.iter_mut().zip(lengths) {
        (*part, rest) = core::mem::take(&mut rest).split_at_mut_checked(length)?;
    }
    Some((parts, rest))
}

impl core::fmt::Debug for Areas<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("Areas").finish_non_exhaustive()
    }
}

impl<'m> Areas<'m> {
    /// Splits `bytes` into the areas of `plan`.
    fn split(bytes: &'m mut [u8], plan: &MemoryPlan) -> Option<Self> {
        let areas = &plan.areas;
        let (record_in, rest) = bytes.split_at_mut_checked(areas.record_in)?;
        let (record_out, rest) = rest.split_at_mut_checked(areas.record_out)?;
        let (device_candidate, rest) = rest.split_at_mut_checked(areas.device_candidate)?;
        let (device_private, rest) = rest.split_at_mut_checked(areas.device_private)?;
        let (device_public, rest) = rest.split_at_mut_checked(areas.device_public)?;
        let (group, rest) = rest.split_at_mut_checked(areas.group)?;
        let (group, next_group) = halves(group)?;
        let (group_state, rest) = rest.split_at_mut_checked(areas.group_state)?;
        let (group_state, next_group_state) = halves(group_state)?;
        let (own_line, rest) = rest.split_at_mut_checked(areas.own_line)?;
        let (own_line, next_own_line) = halves(own_line)?;
        let (host_line, rest) = rest.split_at_mut_checked(areas.host_line)?;
        let (host_line, next_host_line) = halves(host_line)?;
        let (certificate_number, rest) = rest.split_at_mut_checked(areas.certificate_number)?;
        let (group_closure, rest) = rest.split_at_mut_checked(areas.group_closure)?;
        let (full_group_state, rest) = rest.split_at_mut_checked(areas.full_group_state)?;
        let (kept_updates, rest) = rest.split_at_mut_checked(areas.kept_updates)?;
        let (hosted_groups, rest) = rest.split_at_mut_checked(areas.hosted_groups)?;
        let (hosted_keys, rest) = rest.split_at_mut_checked(areas.hosted_keys)?;
        let ([approved, recovery_key_proof, given_key], rest) =
            split_each(rest, [areas.approved, areas.recovery_key_proof, areas.given_key])?;
        let ([owner_closure, draft, owner_scratch, copy_updates], rest) =
            split_each(rest, [areas.owner_closure, areas.draft, areas.owner_scratch, areas.copy_updates])?;
        let (issued_certificate, rest) = rest.split_at_mut_checked(areas.issued_certificate)?;
        let (signed_certificate, rest) = rest.split_at_mut_checked(areas.signed_certificate)?;
        let ([hosted_marks, draft_marks, signed_marks, reported_suspensions], rest) =
            split_each(rest, [areas.hosted_marks, areas.draft_marks, areas.signed_marks, areas.reported_suspensions])?;
        let ([session_private, session_public, session_signature, signature_content], rest) = split_each(
            rest,
            [areas.session_private, areas.session_public, areas.session_signature, areas.signature_content],
        )?;
        let ([message_out, message_part, message_in, answer_signatures], rest) =
            split_each(rest, [areas.message_out, areas.message_part, areas.message_in, areas.answer_signatures])?;
        let ([evidence, peer_bytes, certificate, certificate_marks], rest) =
            split_each(rest, [areas.evidence, areas.peer_bytes, areas.certificate, areas.certificate_marks])?;
        let marks_length = certificate_marks.len().checked_div(take_certificate::MARKS_KEPT)?;
        let (marks_in_force, marks_being_stored) = certificate_marks.split_at_mut_checked(marks_length)?;
        let ([windows, queued_payloads, event_payloads], rest) =
            split_each(rest, [areas.windows, areas.queued_payloads, areas.event_payloads])?;
        let ([exchange_bytes, own_code, own_short_code, admission_requests], rest) =
            split_each(rest, [areas.exchange_bytes, areas.own_code, areas.own_short_code, areas.admission_requests])?;
        rest.is_empty().then_some(Self {
            record_in,
            record_out,
            device_candidate,
            device_private,
            device_public,
            group,
            next_group,
            group_state,
            own_line,
            host_line,
            next_group_state,
            next_own_line,
            next_host_line,
            certificate_number,
            group_closure,
            full_group_state,
            kept_updates,
            hosted_groups,
            hosted_keys,
            approved,
            recovery_key_proof,
            given_key,
            owner_closure,
            draft,
            owner_scratch,
            copy_updates,
            issued_certificate,
            signed_certificate,
            hosted_marks,
            draft_marks,
            signed_marks,
            reported_suspensions,
            session_private,
            session_public,
            session_signature,
            signature_content,
            message_out,
            message_part,
            message_in,
            answer_signatures,
            evidence,
            evidence_stride: areas.evidence.checked_div(plan.copied_slots).unwrap_or(0),
            peer_bytes,
            certificate,
            marks_in_force,
            marks_being_stored,
            windows,
            queued_payloads,
            event_payloads,
            exchange_bytes,
            own_code,
            own_short_code,
            admission_requests,
            request_stride: areas.admission_requests.checked_div(plan.request_slots).unwrap_or(0),
        })
    }

    fn erase(&mut self) {
        self.record_in.zeroize();
        self.record_out.zeroize();
        self.erase_device_key();
        self.erase_group();
        self.session_private.zeroize();
        self.session_public.zeroize();
        self.session_signature.zeroize();
        self.signature_content.zeroize();
        self.message_out.zeroize();
        self.message_part.zeroize();
        self.message_in.zeroize();
        self.answer_signatures.zeroize();
        self.evidence.zeroize();
        self.peer_bytes.zeroize();
        self.windows.zeroize();
        self.queued_payloads.zeroize();
        self.event_payloads.zeroize();
        self.exchange_bytes.zeroize();
        self.own_code.zeroize();
        self.own_short_code.zeroize();
        self.admission_requests.zeroize();
    }

    fn erase_device_key(&mut self) {
        self.device_candidate.zeroize();
        self.device_private.zeroize();
        self.device_public.zeroize();
    }

    fn erase_group(&mut self) {
        self.group.zeroize();
        self.next_group.zeroize();
        self.group_state.zeroize();
        self.own_line.zeroize();
        self.host_line.zeroize();
        self.erase_next_generation();
        self.certificate_number.zeroize();
        self.group_closure.zeroize();
        self.certificate.zeroize();
        self.marks_in_force.zeroize();
        self.marks_being_stored.zeroize();
        self.kept_updates.zeroize();
        self.hosted_groups.zeroize();
        self.erase_hosted();
        self.erase_management();
        self.approved.zeroize();
    }

    /// Erases what the group owner does on this device, but for what was approved, whose record may be lent
    /// from its area.
    fn erase_management(&mut self) {
        self.recovery_key_proof.zeroize();
        self.given_key.zeroize();
        self.owner_closure.zeroize();
        self.draft.zeroize();
        self.owner_scratch.zeroize();
        self.copy_updates.zeroize();
    }

    /// Erases the records of a group member given back: both generations of the group state and its lines,
    /// and the certificate number.
    fn erase_member_records(&mut self) {
        self.group_state.zeroize();
        self.own_line.zeroize();
        self.host_line.zeroize();
        self.erase_next_generation();
        self.certificate_number.zeroize();
    }

    /// Erases what a group member holds of its group state, in both generations.
    fn erase_member(&mut self) {
        self.erase_member_records();
        self.certificate.zeroize();
        self.marks_in_force.zeroize();
        self.marks_being_stored.zeroize();
    }

    /// Erases what a host holds of the group state it hosts.
    fn erase_hosted(&mut self) {
        self.full_group_state.zeroize();
        self.hosted_keys.zeroize();
        self.issued_certificate.zeroize();
        self.signed_certificate.zeroize();
        self.hosted_marks.zeroize();
        self.draft_marks.zeroize();
        self.signed_marks.zeroize();
        self.reported_suspensions.zeroize();
    }

    /// Erases the records of the other generation.
    fn erase_next_generation(&mut self) {
        self.next_group_state.zeroize();
        self.next_own_line.zeroize();
        self.next_host_line.zeroize();
    }

    /// Swaps the records of the two generations.
    fn swap_generations(&mut self) {
        self.group_state.swap_with_slice(self.next_group_state);
        self.own_line.swap_with_slice(self.next_own_line);
        self.host_line.swap_with_slice(self.next_host_line);
    }

    /// The area a record of `kind` is given back into: the records of a full group state and of
    /// the group state certificate issued into their own areas, where the host keeps them, every
    /// other into the area of records given back.
    fn loading_area(&mut self, kind: RecordKind, index: u32) -> &mut [u8] {
        match kind {
            RecordKind::FullGroupState => self.full_group_state,
            RecordKind::GroupStateCertificate => self.issued_certificate,
            // The record of copied key evidence goes into the place of its slot; past the slots
            // there is no place, and the record is refused once its header is read.
            RecordKind::CopiedKeyEvidence => {
                let stride = self.evidence_stride;
                let place = usize::try_from(index)
                    .ok()
                    .and_then(|slot| stride.checked_mul(slot))
                    .and_then(|start| Some(start..start.checked_add(stride)?));
                match place {
                    Some(range) if range.end <= self.evidence.len() => self.evidence.get_mut(range).unwrap_or_default(),
                    _ => &mut [],
                }
            }
            // A device that keeps none stored no such record.
            RecordKind::AdmissionRequest => {
                let stride = self.request_stride;
                let start = usize::try_from(index).ok().and_then(|slot| stride.checked_mul(slot));
                start
                    .and_then(|start| self.admission_requests.get_mut(start..start.checked_add(stride)?))
                    .unwrap_or_default()
            }
            RecordKind::OwnerKeyUpdate | RecordKind::OldestKeptEpoch if self.kept_updates.is_empty() => &mut [],
            RecordKind::HostedGroup if self.hosted_groups.is_empty() => &mut [],
            RecordKind::RecoveryKeyProof if self.recovery_key_proof.is_empty() => &mut [],
            RecordKind::ApprovedChange => self.approved,
            _ => self.record_in,
        }
    }

    /// Copies the first `length` bytes of the record given back into the area of the group record
    /// of `kind` and `index`; `None` if `kind` is no record of the group or the area is shorter.
    fn keep_group_record(&mut self, kind: RecordKind, index: u32, length: usize) -> Option<()> {
        let next = index != ONLY_INDEX;
        let area = match (kind, next) {
            (RecordKind::Group, false) => &mut *self.group,
            (RecordKind::GroupState, false) => &mut *self.group_state,
            (RecordKind::OwnLine, false) => &mut *self.own_line,
            (RecordKind::HostLine, false) => &mut *self.host_line,
            (RecordKind::GroupState, true) => &mut *self.next_group_state,
            (RecordKind::OwnLine, true) => &mut *self.next_own_line,
            (RecordKind::HostLine, true) => &mut *self.next_host_line,
            (RecordKind::CertificateNumber, false) => &mut *self.certificate_number,
            (RecordKind::GroupClosure, false) => &mut *self.group_closure,
            (RecordKind::RecoveryKeyProof, false) => &mut *self.recovery_key_proof,
            _ => return None,
        };
        area.get_mut(..length)?.copy_from_slice(self.record_in.get(..length)?);
        Some(())
    }
}

/// The length of a record that the core holds: at least one byte, so that an `Option` of it has no unwritten
/// bytes when there is no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordLength(NonZeroUsize);

impl RecordLength {
    /// The length `bytes`; `None` for 0, which no record has.
    const fn new(bytes: usize) -> Option<Self> {
        match NonZeroUsize::new(bytes) {
            Some(length) => Some(Self(length)),
            None => None,
        }
    }

    const fn get(self) -> usize {
        self.0.get()
    }

    /// The record of this length at the start of `area`.
    fn record_in(self, area: &[u8]) -> Option<&[u8]> {
        area.get(..self.get())
    }
}

/// The lengths of the records of the group given back, each `None` until it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GroupRecordLengths {
    group: Option<RecordLength>,
    /// Of the Group of the next epoch, while its record is being written; never given back.
    next_group: Option<RecordLength>,
    group_state: Option<RecordLength>,
    own_line: Option<RecordLength>,
    host_line: Option<RecordLength>,
    certificate_number: Option<RecordLength>,
    group_closure: Option<RecordLength>,
    full_group_state: Option<RecordLength>,
    issued_certificate: Option<RecordLength>,
    recovery_key_proof: Option<RecordLength>,
    approved_change: Option<RecordLength>,
    next_group_state: Option<RecordLength>,
    next_own_line: Option<RecordLength>,
    next_host_line: Option<RecordLength>,
}

impl GroupRecordLengths {
    /// Whether there is a record of a group member.
    const fn has_member_records(&self) -> bool {
        self.group_state.is_some()
            || self.own_line.is_some()
            || self.host_line.is_some()
            || self.next_group_state.is_some()
            || self.next_own_line.is_some()
            || self.next_host_line.is_some()
            || self.certificate_number.is_some()
    }

    /// The length held for `kind` given back under `index`, if it is a record of the group that
    /// may have that index.
    const fn of(&mut self, kind: RecordKind, index: u32) -> Option<&mut Option<RecordLength>> {
        match (kind, index) {
            (RecordKind::Group, ONLY_INDEX) => Some(&mut self.group),
            (RecordKind::GroupState, ONLY_INDEX) => Some(&mut self.group_state),
            (RecordKind::OwnLine, ONLY_INDEX) => Some(&mut self.own_line),
            (RecordKind::HostLine, ONLY_INDEX) => Some(&mut self.host_line),
            (RecordKind::GroupState, NEXT_INDEX) => Some(&mut self.next_group_state),
            (RecordKind::OwnLine, NEXT_INDEX) => Some(&mut self.next_own_line),
            (RecordKind::HostLine, NEXT_INDEX) => Some(&mut self.next_host_line),
            (RecordKind::CertificateNumber, ONLY_INDEX) => Some(&mut self.certificate_number),
            (RecordKind::GroupClosure, ONLY_INDEX) => Some(&mut self.group_closure),
            (RecordKind::FullGroupState, ONLY_INDEX) => Some(&mut self.full_group_state),
            (RecordKind::GroupStateCertificate, ONLY_INDEX) => Some(&mut self.issued_certificate),
            (RecordKind::RecoveryKeyProof, ONLY_INDEX) => Some(&mut self.recovery_key_proof),
            (RecordKind::ApprovedChange, ONLY_INDEX) => Some(&mut self.approved_change),
            _ => None,
        }
    }

    /// Forgets the records of a group member: both generations of the group state and its lines, and the
    /// certificate number.
    const fn forget_member_records(&mut self) {
        self.group_state = None;
        self.own_line = None;
        self.host_line = None;
        self.next_group_state = None;
        self.next_own_line = None;
        self.next_host_line = None;
        self.certificate_number = None;
    }

    /// Swaps the lengths of the records of the two generations.
    const fn swap_generations(&mut self) {
        core::mem::swap(&mut self.group_state, &mut self.next_group_state);
        core::mem::swap(&mut self.own_line, &mut self.next_own_line);
        core::mem::swap(&mut self.host_line, &mut self.next_host_line);
    }
}

/// Where the core is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Made; records may be given back.
    Loading,
    /// A session has been started; records may no longer be given back.
    Started,
    /// Stopped in its group (`api.md` 3.3).
    Stopped(StopReason),
    /// A record given back was refused: the core cannot go on with this object (`api.md` A.4,
    /// class of `CPB_STATUS_INVALID_RECORD` and `CPB_STATUS_RECORD_TOO_NEW`).
    RecordRefused,
    /// Wiped (`api.md` 3.4): every call gives `CPB_STATUS_WRONG_STATE`.
    Wiped,
}

/// What a start of a session took of the records of the group given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TakenGroup {
    /// Whether a start has taken them.
    taken: bool,
    /// The group they hold, if any.
    group: Option<HeldGroup>,
}

impl TakenGroup {
    /// No start has taken them yet.
    const NOT_YET: Self = Self { taken: false, group: None };

    /// Taken: they hold `group`, if any.
    const fn holding(group: Option<HeldGroup>) -> Self {
        Self { taken: true, group }
    }
}

/// Which records were given back since the core was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum GivenRecords {
    /// None.
    #[default]
    None,
    /// Only what a device without a device key holds: the record of the boot count and the random seed,
    /// which it writes before it makes its key (`api.md` 2.5), and the registration of a short
    /// bootstrapping code that is printed, which it gets at manufacture (`api.md` 7.3).
    OfNoKey,
    /// Another one, alone or with others.
    Others,
}

impl GivenRecords {
    /// With a part of a record of `kind` given back too.
    const fn with(self, kind: RecordKind) -> Self {
        match (self, kind) {
            (Self::None | Self::OfNoKey, RecordKind::BootCountAndSeed | RecordKind::ShortCodeRegistration) => {
                Self::OfNoKey
            }
            _ => Self::Others,
        }
    }
}

/// The device key the core holds: its suite, where its private key is, and whether its record is
/// stored. Its bytes are in the areas of the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeviceKey {
    suite: CipherSuite,
    location: KeyLocation,
    stored: bool,
}

/// A record being given back in parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loading {
    kind: RecordKind,
    index: u32,
    length: usize,
    received: usize,
    header_checked: bool,
}

/// A record to write, or a part of it (`cpb_store`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorePart<'a> {
    /// The number to confirm the record with.
    pub store_id: u32,
    /// Write or delete.
    pub operation: StoreOperation,
    /// Whether the record holds a private key or a random seed.
    pub secret: bool,
    /// The version of the form of the record.
    pub record_version: u16,
    /// What the record is.
    pub record_kind: RecordKind,
    /// Which record of that kind.
    pub record_index: u32,
    /// The length of the whole record.
    pub record_length: u64,
    /// The position of this part in the record.
    pub offset: u64,
    /// The bytes of this part.
    pub part: &'a [u8],
}

/// The snapshot of what the core holds (`cpb_core_state`), as far as this core keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreState {
    /// What the core is in its group.
    pub role: Role,
    /// Why it stopped, or [`StopReason::None`].
    pub stop_reason: StopReason,
    /// The cipher suite of its group; `None` without a group.
    pub cipher_suite: Option<CipherSuite>,
    /// The epoch it holds; 0 without a group.
    pub epoch: u16,
    /// The number of the group state it holds; `None` without one.
    pub group_state_number: Option<Number>,
    /// The host number of the group state certificate it holds, for the host the last one it issued;
    /// `None` without one, and for a group member until it has taken one in the epoch it is in.
    pub host_number: Option<Number>,
    /// The boot count of its session, or the last one stored before it, if there was one.
    pub boot_count: Option<Number>,
    /// Whether it took a group state certificate in this session, and so may send transfers.
    pub ready: bool,
    /// Whether the group state certificate it holds suspends its outgoing transfers.
    pub suspended: bool,
    /// Whether it waits for owner key updates that the host no longer keeps (format 9.8).
    pub waits_for_owner_key_updates: bool,
    /// The key reference of the device key; none without a device key.
    pub device: KeyReference,
    /// The number of the last event the snapshot includes.
    pub state_version: u64,
    /// The devices whose sessions the core holds.
    pub peer_count: u32,
    /// The application data hash of the group state it holds; none without one (format 5, 6.1).
    pub application_data_hash: ApplicationDataHash,
}

/// Where the bytes of a part of a record stand.
#[derive(Clone, Copy)]
enum PartPlace {
    /// In the record of evidence of this slot.
    Evidence { slot: usize, start: usize, end: usize },
    /// In the area of what the group owner approved.
    Approved { start: usize, end: usize },
    /// In the area that records are written into.
    Written { start: usize, end: usize },
}

/// The core of one device (`cpb_core`). In a build without the feature `host` every function of a host, or of
/// a group owner who manages the group, refuses with `CPB_STATUS_NOT_BUILT` (`api.md` 2.7).
#[derive(Debug)]
pub struct Core<'m> {
    config: Config,
    plan: MemoryPlan,
    store_table: &'m mut [StoreSlot],
    event_table: &'m mut [EventSlot],
    log_table: &'m mut [LogRecord],
    peer_table: &'m mut [PeerSlot],
    address_table: &'m mut [AddressSlot],
    /// The copied keys (format 7.3).
    copied_table: &'m mut [CopiedSlot],
    /// The boot counts of the sessions taken in the own session (format 7.5).
    taken_sessions: &'m mut [TakenSessionSlot],
    transfer_table: &'m mut [TransferSlot],
    queue_table: &'m mut [QueueSlot],
    /// Host: the open bootstrapping codes (format 8.1).
    code_table: &'m mut [CodeSlot],
    /// The bootstrapping exchanges: at the host that of each open code, at a new device its own (see
    /// [`bootstrap_exchange`]).
    exchange_table: &'m mut [ExchangeSlot],
    /// Host: the admission requests (format 8.5).
    request_table: &'m mut [RequestSlot],
    /// Host: the admission requests it made or was given back since it started (see
    /// [`bootstrap_admission`]).
    requests: bootstrap_admission::RequestOrder,
    codes: OpenCodes,
    /// New device: the bootstrapping it began (see [`bootstrap_device`]).
    bootstrapping: Option<bootstrap_device::Bootstrapping>,
    /// New device: its short bootstrapping code (see [`short_code_device`]).
    short_code: short_code_device::OwnShortCode,
    transfers: TransferState,
    areas: Areas<'m>,
    phase: Phase,
    diagnostics: DiagnosticsMode,
    time: u64,
    random: RandomSource,
    device_key: Option<DeviceKey>,
    /// The boot count of the current session, or of the last one; `None` before the first.
    boot_count: Option<Number>,
    /// The highest boot count known to be in nonvolatile memory, if any is.
    stored_boot_count: Option<Number>,
    /// The boot count given back at the start: the core may have announced a session with it before.
    loaded_boot_count: Option<Number>,
    /// The boot count and the session reference of the last session announced since the start.
    announced_session: Option<(Number, KeyReference)>,
    boot_record_loaded: bool,
    /// The group state that removed the device, from its record given back (format 7.6).
    removed_by: Option<Removal>,
    /// The code number the event polled last names, which it lends ([`Self::event_code_number`]).
    polled_code_number: KeyReference,
    /// The number of the group state it was shown in bootstrapping, from its record given back, until
    /// the first session takes the records (goal 2).
    shown_group_state: Option<Number>,
    /// Where that record stands in nonvolatile memory.
    shown_record: store::RecordPlace,
    /// Where the record of the Group of a group shown stands, until the device holds that group.
    shown_group_record: store::RecordPlace,
    /// The record of the Group held, which a group state of a later epoch brought.
    group_record: store::OwedRecord,
    /// Whether the host took the group closure (see [`closure`]).
    closure: closure::Closure,
    /// Whether it waits for owner key updates the host no longer keeps (see [`waiting`]).
    missing_updates: waiting::MissingUpdates,
    /// The cipher suite of the records of copied keys given back, checked against the group at
    /// the first session.
    copied_suite: Option<CipherSuite>,
    group_records: GroupRecordLengths,
    /// Which owner key updates of earlier epochs are kept.
    kept: kept::KeptEpochs,
    /// Where a core that was the host stands, and which records of a host it still has.
    former_host: former_host::FormerHost,
    /// What the group owner does on this device (see [`manage`]).
    management: manage::Management,
    /// The record index under which the records of the group state held and its lines are
    /// written; the next generation goes under the other one (see [`group`]).
    held_index: u32,
    /// What the first start of a session took of the records of the group given back, kept for a
    /// start that is tried again after a failure the application can remedy: the records are
    /// taken once.
    group_taken: TakenGroup,
    /// Which records were given back since the core was made.
    records_given: GivenRecords,
    group: Option<HeldGroup>,
    /// The epoch and the number of the group state held about which it reported another one under that
    /// number (goal 2), which it does once. No record has them.
    reported_conflict: Option<(u16, Number)>,
    hosted: Option<host::Hosted>,
    session: Option<OwnSession>,
    transmit: Option<Lending>,
    last_request_id: u32,
    session_lifetime: Option<u32>,
    answering: Option<Answering>,
    receiving: Option<Receiving>,
    /// The message longer than the area of messages received whose parts come.
    long_message: Option<long_message::LongMessage>,
    /// The first check that an owner key update of the message being taken failed, if it was read
    /// before the rest of the message.
    failed_link: Option<names::Rule>,
    receiving_kind: Option<MessageKind>,
    /// The kind of the opened packet being taken, for the log record of its discard.
    receiving_packet_kind: Option<crate::codec::PacketKind>,
    state_request_owed: bool,
    /// A record of the group state or of the Group being written failed: it is asked for again at the next
    /// timeout or with the next session.
    next_records_wait: bool,
    /// The number of the group state held, if its display names came after it or with the records given back,
    /// and are not reported yet.
    names_to_report: Option<Number>,
    /// The records of the group state held that are written again with a display name.
    name_records: name_packets::NameRecords,
    /// A group state whose records are being written (see [`state`]).
    pending_state: Option<state::PendingState>,
    /// An end of the part the device has in the group, whose record is being written (see
    /// [`ending`]).
    pending_ending: Option<ending::PendingEnding>,
    /// The Group of the next epoch whose record is being written (format 6.5).
    pending_epoch: Option<epoch::PendingEpoch>,
    /// The message of the removal notice waiting to be sent (format 7.6).
    clear_reply: Option<removal::ClearReply>,
    /// Host: the sessions of keys it answered in the removal notice in its session (format 7.6).
    answered: [removal::AnsweredKey; removal::ANSWERED_KEYS],
    /// The length of the group state certificate in the area of the next certificate.
    next_certificate_length: Option<usize>,
    certificate: take_certificate::CertificateHeld,
    loading: Option<Loading>,
    store: StoreQueue,
    events: EventQueue,
    log: LogQueue,
    last_error: Option<LogRecord>,
    state_version: u64,
    progress: Progress,
}

impl<'m> Core<'m> {
    /// Makes a core with `config` in `tables` (`cpb_core_init`). The core holds nothing of a group
    /// yet.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_MEMORY_TOO_SMALL` if a table is shorter than the plan of `config` needs, and
    /// `CPB_STATUS_INVALID_ARGUMENT` if one is longer.
    pub fn new(config: Config, tables: Tables<'m>) -> Result<Self, Failure> {
        let plan = config.plan()?;
        tables.check_sizes(&plan)?;
        let Tables {
            store,
            events,
            log,
            peers,
            addresses,
            copied,
            taken_sessions,
            transfers,
            queue,
            codes,
            exchanges,
            requests,
            bytes,
        } = tables;
        let areas = Areas::split(bytes, &plan)
            .ok_or_else(|| Failure::new(Status::Internal, failure::SECTION_MEMORY, here!()))?;
        let mut core = Self {
            config,
            plan,
            store_table: store,
            event_table: events,
            log_table: log,
            peer_table: peers,
            address_table: addresses,
            copied_table: copied,
            taken_sessions,
            transfer_table: transfers,
            queue_table: queue,
            code_table: codes,
            exchange_table: exchanges,
            request_table: requests,
            requests: bootstrap_admission::RequestOrder::default(),
            codes: OpenCodes::default(),
            bootstrapping: None,
            short_code: short_code_device::OwnShortCode::default(),
            transfers: TransferState::default(),
            areas,
            phase: Phase::Loading,
            diagnostics: DiagnosticsMode::FollowBuild,
            time: 0,
            random: RandomSource::new(),
            device_key: None,
            boot_count: None,
            stored_boot_count: None,
            loaded_boot_count: None,
            announced_session: None,
            boot_record_loaded: false,
            removed_by: None,
            polled_code_number: KeyReference::default(),
            shown_group_state: None,
            shown_record: store::RecordPlace::None,
            shown_group_record: store::RecordPlace::None,
            group_record: store::OwedRecord::None,
            closure: closure::Closure::NotTaken,
            missing_updates: waiting::MissingUpdates::None,
            copied_suite: None,
            group_records: GroupRecordLengths::default(),
            kept: kept::KeptEpochs::default(),
            former_host: former_host::FormerHost::default(),
            management: manage::Management::default(),
            held_index: ONLY_INDEX,
            group_taken: TakenGroup::NOT_YET,
            records_given: GivenRecords::None,
            group: None,
            reported_conflict: None,
            hosted: None,
            session: None,
            transmit: None,
            last_request_id: 0,
            session_lifetime: None,
            answering: None,
            receiving: None,
            long_message: None,
            failed_link: None,
            receiving_kind: None,
            receiving_packet_kind: None,
            state_request_owed: false,
            next_records_wait: false,
            names_to_report: None,
            name_records: name_packets::NameRecords::default(),
            pending_state: None,
            pending_ending: None,
            pending_epoch: None,
            clear_reply: None,
            answered: [removal::NO_ANSWER; removal::ANSWERED_KEYS],
            next_certificate_length: None,
            certificate: take_certificate::CertificateHeld::default(),
            loading: None,
            store: StoreQueue::default(),
            events: EventQueue::default(),
            log: LogQueue::default(),
            last_error: None,
            state_version: 0,
            progress: Progress::default(),
        };
        core.clear_tables();
        Ok(core)
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    // ---------------------------------------------------------------------------------------
    // Accounting: every failure is a log record and the last error (`api.md` 9.2).

    /// The mode in force: debug in a debug build and release in a release build, unless
    /// overridden (`api.md` 9.3).
    #[must_use]
    pub const fn effective_diagnostics(&self) -> DiagnosticsMode {
        match self.diagnostics {
            DiagnosticsMode::FollowBuild => {
                if cfg!(debug_assertions) {
                    DiagnosticsMode::Debug
                } else {
                    DiagnosticsMode::Release
                }
            }
            mode => mode,
        }
    }

    /// Returns the status of `result`, and queues the log record of a failure.
    fn finish<T>(&mut self, result: Result<T, Failure>) -> Result<T, Status> {
        self.finish_about(result, CommandSubject::NONE)
    }

    /// As [`Self::finish`], for a command that names `subject`, which the log record then shows.
    fn finish_about<T>(&mut self, result: Result<T, Failure>, subject: CommandSubject) -> Result<T, Status> {
        result.map_err(|failure| {
            if self.phase != Phase::Wiped {
                let CommandSubject { device, transfer_number, packet_number } = subject;
                let record = LogRecord {
                    device,
                    transfer_number,
                    packet_number,
                    ..LogRecord::of_failure(&failure, LogLevel::Error, self.time, self.effective_diagnostics())
                };
                self.last_error = Some(record);
                self.log.push(self.log_table, record);
            }
            failure.status
        })
    }

    /// As [`Self::finish`], and takes the steps that `result` leaves the core to take.
    pub(super) fn finish_and_advance<T>(&mut self, result: Result<T, Failure>) -> Result<T, Status> {
        let finished = self.finish(result);
        if self.serves() {
            self.advance_and_log();
        }
        finished
    }

    /// Reports a failure found outside the core, at the boundary of the interface, such as a
    /// null pointer or a structure too small: queues its log record, keeps it as the last error
    /// and returns its status (`api.md` 9.2).
    pub fn refuse(&mut self, failure: Failure) -> Status {
        match self.finish::<()>(Err(failure)) {
            Ok(()) => Status::Internal,
            Err(status) => status,
        }
    }

    /// As [`Self::refuse`], for a call that gives the time: the core takes `now` first, as each of
    /// its functions that take the time, so the record holds the time of the call (`api.md` 4.2,
    /// 9.2).
    pub fn refuse_at(&mut self, now: u64, failure: Failure) -> Status {
        self.frequent_call(|core| {
            core.take_time(now);
            let refused = core.refuse(failure);
            if core.serves() {
                core.advance_and_log();
            }
            refused
        })
    }

    /// Does the `work` of a call of the application, and erases the stack it used (`stack`).
    pub(super) fn call<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        stack::with_all_erased(self.config.deepest_suite(), || work(self))
    }

    /// As [`Self::call`] for a call that an application makes for every packet, or again and again with nothing
    /// to do: it erases the stack only if its work left a secret there.
    pub(super) fn frequent_call<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        self.progress.left_on_stack = LeftOnStack::NoSecret;
        stack::with_all_erased_after_secrets(self.config.deepest_suite(), || {
            let result = work(self);
            (result, self.progress.left_on_stack)
        })
    }

    /// Does the `work` of giving a part of a message or record that is written, and erases the stack it used: what it
    /// moves may hold, between the fields that mean something, bytes that the writing left on the stack. A function
    /// of its own, for the stack it uses to be compared with what it erases.
    #[inline(never)]
    pub(super) fn lending_call<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        stack::with_lending_erased(|| work(self))
    }

    /// Notes, `if_so`, that the call that is on worked with secrets that it does not erase from the stack itself.
    /// The sealing and the opening of a packet erase theirs.
    pub(super) const fn note_secrets_left(&mut self, if_so: bool) {
        if if_so {
            self.progress.left_on_stack = LeftOnStack::Secrets;
        }
    }

    /// Queues a record of a step at `CPB_LOG_DEBUG`, in debug mode only (`api.md` 9.3).
    fn step(&mut self, section: &'static core::ffi::CStr, source_location: &'static core::ffi::CStr) {
        self.note_progress();
        if self.effective_diagnostics() == DiagnosticsMode::Debug {
            let step = Failure::new(Status::Ok, section, source_location);
            let record = LogRecord::of_failure(&step, LogLevel::Debug, self.time, DiagnosticsMode::Debug);
            self.log.push(self.log_table, record);
        }
    }

    /// Notes that the core did something: what waited for it may go on.
    pub(super) const fn note_progress(&mut self) {
        self.progress.count = self.progress.count.wrapping_add(1);
    }

    /// Whether the core serves its application: one that was wiped or refused a record does nothing more
    /// (`api.md` 3.4; A.1, `cpb_core_load_record`).
    pub(crate) const fn serves(&self) -> bool {
        !matches!(self.phase, Phase::RecordRefused | Phase::Wiped)
    }

    /// Refuses every call on a wiped core, and on one that refused a record every call but those that tell
    /// what happened to it and [`Self::wipe`].
    const fn check_serves(&self) -> Result<(), Failure> {
        if matches!(self.phase, Phase::RecordRefused) {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        self.check_not_wiped()
    }

    /// Refuses every call on a wiped core.
    const fn check_not_wiped(&self) -> Result<(), Failure> {
        if matches!(self.phase, Phase::Wiped) {
            return Err(Failure::new(Status::WrongState, SECTION_END, here!()));
        }
        Ok(())
    }

    /// Whether records were given back that the core has not taken yet: it takes them with its first
    /// session, or with the time it is told next if they make it a host without a group state (`api.md`
    /// 5.3). Until then more of them may come, in any order (`api.md` 3.1).
    pub(super) const fn holds_records_not_taken(&self) -> bool {
        matches!(self.phase, Phase::Loading)
            && !matches!(self.records_given, GivenRecords::None)
            && !self.group_taken.taken
    }

    /// Refuses a command that changes the device, its group, its codes or its records on a core that goes
    /// no further, as [`Self::check_not_ended`] does, and with `CPB_STATUS_WRONG_STATE` on one that holds
    /// records not taken yet: it would act on a part of what the device has stored, and nothing is queued
    /// for it, the random seed neither, whose record may be among those still to come.
    fn check_going(&self, section: &'static core::ffi::CStr) -> Result<(), Failure> {
        self.check_not_ended(section)?;
        if self.holds_records_not_taken() {
            return Err(Failure::new(Status::WrongState, section, here!()));
        }
        Ok(())
    }

    /// Refuses a command on a core that goes no further: `CPB_STATUS_STOPPED` on a stopped core,
    /// `CPB_STATUS_WRONG_STATE` on a wiped core or one that refused a record (`api.md` 3.3, 9.2). A former
    /// host that only deletes its records before it stops goes no further either.
    fn check_not_ended(&self, section: &'static core::ffi::CStr) -> Result<(), Failure> {
        match self.phase {
            Phase::Loading | Phase::Started if self.ends_after_deletions() => {
                Err(Failure::new(Status::Stopped, section, here!()))
            }
            Phase::Stopped(_) => Err(Failure::new(Status::Stopped, section, here!())),
            Phase::RecordRefused | Phase::Wiped => Err(Failure::new(Status::WrongState, section, here!())),
            Phase::Loading | Phase::Started => Ok(()),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Diagnostics and randomness.

    /// Chooses how much of the cause an error description shows (`cpb_core_set_diagnostics_mode`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a value that names no mode; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record.
    pub fn set_diagnostics_mode(&mut self, mode: u32) -> Result<(), Status> {
        let result = self.check_serves().and_then(|()| {
            DiagnosticsMode::from_value(mode)
                .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_DIAGNOSTICS, here!()))
        });
        let mode = self.finish(result)?;
        self.diagnostics = mode;
        Ok(())
    }

    /// Takes random bytes of the platform's random source (`cpb_core_add_entropy`, `api.md` 2.5).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_STOPPED` on a stopped core; `CPB_STATUS_WRONG_STATE` after
    /// [`Self::wipe`] or a refused record; `CPB_STATUS_NUMBER_EXHAUSTED` if a generator
    /// has served its last request.
    pub fn add_entropy(&mut self, bytes: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core
                .check_not_ended(SECTION_RANDOMNESS)
                .and_then(|()| core.random.add_entropy(bytes).map_err(|not_ready| not_ready.failure(here!())));
            core.finish(result)?;
            core.step(SECTION_RANDOMNESS, here!());
            Ok(())
        })
    }

    /// Makes sure the generator of this startup gives values: makes the seed of this startup and
    /// queues its record if it has none, which needs one free entry of the table of records.
    fn ready_random(&mut self) -> Result<(), Failure> {
        match self.random.fill(&mut []) {
            Ok(()) => Ok(()),
            Err(NotReady::NoStartupSeed) => {
                self.make_startup_seed(self.boot_count)?;
                Err(NotReady::SeedNotStored.failure(here!()))
            }
            Err(not_ready) => Err(not_ready.failure(here!())),
        }
    }

    /// As [`Self::ready_random`] for a message taken or a step of the core that needs a random value: a
    /// generator that gives values is asked for none.
    fn require_stored_seed(&mut self) -> Result<(), Failure> {
        if self.random.can_fill() { Ok(()) } else { self.ready_random() }
    }

    /// Makes the seed of this startup and queues the record of `boot_count` with it. Nothing
    /// changes when it fails.
    fn make_startup_seed(&mut self, boot_count: Option<Number>) -> Result<u32, Failure> {
        if !StoreQueue::has_room(self.store_table, 1) {
            return Err(Failure::new(Status::Capacity, SECTION_RECORDS, here!()));
        }
        self.random.make_startup_seed().map_err(|not_ready| not_ready.failure(here!()))?;
        let store_id = self.queue_record(StoreContent::BootCountAndSeed { boot_count, seed_number: 0 })?;
        self.step(SECTION_RANDOMNESS, here!());
        Ok(store_id)
    }

    /// Queues a record.
    fn queue_record(&mut self, content: StoreContent) -> Result<u32, Failure> {
        let store_id = self
            .store
            .queue(self.store_table, content)
            .map_err(|status| Failure::new(status, SECTION_RECORDS, here!()))?;
        self.note_progress();
        Ok(store_id)
    }

    // ---------------------------------------------------------------------------------------
    // Records given back (`api.md` 5.2).

    /// Takes one part of a record the core asked to store before (`cpb_core_load_record`), after
    /// [`Self::new`] and before [`Self::start_session`], parts in order. The core takes the records
    /// with its first session, or with the next [`Self::handle_timeout`] if they make the device a host
    /// without a group state; until then a call that changes the device, its group, its codes or its
    /// records gives `CPB_STATUS_WRONG_STATE` and changes nothing. A device that was given no record of
    /// a device key takes them as it makes or names its key ([`Self::generate_device_key`],
    /// [`Self::set_external_device_key`]), and one that was given none takes none after it.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` after the session started or the core took the records given
    ///   back, after the core made or was named its device key, after a refused record, after [`Self::wipe`], or for the record of the random seed
    ///   once the seed of this startup is made.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for a part out of order, past the length of the record or
    ///   of another record begun before, and for `CPB_RECORD_GROUP_COPY`, which is not given back;
    ///   the call changes nothing.
    /// - `CPB_STATUS_INVALID_RECORD`, `CPB_STATUS_RECORD_TOO_NEW` or
    ///   `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a record that is refused (see [`records`]); the
    ///   core then takes no further step. A kind this library does not name is too new: only a
    ///   later library wrote it.
    pub fn load_record(
        &mut self,
        record_kind: u32,
        record_index: u32,
        record_length: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), Status> {
        self.call(|core| {
            let result = core.load_part(record_kind, record_index, record_length, offset, bytes);
            if let (Ok(()), Some(kind)) = (&result, RecordKind::from_value(record_kind)) {
                core.records_given = core.records_given.with(kind);
            }
            if let Err(failure) = &result
                && matches!(
                    failure.status,
                    Status::InvalidRecord | Status::RecordTooNew | Status::UnsupportedCipherSuite
                )
            {
                core.loading = None;
                core.areas.record_in.zeroize();
                if let Some(kind) = RecordKind::from_value(record_kind) {
                    core.areas.loading_area(kind, record_index).zeroize();
                }
                core.refuse_records();
            }
            core.finish(result)
        })
    }

    fn load_part(
        &mut self,
        record_kind: u32,
        record_index: u32,
        record_length: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), Failure> {
        if RecordKind::from_value(record_kind).is_some_and(RecordKind::is_kept_by_host) {
            HostPart::required(here!())?;
        }
        self.check_serves()?;
        // A start of a session that failed took the records given back.
        if self.phase != Phase::Loading || self.group_taken.taken {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        let invalid_argument = |location| Failure::new(Status::InvalidArgument, SECTION_PARTS, location);
        let refused = |location| Failure::new(Status::InvalidRecord, SECTION_RECORDS, location);
        // A kind this library does not name was written by a later one: no way back (`api.md` 5.2).
        let kind = RecordKind::from_value(record_kind)
            .ok_or_else(|| Failure::new(Status::RecordTooNew, SECTION_RECORDS, here!()))?;
        // The group copy leaves the device and comes only as the copy of a new host (format 11.5).
        if kind == RecordKind::GroupCopy {
            return Err(invalid_argument(here!()));
        }
        let offset = usize::try_from(offset).map_err(|_| invalid_argument(here!()))?;
        let mut loading = match self.loading {
            None => {
                if offset != 0 {
                    return Err(invalid_argument(here!()));
                }
                if kind == RecordKind::BootCountAndSeed && self.random.startup_seed_made() {
                    return Err(Failure::new(Status::WrongState, SECTION_RANDOMNESS, here!()));
                }
                let length = usize::try_from(record_length).map_err(|_| refused(here!()))?;
                if records::current_form(kind).is_none() {
                    return Err(refused(here!()));
                }
                // Only the records of a group state and its lines have two indexes (see [`group`]).
                let loaded_before = match kind {
                    RecordKind::DeviceKey => self.device_key.is_some() || record_index != ONLY_INDEX,
                    RecordKind::BootCountAndSeed => self.boot_record_loaded || record_index != ONLY_INDEX,
                    RecordKind::Removed => self.removed_by.is_some() || record_index != ONLY_INDEX,
                    // Checked when the record is taken: the index is the slot, or the epoch.
                    RecordKind::CopiedKeyEvidence
                    | RecordKind::CopiedKeyReference
                    | RecordKind::OwnerKeyUpdate
                    | RecordKind::HostedGroup => false,
                    RecordKind::OldestKeptEpoch => record_index != ONLY_INDEX,
                    // Its place is that of a slot, which no other record may have.
                    RecordKind::AdmissionRequest => self.loading_request(record_index).is_none(),
                    RecordKind::ShownGroupState => self.shown_group_state.is_some() || record_index != ONLY_INDEX,
                    RecordKind::ShortCodeRegistration | RecordKind::ShortCodeFailures => {
                        self.short_code_record_loaded(kind) || record_index != ONLY_INDEX
                    }
                    _ => self.group_records.of(kind, record_index).is_none_or(|length| length.is_some()),
                };
                if loaded_before || length < RECORD_HEADER_LENGTH {
                    return Err(refused(here!()));
                }
                Loading { kind, index: record_index, length, received: 0, header_checked: false }
            }
            Some(loading) => {
                let same = loading.kind == kind
                    && loading.index == record_index
                    && u64::try_from(loading.length).ok() == Some(record_length);
                if !same || offset != loading.received {
                    return Err(invalid_argument(here!()));
                }
                loading
            }
        };
        let end = offset.checked_add(bytes.len()).filter(|end| *end <= loading.length);
        let end = end.ok_or_else(|| invalid_argument(here!()))?;
        // Bytes past the area are not kept: a record that long is refused once its header is read.
        let area = self.areas.loading_area(kind, loading.index);
        let capacity = area.len();
        if let Some(kept) = bytes.get(..capacity.saturating_sub(offset).min(bytes.len())) {
            let kept_end = offset.saturating_add(kept.len());
            if let Some(target) = area.get_mut(offset..kept_end) {
                target.copy_from_slice(kept);
            }
        }
        loading.received = end;
        if !loading.header_checked && loading.received >= RECORD_HEADER_LENGTH {
            // An area too short for the header is one the configuration does not keep: a host
            // record of a device that never hosts was not stored by this core.
            let header = area.get(..RECORD_HEADER_LENGTH).and_then(RecordHeader::read);
            let header = header.ok_or_else(|| refused(here!()))?;
            header.check(kind).map_err(|refusal| record_failure(refusal, here!()))?;
            if loading.length > capacity {
                return Err(refused(here!()));
            }
            loading.header_checked = true;
        }
        if loading.received < loading.length {
            self.loading = Some(loading);
            return Ok(());
        }
        self.loading = None;
        let applied = self.apply_record(kind, loading.index, loading.length);
        self.areas.record_in.zeroize();
        applied?;
        self.step(SECTION_RECORDS, here!());
        Ok(())
    }

    /// Takes a whole record of a kind that is read in the place of its slot, where it stays; `None` for
    /// another kind.
    fn load_in_place(&mut self, kind: RecordKind, index: u32, length: usize) -> Option<Result<(), Failure>> {
        let loaded = match kind {
            RecordKind::AdmissionRequest => self.load_admission_request(index, length),
            RecordKind::CopiedKeyEvidence => self.load_copied_evidence(index, length),
            _ => return None,
        };
        Some(loaded.map_err(|refusal| {
            self.areas.loading_area(kind, index).zeroize();
            record_failure(refusal, here!())
        }))
    }

    /// Takes a whole record of `length` bytes, at the start of the area of records given back.
    fn apply_record(&mut self, kind: RecordKind, index: u32, length: usize) -> Result<(), Failure> {
        if let Some(loaded) = self.load_in_place(kind, index, length) {
            return loaded;
        }
        let area: &[u8] = match kind {
            RecordKind::FullGroupState => self.areas.full_group_state,
            RecordKind::ApprovedChange => self.areas.approved,
            RecordKind::GroupStateCertificate => self.areas.issued_certificate,
            _ => self.areas.record_in,
        };
        let bytes = area.get(..length).ok_or_else(|| Failure::new(Status::Internal, SECTION_RECORDS, here!()))?;
        match kind {
            RecordKind::DeviceKey => {
                let record = records::decode_device_key(bytes, &self.config)
                    .map_err(|refusal| record_failure(refusal, here!()))?;
                let key = take_device_key(
                    &record,
                    self.areas.device_candidate,
                    self.areas.device_private,
                    self.areas.device_public,
                );
                if let Err(refusal) = key {
                    self.areas.erase_device_key();
                    return Err(record_failure(refusal, here!()));
                }
                let suite = record.suite;
                self.device_key = Some(DeviceKey { suite, location: record.location, stored: true });
                self.check_registration_suite(suite).map_err(|refusal| record_failure(refusal, here!()))
            }
            RecordKind::BootCountAndSeed => {
                let (boot_count, persistent) =
                    records::decode_boot_count_and_seed(bytes).map_err(|refusal| record_failure(refusal, here!()))?;
                self.random.load(persistent);
                (self.boot_count, self.stored_boot_count) = (boot_count, boot_count);
                self.loaded_boot_count = boot_count;
                self.boot_record_loaded = true;
                Ok(())
            }
            RecordKind::Removed => records::decode_removed(bytes)
                .map(|removal| self.removed_by = Some(removal))
                .map_err(|refusal| record_failure(refusal, here!())),
            RecordKind::ShownGroupState => records::decode_shown_group_state(bytes)
                .map(|shown| self.shown_group_state = Some(shown))
                .map_err(|refusal| record_failure(refusal, here!())),
            RecordKind::CopiedKeyReference => {
                let mut copy = [0; copied::LONGEST_REFERENCE_RECORD];
                let kept =
                    copy.get_mut(..length).ok_or_else(|| record_failure(RecordRefusal::invalid("length"), here!()))?;
                kept.copy_from_slice(bytes);
                self.load_copied_reference(index, kept).map_err(|refusal| record_failure(refusal, here!()))
            }
            RecordKind::ShortCodeRegistration | RecordKind::ShortCodeFailures => self
                .load_short_code_record(kind, length)
                .and_then(|()| self.device_key.map_or(Ok(()), |key| self.check_registration_suite(key.suite)))
                .map_err(|refusal| record_failure(refusal, here!())),
            RecordKind::OwnerKeyUpdate | RecordKind::OldestKeptEpoch | RecordKind::HostedGroup => {
                self.load_kept_record(kind, index, length).map_err(|refusal| record_failure(refusal, here!()))
            }
            RecordKind::Group
            | RecordKind::GroupState
            | RecordKind::OwnLine
            | RecordKind::HostLine
            | RecordKind::CertificateNumber
            | RecordKind::RecoveryKeyProof
            | RecordKind::GroupClosure => {
                // Read alone now; checked with the others when the first session starts.
                let config = &self.config;
                let read = match kind {
                    RecordKind::Group => group::decode_group(bytes, config).map(|_| ()),
                    RecordKind::GroupState => group::decode_group_state(bytes, config).map(|_| ()),
                    RecordKind::OwnLine => group::decode_own_line(bytes, config).map(|_| ()),
                    RecordKind::HostLine => group::decode_host_line(bytes, config).map(|_| ()),
                    RecordKind::GroupClosure => ending::decode_group_closure(bytes, config).map(|_| ()),
                    RecordKind::RecoveryKeyProof => approved::decode_recovery_key_proof(bytes, config).map(|_| ()),
                    _ => group::decode_certificate_number(bytes, config).map(|_| ()),
                };
                read.map_err(|refusal| record_failure(refusal, here!()))?;
                let internal = || Failure::new(Status::Internal, SECTION_RECORDS, here!());
                // The area of each kind holds the longest record of its kind in the suites configured.
                self.areas.keep_group_record(kind, index, length).ok_or_else(internal)?;
                let held = self.group_records.of(kind, index).ok_or_else(internal)?;
                *held = RecordLength::new(length);
                self.check_given_group(kind, index)
            }
            RecordKind::FullGroupState | RecordKind::GroupStateCertificate | RecordKind::ApprovedChange => {
                // Read alone now, in the area where the host keeps it; checked with the others when
                // the first session starts.
                HostPart::required(here!())?;
                let read = match kind {
                    RecordKind::FullGroupState => host::decode_full_group_state(bytes, &self.config).map(|_| ()),
                    RecordKind::ApprovedChange => approved::decode_approved_change(bytes, &self.config).map(|_| ()),
                    _ => host::decode_issued_certificate(bytes, &self.config).map(|_| ()),
                };
                if let Err(refusal) = read {
                    self.areas.loading_area(kind, index).zeroize();
                    return Err(record_failure(refusal, here!()));
                }
                let internal = || Failure::new(Status::Internal, SECTION_RECORDS, here!());
                *self.group_records.of(kind, index).ok_or_else(internal)? = RecordLength::new(length);
                Ok(())
            }
            _ => Err(Failure::new(Status::InvalidRecord, SECTION_RECORDS, here!())),
        }
    }

    /// The group in the records given back, which the first start that asks for it takes.
    fn take_given_group(&mut self, key: DeviceKey) -> Result<Option<HeldGroup>, Failure> {
        if !self.group_taken.taken {
            self.group_taken = TakenGroup::holding(self.take_group_records(key)?);
        }
        Ok(self.group_taken.group)
    }

    /// Checks the records of the group given back, together, and keeps what the core holds of it
    /// (`api.md` 5.2; format 6.1, 6.2, 6.7). A set that is refused makes the core unusable, as a
    /// refused record does.
    fn take_group_records(&mut self, key: DeviceKey) -> Result<Option<HeldGroup>, Failure> {
        self.drop_outdated_given_ends();
        let taken =
            self.check_closure_has_group().and_then(|()| self.take_owner_records(key)).and_then(|without_state| {
                if without_state {
                    return Ok(None);
                }
                let taken = self.take_group_set(key)?;
                self.check_closure_record()?;
                if let Some(held) = taken {
                    self.take_kept_epochs(held.suite, held.epoch, Some(held.state_epoch))?;
                    if self.former_host.deletes() {
                        self.kept.drop_before(u32::from(held.epoch));
                    }
                    self.take_given_management(held)?;
                }
                Ok(taken)
            });
        if let Err(failure) = &taken
            && failure.status != Status::Internal
        {
            self.refuse_records();
        }
        taken
    }

    /// A record given back is refused, or the records do not agree with each other: the core goes no
    /// further and holds nothing of the group they gave (`api.md` 5.2).
    fn refuse_records(&mut self) {
        self.phase = Phase::RecordRefused;
        self.areas.erase_group();
        self.group_records = GroupRecordLengths::default();
        self.kept = kept::KeptEpochs::default();
        self.group_record = store::OwedRecord::None;
        self.group = None;
        self.hosted = None;
        self.management = manage::Management::default();
    }

    /// Takes the set of records of the group given back: as the host of the full group state it
    /// keeps, or as a group member. The core is the host only with the record that it is the host in
    /// the epoch it holds, and not once it has the whole records of a group member of a later group
    /// state (format 11.6). The records of the other are left as they are until the core writes them
    /// again or deletes them; records of a group member that are no whole set are deleted by a host.
    fn take_group_set(&mut self, key: DeviceKey) -> Result<Option<HeldGroup>, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let generation = self.choose_generation()?;
        if let Some(number) = self.shown_group_state {
            self.shown_record = store::RecordPlace::Held;
            if generation.is_none() && (self.group_records.group.is_none() || !self.hosts_epoch_given()?) {
                return self.take_shown_set(key, number);
            }
        }
        let lengths = self.group_records;
        let public_length = key.suite.lengths().device_key;
        self.hosted = None;
        // Records of a group member that are no whole set say nothing beside those of a host.
        if HostPart::OF_THIS_BUILD.is_some()
            && let (Some(full_length), Some(group_length)) = (lengths.full_group_state, lengths.group)
            && !(generation.is_some() && self.member_set_is_later()?)
            && self.hosts_epoch_given()?
        {
            if generation.is_none() {
                self.drop_incomplete_member_set();
            }
            let became_host = self.became_host()?;
            let areas = &mut self.areas;
            let records = host::HostRecords {
                group: areas.group.get(..group_length.get()).ok_or_else(|| internal(here!()))?,
                full_group_state: areas.full_group_state.get(..full_length.get()).ok_or_else(|| internal(here!()))?,
                issued_certificate: lengths
                    .issued_certificate
                    .and_then(|length| length.record_in(areas.issued_certificate)),
            };
            let public = areas.device_public.get(..public_length).ok_or_else(|| internal(here!()))?;
            let mut made = host::HostAreas {
                keys: &mut *areas.hosted_keys,
                group_state: &mut *areas.group_state,
                own_line: &mut *areas.own_line,
                marks: &mut *areas.hosted_marks,
            };
            let mut taken = host::take_hosted_group(&records, &self.config, key.suite, public, &mut made)?;
            // The next group state it takes as a group member is written as a generation after that of
            // the records of a group member it still has.
            taken.held.generation = generation.unwrap_or(taken.held.generation);
            self.group_records.group_state = RecordLength::new(taken.group_state_length);
            self.group_records.own_line = RecordLength::new(taken.own_line_length);
            self.group_records.host_line = None;
            self.group_records.certificate_number = None;
            self.hosted = Some(host::Hosted { became_host, ..taken.hosted });
            self.former_host = former_host::FormerHost::host(lengths.issued_certificate.is_some());
            self.take_marks_given()?;
            if taken.hosted.issued.is_none() {
                // The lines of the keys the host keeps as copied are found in the group held. The core
                // holds it only from the session on (`api.md` 5.3).
                self.group = Some(taken.held);
                let drafted = self.draft_first_certificate();
                self.group = None;
                drafted?;
            }
            return Ok(Some(taken.held));
        }
        if lengths.group.is_none() && (lengths.full_group_state.is_some() || lengths.issued_certificate.is_some()) {
            return Err(Failure::new(Status::InvalidRecord, SECTION_RECORDS, here!()).with_rule(names::Rule::None));
        }
        // A device that was the host in an epoch and is no longer is a former host.
        if self.has_hosted() {
            self.former_host = former_host::FormerHost::former(
                lengths.issued_certificate.is_some(),
                lengths.full_group_state.is_some(),
            );
            self.areas.erase_hosted();
        }
        self.adopt_group_of_state()?;
        let lengths = self.group_records;
        let areas = &self.areas;
        let records = group::GroupRecords {
            group: lengths.group.and_then(|length| length.record_in(areas.group)),
            group_state: lengths.group_state.and_then(|length| length.record_in(areas.group_state)),
            own_line: lengths.own_line.and_then(|length| length.record_in(areas.own_line)),
            host_line: lengths.host_line.and_then(|length| length.record_in(areas.host_line)),
            certificate_number: lengths
                .certificate_number
                .and_then(|length| length.record_in(areas.certificate_number)),
        };
        let public = areas.device_public.get(..public_length).ok_or_else(|| internal(here!()))?;
        group::take_group(&records, &self.config, key.suite, public)
    }

    /// Checks the Group and the group state given back against each other once both are, the last of them the
    /// record of `kind` and `index` (`api.md` A.3): a device has records of one group. Only the group state
    /// under the first index is checked: one under the second may be left of a bootstrapping that ended before
    /// the group was held, in another group. That one, and all else, is checked with the whole set when the
    /// first session starts.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_RECORD`, naming the rule broken, for a group state of another group.
    fn check_given_group(&mut self, kind: RecordKind, index: u32) -> Result<(), Failure> {
        if !matches!((kind, index), (RecordKind::Group | RecordKind::GroupState, ONLY_INDEX)) {
            return Ok(());
        }
        let agrees = self.given_group_agrees();
        if agrees.is_err() {
            self.areas.erase_group();
        }
        agrees
    }

    fn given_group_agrees(&self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let lengths = self.group_records;
        let (Some(group_length), Some(state_length)) = (lengths.group, lengths.group_state) else { return Ok(()) };
        // Both were read alone when they were given back.
        let state = self.areas.group_state.get(..state_length.get()).ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(state, &self.config).map_err(|_| internal(here!()))?;
        let record = self.areas.group.get(..group_length.get()).ok_or_else(|| internal(here!()))?;
        let (suite, group) = group::decode_group(record, &self.config).map_err(|_| internal(here!()))?;
        if suite != state.suite {
            return Err(group::refused_set(names::Rule::CipherSuite, here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        group::check_one_group(crypto, &state.state.group(), &group)
    }

    /// Takes the Group of the group state given back in place of the Group record if it is of a later
    /// epoch: the group state of a later epoch is written before its Group, and brings it. If the
    /// epoch is the next one, its owner key is the one the Group given back names (format 6.5).
    fn adopt_group_of_state(&mut self) -> Result<(), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let lengths = self.group_records;
        let (Some(group_length), Some(state_length)) = (lengths.group, lengths.group_state) else { return Ok(()) };
        // Both were read alone when they were given back.
        let state = self.areas.group_state.get(..state_length.get()).ok_or_else(|| internal(here!()))?;
        let state = group::decode_group_state(state, &self.config).map_err(|_| internal(here!()))?;
        let record = self.areas.group.get(..group_length.get()).ok_or_else(|| internal(here!()))?;
        let (suite, group) = group::decode_group(record, &self.config).map_err(|_| internal(here!()))?;
        let reached = state.state.group();
        if suite != state.suite || reached.epoch <= group.epoch {
            return Ok(());
        }
        let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
        group::check_one_group(crypto, &reached, &group)?;
        let length = group::encode_group_record(
            RecordKind::Group,
            suite,
            &|sink| crate::codec::Element::write(&reached, suite, sink),
            self.areas.group,
        )
        .map_err(|_| internal(here!()))?;
        self.group_records.group = RecordLength::new(length);
        // The record of the earlier Group is still there: the one held takes its place before anything else
        // that a start of the device needs beside the earlier one is deleted.
        self.group_record = store::OwedRecord::Owed;
        Ok(())
    }

    /// Chooses of the two generations of the records of a group state and its lines given back the
    /// newer whole one and moves it into the areas of the generation held (see [`group`]); a set
    /// that is not whole is checked, and refused, only when no other one is. Gives its generation, if
    /// it is whole.
    fn choose_generation(&mut self) -> Result<Option<u32>, Failure> {
        let lengths = self.group_records;
        let main = (lengths.group_state, lengths.own_line, lengths.host_line);
        let next = (lengths.next_group_state, lengths.next_own_line, lengths.next_host_line);
        let areas = &self.areas;
        let main_generation =
            whole_generation(&self.config, main, (&*areas.group_state, &*areas.own_line, &*areas.host_line))?;
        let next_generation = whole_generation(
            &self.config,
            next,
            (&*areas.next_group_state, &*areas.next_own_line, &*areas.next_host_line),
        )?;
        let main_given = main.0.is_some() || main.1.is_some() || main.2.is_some();
        let next_given = next.0.is_some() || next.1.is_some() || next.2.is_some();
        let take_next = match (main_generation, next_generation) {
            (Some(main), Some(next)) => next > main,
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (None, None) => !main_given && next_given,
        };
        Ok(if take_next {
            self.areas.swap_generations();
            self.group_records.swap_generations();
            self.held_index = NEXT_INDEX;
            next_generation
        } else {
            self.held_index = ONLY_INDEX;
            main_generation
        })
    }

    /// Forgets the records of a group member given back to a host when those of a group state and its
    /// lines are no whole set: they are left of a group state whose records were not all written, which
    /// the device did not come to hold (see [`group`]). It is the host of the group state it keeps, as
    /// before that group state came, and has what is left deleted.
    fn drop_incomplete_member_set(&mut self) {
        self.areas.erase_member_records();
        self.group_records.forget_member_records();
        self.held_index = ONLY_INDEX;
        let left = self.management.has_member_records();
        self.management.leftovers.add(manage_records::Leftover::Member, left);
    }

    /// Whether the Group given back is of an epoch in which the device is the host.
    fn hosts_epoch_given(&self) -> Result<bool, Failure> {
        let group = session::held_group(self.areas.group, self.group_records.group, &self.config)?;
        Ok(self.hosts_epoch(group.epoch))
    }

    /// Whether the full group state given back makes this device a host that was none before it:
    /// the records of a group member given back beside it are of an earlier group state, which is
    /// after that of the last group state certificate the device issued, if it issued one.
    fn became_host(&self) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let lengths = self.group_records;
        let (Some(state_length), Some(full_length)) = (lengths.group_state, lengths.full_group_state) else {
            return Ok(false);
        };
        let state = self.areas.group_state.get(..state_length.get()).ok_or_else(|| internal(here!()))?;
        let full = self.areas.full_group_state.get(..full_length.get()).ok_or_else(|| internal(here!()))?;
        // The records were read alone when they were given back.
        let member = group::decode_group_state(state, &self.config).map_err(|_| internal(here!()))?.state;
        let (_, full, _) = host::decode_full_group_state(full, &self.config).map_err(|_| internal(here!()))?;
        let member = (member.group().epoch, member.group_state_number);
        if member >= (full.group_state.group().epoch, full.group_state.group_state_number) {
            return Ok(false);
        }
        let Some(certificate_length) = lengths.issued_certificate else { return Ok(true) };
        let certificate =
            self.areas.issued_certificate.get(..certificate_length.get()).ok_or_else(|| internal(here!()))?;
        let (_, _, certificate) =
            host::decode_issued_certificate(certificate, &self.config).map_err(|_| internal(here!()))?;
        Ok(member > (certificate.group.epoch, certificate.group_state_number))
    }

    /// Whether the records of a group member name a later group state than the full group state
    /// given back: group states are ordered by epoch, then by number (format 5).
    fn member_set_is_later(&self) -> Result<bool, Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let lengths = self.group_records;
        let (Some(state_length), Some(full_length)) = (lengths.group_state, lengths.full_group_state) else {
            return Ok(false);
        };
        let state = self.areas.group_state.get(..state_length.get()).ok_or_else(|| internal(here!()))?;
        let full = self.areas.full_group_state.get(..full_length.get()).ok_or_else(|| internal(here!()))?;
        // Both were read alone when they were given back.
        let member = group::decode_group_state(state, &self.config).map_err(|_| internal(here!()))?.state;
        let (_, hosted, _) = host::decode_full_group_state(full, &self.config).map_err(|_| internal(here!()))?;
        let hosted = &hosted.group_state;
        Ok((member.group().epoch, member.group_state_number) > (hosted.group().epoch, hosted.group_state_number))
    }

    // ---------------------------------------------------------------------------------------
    // The device key (`api.md` 3.1, 5.4).

    /// The suite of `value` if the configuration names it.
    fn configured_suite(&self, value: u32) -> Result<CipherSuite, Failure> {
        u16::try_from(value)
            .ok()
            .and_then(CipherSuite::from_value)
            .filter(|suite| self.config.supports(*suite))
            .ok_or_else(|| Failure::new(Status::UnsupportedCipherSuite, SECTION_SUITES, here!()))
    }

    /// Checks that a device key may be made or named now: the core is not wiped, stopped or
    /// refused, holds no device key, none of whose record is being given back, and keeps it at
    /// `location`. Records given back before do not stand in the way: a device that was given no
    /// record of a device key is a new one (`api.md` 3.1).
    fn check_new_device_key(&self, location: KeyLocation) -> Result<(), Failure> {
        self.check_serves()?;
        if matches!(self.phase, Phase::Stopped(_)) {
            return Err(Failure::new(Status::Stopped, SECTION_START, here!()));
        }
        if self.config.device_key_location() != location || self.device_key.is_some() || self.loading.is_some() {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        Ok(())
    }

    /// Takes the records given back to a device that holds no device key, as it makes or names one: that
    /// is when such a device takes them, as another does with its first session, and none comes after it
    /// (`api.md` 3.1). A device without a device key holds no record but that of the boot count and the
    /// random seed and the registration of a printed short bootstrapping code for the cipher suite of that
    /// key, `suite` (`api.md` 2.5, 7.3): any other set is refused, and the core goes no further.
    fn take_records_without_a_key(&mut self, suite: CipherSuite) -> Result<(), Failure> {
        if !self.holds_records_not_taken() {
            return Ok(());
        }
        if self.records_given != GivenRecords::OfNoKey {
            self.refuse_records();
            return Err(Failure::new(Status::InvalidRecord, SECTION_RECORDS, here!()));
        }
        if let Err(refusal) = self.check_registration_suite(suite) {
            self.refuse_records();
            return Err(record_failure(refusal, here!()));
        }
        self.group_taken = TakenGroup::holding(None);
        Ok(())
    }

    /// Makes the key pair of the device for `cipher_suite` and queues it as a record
    /// (`cpb_core_generate_device_key`).
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` if the configuration keeps the key outside, the core holds a
    ///   device key, a record is being given back, a record was refused, or after [`Self::wipe`].
    /// - `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name.
    /// - `CPB_STATUS_INVALID_RECORD` if records were given back, no device key among them, and one
    ///   of them is neither the record of the boot count and the random seed nor the registration
    ///   of a short bootstrapping code for `cipher_suite`; the core then takes no further step. Otherwise the call
    ///   takes the records given back, and none is given back after it.
    /// - `CPB_STATUS_NEEDS_ENTROPY`, or `CPB_STATUS_SEED_NOT_STORED` until the record of the seed
    ///   of this startup is confirmed: the call then queued that record, if it was not queued yet.
    /// - `CPB_STATUS_CAPACITY` if the table of records is full.
    pub fn generate_device_key(&mut self, cipher_suite: u32) -> Result<(), Status> {
        self.call(|core| {
            let result = core.make_device_key(cipher_suite);
            core.finish_and_advance(result)
        })
    }

    fn make_device_key(&mut self, cipher_suite: u32) -> Result<(), Failure> {
        self.check_new_device_key(KeyLocation::InLibrary)?;
        let suite = self.configured_suite(cipher_suite)?;
        self.take_records_without_a_key(suite)?;
        self.ready_random()?;
        if !StoreQueue::has_room(self.store_table, 1) {
            return Err(Failure::new(Status::Capacity, SECTION_RECORDS, here!()));
        }
        let crypto = suite_crypto(suite).ok_or_else(|| Failure::new(Status::Internal, SECTION_SUITES, here!()))?;
        let signer = library_signer(crypto).ok_or_else(|| Failure::new(Status::NotBuilt, SECTION_START, here!()))?;
        let lengths = crypto.private_lengths().signature(Signer::Device);
        let internal = |location| Failure::new(Status::Internal, SECTION_START, location);
        let candidate = self.areas.device_candidate.get_mut(..lengths.candidate).ok_or_else(|| internal(here!()))?;
        let private = self.areas.device_private.get_mut(..lengths.private_key).ok_or_else(|| internal(here!()))?;
        let public = self.areas.device_public.get_mut(..suite.lengths().device_key).ok_or_else(|| internal(here!()))?;
        let mut made = Err(internal(here!()));
        for _ in 0..MAX_KEY_CANDIDATES {
            // Every way out without a key erases what was made of it.
            if let Err(not_ready) = self.random.fill(candidate) {
                made = Err(not_ready.failure(here!()));
                break;
            }
            match signer.device_key_pair(candidate, private, public) {
                Ok(()) => {
                    made = Ok(());
                    break;
                }
                Err(CryptoError::NotAKey) => {}
                Err(_) => break,
            }
        }
        if let Err(failure) = made {
            self.areas.erase_device_key();
            return Err(failure);
        }
        self.device_key = Some(DeviceKey { suite, location: KeyLocation::InLibrary, stored: false });
        self.group_taken = TakenGroup::holding(None);
        self.queue_record(StoreContent::DeviceKey)?;
        self.step(SECTION_START, here!());
        Ok(())
    }

    /// Takes the public key of a device key held outside the core (`cpb_core_set_external_device_key`)
    /// and queues it as a record.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` if the configuration keeps the key in the core, the core holds a
    ///   device key, a record is being given back, a record was refused, or after [`Self::wipe`].
    /// - `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name.
    /// - `CPB_STATUS_INVALID_RECORD` as for [`Self::generate_device_key`].
    /// - `CPB_STATUS_INVALID_ARGUMENT` if the key is not Nkd bytes; its bytes have no check of form
    ///   (a key that is not one fails every signature check).
    /// - `CPB_STATUS_CAPACITY` if the table of records is full.
    pub fn set_external_device_key(&mut self, cipher_suite: u32, public_key: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            let result = core.name_external_key(cipher_suite, public_key);
            core.finish_and_advance(result)
        })
    }

    fn name_external_key(&mut self, cipher_suite: u32, public_key: &[u8]) -> Result<(), Failure> {
        self.check_new_device_key(KeyLocation::External)?;
        let suite = self.configured_suite(cipher_suite)?;
        if public_key.len() != suite.lengths().device_key {
            return Err(Failure::new(Status::InvalidArgument, SECTION_START, here!()));
        }
        self.take_records_without_a_key(suite)?;
        if !StoreQueue::has_room(self.store_table, 1) {
            return Err(Failure::new(Status::Capacity, SECTION_RECORDS, here!()));
        }
        let target = self
            .areas
            .device_public
            .get_mut(..public_key.len())
            .ok_or_else(|| Failure::new(Status::Internal, SECTION_START, here!()))?;
        target.copy_from_slice(public_key);
        self.device_key = Some(DeviceKey { suite, location: KeyLocation::External, stored: false });
        self.group_taken = TakenGroup::holding(None);
        self.queue_record(StoreContent::DeviceKey)?;
        self.step(SECTION_START, here!());
        Ok(())
    }

    /// The public key of the device (`cpb_core_get_device_key`), or `None` if the core holds none or
    /// refused a record.
    #[must_use]
    pub fn device_public_key(&self) -> Option<&[u8]> {
        let key = self.device_key.filter(|_| self.serves())?;
        self.areas.device_public.get(..key.suite.lengths().device_key)
    }

    // ---------------------------------------------------------------------------------------
    // Sessions (`api.md` 3.1, format 13.2).

    /// Ends the current session, if any, and begins a new one: raises the boot count and, if this
    /// startup has not yet done so, makes a new random seed, and queues both as one record
    /// (`cpb_core_start_session`).
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_STOPPED` once the core has stopped, also when this call stops it because the
    ///   boot count has reached its largest value (format 13.2).
    /// - `CPB_STATUS_WRONG_STATE` without a device key, while a record is being given back, after
    ///   a refused record, or after [`Self::wipe`]; and for a device in a group while the record of
    ///   its device key is not confirmed: what the session sends depends on it (`api.md` 5.2).
    /// - `CPB_STATUS_INVALID_RECORD` for records given back that do not agree with each other; the
    ///   core then goes no further (`api.md` 5.2).
    /// - `CPB_STATUS_NEEDS_ENTROPY` without a random seed and enough bytes of the application.
    /// - `CPB_STATUS_CAPACITY` if the table of records, or of events when it stops, is full.
    pub fn start_session(&mut self, now: u64) -> Result<(), Status> {
        self.call(|core| {
            if core.phase != Phase::Wiped {
                core.time = now;
            }
            let mut result = core.begin_session();
            if result.is_err() && core.session_is_over() {
                // The session that is on ends at its lifetime also when this one cannot begin.
                result = core.end_session_at_its_lifetime().and(result);
            }
            core.finish_and_advance(result)
        })
    }

    /// Ends the session, whose lifetime or keys have come to their end, and begins a new one. Without room for
    /// the record of the new session, or for the event of the stop after the last one, the device is without a
    /// session until there is room (format 7.1).
    fn renew_session(&mut self) -> Result<(), Failure> {
        match self.begin_session() {
            Err(failure) if failure.status == Status::Capacity => {
                self.forget_session();
                self.progress.session_owed = true;
                self.step(SECTION_START, here!());
                Ok(())
            }
            begun => begun,
        }
    }

    /// As [`Self::renew_session`], in a step that goes on by itself: the stop after the last session is no
    /// failure of it.
    fn renew_session_or_stop(&mut self) -> Result<(), Failure> {
        match self.renew_session() {
            Err(failure) if failure.status == Status::Stopped => Ok(()),
            renewed => renewed,
        }
    }

    /// Begins the session that had no room when the one before it ended, once there is room.
    fn begin_owed_session(&mut self) -> Result<(), Failure> {
        if !self.progress.session_owed {
            return Ok(());
        }
        self.begin_session_if_possible().map(|_| ())
    }

    /// Ends the session, with what belongs to it alone: the message being given, the sessions answered and the
    /// message waiting.
    fn forget_session(&mut self) {
        self.end_own_session();
        self.cut_message_of_session();
        self.clear_reply = None;
        self.answered = [removal::NO_ANSWER; removal::ANSWERED_KEYS];
    }

    /// Begins a new session that a message or a command being refused calls for. That it cannot begin, for
    /// want of room for its record or of a boot count, which stops the core, is no other answer to that
    /// message or command (`api.md` 4.1). Gives whether it began.
    fn begin_session_if_possible(&mut self) -> Result<bool, Failure> {
        match self.begin_session() {
            Ok(()) => Ok(true),
            Err(failure) if matches!(failure.status, Status::Stopped | Status::Capacity) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    fn begin_session(&mut self) -> Result<(), Failure> {
        self.check_serves()?;
        if self.ends_after_deletions() {
            return Err(Failure::new(Status::Stopped, SECTION_REMOVAL, here!()));
        }
        if matches!(self.phase, Phase::Stopped(_)) {
            return Err(Failure::new(Status::Stopped, SECTION_START, here!()));
        }
        let Some(key) = self.device_key.filter(|_| self.loading.is_none()) else {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        };
        // A device the group owner removed takes no further step in the group, also after a
        // restart (format 7.6; `api.md` 7.4); one that was the host deletes its records first.
        if let Some(removal) = self.given_removal() {
            if self.take_records_of_a_removed_host() {
                self.group_taken = TakenGroup::holding(None);
                self.phase = Phase::Started;
                self.end_after_deletions(Ending::Removed(removal));
            } else {
                self.stop(StopReason::Removed)?;
            }
            return Err(Failure::new(Status::Stopped, SECTION_REMOVAL, here!()));
        }
        // A host without a group state has no session: it sends nothing (format 11.6).
        self.take_records_without_state()?;
        if matches!(self.phase, Phase::Stopped(_)) {
            return Err(Failure::new(Status::Stopped, SECTION_START, here!()));
        }
        if self.management.without_state.is_some() {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        self.check_session_record()?;
        // The records are all given back before the first session (`api.md` 3.1).
        let group = if self.phase == Phase::Loading { self.take_given_group(key)? } else { self.group };
        // A device in a group sends what depends on its device key: not before its record is
        // confirmed (`api.md` 5.2).
        if group.is_some() && !key.stored {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        // A group member that took the group closure takes no further step in the group either; the
        // host goes on for the group members behind (format 6.6).
        let closed = self.phase == Phase::Loading && self.group_records.group_closure.is_some();
        if closed && group.is_some_and(|held| held.is_host()) {
            self.take_closure_as_host();
        } else if closed {
            self.stop(StopReason::GroupClosed)?;
            return Err(Failure::new(Status::Stopped, SECTION_START, here!()));
        }
        // Evidence that the own key is copied, stored before a restart, stops the device again
        // (format 7.3, 9.8); records of copies that do not agree with the group are refused, and
        // the core goes no further.
        if self.phase == Phase::Loading {
            let copied = self.check_copied_records(group.map(|held| held.suite));
            if copied.as_ref().is_err_and(|failure| failure.status != Status::Internal) {
                self.refuse_records();
            }
            if copied? {
                self.stop(StopReason::OwnKeyCopied)?;
                return Err(Failure::new(Status::Stopped, SECTION_START, here!()));
            }
            if let Err(failure) = self.take_admission_requests(group) {
                self.refuse_records();
                return Err(failure);
            }
        }
        let next = || crate::limits::next_boot_count(self.boot_count).map(crate::limits::NextBootCount::count).ok();
        let Some(boot_count) = self.awaited_boot_count().or_else(next) else {
            // The session with the largest boot count has ended: the device stops (format 13.2).
            self.stop(StopReason::BootCountExhausted)?;
            return Err(Failure::new(Status::Stopped, SECTION_NUMBERS, here!()));
        };
        let store_id = if self.random.startup_seed_made() {
            self.queue_record(StoreContent::BootCountAndSeed { boot_count: Some(boot_count), seed_number: 0 })?
        } else {
            self.make_startup_seed(Some(boot_count))?
        };
        // The session that was on ends here, once nothing can fail (format 7.1).
        self.forget_session();
        self.retry_failed_records();
        self.boot_count = Some(boot_count);
        self.group = group;
        if self.phase == Phase::Loading {
            // The application has no names after a restart: once for it, not for each session.
            self.names_to_report = group.filter(HeldGroup::has_names).map(|held| held.group_state_number);
        }
        self.session = Some(OwnSession::new(boot_count, store_id, self.time));
        self.missing_updates = self.missing_updates.in_new_session();
        self.phase = Phase::Started;
        self.step(SECTION_START, here!());
        Ok(())
    }

    /// Has the writes and the deletions that failed asked for again: as time passes, or when a session begins.
    /// Not that of the boot count and the random seed, which only a new session asks for (`api.md` 5.2).
    fn retry_failed_records(&mut self) {
        self.retry_managed_records();
        self.retry_kept_records();
        self.retry_certificate_records();
        self.retry_ending();
        self.next_records_wait = false;
        self.retry_evidence_records();
        self.group_record.retry();
        self.name_records.retry();
        self.retry_admission_requests();
        self.retry_shown_records();
        self.short_code.retry_records();
    }

    /// Whether the record of the first session can be made: a refused start takes nothing of the records
    /// given back (`api.md` 3.1).
    fn check_session_record(&self) -> Result<(), Failure> {
        if self.phase != Phase::Loading {
            return Ok(());
        }
        if !StoreQueue::has_room(self.store_table, 1) {
            return Err(Failure::new(Status::Capacity, SECTION_RECORDS, here!()));
        }
        self.random.check_startup_seed().map_err(|not_ready| not_ready.failure(here!()))
    }

    /// Stops the core in its group (`api.md` 3.3): its session and every key end at once. The application is
    /// told of the end of each open transfer and then of the stop, as the table of events has room.
    pub(super) fn stop(&mut self, reason: StopReason) -> Result<(), Failure> {
        self.note_progress();
        self.note_secrets_left(true);
        self.phase = Phase::Stopped(reason);
        self.progress.stop_to_report = Some(reason);
        // Names that wait for room are not reported of a group in which the core takes no further step.
        self.names_to_report = None;
        self.end_own_session();
        self.forget_bootstrapping();
        self.forget_peers();
        self.transmit = None;
        self.drop_pending();
        self.report_stop()
    }

    /// Reports the transfers that ended with the stop and then the stop, the last event of the core, as far as
    /// the table of events has room.
    fn report_stop(&mut self) -> Result<(), Failure> {
        let Some(reason) = self.progress.stop_to_report else { return Ok(()) };
        if !self.report_ended_transfers()? || !self.events.has_room(self.event_table) {
            return Ok(());
        }
        self.progress.stop_to_report = None;
        self.report(Event::Stopped { reason })
    }

    /// Drops at a stop what waits for a later step, so that no event, record or signature follows
    /// it (format 9.8; `api.md` 3.3): a group state or a removal whose records are being written,
    /// the certificate the host makes, and evidence about other keys not yet stored. The device
    /// key, the boot count and the evidence about the own key stay to be written.
    fn drop_pending(&mut self) {
        self.pending_state = None;
        self.drop_management();
        self.drop_ending();
        self.drop_next_group();
        self.drop_group_record();
        self.abandon_long_message();
        if let Some(hosted) = self.hosted.as_mut() {
            hosted.draft = None;
        }
        let own_slot = self.own_copied_slot();
        StoreQueue::unqueue(self.store_table, |content| match content {
            StoreContent::DeviceKey | StoreContent::BootCountAndSeed { .. } => false,
            StoreContent::CopiedEvidence { slot } => *slot != own_slot,
            _ => true,
        });
        self.drop_unstored_copies();
    }

    // ---------------------------------------------------------------------------------------
    // Outputs (`api.md` 3.2, 5.2, 5.3, 5.5).

    /// The next part of a record to write, or `None` (`cpb_core_poll_store`). The bytes stay
    /// valid until the next call into the core.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Self::wipe`] or a refused record; `CPB_STATUS_INTERNAL` if a
    /// record cannot be written, a defect.
    pub fn poll_store(&mut self) -> Result<Option<StorePart<'_>>, Status> {
        let lends = self.frequent_call(|core| {
            let result = core.check_serves().and_then(|()| {
                // The call before took every step there was, but for those that what was polled since left open.
                if core.progress.output_taken {
                    core.advance_and_log();
                    core.check_serves()?;
                }
                if core.store.lending().is_some() {
                    return Ok(true);
                }
                let begun = core.begin_record();
                core.note_secrets_left(!matches!(begun, Ok(false)));
                begun
            });
            core.finish(result)
        })?;
        if !lends {
            return Ok(None);
        }
        let (described, place) = self.lending_call(|core| {
            let result = core.lend_record_part();
            core.finish(result).and_then(|part| core.describe_part(part))
        })?;
        let part = match place {
            PartPlace::Evidence { slot, start, end } => {
                self.evidence_record(slot).and_then(|area| area.get(start..end))
            }
            PartPlace::Approved { start, end } => self.areas.approved.get(start..end),
            PartPlace::Written { start, end } => self.areas.record_out.get(start..end),
        };
        Ok(Some(StorePart { part: part.ok_or(Status::Internal)?, ..described }))
    }

    /// The part of a record between `start` and `end` in the place `slot` of the table, but for its bytes, and where
    /// these stand. What the table holds is read here, so that no copy of an entry stays above the stack erased:
    /// the bytes of it that mean nothing may be those that another call left on the stack.
    fn describe_part(
        &self,
        (slot, start, end): (usize, usize, usize),
    ) -> Result<(StorePart<'static>, PartPlace), Status> {
        let (store_id, content) = StoreQueue::entry(self.store_table, slot).ok_or(Status::Internal)?;
        let length = self.store.lending().map_or(end, |lending| lending.length);
        let place = match content {
            // The record of copied key evidence is lent from its place.
            StoreContent::CopiedEvidence { slot } => PartPlace::Evidence { slot, start, end },
            // What was approved is lent from its area, and a group copy is put together part by part.
            StoreContent::Managed(record) if record.is_in_approved() => PartPlace::Approved { start, end },
            StoreContent::Managed(ManagedRecord::GroupCopy) => {
                PartPlace::Written { start: 0, end: end.checked_sub(start).ok_or(Status::Internal)? }
            }
            _ => PartPlace::Written { start, end },
        };
        let (record_kind, record_version, secret) = self.record_form(content)?;
        let operation = match content {
            StoreContent::DeleteCopiedEvidence { .. }
            | StoreContent::DeleteKeptUpdate { .. }
            | StoreContent::DeleteHostedGroup { .. }
            | StoreContent::DeleteOldestKeptEpoch
            | StoreContent::DeleteIssuedCertificate
            | StoreContent::DeleteFullGroupState
            | StoreContent::DeleteAdmissionRequest { .. }
            | StoreContent::DeleteShownGroupState
            | StoreContent::DeleteShortCodeRegistration
            | StoreContent::DeleteShortCodeFailures => StoreOperation::Delete,
            StoreContent::Managed(record) if record.deletes() => StoreOperation::Delete,
            _ => StoreOperation::Write,
        };
        let described = StorePart {
            store_id,
            operation,
            secret,
            record_version,
            record_kind,
            record_index: self.record_index(content)?,
            record_length: u64::try_from(length).map_err(|_| Status::Internal)?,
            offset: u64::try_from(start).map_err(|_| Status::Internal)?,
            part: &[],
        };
        Ok((described, place))
    }

    /// The index of the record of `content`.
    fn record_index(&self, content: StoreContent) -> Result<u32, Status> {
        Ok(match content {
            StoreContent::Generation { .. } => self.next_index(),
            StoreContent::HeldName { index, .. } => index,
            StoreContent::CopiedEvidence { slot }
            | StoreContent::CopiedReference { slot }
            | StoreContent::DeleteCopiedEvidence { slot }
            | StoreContent::AdmissionRequest { slot }
            | StoreContent::DeleteAdmissionRequest { slot } => u32::try_from(slot).map_err(|_| Status::Internal)?,
            StoreContent::HostedGroup { epoch }
            | StoreContent::DeleteKeptUpdate { epoch }
            | StoreContent::DeleteHostedGroup { epoch } => u32::from(epoch),
            StoreContent::Managed(record) => record.index(),
            _ => ONLY_INDEX,
        })
    }

    /// Whether the records of `one` and `other` have one place in nonvolatile memory: one kind and one index.
    fn have_one_place(&self, one: StoreContent, other: StoreContent) -> bool {
        let place = |content| Some((self.record_form(content).ok()?.0, self.record_index(content).ok()?));
        place(one).is_some_and(|of_one| place(other) == Some(of_one))
    }

    /// The kind and the version of the record of `content`, and whether it holds a secret.
    fn record_form(&self, content: StoreContent) -> Result<(RecordKind, u16, bool), Status> {
        Ok(match content {
            StoreContent::DeviceKey => (
                RecordKind::DeviceKey,
                records::DEVICE_KEY_FORM,
                self.device_key.is_some_and(|key| records::device_key_is_secret(key.location)),
            ),
            StoreContent::BootCountAndSeed { .. } => {
                (RecordKind::BootCountAndSeed, records::BOOT_COUNT_AND_SEED_FORM, true)
            }
            StoreContent::Group | StoreContent::NextGroup => {
                (RecordKind::Group, records::current_form(RecordKind::Group).ok_or(Status::Internal)?, false)
            }
            StoreContent::CertificateNumber => (RecordKind::CertificateNumber, group::CERTIFICATE_NUMBER_FORM, false),
            StoreContent::IssuedCertificate { .. } | StoreContent::DeleteIssuedCertificate => {
                (RecordKind::GroupStateCertificate, host::ISSUED_CERTIFICATE_FORM, false)
            }
            StoreContent::Ending(ending) => {
                let kind = ending.record_kind();
                (kind, records::current_form(kind).ok_or(Status::Internal)?, false)
            }
            StoreContent::CopiedEvidence { .. } | StoreContent::DeleteCopiedEvidence { .. } => {
                (RecordKind::CopiedKeyEvidence, copied::EVIDENCE_FORM, false)
            }
            StoreContent::CopiedReference { .. } => (RecordKind::CopiedKeyReference, copied::REFERENCE_FORM, false),
            StoreContent::Generation { kind, .. } | StoreContent::HeldName { kind, .. } => {
                (kind, records::current_form(kind).ok_or(Status::Internal)?, false)
            }
            // The version of a group copy stands in its message.
            StoreContent::Managed(ManagedRecord::GroupCopy) => (RecordKind::GroupCopy, 0, false),
            StoreContent::Managed(record) => {
                let kind = record.kind();
                (kind, records::current_form(kind).ok_or(Status::Internal)?, false)
            }
            StoreContent::DeleteKeptUpdate { .. } => (RecordKind::OwnerKeyUpdate, kept::OWNER_KEY_UPDATE_FORM, false),
            StoreContent::DeleteFullGroupState => (RecordKind::FullGroupState, host::FULL_GROUP_STATE_FORM, false),
            StoreContent::AdmissionRequest { .. } | StoreContent::DeleteAdmissionRequest { .. } => {
                (RecordKind::AdmissionRequest, bootstrap_requests::ADMISSION_REQUEST_FORM, false)
            }
            StoreContent::ShownGroupState { .. } | StoreContent::DeleteShownGroupState => {
                (RecordKind::ShownGroupState, records::SHOWN_GROUP_STATE_FORM, false)
            }
            StoreContent::ShortCodeRegistration { .. } | StoreContent::DeleteShortCodeRegistration => {
                (RecordKind::ShortCodeRegistration, short_code_records::SHORT_CODE_REGISTRATION_FORM, true)
            }
            StoreContent::ShortCodeFailures { .. } | StoreContent::DeleteShortCodeFailures => {
                (RecordKind::ShortCodeFailures, short_code_records::SHORT_CODE_FAILURES_FORM, false)
            }
            StoreContent::OldestKeptEpoch { .. } | StoreContent::DeleteOldestKeptEpoch => {
                (RecordKind::OldestKeptEpoch, kept::OLDEST_KEPT_EPOCH_FORM, false)
            }
            StoreContent::HostedGroup { .. } | StoreContent::DeleteHostedGroup { .. } => {
                (RecordKind::HostedGroup, kept::HOSTED_GROUP_FORM, false)
            }
        })
    }

    /// Writes the next record into the area of records lent; whether there was one.
    fn begin_record(&mut self) -> Result<bool, Failure> {
        // The areas hold the group state held now: a record of the one before would get its bytes.
        self.drop_names_of_another_state();
        let next = StoreQueue::next_queued(self.store_table, |one, other| self.have_one_place(one, other));
        let Some((slot, content)) = next else { return Ok(false) };
        // Nothing of a record lent before stays beside the next one.
        self.areas.record_out.zeroize();
        let written = self.write_record(content);
        let (content, length) = written.map_err(|_| Failure::new(Status::Internal, SECTION_RECORDS, here!()))?;
        self.store.begin(self.store_table, slot, length, content);
        Ok(true)
    }

    /// Gives the slot and the bounds of the next part of the record being lent.
    fn lend_record_part(&mut self) -> Result<(usize, usize, usize), Failure> {
        let internal = |location| Failure::new(Status::Internal, SECTION_RECORDS, location);
        let lending = self.store.lending().ok_or_else(|| internal(here!()))?;
        let mut most = usize::try_from(self.config.limits().max_message_part).map_err(|_| internal(here!()))?;
        let copies = StoreQueue::entry(self.store_table, lending.slot)
            .is_some_and(|(_, content)| content == StoreContent::Managed(ManagedRecord::GroupCopy));
        if copies {
            most = most.min(self.areas.record_out.len());
        }
        let end = lending.offset.saturating_add(most).min(lending.length);
        let start = lending.offset;
        if copies {
            self.write_copy_part(start, end)?;
        }
        self.store.advance(self.store_table, end.saturating_sub(start));
        Ok((lending.slot, start, end))
    }

    /// Writes the record of the host number of the group state certificate taken last into the area of
    /// records lent; returns its length.
    fn write_certificate_number_record(&mut self) -> Result<usize, Status> {
        let held = self.group.ok_or(Status::Internal)?;
        let taken = self.certificate.taken.map(|taken| taken.accepted);
        let certificate = taken.or(held.certificate).ok_or(Status::Internal)?;
        let hash = held.suite.lengths().hash;
        let number = group::CertificateNumber {
            group_state_hash: held.group_state_hash.get(..hash).ok_or(Status::Internal)?,
            host_number: certificate.host_number,
            certificate_hash: certificate.hash.get(..hash).ok_or(Status::Internal)?,
        };
        group::encode_certificate_number(held.suite, &number, self.areas.record_out)
    }

    /// Writes the record of `content` into the area of records lent, from what the core holds
    /// now, and returns the content as written and the length.
    fn write_record(&mut self, content: StoreContent) -> Result<(StoreContent, usize), Status> {
        match content {
            StoreContent::DeviceKey => {
                let key = self.device_key.ok_or(Status::Internal)?;
                let candidate_length = match key.location {
                    KeyLocation::InLibrary => config::device_candidate_length(key.suite),
                    KeyLocation::External => 0,
                };
                let record = DeviceKeyRecord {
                    suite: key.suite,
                    location: key.location,
                    candidate: self.areas.device_candidate.get(..candidate_length).ok_or(Status::Internal)?,
                    public_key: self
                        .areas
                        .device_public
                        .get(..key.suite.lengths().device_key)
                        .ok_or(Status::Internal)?,
                };
                let length = records::encode_device_key(&record, self.areas.record_out)?;
                Ok((content, length))
            }
            StoreContent::BootCountAndSeed { boot_count, .. } => {
                let persistent = self.random.persistent().ok_or(Status::Internal)?;
                let length = records::encode_boot_count_and_seed(boot_count, persistent, self.areas.record_out)?;
                Ok((StoreContent::BootCountAndSeed { boot_count, seed_number: self.random.latest_seed() }, length))
            }
            StoreContent::CertificateNumber => Ok((content, self.write_certificate_number_record()?)),
            StoreContent::IssuedCertificate { .. } => {
                let (host_number, length) = self.write_issued_record()?;
                Ok((StoreContent::IssuedCertificate { host_number }, length))
            }
            StoreContent::Ending(ending) => {
                let out = &mut *self.areas.record_out;
                let length = match ending {
                    Ending::Removed(removal) => records::encode_removed(removal, out)?,
                    Ending::GroupClosed => {
                        // Made when the group closure was taken.
                        let length = self.group_records.group_closure.ok_or(Status::Internal)?.get();
                        let out = out.get_mut(..length).ok_or(Status::Internal)?;
                        out.copy_from_slice(self.areas.group_closure.get(..length).ok_or(Status::Internal)?);
                        length
                    }
                };
                Ok((content, length))
            }
            StoreContent::CopiedEvidence { slot } => {
                Ok((content, self.evidence_record(slot).ok_or(Status::Internal)?.len()))
            }
            StoreContent::CopiedReference { slot } => Ok((content, self.write_reference_record(slot)?)),
            StoreContent::Managed(record) => Ok((content, self.write_managed_record(record)?)),
            // A deletion has no bytes.
            StoreContent::DeleteCopiedEvidence { .. }
            | StoreContent::DeleteOldestKeptEpoch
            | StoreContent::DeleteIssuedCertificate
            | StoreContent::DeleteFullGroupState
            | StoreContent::DeleteAdmissionRequest { .. }
            | StoreContent::DeleteShownGroupState
            | StoreContent::DeleteShortCodeRegistration
            | StoreContent::DeleteShortCodeFailures => Ok((content, 0)),
            StoreContent::AdmissionRequest { slot } => Ok((content, self.write_request_record(slot)?)),
            StoreContent::ShownGroupState { group_state_number } => {
                Ok((content, records::encode_shown_group_state(group_state_number, self.areas.record_out)?))
            }
            StoreContent::ShortCodeRegistration { .. } | StoreContent::ShortCodeFailures { .. } => {
                self.write_short_code_record(content)
            }
            StoreContent::OldestKeptEpoch { .. }
            | StoreContent::HostedGroup { .. }
            | StoreContent::DeleteKeptUpdate { .. }
            | StoreContent::DeleteHostedGroup { .. } => Ok((content, self.write_kept_record(content)?)),
            StoreContent::Group => {
                let length = self.group_records.group.ok_or(Status::Internal)?.get();
                let out = self.areas.record_out.get_mut(..length).ok_or(Status::Internal)?;
                out.copy_from_slice(self.areas.group.get(..length).ok_or(Status::Internal)?);
                Ok((content, length))
            }
            StoreContent::NextGroup => {
                // Made when the owner key update was taken; unchanged while it is being written.
                let length = self.group_records.next_group.ok_or(Status::Internal)?.get();
                let out = self.areas.record_out.get_mut(..length).ok_or(Status::Internal)?;
                out.copy_from_slice(self.areas.next_group.get(..length).ok_or(Status::Internal)?);
                Ok((content, length))
            }
            StoreContent::Generation { kind, .. } | StoreContent::HeldName { kind, .. } => {
                // Those of the next generation were made when the group state was offered, and are unchanged while
                // they are written.
                let is_held = matches!(content, StoreContent::HeldName { .. });
                let areas = &mut self.areas;
                let lengths = self.group_records;
                let (source, length): (&[u8], _) = match (kind, is_held) {
                    (RecordKind::GroupState, false) => (areas.next_group_state, lengths.next_group_state),
                    (RecordKind::OwnLine, false) => (areas.next_own_line, lengths.next_own_line),
                    (RecordKind::HostLine, false) => (areas.next_host_line, lengths.next_host_line),
                    (RecordKind::GroupState, true) => (areas.group_state, lengths.group_state),
                    (RecordKind::OwnLine, true) => (areas.own_line, lengths.own_line),
                    _ => return Err(Status::Internal),
                };
                let length = length.ok_or(Status::Internal)?.get();
                let out = areas.record_out.get_mut(..length).ok_or(Status::Internal)?;
                out.copy_from_slice(source.get(..length).ok_or(Status::Internal)?);
                Ok((content, length))
            }
        }
    }

    /// Takes the confirmation of a record (`cpb_core_confirm_store`): `CPB_STATUS_OK` once it is in
    /// nonvolatile memory, or `CPB_STATUS_STORAGE_FAILED` with the platform's code if writing it
    /// failed. A failed write is reported by a log record; the call itself succeeds. After it the
    /// core holds nothing that depended on the record: a device key not yet stored is erased and
    /// the call that made it is made again; a seed of this startup not yet stored is erased and
    /// the next need makes another; a session whose boot count is not stored stays unannounced
    /// until the next [`Self::start_session`], and the boot count is the one stored (`api.md` 5.2).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` for a `store_id` of no record polled whole and not yet
    /// confirmed, or a result other than the two; `CPB_STATUS_WRONG_STATE` after [`Self::wipe`] or a
    /// refused record.
    pub fn confirm_store(&mut self, store_id: u32, result: u32, underlying_code: i32) -> Result<(), Status> {
        self.call(|core| {
            let outcome = core.take_confirmation(store_id, result, underlying_code);
            core.finish(outcome)
        })
    }

    fn take_confirmation(&mut self, store_id: u32, result: u32, underlying_code: i32) -> Result<(), Failure> {
        self.check_serves()?;
        let written = match Status::from_value(result) {
            Some(Status::Ok) => true,
            Some(Status::StorageFailed) => false,
            _ => return Err(Failure::new(Status::InvalidArgument, SECTION_RECORDS, here!())),
        };
        let content = StoreQueue::confirm(self.store_table, store_id)
            .map_err(|status| Failure::new(status, SECTION_RECORDS, here!()))?;
        // The bytes of the record lent go once it is confirmed, unless the next record is being
        // lent from the same area.
        if self.store.lending().is_none() {
            self.areas.record_out.zeroize();
        }
        match (content, written) {
            (StoreContent::ShownGroupState { .. }, written) => {
                self.shown_record_confirmed(&content, written);
            }
            (StoreContent::Generation { .. } | StoreContent::NextGroup, written)
                if self.shown_record_confirmed(&content, written) => {}
            (StoreContent::AdmissionRequest { slot }, written) => self.request_record_stored(slot, written),
            (StoreContent::DeleteAdmissionRequest { slot }, written) => self.request_record_deleted(slot, written),
            (StoreContent::ShortCodeRegistration { issued }, written) => self.registration_stored(issued, written),
            (StoreContent::ShortCodeFailures { version }, written) => {
                self.short_code_failures_stored(version, written);
            }
            (StoreContent::DeviceKey, true) => {
                if let Some(key) = &mut self.device_key {
                    key.stored = true;
                }
            }
            (StoreContent::DeviceKey, false) => {
                if self.device_key.is_some_and(|key| !key.stored) {
                    self.device_key = None;
                    self.areas.erase_device_key();
                }
            }
            (StoreContent::BootCountAndSeed { boot_count, seed_number }, written) => {
                self.boot_count_stored(store_id, boot_count, seed_number, written);
            }
            (StoreContent::IssuedCertificate { .. }, written) => self.issued_record_stored(store_id, written)?,
            (StoreContent::Generation { kind, generation }, written) => {
                // The application may hold also one whose write it reported failed (`api.md` 5.2).
                self.note_member_record(kind, self.next_index(), true);
                self.generation_record_stored(kind, generation, written);
            }
            (StoreContent::HeldName { kind, generation, .. }, written) => {
                self.name_record_stored(kind, generation, written);
            }
            (StoreContent::NextGroup, written) => self.next_group_stored(written),
            (StoreContent::Managed(record), written) => self.managed_record_stored(record, written),
            (
                StoreContent::OldestKeptEpoch { .. }
                | StoreContent::HostedGroup { .. }
                | StoreContent::DeleteKeptUpdate { .. }
                | StoreContent::DeleteHostedGroup { .. }
                | StoreContent::DeleteOldestKeptEpoch
                | StoreContent::DeleteIssuedCertificate
                | StoreContent::DeleteFullGroupState,
                written,
            ) => self.kept_record_stored(content, written),
            (StoreContent::DeleteShownGroupState, written) => self.shown_record.deleted(written),
            (StoreContent::CertificateNumber, written) => self.certificate_number_stored(store_id, written)?,
            (StoreContent::Group, written) => self.group_record.confirmed(written),
            (StoreContent::DeleteShortCodeRegistration, written) => {
                self.short_code.records.registration.deleted(written);
            }
            (StoreContent::DeleteShortCodeFailures, written) => {
                self.short_code.records.failures.deleted(written);
            }
            (StoreContent::Ending(ending), written) => self.ending_record_stored(ending, written),
            (
                StoreContent::CopiedEvidence { .. }
                | StoreContent::CopiedReference { .. }
                | StoreContent::DeleteCopiedEvidence { .. },
                written,
            ) => self.copied_record_stored(content, written),
        }
        if written {
            self.step(SECTION_RECORDS, here!());
        } else {
            let failure =
                Failure::new(Status::StorageFailed, SECTION_RECORDS, here!()).with_underlying_code(underlying_code);
            let record = LogRecord::of_failure(&failure, LogLevel::Warning, self.time, self.effective_diagnostics());
            self.log.push(self.log_table, record);
        }
        self.advance_and_log();
        Ok(())
    }

    /// Takes the confirmation of the record `store_id` of a boot count and a random seed.
    fn boot_count_stored(&mut self, store_id: u32, boot_count: Option<Number>, seed_number: u32, written: bool) {
        let session = self.session.as_mut().filter(|session| session.store_id == store_id);
        if written {
            self.random.seed_stored(seed_number);
            self.stored_boot_count = self.stored_boot_count.max(boot_count);
            if let Some(session) = session {
                session.stored = true;
                session.announcing = Announcing::KeysNeeded;
            }
            self.boot_count = self.boot_count.max(boot_count);
            return;
        }
        self.random.seed_not_stored(seed_number);
        if session.is_some() {
            // Nothing was sent under the boot count that was not written: it is as before.
            self.session = None;
            self.boot_count = self.stored_boot_count;
        }
    }

    /// The next event and the `state_version` after it (`cpb_core_poll_event`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Self::wipe`] or a refused record.
    pub fn poll_event(&mut self) -> Result<Option<(Event, u64)>, Status> {
        self.take_event()?;
        Ok(self.taken_event().map(|(event, state_version)| (*event, state_version)))
    }

    /// Takes the next event off the queue, for [`Self::taken_event`] to show it where it lies. A copy of an event also
    /// copies the bytes that its kind does not use, and what the stack held when the event was made may be there.
    ///
    /// # Errors
    ///
    /// Those of [`Self::poll_event`].
    pub fn take_event(&mut self) -> Result<(), Status> {
        self.frequent_call(|core| {
            let result = core.check_serves();
            core.finish(result)?;
            core.advance_after_messages();
            core.progress.output_taken |= core.events.pop(core.event_table);
            core.polled_code_number = match core.taken_event() {
                Some((
                    Event::Bootstrapped { code_number, .. }
                    | Event::AdmissionRequestHeld { code_number, .. }
                    | Event::BootstrappingCodeClosed { code_number, .. },
                    _,
                )) => *code_number,
                _ => KeyReference::default(),
            };
            Ok(())
        })
    }

    /// The event that the last call of [`Self::take_event`] or [`Self::poll_event`] took, and the `state_version` after
    /// it, until the next call; `None` if no event waited.
    #[must_use]
    pub fn taken_event(&self) -> Option<(&Event, u64)> {
        self.events.taken(self.event_table)
    }

    /// The code number the event polled last names, until the next event is polled; empty for an event
    /// that names none.
    #[must_use]
    pub const fn event_code_number(&self) -> &KeyReference {
        &self.polled_code_number
    }

    /// The next log record (`cpb_core_poll_log`).
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` after [`Self::wipe`].
    pub fn poll_log(&mut self) -> Result<Option<LogRecord>, Status> {
        let result = self.check_not_wiped();
        self.finish(result)?;
        Ok(self.log.pop(self.log_table))
    }

    /// The log record of the last call that failed (`cpb_core_last_error`).
    #[must_use]
    pub const fn last_error(&self) -> Option<&LogRecord> {
        match self.phase {
            Phase::Wiped => None,
            _ => self.last_error.as_ref(),
        }
    }

    /// The snapshot of what the core holds (`cpb_core_get_state`).
    #[must_use]
    pub fn state(&self) -> CoreState {
        let stop_reason = match self.phase {
            Phase::Stopped(reason) => reason,
            _ => StopReason::None,
        };
        let group = self.group.filter(|_| self.phase != Phase::Wiped);
        let without_state = self.management.without_state.filter(|_| self.phase != Phase::Wiped);
        let given_without_state = self.is_given_without_state();
        let role = match (stop_reason, group) {
            (StopReason::None, None) if without_state.is_some() || given_without_state => Role::HostWithoutGroupState,
            (StopReason::None, None) => Role::Outside,
            (StopReason::None, Some(_)) if self.is_bootstrapped() => Role::NewDevice,
            (StopReason::None, Some(_)) if self.is_closed() => Role::HostAfterClosure,
            (StopReason::None, Some(_)) if self.is_group_host() => Role::Host,
            (StopReason::None, Some(_)) => Role::Member,
            _ => Role::Stopped,
        };
        CoreState {
            role,
            stop_reason,
            cipher_suite: group.map(|group| group.suite).or(without_state.map(|without| without.suite)),
            epoch: group
                .map(|group| self.epoch_reported().unwrap_or(group.epoch))
                .or(without_state.map(|without| without.epoch))
                .unwrap_or(0),
            group_state_number: group.map(|group| group.group_state_number),
            host_number: match self.hosted.and_then(|hosted| hosted.issued) {
                Some(issued) => Some(issued.host_number),
                // Of a certificate of the epoch before it keeps only what its record needs (format 6.7).
                None => group
                    .filter(|group| !group.waits_for_state())
                    .and_then(|group| group.certificate)
                    .map(|certificate| certificate.host_number),
            },
            boot_count: self.boot_count,
            ready: self.is_ready(),
            suspended: self.certificate.own_suspended && self.phase == Phase::Started,
            waits_for_owner_key_updates: self.missing_updates.waits() && self.phase == Phase::Started,
            device: self.device_reference().unwrap_or(KeyReference::NONE),
            state_version: self.state_version,
            peer_count: if self.phase == Phase::Wiped { 0 } else { self.peer_count() },
            application_data_hash: group.map_or(ApplicationDataHash::NONE, |group| group.application_data_hash),
        }
    }

    /// Whether the core is ready (`cpb_core_state`, `ready`; C.1): a group member with a group state
    /// certificate taken in its current session; the host once it issued and stored one and its current
    /// session has started; none without a session (`api.md` 4.2) and none once stopped.
    pub(super) fn is_ready(&self) -> bool {
        self.session.is_some_and(|session| matches!(session.announcing, Announcing::Made { .. }))
            && self.sends_to_any_member()
            && self.phase == Phase::Started
            && !self.is_closed()
    }

    /// Whether the core sends its line and what it queued to devices other than the host: once it holds
    /// the group state certificate of its group state, a group member one taken in its current session,
    /// the host one it issued (format 9.5, 9.13).
    pub(super) fn sends_to_any_member(&self) -> bool {
        self.certificate.in_session || self.hosted.is_some_and(|hosted| hosted.issued.is_some())
    }

    /// The key reference of the device key, `RefHash("CPB key reference", member_key)`
    /// (format 10.4).
    fn device_reference(&self) -> Option<KeyReference> {
        let key = self.device_key?;
        let crypto: &dyn SuiteCrypto = suite_crypto(key.suite)?;
        let public = self.device_public_key()?;
        let mut hash = [0; log::MAX_HASH_LENGTH];
        let out = hash.get_mut(..key.suite.lengths().hash)?;
        let input = RefHashInput { label: KEY_REFERENCE_LABEL, value: RefHashValue::Bytes(public) };
        crate::crypto::schedule::ref_hash(crypto, &input, out).ok()?;
        KeyReference::new(out)
    }

    // ---------------------------------------------------------------------------------------
    // The end of a core (`api.md` 3.4).

    /// Overwrites with zeros everything the core holds (`cpb_core_wipe`): keys, the random seed
    /// and the generators, the records being given back or lent, the tables. Every later call
    /// returns `CPB_STATUS_WRONG_STATE`.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_WRONG_STATE` if the core was wiped before.
    pub fn wipe(&mut self) -> Result<(), Status> {
        self.call(|core| {
            let result = core.check_not_wiped();
            core.finish(result)?;
            core.random.erase();
            core.forget_peers();
            core.areas.erase();
            core.clear_tables();
            core.device_key = None;
            core.boot_count = None;
            core.stored_boot_count = None;
            core.loaded_boot_count = None;
            core.announced_session = None;
            core.boot_record_loaded = false;
            core.removed_by = None;
            core.polled_code_number = KeyReference::default();
            core.shown_group_state = None;
            core.shown_record = store::RecordPlace::None;
            core.shown_group_record = store::RecordPlace::None;
            core.group_record = store::OwedRecord::None;
            core.codes = OpenCodes::default();
            core.bootstrapping = None;
            core.short_code = short_code_device::OwnShortCode::default();
            core.closure = closure::Closure::NotTaken;
            core.missing_updates = waiting::MissingUpdates::None;
            core.copied_suite = None;
            core.group_records = GroupRecordLengths::default();
            core.kept = kept::KeptEpochs::default();
            core.former_host = former_host::FormerHost::default();
            core.management = manage::Management::default();
            core.held_index = ONLY_INDEX;
            core.group_taken = TakenGroup::NOT_YET;
            core.records_given = GivenRecords::None;
            core.group = None;
            core.hosted = None;
            core.session = None;
            core.transmit = None;
            core.last_request_id = 0;
            core.session_lifetime = None;
            core.answering = None;
            core.receiving = None;
            core.long_message = None;
            core.failed_link = None;
            core.receiving_kind = None;
            core.receiving_packet_kind = None;
            core.state_request_owed = false;
            core.next_records_wait = false;
            core.names_to_report = None;
            core.progress = Progress::default();
            core.name_records = name_packets::NameRecords::default();
            core.pending_state = None;
            core.drop_ending();
            core.drop_next_group();
            core.clear_reply = None;
            core.answered = [removal::NO_ANSWER; removal::ANSWERED_KEYS];
            core.next_certificate_length = None;
            core.certificate = take_certificate::CertificateHeld::default();
            core.loading = None;
            core.store = StoreQueue::default();
            core.events = EventQueue::default();
            core.log = LogQueue::default();
            core.last_error = None;
            core.state_version = 0;
            core.time = 0;
            core.diagnostics = DiagnosticsMode::FollowBuild;
            core.phase = Phase::Wiped;
            Ok(())
        })
    }

    /// Sets every entry of every table to its empty value.
    fn clear_tables(&mut self) {
        self.store_table.fill(StoreSlot::default());
        self.event_table.fill(EventSlot::default());
        self.log_table.fill(LogRecord::default());
        for slot in self.peer_table.iter_mut() {
            *slot = PeerSlot::default();
        }
        self.address_table.fill(AddressSlot::default());
        self.copied_table.fill(CopiedSlot::default());
        self.taken_sessions.fill(TakenSessionSlot::default());
        for slot in self.transfer_table.iter_mut() {
            *slot = TransferSlot::default();
        }
        self.queue_table.fill(QueueSlot::default());
        OpenCodes::erase(self.code_table);
        for slot in self.exchange_table.iter_mut() {
            *slot = ExchangeSlot::default();
        }
        self.request_table.fill(RequestSlot::default());
        self.requests = bootstrap_admission::RequestOrder::default();
        self.transfers = TransferState::default();
    }

    /// The memory plan of the configuration.
    #[must_use]
    pub const fn plan(&self) -> &MemoryPlan {
        &self.plan
    }
}

/// Overwrites `bytes` with zeros, with writes the compiler may not remove (`api.md` 3.4), as the
/// `zeroize` crate does.
pub fn erase(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Overwrites `memory` with zeros as [`erase`] does, where no one may have written some of its bytes yet,
/// such as the memory a caller gave for a core.
pub fn erase_memory(memory: &mut [MaybeUninit<u8>]) {
    memory.zeroize();
}

impl Drop for Core<'_> {
    /// Erases what the core holds in the memory its caller gave, also when it is dropped without
    /// [`Core::wipe`]: the keys and the records in its areas, and every table with the keys of its
    /// pipes and the secrets of its codes. The generators erase themselves.
    fn drop(&mut self) {
        stack::with_all_erased(self.config.deepest_suite(), || {
            self.areas.erase();
            self.clear_tables();
        });
    }
}

/// The label of a key reference (format 10.4).
const KEY_REFERENCE_LABEL: Label = label::KEY_REFERENCE;

/// The failure of a refused record.
const fn record_failure(refusal: RecordRefusal, source_location: &'static core::ffi::CStr) -> Failure {
    Failure::new(refusal.status, SECTION_RECORDS, source_location)
}

/// Makes the key pair of a loaded device key record again and checks it against its public key;
/// copies the candidate, the private key and the public key into their areas.
fn take_device_key(
    record: &DeviceKeyRecord<'_>,
    candidate_area: &mut [u8],
    private_area: &mut [u8],
    public_area: &mut [u8],
) -> Result<(), RecordRefusal> {
    let invalid = |field| RecordRefusal { status: Status::InvalidRecord, field };
    let public = public_area.get_mut(..record.public_key.len()).ok_or(invalid("public_key"))?;
    match record.location {
        KeyLocation::External => {
            public.copy_from_slice(record.public_key);
            Ok(())
        }
        KeyLocation::InLibrary => {
            let crypto = suite_crypto(record.suite).ok_or(invalid("cipher_suite"))?;
            let signer = library_signer(crypto).ok_or(RecordRefusal { status: Status::NotBuilt, field: "location" })?;
            let lengths = crypto.private_lengths().signature(Signer::Device);
            let candidate = candidate_area.get_mut(..record.candidate.len()).ok_or(invalid("candidate"))?;
            candidate.copy_from_slice(record.candidate);
            let private = private_area.get_mut(..lengths.private_key).ok_or(invalid("candidate"))?;
            signer.device_key_pair(candidate, private, public).map_err(|_| invalid("candidate"))?;
            if !crate::crypto::equal_in_constant_time(public, record.public_key) {
                return Err(invalid("public_key"));
            }
            Ok(())
        }
    }
}
