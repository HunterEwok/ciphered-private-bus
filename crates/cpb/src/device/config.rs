// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The configuration of a core and the memory it needs (`api.md` 2.2 and 10).
//!
//! The memory depends only on the configuration: the cipher suites and the limits. It holds the
//! object of the core, then its tables one after another, each at the alignment of its entries:
//!
//! | Table | Entries | Entry |
//! | --- | --- | --- |
//! | records to store | `max_queued_outputs` | [`StoreSlot`] |
//! | events | `max_queued_outputs` | [`EventSlot`] |
//! | log records | `max_log_records` | [`LogRecord`] |
//! | devices whose sessions the core holds | `max_peers` | [`PeerSlot`] |
//! | their transport addresses | `max_peers` x `max_addresses_per_peer` | [`AddressSlot`] |
//! | copied keys | `max_copied_keys` + 1, the last for the own key | [`CopiedSlot`] |
//! | devices whose sessions the core took in its own session | 2 x `max_peers` | [`TakenSessionSlot`] |
//! | open bootstrapping codes | `max_bootstrapping_codes` | [`CodeSlot`] |
//! | bootstrapping exchanges | `max_bootstrapping_codes`, at least 1 | [`ExchangeSlot`] |
//! | admission requests | `max_admission_requests` | [`RequestSlot`] |
//! | bytes | the sum of the areas of [`ByteAreas`] | `u8` |
//!
//! A table that is full gives `CPB_STATUS_CAPACITY` (`api.md` 2.2).

use super::approved;
use super::bootstrap_admission::RequestSlot;
use super::bootstrap_codes::CodeSlot;
use super::bootstrap_exchange::{self, ExchangeSlot};
use super::bootstrap_requests;
use super::copied::{self, CopiedSlot};
use super::events::EventSlot;
use super::failure::{Failure, SECTION_LIMITS, SECTION_MEMORY, SECTION_START, SECTION_SUITES, here};
use super::group;
use super::host;
use super::host_part::HostPart;
use super::kept;
use super::log::LogRecord;
use super::messages;
use super::names::KeyLocation;
use super::peers::{self, AddressSlot, PeerSlot};
use super::records;
use super::session;
use super::store::StoreSlot;
use super::taken_sessions::{self, TakenSessionSlot};
use super::transfers::{QueueSlot, TransferSlot};
use super::window;
use crate::codec::{CipherSuite, MAX_MEMBERS, MAX_PAYLOAD_LENGTH, REGISTERED_SUITES};
use crate::crypto::{Signer, suite_crypto};
use crate::stack;
use crate::status::Status;

/// `cpb_core_limits`: how much a core holds (`api.md` 10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Devices whose sessions the core holds at once: those a permission links it with, and the
    /// host. A group member without room for one more may begin a new session (format 7.5).
    pub max_peers: u32,
    /// Transfers open at once, sent and received together.
    pub max_open_transfers: u32,
    /// Outgoing data packets the core holds before the application polls them.
    pub max_queued_packets: u32,
    /// Packet numbers per received transfer the core remembers above its threshold.
    pub receive_window: u32,
    /// The most group members of a group the core can host; 0 if the device never hosts.
    pub max_hosted_members: u32,
    /// Host: owner key updates it keeps (format 13.3).
    pub kept_owner_key_updates: u32,
    /// Host: Groups of earlier epochs it keeps (format 13.3).
    pub max_hosted_epochs: u32,
    /// Host: admission requests it holds until the group owner decides on them (format 8.5).
    pub max_admission_requests: u32,
    /// Bootstrapping codes open at once.
    pub max_bootstrapping_codes: u32,
    /// Copied key evidence or references the core holds.
    pub max_copied_keys: u32,
    /// The longest part of a message or record the core lends at once.
    pub max_message_part: u32,
    /// Messages, records and events waiting to be polled.
    pub max_queued_outputs: u32,
    /// Log records waiting to be polled; the oldest are dropped first.
    pub max_log_records: u32,
    /// Transport addresses the core remembers per device, most recent first; at least 1.
    pub max_addresses_per_peer: u32,
}

/// The fewest transport addresses per device a configuration may give (`cpb_core_limits`:
/// "at least 1").
#[doc(hidden)]
pub const MIN_ADDRESSES_PER_PEER: u32 = 1;

/// The shortest part of a record the core lends: a part of no bytes carries nothing, so a record
/// would never be lent whole.
#[doc(hidden)]
pub const MIN_MESSAGE_PART: u32 = 1;

/// The fewest messages, records and events a configuration may let wait: the records a core stores
/// together, those of a group state it takes, all wait at once.
#[doc(hidden)]
pub const MIN_QUEUED_OUTPUTS: u32 = 3;

/// The fewest owner key updates a configuration of a host may keep: the one a host makes itself, and the
/// one a device that takes its group copy makes to become the host (format 11.6).
#[doc(hidden)]
pub const MIN_KEPT_OWNER_KEY_UPDATES: u32 = 2;

/// The most group members a configuration may let the core host: a group state has no more lines
/// (format 13.3).
#[doc(hidden)]
pub const MAX_HOSTED_MEMBERS: u32 = 65_535;

/// The most cipher suites a configuration names: each registered suite once.
pub const MAX_CONFIGURED_SUITES: usize = REGISTERED_SUITES.len();
/// The most bytes one object may span on this platform, `isize::MAX`: no offset or slice in Rust
/// goes past it.
pub const MAX_OBJECT_SIZE: usize = isize::MAX.unsigned_abs();

/// The configuration a core is made with (`cpb_core_config`), checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    suites: [Option<CipherSuite>; MAX_CONFIGURED_SUITES],
    /// The one whose calls use the most of the stack.
    deepest_suite: CipherSuite,
    limits: Limits,
    device_key_location: KeyLocation,
    default_receive_limit: u32,
}

impl Config {
    /// Checks a configuration: at least one cipher suite, each once and each built into this
    /// library (format 4.11), and limits that a core can work with.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry;
    /// `CPB_STATUS_NOT_BUILT` for a device key in the library in a build that holds none, or for hosted
    /// group members in a build without the host (`api.md` 2.7); `CPB_STATUS_INVALID_ARGUMENT` for no suite, a suite named twice, a limit below its
    /// least value, more hosted group members than a group state has lines, or a host that keeps fewer
    /// than two owner key updates.
    pub fn new(
        suites: &[CipherSuite],
        limits: Limits,
        device_key_location: KeyLocation,
        default_receive_limit: u32,
    ) -> Result<Self, Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_SUITES, location);
        if device_key_location == KeyLocation::InLibrary && !cfg!(any(test, feature = "key-in-library")) {
            return Err(Failure::new(Status::NotBuilt, SECTION_START, here!()));
        }
        let deepest_suite = stack::deepest_of(suites.iter().copied()).ok_or_else(|| invalid(here!()))?;
        let mut held = [None; MAX_CONFIGURED_SUITES];
        for (position, suite) in suites.iter().enumerate() {
            if suite_crypto(*suite).is_none() {
                return Err(Failure::new(Status::UnsupportedCipherSuite, SECTION_SUITES, here!()));
            }
            let earlier = suites.get(..position).unwrap_or(&[]);
            if earlier.contains(suite) {
                return Err(invalid(here!()));
            }
            *held.get_mut(position).ok_or_else(|| invalid(here!()))? = Some(*suite);
        }
        if limits.max_addresses_per_peer < MIN_ADDRESSES_PER_PEER || limits.max_message_part < MIN_MESSAGE_PART {
            return Err(Failure::new(Status::InvalidArgument, SECTION_LIMITS, here!()));
        }
        if limits.max_queued_outputs < MIN_QUEUED_OUTPUTS || limits.max_hosted_members > MAX_HOSTED_MEMBERS {
            return Err(Failure::new(Status::InvalidArgument, SECTION_LIMITS, here!()));
        }
        if limits.max_hosted_members > 0 {
            HostPart::required(here!())?;
        }
        if limits.max_hosted_members > 0 && limits.kept_owner_key_updates < MIN_KEPT_OWNER_KEY_UPDATES {
            return Err(Failure::new(Status::InvalidArgument, SECTION_LIMITS, here!()));
        }
        Ok(Self { suites: held, deepest_suite, limits, device_key_location, default_receive_limit })
    }

    /// The cipher suites of the configuration, in the order given.
    pub fn suites(&self) -> impl Iterator<Item = CipherSuite> + '_ {
        self.suites.iter().flatten().copied()
    }

    /// The cipher suite of the configuration whose calls use the most of the stack.
    pub(crate) const fn deepest_suite(&self) -> CipherSuite {
        self.deepest_suite
    }

    /// Whether the configuration names `suite`.
    #[must_use]
    pub fn supports(&self, suite: CipherSuite) -> bool {
        self.suites().any(|held| held == suite)
    }

    /// The limits.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Where the private key of the device is.
    #[must_use]
    pub const fn device_key_location(&self) -> KeyLocation {
        self.device_key_location
    }

    /// Data packets the core accepts in a transfer of an application protocol without its own
    /// limit (goal 4).
    #[must_use]
    pub const fn default_receive_limit(&self) -> u32 {
        self.default_receive_limit
    }

    /// The tables and areas of bytes this configuration needs.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` if a count does not fit the addresses of this platform.
    pub fn plan(&self) -> Result<MemoryPlan, Failure> {
        let count = |limit: u32| {
            usize::try_from(limit).map_err(|_| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))
        };
        let product = |slots: usize, length: usize| {
            slots.checked_mul(length).ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))
        };
        let largest = |length| self.largest_length(length);
        let hosted = host::hosted_members(&self.limits);
        let largest_hosted = |length| self.largest_hosted_length(length, hosted);
        // One slot more than `max_copied_keys`: the own key's, which evidence about any other
        // key never takes (format 7.3; goal 8).
        let copied_slots = count(self.limits.max_copied_keys)?
            .checked_add(copied::OWN_EVIDENCE_SLOTS)
            .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))?;
        // A new device has one exchange, whatever codes the device could open as a host.
        let code_slots = count(self.limits.max_bootstrapping_codes)?;
        let exchange_slots = code_slots.max(bootstrap_exchange::NEW_DEVICE_EXCHANGES);
        let request_slots = count(self.limits.max_admission_requests)?;
        let areas = ByteAreas {
            record_in: largest(records::largest_record).max(largest_hosted(kept::longest_update_record)),
            record_out: largest_hosted(record_out_length),
            device_candidate: largest(device_candidate_length),
            device_private: largest(device_private_length),
            device_public: largest(|suite| suite.lengths().device_key),
            group: generations(largest(group::group_record_length)),
            group_state: generations(largest(group::longest_group_state_record)),
            own_line: generations(largest(group::longest_own_line_record)),
            host_line: generations(largest(group::longest_host_line_record)),
            certificate_number: largest(group::certificate_number_record_length),
            group_closure: largest(super::ending::longest_group_closure_record),
            full_group_state: largest_hosted(host::longest_full_group_state_record),
            kept_updates: kept::kept_updates_length(&self.limits, largest_hosted(kept::longest_update_record))
                .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))?,
            hosted_groups: kept::hosted_groups_length(&self.limits, largest_hosted(kept::hosted_group_record_length))
                .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))?,
            hosted_keys: largest_hosted(host::hosted_keys_length),
            approved: largest_hosted(approved::approved_length),
            recovery_key_proof: largest_hosted(approved::recovery_key_proof_record_length),
            given_key: largest_hosted(super::manage::given_key_length),
            owner_closure: largest_hosted(super::manage::owner_closure_length),
            draft: largest_hosted(super::drafts::draft_length),
            owner_scratch: largest_hosted(super::manage::owner_scratch_length),
            copy_updates: kept::kept_updates_length(&self.limits, largest_hosted(kept::longest_update_record))
                .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))?,
            issued_certificate: largest_hosted(host::issued_certificate_record_length),
            signed_certificate: largest_hosted(host::issued_certificate_record_length),
            hosted_marks: host::hosted_marks_length(hosted),
            draft_marks: host::hosted_marks_length(hosted),
            signed_marks: host::hosted_marks_length(hosted),
            reported_suspensions: host::hosted_bitmap_length(hosted),
            session_private: largest(session_private_length),
            session_public: largest(|suite| suite.lengths().session_key),
            session_signature: largest(|suite| suite.lengths().device_signature),
            signature_content: largest(session::longest_signature_content)
                .max(largest(bootstrap_exchange::longest_exchange_signature_content))
                .max(largest_hosted(host::longest_certificate_signature_content))
                .max(largest_hosted(super::manage::longest_owner_signature_content)),
            message_out: largest(messages::longest_message_sent)
                .max(largest_hosted(messages::longest_host_message_sent))
                .max(largest_hosted(super::closure::longest_closing_message)),
            message_part: self
                .suites()
                .map(|suite| {
                    let longest = messages::longest_host_message_sent(suite, hosted);
                    kept::message_part_length(suite, &self.limits, hosted, longest)
                })
                .max()
                .unwrap_or(0),
            message_in: largest(messages::longest_message_taken),
            answer_signatures: product(
                count(self.limits.max_peers)?,
                largest(|suite| suite.lengths().device_signature),
            )?,
            evidence: product(copied_slots, largest(copied::held_evidence_room))?,
            peer_bytes: product(count(self.limits.max_peers)?, largest(peers::peer_bytes_length))?,
            certificate: largest(super::take_certificate::certificate_length),
            certificate_marks: product(super::take_certificate::MARKS_KEPT, host::hosted_marks_length(MAX_MEMBERS))?,
            windows: product(count(self.limits.max_open_transfers)?, window::bits_length(self.limits.receive_window))?,
            queued_payloads: product(count(self.limits.max_queued_packets)?, MAX_PAYLOAD_LENGTH)?,
            event_payloads: product(count(self.limits.max_queued_outputs)?, MAX_PAYLOAD_LENGTH)?,
            exchange_bytes: product(exchange_slots, largest(bootstrap_exchange::exchange_bytes_length))?,
            own_code: largest(bootstrap_exchange::own_code_length),
            own_short_code: largest(super::short_code_records::short_code_registration_length),
            admission_requests: product(request_slots, largest(bootstrap_requests::longest_admission_request_record))?,
        };
        let peer_slots = count(self.limits.max_peers)?;
        let address_slots = product(peer_slots, count(self.limits.max_addresses_per_peer)?)?;
        Ok(MemoryPlan {
            store_slots: count(self.limits.max_queued_outputs)?,
            event_slots: count(self.limits.max_queued_outputs)?,
            log_slots: count(self.limits.max_log_records)?,
            peer_slots,
            address_slots,
            copied_slots,
            taken_session_slots: product(peer_slots, taken_sessions::DEVICES_PER_PEER)?,
            transfer_slots: count(self.limits.max_open_transfers)?,
            queue_slots: count(self.limits.max_queued_packets)?,
            code_slots,
            exchange_slots,
            request_slots,
            areas,
        })
    }

    /// The largest length `length` gives for a suite of this configuration. The search is a function of its own,
    /// so that the library holds it once and not once more for each area of [`Self::plan`].
    #[inline(never)]
    fn largest_length(&self, length: fn(CipherSuite) -> usize) -> usize {
        self.suites().map(length).max().unwrap_or(0)
    }

    /// As [`Self::largest_length`], for a length that also depends on the `hosted` members.
    #[inline(never)]
    fn largest_hosted_length(&self, length: fn(CipherSuite, u16) -> usize, hosted: u16) -> usize {
        self.suites().map(|suite| length(suite, hosted)).max().unwrap_or(0)
    }
}

/// The area of records lent: the longest record the core writes, a group state certificate the
/// host issues included, for `suite` and `hosted` hosted members.
fn record_out_length(suite: CipherSuite, hosted: u16) -> usize {
    records::largest_record(suite)
        .max(bootstrap_requests::longest_admission_request_record(suite))
        .max(host::issued_certificate_record_length(suite, hosted))
        .max(copied::reference_record_length(suite))
        .max(kept::longest_update_record(suite, hosted))
        .max(approved::recovery_key_proof_record_length(suite, hosted))
}

/// Bytes of the candidate from which the core makes a device key of `suite`; 0 for a suite this
/// build does not carry, which no configuration names.
#[must_use]
pub(crate) fn device_candidate_length(suite: CipherSuite) -> usize {
    suite_crypto(suite).map_or(0, |crypto| crypto.private_lengths().signature(Signer::Device).candidate)
}

/// Bytes of the private device key of `suite` as the provider keeps it; 0 for a suite this build
/// does not carry.
#[must_use]
pub(crate) fn device_private_length(suite: CipherSuite) -> usize {
    suite_crypto(suite).map_or(0, |crypto| crypto.private_lengths().signature(Signer::Device).private_key)
}

/// Bytes of the private key of a session key pair of `suite`; 0 for a suite this build does not
/// carry.
#[must_use]
pub(crate) fn session_private_length(suite: CipherSuite) -> usize {
    suite_crypto(suite).map_or(0, |crypto| crypto.private_lengths().kem_private_key)
}

/// The areas of bytes of a core, each as long as the longest value of the configured suites.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteAreas {
    /// A record the application gives back in parts, held until its last part.
    pub record_in: usize,
    /// The record the core lends in parts.
    pub record_out: usize,
    /// The candidate bytes of the device key, from which its pair is made again at each load.
    pub device_candidate: usize,
    /// The private device key.
    pub device_private: usize,
    /// The public device key.
    pub device_public: usize,
    /// The record of the Group the device holds.
    pub group: usize,
    /// The record of the signed group state, tail included, of the generation held and of the
    /// next one.
    pub group_state: usize,
    /// The record of the device's own line, its proof and its display name, of both generations.
    pub own_line: usize,
    /// The record of the host's line and its proof, of both generations.
    pub host_line: usize,
    /// The record of the host number and the hash of the last group state certificate.
    pub certificate_number: usize,
    /// The record of the group closure, once the device takes it.
    pub group_closure: usize,
    /// Host: the record of the full group state it hosts, every line and name of it; none for a
    /// device that never hosts.
    pub full_group_state: usize,
    /// Host: the owner key updates it keeps, `kept_owner_key_updates` + 1 times the longest
    /// `kept::longest_update_record` and its length.
    pub kept_updates: usize,
    /// Host: the Groups of the epoch it is the host in and of the earlier ones it serves,
    /// `max_hosted_epochs` + 1 times the longest `kept::hosted_group_record_length` and its length.
    pub hosted_groups: usize,
    /// Host: the key reference of each line it hosts and the lines in the order of their keys.
    pub hosted_keys: usize,
    /// Host: what the group owner approved, or the full group state and the recovery key proof of a group
    /// copy being taken, the longest `approved::approved_length`.
    pub approved: usize,
    /// Host: the record of the recovery key proof of the Group it holds.
    pub recovery_key_proof: usize,
    /// Host: the public key of the group owner given with a call, whose signature it asks for.
    pub given_key: usize,
    /// Host: a group closure made for the application, until it is lent.
    pub owner_closure: usize,
    /// Host: the draft of the next group state.
    pub draft: usize,
    /// Host: what it puts together for the group owner only for a while.
    pub owner_scratch: usize,
    /// Host: the owner key updates of a group copy being taken, as `kept_updates`.
    pub copy_updates: usize,
    /// Host: the record of the last group state certificate it issued, signed and stored.
    pub issued_certificate: usize,
    /// Host: the record of the group state certificate it signed, until its record is confirmed.
    pub signed_certificate: usize,
    /// Host: the bitmaps of the lines it suspends and of the lines whose key it revokes, in force.
    pub hosted_marks: usize,
    /// Host: the bitmaps of the group state certificate it makes next.
    pub draft_marks: usize,
    /// Host: the bitmaps of the group state certificate it signed, until its record is confirmed.
    pub signed_marks: usize,
    /// Host: the bitmap of the lines it reported as suspended last.
    pub reported_suspensions: usize,
    /// The private key of the session key pair.
    pub session_private: usize,
    /// The public key of the session key pair.
    pub session_public: usize,
    /// The signature of the own session announcement.
    pub session_signature: usize,
    /// The `SignatureContent` of a signature asked of the application.
    pub signature_content: usize,
    /// The message the core lends in parts.
    pub message_out: usize,
    /// Host: a part of a message with owner key updates, put together as it is lent, at most
    /// `kept::message_part_length`.
    pub message_part: usize,
    /// A message the application gives in parts, held whole until its last part.
    pub message_in: usize,
    /// The signature of the own addressed session announcement to each device whose session the core
    /// holds, kept until a packet of the pipe opens, `max_peers` times the longest device signature.
    pub answer_signatures: usize,
    /// The copied key evidence the core holds, `max_copied_keys` + 1 times the longest
    /// `copied::held_evidence_room`.
    pub evidence: usize,
    /// The bytes of each device whose session the core holds, `max_peers` times the longest
    /// `peers::peer_bytes_length`.
    pub peer_bytes: usize,
    /// One group state certificate that waits whole (format 6.7), with its tail:
    /// `take_certificate::certificate_length`.
    pub certificate: usize,
    /// The bitmaps of the group state certificate in force, and of the one whose number is being stored.
    pub certificate_marks: usize,
    /// The bits of the window of each transfer, `max_open_transfers` times
    /// `window::bits_length` of `receive_window`.
    pub windows: usize,
    /// The payload of each queued data packet, `max_queued_packets` times
    /// `CPB_MAX_PAYLOAD_LENGTH`.
    pub queued_payloads: usize,
    /// The payload of each accepted data packet until its event is polled, `max_queued_outputs`
    /// times `CPB_MAX_PAYLOAD_LENGTH`.
    pub event_payloads: usize,
    /// The bytes of each bootstrapping exchange, `max_bootstrapping_codes`, at least 1, times the
    /// longest `bootstrap_exchange::exchange_bytes_length`.
    pub exchange_bytes: usize,
    /// New device: the bootstrapping code it began with and the display name it proposes.
    pub own_code: usize,
    /// New device: the record of the registration of its short bootstrapping code.
    pub own_short_code: usize,
    /// Host: the record of each admission request, `max_admission_requests` times the longest
    /// `bootstrap_requests::longest_admission_request_record`.
    pub admission_requests: usize,
}

/// Bytes of an area that holds one record of each generation of the records of a group state
/// ([`group::GENERATIONS`]), each of `record` bytes.
const fn generations(record: usize) -> usize {
    record.saturating_mul(group::GENERATIONS)
}

impl ByteAreas {
    /// The bytes of every area together.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` if the sum does not fit the addresses of this platform.
    pub fn total(&self) -> Result<usize, Failure> {
        [
            self.record_out,
            self.device_candidate,
            self.device_private,
            self.device_public,
            self.group,
            self.group_state,
            self.own_line,
            self.host_line,
            self.certificate_number,
            self.group_closure,
            self.full_group_state,
            self.kept_updates,
            self.hosted_groups,
            self.hosted_keys,
            self.approved,
            self.recovery_key_proof,
            self.given_key,
            self.owner_closure,
            self.draft,
            self.owner_scratch,
            self.copy_updates,
            self.issued_certificate,
            self.signed_certificate,
            self.hosted_marks,
            self.draft_marks,
            self.signed_marks,
            self.reported_suspensions,
            self.session_private,
            self.session_public,
            self.session_signature,
            self.signature_content,
            self.message_out,
            self.message_part,
            self.message_in,
            self.answer_signatures,
            self.evidence,
            self.peer_bytes,
            self.certificate,
            self.certificate_marks,
            self.windows,
            self.queued_payloads,
            self.event_payloads,
            self.exchange_bytes,
            self.own_code,
            self.own_short_code,
            self.admission_requests,
        ]
        .into_iter()
        .try_fold(self.record_in, usize::checked_add)
        .ok_or_else(|| Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!()))
    }
}

/// The tables and areas of bytes of a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryPlan {
    /// Entries of the table of records to store.
    pub store_slots: usize,
    /// Entries of the table of events.
    pub event_slots: usize,
    /// Entries of the table of log records.
    pub log_slots: usize,
    /// Entries of the table of devices whose sessions the core holds.
    pub peer_slots: usize,
    /// Entries of the table of their transport addresses.
    pub address_slots: usize,
    /// Entries of the table of copied keys.
    pub copied_slots: usize,
    /// Entries of the table of the devices whose sessions the core took in its own session.
    pub taken_session_slots: usize,
    /// Entries of the table of transfers.
    pub transfer_slots: usize,
    /// Entries of the queue of outgoing data packets.
    pub queue_slots: usize,
    /// Entries of the table of open bootstrapping codes.
    pub code_slots: usize,
    /// Entries of the table of bootstrapping exchanges.
    pub exchange_slots: usize,
    /// Entries of the table of admission requests.
    pub request_slots: usize,
    /// The areas of bytes.
    pub areas: ByteAreas,
}

/// Where a table lies in the memory of an object, from its first byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    /// The offset of its first entry, a multiple of the alignment of its entries.
    pub offset: usize,
    /// Its number of entries.
    pub count: usize,
}

/// The place of every table in the memory of an object whose own structure comes first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// The records to store.
    pub store: Placement,
    /// The events.
    pub events: Placement,
    /// The log records.
    pub log: Placement,
    /// The devices whose sessions the core holds.
    pub peers: Placement,
    /// Their transport addresses.
    pub addresses: Placement,
    /// The copied keys.
    pub copied: Placement,
    /// The devices whose sessions the core took in its own session.
    pub taken_sessions: Placement,
    /// The transfers.
    pub transfers: Placement,
    /// The queue of outgoing data packets.
    pub queue: Placement,
    /// The open bootstrapping codes.
    pub codes: Placement,
    /// The bootstrapping exchanges.
    pub exchanges: Placement,
    /// The admission requests.
    pub requests: Placement,
    /// The bytes.
    pub bytes: Placement,
    /// The size of the whole memory.
    pub size: usize,
}

impl MemoryPlan {
    /// Places the tables after an object structure of `header` bytes.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` if the memory does not fit the addresses of this platform: past
    /// [`MAX_OBJECT_SIZE`].
    pub fn layout(&self, header: usize) -> Result<Layout, Failure> {
        let too_large = || Failure::new(Status::InvalidArgument, SECTION_MEMORY, here!());
        let mut end = header;
        let mut place = |count: usize, size: usize, align: usize| -> Result<Placement, Failure> {
            let offset = end.checked_next_multiple_of(align).ok_or_else(too_large)?;
            end = count
                .checked_mul(size)
                .and_then(|bytes| offset.checked_add(bytes))
                .filter(|end| *end <= MAX_OBJECT_SIZE)
                .ok_or_else(too_large)?;
            Ok(Placement { offset, count })
        };
        let store = place(self.store_slots, size_of::<StoreSlot>(), align_of::<StoreSlot>())?;
        let events = place(self.event_slots, size_of::<EventSlot>(), align_of::<EventSlot>())?;
        let log = place(self.log_slots, size_of::<LogRecord>(), align_of::<LogRecord>())?;
        let peers = place(self.peer_slots, size_of::<PeerSlot>(), align_of::<PeerSlot>())?;
        let addresses = place(self.address_slots, size_of::<AddressSlot>(), align_of::<AddressSlot>())?;
        let copied = place(self.copied_slots, size_of::<CopiedSlot>(), align_of::<CopiedSlot>())?;
        let taken_sessions =
            place(self.taken_session_slots, size_of::<TakenSessionSlot>(), align_of::<TakenSessionSlot>())?;
        let transfers = place(self.transfer_slots, size_of::<TransferSlot>(), align_of::<TransferSlot>())?;
        let queue = place(self.queue_slots, size_of::<QueueSlot>(), align_of::<QueueSlot>())?;
        let codes = place(self.code_slots, size_of::<CodeSlot>(), align_of::<CodeSlot>())?;
        let exchanges = place(self.exchange_slots, size_of::<ExchangeSlot>(), align_of::<ExchangeSlot>())?;
        let requests = place(self.request_slots, size_of::<RequestSlot>(), align_of::<RequestSlot>())?;
        let bytes = place(self.areas.total()?, 1, 1)?;
        Ok(Layout {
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
            size: end,
        })
    }
}
