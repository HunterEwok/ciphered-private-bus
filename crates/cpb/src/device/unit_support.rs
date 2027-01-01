// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of the core: a configuration with the suites of the build, memory
//! for its tables, and the records it gives and takes back.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use core::cell::Cell;

use super::bootstrap_admission::RequestSlot;
use super::bootstrap_codes::CodeSlot;
use super::bootstrap_exchange::ExchangeSlot;
use super::config::{Config, Limits, MIN_KEPT_OWNER_KEY_UPDATES};
use super::copied::CopiedSlot;
use super::ending::Removal;
use super::events::EventSlot;
use super::log::LogRecord;
use super::names::{KeyLocation, RecordKind, StoreOperation};
use super::peers::{AddressSlot, PeerSlot};
use super::records::{RECORD_HEADER_LENGTH, encode_removed};
use super::store::StoreSlot;
use super::taken_sessions::TakenSessionSlot;
use super::transfers::{QueueSlot, TransferSlot};
use super::{Core, ONLY_INDEX, Tables};
use crate::codec::{CipherSuite, Number, REGISTERED_SUITES};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// Bytes of `kind` at the start of a record.
pub(super) const KIND_LENGTH: usize = 2;

/// The version of a record that has none in its bytes.
const NO_VERSION: u16 = 0;

/// More records, messages or events than any core of a test gives before it has none.
const MOST_OUTPUTS_IN_A_ROW: usize = 1024;

/// More rounds than any test goes through until its cores come to what it waits for.
const MOST_ROUNDS_OF_A_TEST: usize = 1024;

/// The longest part of a record the tests' cores lend: short, so that a record comes in parts.
pub(super) const TEST_MESSAGE_PART: u32 = 16;
/// Records and events a test's core holds waiting.
pub(super) const TEST_QUEUED_OUTPUTS: u32 = 4;
/// Outputs a test core queues when the test leaves them unpolled for a while.
pub(super) const ROOMY_QUEUED_OUTPUTS: u32 = 32;
/// Log records a test's core holds waiting.
pub(super) const TEST_LOG_RECORDS: u32 = 32;
/// Transport addresses per device.
pub(super) const TEST_ADDRESSES_PER_PEER: u32 = 1;
/// The devices whose sessions a core of the tests holds.
pub(super) const TEST_PEERS: u32 = 4;

/// The most lines of a group a host of the tests holds.
pub(super) const TEST_HOSTED_MEMBERS: u32 = 8;
/// The owner key updates a core of the tests keeps: the fewest of a host.
pub(super) const TEST_KEPT_UPDATES: u32 = MIN_KEPT_OWNER_KEY_UPDATES;

/// Room for a record of the removal.
const REMOVAL_ROOM: usize = 64;

/// The record of the removal by the group state numbered `group_state_number` of `epoch`; in the form without
/// an epoch for `None`.
pub(super) fn removal_record(epoch: Option<u16>, group_state_number: Number) -> Vec<u8> {
    let mut record = vec![0; REMOVAL_ROOM];
    let length = encode_removed(Removal { epoch, group_state_number }, &mut record).unwrap();
    record.truncate(length);
    record
}

/// The suites of this build.
pub(super) fn built_suites() -> Vec<CipherSuite> {
    REGISTERED_SUITES.into_iter().filter(|suite| suite_crypto(*suite).is_some()).collect()
}

/// The first suite of this build; the tests of this module are built only with one.
pub(super) fn first_suite() -> CipherSuite {
    built_suites()[0]
}

/// The limits of a test's core.
pub(super) fn test_limits() -> Limits {
    Limits {
        max_message_part: TEST_MESSAGE_PART,
        max_queued_outputs: TEST_QUEUED_OUTPUTS,
        max_log_records: TEST_LOG_RECORDS,
        max_addresses_per_peer: TEST_ADDRESSES_PER_PEER,
        max_peers: TEST_PEERS,
        max_hosted_members: TEST_HOSTED_MEMBERS,
        kept_owner_key_updates: TEST_KEPT_UPDATES,
        ..Limits::default()
    }
}

/// A configuration with every suite of the build.
pub(super) fn config_with(limits: Limits, location: KeyLocation) -> Config {
    Config::new(&built_suites(), limits, location, 0).unwrap()
}

/// The configuration of a core that can host a group of the tests.
pub(super) fn host_config() -> Config {
    config_with(Limits { max_hosted_members: TEST_HOSTED_MEMBERS, ..test_limits() }, KeyLocation::InLibrary)
}

/// The configuration of most tests: every suite, the key in the core.
pub(super) fn test_config() -> Config {
    config_with(test_limits(), KeyLocation::InLibrary)
}

/// The memory of the tables of a core.
pub(super) struct Memory {
    pub(super) store: Vec<StoreSlot>,
    pub(super) events: Vec<EventSlot>,
    pub(super) log: Vec<LogRecord>,
    pub(super) peers: Vec<PeerSlot>,
    pub(super) addresses: Vec<AddressSlot>,
    pub(super) copied: Vec<CopiedSlot>,
    pub(super) taken_sessions: Vec<TakenSessionSlot>,
    pub(super) transfers: Vec<TransferSlot>,
    pub(super) queue: Vec<QueueSlot>,
    pub(super) codes: Vec<CodeSlot>,
    pub(super) exchanges: Vec<ExchangeSlot>,
    pub(super) requests: Vec<RequestSlot>,
    pub(super) bytes: Vec<u8>,
}

impl Memory {
    /// The memory `config` needs, its bytes filled with `fill` to show what the core writes.
    pub(super) fn new(config: &Config, fill: u8) -> Self {
        let plan = config.plan().unwrap();
        Self {
            store: vec![StoreSlot::default(); plan.store_slots],
            events: vec![EventSlot::default(); plan.event_slots],
            log: vec![LogRecord::default(); plan.log_slots],
            peers: (0..plan.peer_slots).map(|_| PeerSlot::default()).collect(),
            addresses: vec![AddressSlot::default(); plan.address_slots],
            copied: vec![CopiedSlot::default(); plan.copied_slots],
            taken_sessions: vec![TakenSessionSlot::default(); plan.taken_session_slots],
            transfers: (0..plan.transfer_slots).map(|_| TransferSlot::default()).collect(),
            queue: vec![QueueSlot::default(); plan.queue_slots],
            codes: (0..plan.code_slots).map(|_| CodeSlot::default()).collect(),
            exchanges: (0..plan.exchange_slots).map(|_| ExchangeSlot::default()).collect(),
            requests: vec![RequestSlot::default(); plan.request_slots],
            bytes: vec![fill; plan.areas.total().unwrap()],
        }
    }

    /// The tables in this memory.
    pub(super) fn tables(&mut self) -> Tables<'_> {
        Tables {
            store: &mut self.store,
            events: &mut self.events,
            log: &mut self.log,
            peers: &mut self.peers,
            addresses: &mut self.addresses,
            copied: &mut self.copied,
            taken_sessions: &mut self.taken_sessions,
            transfers: &mut self.transfers,
            queue: &mut self.queue,
            codes: &mut self.codes,
            exchanges: &mut self.exchanges,
            requests: &mut self.requests,
            bytes: &mut self.bytes,
        }
    }

    /// A core in this memory.
    pub(super) fn core(&mut self, config: Config) -> Core<'_> {
        OUTPUTS_IN_A_ROW.set(0);
        RECORDS_IN_A_ROW.set(0);
        Core::new(config, self.tables()).unwrap()
    }
}

/// One record polled whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Polled {
    pub(super) store_id: u32,
    pub(super) kind: RecordKind,
    pub(super) index: u32,
    pub(super) version: u16,
    pub(super) secret: bool,
    pub(super) operation: StoreOperation,
    pub(super) bytes: Vec<u8>,
}

std::thread_local! {
    /// How many outputs the cores of the test have given since one of them had none or was made.
    static OUTPUTS_IN_A_ROW: Cell<usize> = const { Cell::new(0) };
    /// How many records they have given since one of them had none or was made, whatever else was polled.
    static RECORDS_IN_A_ROW: Cell<usize> = const { Cell::new(0) };
}

/// Counts `output` of a core, and gives it back: a core that never comes to the end of its outputs fails
/// the test at once, and does not fill the memory with them.
pub(super) fn in_a_row<T>(output: Option<T>) -> Option<T> {
    counted_in(&OUTPUTS_IN_A_ROW, output)
}

/// Counts `output` in `outputs`, which begins again when there is none.
fn counted_in<T>(outputs: &'static std::thread::LocalKey<Cell<usize>>, output: Option<T>) -> Option<T> {
    let count = outputs.take();
    if output.is_some() {
        assert!(count < MOST_OUTPUTS_IN_A_ROW, "a core gives outputs without end");
        outputs.set(count.checked_add(1).unwrap());
    }
    output
}

/// The rounds of a test that goes on until a core comes to something: a core that never does fails the test.
#[derive(Default)]
pub(super) struct Rounds(usize);

impl Rounds {
    /// Counts one more round.
    pub(super) fn begin(&mut self) {
        assert!(self.0 < MOST_ROUNDS_OF_A_TEST, "a test goes on without end");
        self.0 = self.0.checked_add(1).unwrap();
    }
}

/// Polls the parts of the next record and checks that they come in order, none longer than the
/// limit, each with the same length of the whole; `None` if no record waits.
pub(super) fn poll_record(core: &mut Core<'_>) -> Option<Polled> {
    let most = usize::try_from(core.config().limits().max_message_part).unwrap();
    let first = counted_in(&RECORDS_IN_A_ROW, in_a_row(core.poll_store().unwrap()))?;
    let mut polled = Polled {
        store_id: first.store_id,
        kind: first.record_kind,
        index: first.record_index,
        version: first.record_version,
        secret: first.secret,
        operation: first.operation,
        bytes: first.part.to_vec(),
    };
    let length = usize::try_from(first.record_length).unwrap();
    assert_eq!(first.offset, 0);
    assert!(first.part.len() <= most);
    while polled.bytes.len() < length {
        let part = core.poll_store().unwrap().unwrap();
        assert_eq!(part.store_id, polled.store_id);
        assert_eq!(usize::try_from(part.offset).unwrap(), polled.bytes.len());
        assert_eq!(usize::try_from(part.record_length).unwrap(), length);
        assert!(!part.part.is_empty() && part.part.len() <= most);
        polled.bytes.extend_from_slice(part.part);
    }
    // A deletion has no bytes.
    if polled.operation == StoreOperation::Delete {
        assert_eq!(length, 0);
        return Some(polled);
    }
    // A group copy is the message alone, with no header of a record before it.
    if polled.kind == RecordKind::GroupCopy {
        assert_eq!(polled.version, NO_VERSION);
        return Some(polled);
    }
    let (kind, form) = polled.bytes[..RECORD_HEADER_LENGTH].split_at(KIND_LENGTH);
    assert_eq!(kind, u16::try_from(polled.kind.value()).unwrap().to_be_bytes());
    assert_eq!(form, polled.version.to_be_bytes());
    Some(polled)
}

/// Polls the next record and confirms it as written.
pub(super) fn store_next(core: &mut Core<'_>) -> Polled {
    let polled = poll_record(core).unwrap();
    core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
    polled
}

/// The index of the record `bytes` of `kind`: 0 or, of what a host keeps of an epoch, that epoch.
pub(super) fn index_of(kind: RecordKind, bytes: &[u8], config: &Config) -> u32 {
    let epoch = match kind {
        RecordKind::HostedGroup => super::group::decode_group(bytes, config).map(|(_, group)| group.epoch).ok(),
        RecordKind::OwnerKeyUpdate => {
            super::kept::decode_kept_update(bytes, config).map(|kept| kept.update.group.epoch).ok()
        }
        _ => None,
    };
    epoch.map_or(ONLY_INDEX, u32::from)
}

/// Gives back `bytes` as the record `kind` in parts of `part` bytes, under the index of [`index_of`].
pub(super) fn load(core: &mut Core<'_>, kind: RecordKind, bytes: &[u8], part: usize) -> Result<(), Status> {
    let index = index_of(kind, bytes, core.config());
    load_at(core, kind, index, bytes, part)
}

/// Has `core`, which made its device key, take the records of a group as at a start with the record of that
/// key: a test then needs no second core.
pub(super) fn take_records_again(core: &mut Core<'_>) {
    core.group_taken = super::TakenGroup::NOT_YET;
}

/// Gives back the record `bytes` of `kind` under `index` in parts of `part` bytes.
pub(super) fn load_at(
    core: &mut Core<'_>,
    kind: RecordKind,
    index: u32,
    bytes: &[u8],
    part: usize,
) -> Result<(), Status> {
    let length = u64::try_from(bytes.len()).unwrap();
    let mut offset: usize = 0;
    for chunk in bytes.chunks(part) {
        core.load_record(kind.value(), index, length, u64::try_from(offset).unwrap(), chunk)?;
        offset = offset.checked_add(chunk.len()).unwrap();
    }
    Ok(())
}

/// Checks that `core` asks for nothing between the records given back to it, neither when it is polled nor once
/// it is told the time: it has not taken them. Records that make the device a host without a group state are
/// taken by that call, so the time is not told beside them.
pub(super) fn poll_between_records(core: &mut Core<'_>) {
    assert_nothing_queued(core);
    if !core.is_given_without_state() {
        core.handle_timeout(super::unit_session_support::START).unwrap();
        assert_nothing_queued(core);
    }
}

/// Checks that `core` has no record to write, no event, no message to send and no signature request.
fn assert_nothing_queued(core: &mut Core<'_>) {
    let record = poll_record(core).map(|polled| (polled.kind, polled.index, polled.operation));
    assert_eq!(record, None, "a record is asked for");
    assert_eq!(core.poll_event().unwrap(), None);
    assert!(super::unit_session_support::poll_message(core).is_none(), "a message is sent");
    assert!(core.poll_signature_request().unwrap().is_none(), "a signature is asked for");
}

/// Bytes of the application's random source, all equal to `byte`.
pub(super) fn entropy(byte: u8) -> [u8; super::random::MIN_ENTROPY_LENGTH] {
    [byte; super::random::MIN_ENTROPY_LENGTH]
}

/// Every part of `count` records that can be the written one: for each, whether the record at each position is
/// written.
pub(super) fn every_part_of(count: usize) -> Vec<Vec<bool>> {
    let parts = 1_usize.checked_shl(u32::try_from(count).unwrap()).unwrap();
    (0..parts).map(|part| (0..count).map(|position| (part >> position) % 2 == 1).collect()).collect()
}

/// What keeps a record that the core gave from being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteLost {
    /// The application reports that the write failed, and the device goes on.
    Failed,
    /// The application reports the same, and the record is written or deleted all the same (`api.md` 5.2).
    FailedButDone,
    /// The power is lost before the record is written.
    PowerLost,
}

impl WriteLost {
    /// Each of them.
    pub(super) const ALL: [Self; 3] = [Self::Failed, Self::FailedButDone, Self::PowerLost];
    /// Those after which the device goes on.
    pub(super) const REPORTED: [Self; 2] = [Self::Failed, Self::FailedButDone];

    /// What the application reports of a record, which is lost unless `kept`; `None` if it reports nothing.
    pub(super) const fn reported(self, kept: bool) -> Option<Status> {
        match (self, kept) {
            (Self::PowerLost, _) => None,
            (_, true) => Some(Status::Ok),
            (_, false) => Some(Status::StorageFailed),
        }
    }

    /// Whether what the record asked for is done, which is lost unless `kept`.
    pub(super) const fn is_done(self, kept: bool) -> bool {
        kept || matches!(self, Self::FailedButDone)
    }

    /// Whether the device goes on after it.
    pub(super) const fn goes_on(self) -> bool {
        !matches!(self, Self::PowerLost)
    }
}
