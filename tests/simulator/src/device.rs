// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One device: a core of the library under test, the memory the application gives it, and the
//! records it keeps. Every call goes through `include/cpb.h`.

use std::collections::BTreeSet;

use cpb_sys::{
    CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES, Library, cpb_cipher_suite, cpb_core, cpb_core_config, cpb_core_limits,
    cpb_core_state, cpb_diagnostics_mode, cpb_event, cpb_key_location, cpb_log_record, cpb_peer_state, cpb_role,
    cpb_signature_request, cpb_status, cpb_store, cpb_store_operation, cpb_transmit, cpb_transport_address,
};

use crate::flow::Flow;
use crate::interface::{
    Destination, Event, EventDetail, Lent, LogRecord, Part, Parts, SignatureRequest, Transmit, UNWRITTEN, Violation,
    address_bytes, application_data_hash_bytes, copy_bytes, key_reference, key_reference_bytes, transport_address,
    written_text,
};
use crate::memory::Memory;
use crate::storage::{AfterPowerLoss, Operation, Pending, Record, RecordName, RecordStore};
use crate::world::KeyShown;

/// Limits the simulator gives a core unless a test chooses others (api.md 10).
pub const DEFAULT_MAX_PEERS: u32 = 16;
/// Open transfers, sent and received together.
pub const DEFAULT_MAX_OPEN_TRANSFERS: u32 = 16;
/// Outgoing data packets before `CPB_STATUS_BLOCKED`.
pub const DEFAULT_MAX_QUEUED_PACKETS: u32 = 8;
/// Packet numbers remembered per received transfer.
pub const DEFAULT_RECEIVE_WINDOW: u32 = 64;
/// Group members a host can hold.
pub const DEFAULT_MAX_HOSTED_MEMBERS: u32 = 64;
/// Earlier epochs a host serves.
pub const DEFAULT_MAX_HOSTED_EPOCHS: u32 = 4;
/// Admission requests a host holds.
pub const DEFAULT_MAX_ADMISSION_REQUESTS: u32 = 8;
/// Bootstrapping codes open at once.
pub const DEFAULT_MAX_BOOTSTRAPPING_CODES: u32 = 4;
/// Copied keys held.
pub const DEFAULT_MAX_COPIED_KEYS: u32 = 4;
/// The longest part of a message or record lent at once: small, so that parts are exercised.
pub const DEFAULT_MAX_MESSAGE_PART: u32 = 512;
/// Outputs waiting to be polled.
pub const DEFAULT_MAX_QUEUED_OUTPUTS: u32 = 256;
/// Log records waiting to be polled.
pub const DEFAULT_MAX_LOG_RECORDS: u32 = 256;
/// The diagnostics mode every device is put in once its core is made: `debug` or `release`. Without it a core
/// keeps the mode that follows the build of the library (api.md 9.3).
pub const DIAGNOSTICS_MODE_VARIABLE: &str = "CPB_CHECK_DIAGNOSTICS_MODE";

/// The mode that `DIAGNOSTICS_MODE_VARIABLE` with the value `named` puts every device in.
fn diagnostics_mode_named(named: Option<&str>) -> Result<Option<cpb_diagnostics_mode>, String> {
    match named {
        None | Some("") => Ok(None),
        Some("release") => Ok(Some(cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE)),
        Some("debug") => Ok(Some(cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG)),
        Some(other) => Err(format!("{DIAGNOSTICS_MODE_VARIABLE} is {other:?}, neither debug nor release")),
    }
}
/// Addresses remembered per device.
pub const DEFAULT_MAX_ADDRESSES_PER_PEER: u32 = 2;
/// Data packets accepted in a transfer of a protocol without its own limit.
pub const DEFAULT_RECEIVE_LIMIT: u32 = 64;
/// The buffer the simulator gives `cpb_describe_log_record`: room for a description in debug mode.
pub const DESCRIPTION_CAPACITY: usize = 1024;

/// What `cpb_describe_log_record` wrote of a log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// The status of `cpb_describe_log_record`.
    pub status: cpb_status,
    /// The status the record is of.
    pub of: cpb_status,
    /// The text, without its NUL.
    pub text: String,
}

/// Whether an event may carry `version` after an event, or the start of the device, with `last`
/// (api.md 5.3): `state_version` grows by one with every event.
const fn follows(last: Option<u64>, version: u64) -> bool {
    match last {
        Some(last) => version == last.saturating_add(1),
        // The device gave no snapshot before its first event, which was counted.
        None => version > 0,
    }
}

/// What a snapshot cannot show together (api.md 5.3; format C.1, 6.7): a stopped device of any
/// former role is neither ready nor suspended, and a ready device holds a group state certificate,
/// whose host number is at least 1; a device shows an application data hash, Nh bytes long, when it
/// holds a group state, and none when it holds none.
fn state_contradiction(state: &cpb_core_state) -> Option<String> {
    if state.role == cpb_role::CPB_ROLE_STOPPED && (state.ready || state.suspended) {
        return Some(format!("a stopped device shows ready {} and suspended {}", state.ready, state.suspended));
    }
    if state.ready && state.host_number == 0 {
        return Some(
            "a ready device shows host_number 0, the number of a group state without a certificate".to_owned(),
        );
    }
    // A hash is as long as the key reference of the device: both are Nh bytes. What a stopped device
    // shows of the group state it held is left open (api.md 3.3).
    let length = if state.group_state_number == 0 { 0 } else { state.device.length };
    if state.role != cpb_role::CPB_ROLE_STOPPED && state.application_data_hash.length != length {
        return Some(format!(
            "an application data hash of {} bytes with group state {}, where {length} are due",
            state.application_data_hash.length, state.group_state_number
        ));
    }
    None
}

/// How a core is made.
#[derive(Clone, Debug)]
pub struct DeviceConfig {
    /// The cipher suites the device supports.
    pub cipher_suites: Vec<cpb_cipher_suite>,
    /// Its limits.
    pub limits: cpb_core_limits,
    /// Where its device key is.
    pub device_key_location: cpb_key_location,
    /// Data packets accepted in a transfer of a protocol without its own limit.
    pub default_receive_limit: u32,
    /// The library its cores are made with; none for the one that the world gives it. A device whose library changes
    /// while it has no power goes on with another one from the records it holds, as after an update.
    pub library: Option<Library>,
}

impl DeviceConfig {
    /// A device of one cipher suite with the default limits and its key in the library.
    #[must_use]
    pub fn new(cipher_suite: cpb_cipher_suite) -> Self {
        Self {
            cipher_suites: vec![cipher_suite],
            limits: cpb_core_limits {
                max_peers: DEFAULT_MAX_PEERS,
                max_open_transfers: DEFAULT_MAX_OPEN_TRANSFERS,
                max_queued_packets: DEFAULT_MAX_QUEUED_PACKETS,
                receive_window: DEFAULT_RECEIVE_WINDOW,
                max_hosted_members: DEFAULT_MAX_HOSTED_MEMBERS,
                kept_owner_key_updates: CPB_DEFAULT_KEPT_OWNER_KEY_UPDATES,
                max_hosted_epochs: DEFAULT_MAX_HOSTED_EPOCHS,
                max_admission_requests: DEFAULT_MAX_ADMISSION_REQUESTS,
                max_bootstrapping_codes: DEFAULT_MAX_BOOTSTRAPPING_CODES,
                max_copied_keys: DEFAULT_MAX_COPIED_KEYS,
                max_message_part: DEFAULT_MAX_MESSAGE_PART,
                max_queued_outputs: DEFAULT_MAX_QUEUED_OUTPUTS,
                max_log_records: DEFAULT_MAX_LOG_RECORDS,
                max_addresses_per_peer: DEFAULT_MAX_ADDRESSES_PER_PEER,
            },
            device_key_location: cpb_key_location::CPB_KEY_IN_LIBRARY,
            default_receive_limit: DEFAULT_RECEIVE_LIMIT,
            library: None,
        }
    }

    /// Does `act` with the library of the device for what is given no core.
    fn with_library<T>(&self, act: impl FnOnce() -> T) -> T {
        self.library.unwrap_or(Library::LINKED).during(act)
    }

    /// Its limits as the application gives them: with a build that hosts no group, a device whose configuration says
    /// nothing else has room for no hosted members, since a build without the host takes no other number (api.md 2.7,
    /// `cpb_core_limits.max_hosted_members`).
    fn limits_given(&self) -> cpb_core_limits {
        const NO_HOSTED_MEMBERS: u32 = 0;
        let can_host = self.library.unwrap_or(Library::LINKED).has(cpb_sys::cpb_build_feature::CPB_BUILD_FEATURE_HOST);
        if can_host || self.limits.max_hosted_members != DEFAULT_MAX_HOSTED_MEMBERS {
            return self.limits;
        }
        cpb_core_limits { max_hosted_members: NO_HOSTED_MEMBERS, ..self.limits }
    }

    fn as_interface(&self) -> cpb_core_config {
        cpb_core_config {
            struct_size: struct_size::<cpb_core_config>(),
            cipher_suites: self.cipher_suites.as_ptr(),
            cipher_suite_count: u32::try_from(self.cipher_suites.len()).unwrap_or(u32::MAX),
            limits: self.limits_given(),
            device_key_location: self.device_key_location,
            default_receive_limit: self.default_receive_limit,
        }
    }
}

/// One byte, by which memory offered to a core is too small or off its alignment.
const ONE_BYTE: usize = 1;

/// Memory `cpb_core_init` must refuse (api.md 2.2, A.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnfitMemory {
    /// One byte less than `cpb_core_memory_size` gave.
    OneByteShort,
    /// As large as it gave, one byte off `CPB_MEMORY_ALIGNMENT`.
    OffItsAlignment,
}

/// `sizeof` a structure, as its `struct_size` field takes it (api.md 2.3).
#[must_use]
pub fn struct_size<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// A request to store or delete a record, as the core gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRequest {
    /// The number to confirm it with.
    pub store_id: u32,
    /// The record it names.
    pub name: RecordName,
    /// Write or delete.
    pub operation: Operation,
}

/// Everything the core gave in one round of polls, in the order of api.md 3.2.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outputs {
    /// Records to store or delete.
    pub stores: Vec<StoreRequest>,
    /// Messages to send.
    pub transmits: Vec<Transmit>,
    /// Events.
    pub events: Vec<Event>,
    /// Signatures asked of a key held outside the library.
    pub signature_requests: Vec<SignatureRequest>,
    /// Log records, those of steps apart.
    pub logs: Vec<LogRecord>,
    /// The log records of steps, which only a core in debug mode gives (api.md 9.3).
    pub steps: Vec<LogRecord>,
    /// What the layer above the core did (`Layer::poll`).
    pub layer: Vec<String>,
    /// The next time the core needs to be told the time, if any.
    pub deadline: Option<u64>,
    /// The calls of `cpb_core_handle_timeout` made at once, because the deadline was not later than the time, and
    /// whether the core then gave more.
    pub told_at_once: Vec<(Call, bool)>,
}

impl Outputs {
    fn append(&mut self, mut other: Self) {
        self.stores.append(&mut other.stores);
        self.transmits.append(&mut other.transmits);
        self.events.append(&mut other.events);
        self.signature_requests.append(&mut other.signature_requests);
        self.logs.append(&mut other.logs);
        self.steps.append(&mut other.steps);
        self.layer.append(&mut other.layer);
        self.deadline = other.deadline;
        self.told_at_once.append(&mut other.told_at_once);
    }

    /// Whether the round gave nothing but a deadline.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.stores.is_empty()
            && self.transmits.is_empty()
            && self.events.is_empty()
            && self.signature_requests.is_empty()
            && self.logs.is_empty()
            && self.steps.is_empty()
            && self.layer.is_empty()
    }
}

/// An output that the application would take only after its next input: the poll functions had all given
/// `CPB_STATUS_EMPTY`, and the deadline was later than the time (api.md 3.2).
fn given_late(late: &Outputs) -> Violation {
    let kinds = late.stores.iter().map(|store| store.name.kind).collect::<Vec<_>>();
    let detail = format!(
        "after every poll function gave CPB_STATUS_EMPTY in the order of api.md 3.2, with a deadline later than \
         the time and no input between, the core \
         gave {} store requests, for records of the kinds {kinds:?}, {} messages, {} events, {} signature requests, {} \
         log records and {} steps",
        late.stores.len(),
        late.transmits.len(),
        late.events.len(),
        late.signature_requests.len(),
        late.logs.len(),
        late.steps.len()
    );
    Violation { function: "cpb_core_poll_store", detail }
}

/// A deadline that is never later than the time, where the core has nothing to give: an application that tells the core
/// the time at each deadline would never rest (api.md 3.2).
fn never_rests(now: u64) -> Violation {
    let detail = format!(
        "the deadline is not later than the time, {now} ms, and after cpb_core_handle_timeout with that time every poll \
         function gives CPB_STATUS_EMPTY and the deadline is again not later than the time"
    );
    Violation { function: "cpb_core_poll_deadline", detail }
}

/// What the core was given before the application goes through its poll functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    /// An input; or room in a queue, which its deadline tells an application that leaves outputs in the core.
    AnInput,
    /// Nothing since it gave all it had, with a deadline later than the time.
    NoInput,
    /// The time, since its deadline was not later; and whether it had given nothing before that.
    TheTime { gave_nothing: bool },
    /// The time, which it refused: a session that cannot begin for want of room (api.md 4.2), or a core that stopped.
    ARefusedTime,
}

/// How far a core goes: one that refused a record, or the records together when it took them, goes no further, and its
/// poll functions but that of the log return `CPB_STATUS_WRONG_STATE` (api.md A.1, `cpb_core_load_record`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Progress {
    /// It refused no record.
    #[default]
    Usual,
    /// It refused a record, and no poll function was called since that said so.
    RefusedARecord,
    /// A poll function said so: the application calls them no more, since each such call is an error the core logs.
    RefusesPolls,
}

/// A core and its memory, while the device has power.
#[derive(Debug)]
struct Powered {
    memory: Memory,
    core: *mut cpb_core,
    transmit_parts: Parts,
    store_parts: Parts,
    /// The `state_version` of the last event polled in this power cycle, or, before the first one,
    /// of the snapshot the device gave before its first session.
    event_version: Option<u64>,
    /// The last deadline it gave that was later than the time then.
    later_deadline: Option<u64>,
    /// How far the core goes after a record it refused.
    progress: Progress,
}

/// What a device runs above its core, such as the application protocols: it takes each event of the
/// core at once, while the bytes the event lends are valid (api.md 2.6).
pub trait Layer: std::fmt::Debug {
    /// Takes an event that `cpb_core_poll_event` just gave, before any other call into the core.
    ///
    /// # Errors
    ///
    /// The layer broke a rule of its interface.
    fn take_event(&mut self, core: *mut cpb_core, now: u64, event: &cpb_event) -> Result<(), Violation>;

    /// Polls the layer once the core has no more events, and gives what it did, a line for each entry
    /// of the history.
    ///
    /// # Errors
    ///
    /// The layer broke a rule of its interface.
    fn poll(&mut self) -> Result<Vec<String>, Violation>;
}

/// One device of the simulation.
#[derive(Debug)]
pub struct Device {
    /// Its name in the trace.
    pub name: String,
    /// The transport address its messages come from.
    pub address: Vec<u8>,
    /// How its core is made.
    pub config: DeviceConfig,
    /// Its nonvolatile memory.
    pub store: RecordStore,
    /// Rules of the interface its library broke.
    pub violations: Vec<Violation>,
    /// Every transport address the device was given a message from, through any path.
    pub heard_from: BTreeSet<Vec<u8>>,
    /// Every key reference its snapshots showed: known also while it has no power.
    pub key_references: BTreeSet<Vec<u8>>,
    /// What it runs above its core, while it has power.
    pub layer: Option<Box<dyn Layer>>,
    /// The time its layer is told: that of the world when its outputs are polled.
    pub now: u64,
    /// Its application takes every output of the core but the events, which stay queued there until it
    /// takes them again (api.md 5.3).
    pub leaves_events: bool,
    /// How many events an application that leaves its events in the core takes all the same, before it gives the core
    /// anything else.
    pub events_to_take: usize,
    /// Its application takes every output of the core but the messages to send, which stay queued there until it
    /// takes them again.
    pub leaves_transmits: bool,
    /// Its application takes every output of the core but the signature requests, which stay queued there until it
    /// takes them again.
    pub leaves_signature_requests: bool,
    /// What its core gave since it was last quiet.
    flow: Flow,
    powered: Option<Powered>,
    /// A poll function that returned a status it has no reason to: the call and the log records after it.
    refused: Option<(Call, Vec<LogRecord>)>,
}

/// The status of a call, and the function, for messages that name the cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// The function called.
    pub function: &'static str,
    /// What it returned.
    pub status: cpb_status,
}

impl Call {
    /// Whether it returned `CPB_STATUS_OK`.
    #[must_use]
    pub fn is_ok(self) -> bool {
        self.status == cpb_status::CPB_STATUS_OK
    }
}

fn call(function: &'static str, status: cpb_status) -> Call {
    Call { function, status }
}

impl Device {
    /// A device without power and without records: a new device.
    #[must_use]
    pub fn new(name: &str, address: &[u8], config: DeviceConfig) -> Self {
        Self {
            name: name.to_owned(),
            address: address.to_vec(),
            config,
            store: RecordStore::new(),
            violations: Vec::new(),
            heard_from: BTreeSet::new(),
            key_references: BTreeSet::new(),
            layer: None,
            now: 0,
            leaves_events: false,
            events_to_take: 0,
            leaves_transmits: false,
            leaves_signature_requests: false,
            flow: Flow::default(),
            powered: None,
            refused: None,
        }
    }

    /// The device in another run that begins from here: with its records, and nothing above its core.
    ///
    /// # Errors
    ///
    /// The device has power: its core cannot be in two runs.
    pub fn without_power(&self) -> Result<Self, String> {
        if self.is_powered() || self.layer.is_some() {
            return Err(format!("{} has power or something above its core", self.name));
        }
        Ok(Self {
            name: self.name.clone(),
            address: self.address.clone(),
            config: self.config.clone(),
            store: self.store.clone(),
            violations: self.violations.clone(),
            heard_from: self.heard_from.clone(),
            key_references: self.key_references.clone(),
            layer: None,
            now: self.now,
            leaves_events: self.leaves_events,
            events_to_take: self.events_to_take,
            leaves_transmits: self.leaves_transmits,
            leaves_signature_requests: self.leaves_signature_requests,
            flow: Flow::default(),
            powered: None,
            refused: None,
        })
    }

    /// Whether the device has power and a core.
    #[must_use]
    pub fn is_powered(&self) -> bool {
        self.powered.is_some()
    }

    /// The core, for a call this type does not wrap.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn core(&mut self) -> Result<*mut cpb_core, String> {
        self.powered.as_ref().map(|powered| powered.core).ok_or_else(|| format!("{} has no power", self.name))
    }

    /// Whether the memory of the core holds `bytes` one after another, which are not none. The core holds nothing
    /// outside it (api.md 3.1).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn memory_holds(&self, bytes: &[u8]) -> Result<bool, String> {
        let powered = self.powered.as_ref().ok_or_else(|| format!("{} has no power", self.name))?;
        Ok(powered.memory.holds(bytes))
    }

    /// The bytes of memory the core lives in, as `cpb_core_memory_size` asked for them (api.md 3.1):
    /// the core holds nothing longer.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn memory_size(&self) -> Result<usize, String> {
        self.powered.as_ref().map(|powered| powered.memory.size()).ok_or_else(|| format!("{} has no power", self.name))
    }

    /// `cpb_core_memory_size` for the configuration of the device: the call and the size it gave.
    #[must_use]
    pub fn asked_memory(&self) -> (Call, usize) {
        let config = self.config.as_interface();
        let mut size = 0usize;
        // SAFETY: both pointers are valid for the call; the library copies what it keeps.
        let status = self.config.with_library(|| {
            // SAFETY: as above.
            crate::times::of_library(|| unsafe { cpb_sys::cpb_core_memory_size(&raw const config, &raw mut size) })
        });
        (call("cpb_core_memory_size", status), size)
    }

    /// Asks the size, gives the memory and makes the core (api.md 3.1, step 1).
    ///
    /// # Errors
    ///
    /// The device already has power, or the allocator gives no memory.
    pub fn power_on(&mut self) -> Result<Call, String> {
        if self.powered.is_some() {
            return Err(format!("{} already has power", self.name));
        }
        self.is_quiet_now();
        let (asked, size) = self.asked_memory();
        if !asked.is_ok() {
            return Ok(asked);
        }
        let config = self.config.as_interface();
        let mut memory = Memory::new(size).ok_or_else(|| format!("no memory of {size} bytes for {}", self.name))?;
        let mut core: *mut cpb_core = std::ptr::null_mut();
        let (start, size) = (memory.as_mut_ptr(), memory.size());
        // SAFETY: the memory is `size` bytes aligned to CPB_MEMORY_ALIGNMENT and outlives the core.
        let status = self.config.with_library(|| {
            // SAFETY: as above.
            crate::times::of_library(|| unsafe {
                cpb_sys::cpb_core_init(&raw mut core, start, size, &raw const config)
            })
        });
        if status == cpb_status::CPB_STATUS_OK {
            self.powered = Some(Powered {
                memory,
                core,
                transmit_parts: Parts::default(),
                store_parts: Parts::default(),
                event_version: None,
                later_deadline: None,
                progress: Progress::default(),
            });
            let named = std::env::var(DIAGNOSTICS_MODE_VARIABLE).ok();
            if let Some(mode) = diagnostics_mode_named(named.as_deref())? {
                let set = self.set_diagnostics_mode(mode)?;
                if !set.is_ok() {
                    return Ok(set);
                }
            }
        }
        Ok(call("cpb_core_init", status))
    }

    /// Asks the size and offers `cpb_core_init` memory it must refuse (api.md 2.2, A.4); the device
    /// stays without power, whatever the call returns. Gives the call.
    ///
    /// # Errors
    ///
    /// The configuration has no size, or the allocator gives no memory.
    pub fn init_refused(&self, offered: UnfitMemory) -> Result<Call, String> {
        let (asked, size) = self.asked_memory();
        if !asked.is_ok() {
            return Err(format!("cpb_core_memory_size gives {:?} for {}", asked.status, self.name));
        }
        let config = self.config.as_interface();
        // One byte more than the size, so that the memory beyond a shifted start is there too.
        let room = size.checked_add(ONE_BYTE).ok_or("a size beyond the address space")?;
        let mut memory = Memory::new(room).ok_or_else(|| format!("no memory of {room} bytes for {}", self.name))?;
        let (start, given) = match offered {
            UnfitMemory::OneByteShort => (0, size.saturating_sub(ONE_BYTE)),
            UnfitMemory::OffItsAlignment => (ONE_BYTE, size),
        };
        let mut core: *mut cpb_core = std::ptr::null_mut();
        // SAFETY: `start` and `given` together stay inside the block of `room` bytes, which outlives
        // the call; the library refuses memory that is too small or misaligned.
        let status = self.config.with_library(|| unsafe {
            cpb_sys::cpb_core_init(
                &raw mut core,
                memory.as_mut_ptr().cast::<u8>().add(start).cast(),
                given,
                &raw const config,
            )
        });
        // A core made all the same goes with its memory here: nothing calls it.
        Ok(call("cpb_core_init", status))
    }

    /// Gives back the records of `order` that the device holds, in that order, each in parts of
    /// `part_size` bytes (api.md 3.1, step 3: in any order of records); stops at the first call
    /// that does not return `CPB_STATUS_OK`.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn load_records(&mut self, part_size: usize, order: &[RecordName]) -> Result<Call, String> {
        let core = self.core()?;
        let records: Vec<(RecordName, Record)> =
            order.iter().filter_map(|name| self.store.get(*name).map(|record| (*name, record.clone()))).collect();
        for (name, record) in records {
            let whole = u64::try_from(record.bytes.len()).unwrap_or(u64::MAX);
            let mut offset = 0usize;
            loop {
                let end = offset.saturating_add(part_size.max(1)).min(record.bytes.len());
                let part = record.bytes.get(offset..end).unwrap_or_default();
                // SAFETY: the core is live; the part is valid for the call.
                let status = crate::times::of_library(|| unsafe {
                    cpb_sys::cpb_core_load_record(
                        core,
                        cpb_sys::cpb_record_kind(name.kind),
                        name.index,
                        whole,
                        u64::try_from(offset).unwrap_or(u64::MAX),
                        part.as_ptr(),
                        part.len(),
                    )
                });
                if status != cpb_status::CPB_STATUS_OK {
                    return Ok(self.heeded(call("cpb_core_load_record", status)));
                }
                offset = end;
                if offset >= record.bytes.len() {
                    break;
                }
            }
        }
        Ok(call("cpb_core_load_record", cpb_status::CPB_STATUS_OK))
    }

    /// Gives random bytes of the platform (api.md 2.5).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn add_entropy(&mut self, bytes: &[u8]) -> Result<Call, String> {
        let core = self.core()?;
        // SAFETY: the core is live; the bytes are valid for the call.
        Ok(call("cpb_core_add_entropy", unsafe { cpb_sys::cpb_core_add_entropy(core, bytes.as_ptr(), bytes.len()) }))
    }

    /// Makes the device key in the library (api.md 3.1, step 3).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn generate_device_key(&mut self, cipher_suite: cpb_cipher_suite) -> Result<Call, String> {
        let core = self.core()?;
        crate::times::suite_begins(cipher_suite);
        // SAFETY: the core is live.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_generate_device_key(core, cipher_suite) });
        Ok(self.heeded(call("cpb_core_generate_device_key", status)))
    }

    /// Starts the session (api.md 3.1, step 4).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn start_session(&mut self, now: u64) -> Result<Call, String> {
        let core = self.core()?;
        if self.powered.as_ref().is_some_and(|powered| powered.event_version.is_none()) {
            let version = self.state().ok().map(|state| state.state_version);
            if let Some(powered) = self.powered.as_mut() {
                powered.event_version = version;
            }
        }
        // SAFETY: the core is live.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_start_session(core, now) });
        if let Some(powered) = self.powered.as_mut() {
            powered.transmit_parts.may_begin_again();
        }
        Ok(self.heeded(call("cpb_core_start_session", status)))
    }

    /// Gives a message from the transport, in parts of `part_size` bytes (api.md 4.1); returns the
    /// status of the last part given.
    ///
    /// # Errors
    ///
    /// The device has no power, or the address does not fit its array.
    pub fn receive(&mut self, now: u64, from: &[u8], message: &[u8], part_size: usize) -> Result<Call, String> {
        let core = self.core()?;
        let address = transport_address(from).ok_or_else(|| format!("address of {} bytes", from.len()))?;
        self.heard_from.insert(from.to_vec());
        let whole = u64::try_from(message.len()).unwrap_or(u64::MAX);
        let mut offset = 0usize;
        loop {
            let end = offset.saturating_add(part_size.max(1)).min(message.len());
            let part = message.get(offset..end).unwrap_or_default();
            // SAFETY: the core is live; the address and the part are valid for the call.
            let status = crate::times::of_library(|| unsafe {
                cpb_sys::cpb_core_receive(
                    core,
                    now,
                    &raw const address,
                    whole,
                    u64::try_from(offset).unwrap_or(u64::MAX),
                    part.as_ptr(),
                    part.len(),
                )
            });
            offset = end;
            if status != cpb_status::CPB_STATUS_OK || offset >= message.len() {
                return Ok(call("cpb_core_receive", status));
            }
        }
    }

    /// Gives one part of a message from the transport, as the caller chooses it: the length of the
    /// whole message, the offset of the part and its bytes (api.md 2.6, 4.1).
    ///
    /// # Errors
    ///
    /// The device has no power, or the address does not fit its array.
    pub fn receive_part(
        &mut self,
        now: u64,
        from: &[u8],
        message_length: u64,
        offset: u64,
        part: &[u8],
    ) -> Result<Call, String> {
        let core = self.core()?;
        let address = transport_address(from).ok_or_else(|| format!("address of {} bytes", from.len()))?;
        self.heard_from.insert(from.to_vec());
        // SAFETY: the core is live; the address and the part are valid for the call.
        let status = crate::times::of_library(|| unsafe {
            cpb_sys::cpb_core_receive(core, now, &raw const address, message_length, offset, part.as_ptr(), part.len())
        });
        Ok(call("cpb_core_receive", status))
    }

    /// Tells the core the time, when its deadline has come (api.md 4.2).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn handle_timeout(&mut self, now: u64) -> Result<Call, String> {
        let core = self.core()?;
        // SAFETY: the core is live.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_handle_timeout(core, now) });
        Ok(self.heeded(call("cpb_core_handle_timeout", status)))
    }

    /// Confirms a store request: `Ok` once written, or `CPB_STATUS_STORAGE_FAILED` with the code of
    /// the platform (api.md 5.2).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn confirm_store(&mut self, store_id: u32, written: bool, underlying_code: i32) -> Result<Call, String> {
        let core = self.core()?;
        let result = if written { cpb_status::CPB_STATUS_OK } else { cpb_status::CPB_STATUS_STORAGE_FAILED };
        // SAFETY: the core is live.
        Ok(call(
            "cpb_core_confirm_store",
            crate::times::of_library(|| unsafe {
                cpb_sys::cpb_core_confirm_store(core, store_id, result, underlying_code)
            }),
        ))
    }

    /// Goes through the poll functions as an application does, in the order of api.md 3.2, until each gives
    /// `CPB_STATUS_EMPTY`. Where the deadline is then not later than the time, and the core did not give it before that
    /// time came, it tells the core the time at once and goes through them again. Otherwise a second time through them
    /// gives nothing, unless a layer above the core made calls of its own. Store requests also go to the record store,
    /// as pending.
    ///
    /// # Errors
    ///
    /// The device has no power, a poll function returned something other than `CPB_STATUS_OK` or
    /// `CPB_STATUS_EMPTY`, the core gave an output late, or its deadline stays the time it was told.
    pub fn poll(&mut self) -> Result<Outputs, String> {
        let mut outputs = Outputs::default();
        let mut before = Before::AnInput;
        loop {
            let round = self.poll_round()?;
            for event in &round.events {
                self.follow_event_version(event)?;
            }
            let is_quiet = round.is_quiet();
            let is_due = round.deadline.is_some_and(|deadline| deadline <= self.now);
            let is_awaited = self.is_awaited(round.deadline);
            if before == Before::NoInput && !is_quiet && self.layer.is_none() {
                return Err(self.record(given_late(&round)));
            }
            if let Some((_, gives_more)) = outputs.told_at_once.last_mut() {
                *gives_more |= matches!(before, Before::TheTime { .. }) && !is_quiet;
            }
            outputs.append(round);
            if is_due && !is_awaited && self.can_be_told_at_once() && before != Before::ARefusedTime {
                if is_quiet && before == (Before::TheTime { gave_nothing: true }) {
                    return Err(self.record(never_rests(self.now)));
                }
                let call = self.handle_timeout(self.now)?;
                let is_taken = call.status == cpb_status::CPB_STATUS_OK;
                outputs.told_at_once.push((call, false));
                before = if is_taken { Before::TheTime { gave_nothing: is_quiet } } else { Before::ARefusedTime };
            } else if is_quiet {
                self.check_quiet(&outputs)?;
                return Ok(outputs);
            } else if before != Before::ARefusedTime {
                before = if is_due { Before::AnInput } else { Before::NoInput };
            }
        }
    }

    /// Whether its application leaves events or messages in the core, whose deadline then stays the time.
    #[must_use]
    pub fn leaves_outputs(&self) -> bool {
        self.leaves_events || self.leaves_transmits
    }

    /// Whether `deadline` is one that the core gave before its time came, such as the end of its session, and not one
    /// that asks for another pass: when the core is told that time is up to the test, as for every such deadline.
    fn is_awaited(&mut self, deadline: Option<u64>) -> bool {
        let now = self.now;
        let Some(powered) = self.powered.as_mut() else { return false };
        if deadline.is_none_or(|deadline| deadline > now) {
            powered.later_deadline = deadline;
        }
        deadline.is_some() && deadline == powered.later_deadline
    }

    /// Whether the time told at once brings its deadline beyond that time: not while its application leaves outputs in
    /// the core, nor at the last time the type holds, which no deadline is later than.
    fn can_be_told_at_once(&self) -> bool {
        !self.leaves_outputs() && self.now < u64::MAX
    }

    /// What holds once the core gave `outputs` and has nothing more to give.
    fn check_quiet(&mut self, outputs: &Outputs) -> Result<(), String> {
        if !outputs.events.is_empty() && !self.leaves_events {
            self.check_snapshot_version()?;
            self.check_application_data_hash(&outputs.events)?;
        }
        if outputs.stores.is_empty() {
            self.is_quiet_now();
        }
        Ok(())
    }

    /// The core gave all that the last input gave rise to, and no store request of it is about to be answered:
    /// what it gives from now on is counted anew.
    pub(crate) fn is_quiet_now(&mut self) {
        self.flow = Flow::default();
    }

    /// Counts an output of `function`, with `bytes` bytes of a message or a record: a core is quiet at some
    /// time after every input (api.md 3.2).
    fn count_output(&mut self, function: &'static str, bytes: usize) -> Result<(), String> {
        self.flow.count(function, bytes).map_err(|violation| self.record(violation))
    }

    /// An event carries the `state_version` after it, which grows by one with every event (api.md
    /// 5.3): the next event carries one more.
    fn follow_event_version(&mut self, event: &Event) -> Result<(), String> {
        let powered = self.powered.as_mut().ok_or("no power")?;
        let last = powered.event_version.replace(event.state_version);
        if follows(last, event.state_version) {
            return Ok(());
        }
        Err(self.record(Violation {
            function: "cpb_core_poll_event",
            detail: format!(
                "an event {:?} with state_version {} after {}",
                event.kind,
                event.state_version,
                last.map_or_else(|| "no other".to_owned(), |last| format!("one with {last}"))
            ),
        }))
    }

    /// Once every event is polled, the snapshot includes all of them: its `state_version` is the one
    /// of the last event (api.md 5.3).
    fn check_snapshot_version(&mut self) -> Result<(), String> {
        let Some(last) = self.powered.as_ref().and_then(|powered| powered.event_version) else {
            return Ok(());
        };
        let state = self.state()?;
        if state.state_version == last {
            return Ok(());
        }
        Err(self.record(Violation {
            function: "cpb_core_get_state",
            detail: format!(
                "state_version {} once every event is polled, where the last event carried {last}",
                state.state_version
            ),
        }))
    }

    /// The last event of `events` that tells the application data hash of the group state the device
    /// holds gives the one the snapshot shows once every event is polled (api.md 5.3, 8.3). A stopped
    /// device need keep only that it has stopped (api.md 3.3).
    fn check_application_data_hash(&mut self, events: &[Event]) -> Result<(), String> {
        const FUNCTION: &str = "cpb_core_get_state";
        let told = events.iter().rev().find_map(|event| match &event.detail {
            EventDetail::GroupState { application_data_hash, .. } => Some(application_data_hash),
            _ => None,
        });
        let Some(told) = told else { return Ok(()) };
        let state = self.state()?;
        let shown = application_data_hash_bytes(FUNCTION, &state.application_data_hash)
            .map_err(|violation| self.record(violation))?;
        if state.role == cpb_role::CPB_ROLE_STOPPED || shown == *told {
            return Ok(());
        }
        Err(self.record(Violation {
            function: FUNCTION,
            detail: format!("application_data_hash {shown:02x?}, where the last event told {told:02x?}"),
        }))
    }

    pub(crate) fn poll_signature_requests(&mut self) -> Result<Vec<SignatureRequest>, String> {
        let mut requests = Vec::new();
        while let Some(request) = self.poll_one(
            "cpb_core_poll_signature_request",
            cpb_sys::cpb_core_poll_signature_request,
            |request: &cpb_signature_request| {
                // SAFETY: filled by the call that just returned.
                unsafe { SignatureRequest::from_interface("cpb_core_poll_signature_request", request) }
            },
        )? {
            requests.push(request);
        }
        Ok(requests)
    }

    /// The same call, after a note of whether the core refused a record with it.
    pub(crate) fn heeded(&mut self, call: Call) -> Call {
        const SAID_OF_A_SUITE_GIVEN: [&str; 2] = ["cpb_core_generate_device_key", "cpb_core_set_external_device_key"];
        let is_refusal = match call.status {
            cpb_status::CPB_STATUS_INVALID_RECORD | cpb_status::CPB_STATUS_RECORD_TOO_NEW => true,
            // Said of a record whose cipher suite the configuration does not name, and of such an argument.
            cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE => !SAID_OF_A_SUITE_GIVEN.contains(&call.function),
            _ => false,
        };
        if let Some(powered) = self.powered.as_mut().filter(|_| is_refusal) {
            powered.progress = Progress::RefusedARecord;
        }
        call
    }

    /// Whether a poll function returned `status` because the core refused a record before.
    fn goes_no_further(&mut self, status: cpb_status) -> bool {
        let Some(powered) = self.powered.as_mut() else { return false };
        let is_refused = status == cpb_status::CPB_STATUS_WRONG_STATE && powered.progress != Progress::Usual;
        if is_refused {
            powered.progress = Progress::RefusesPolls;
        }
        is_refused
    }

    /// Whether the application has no use for the poll functions any more, that of the log apart.
    fn refuses_polls(&self) -> bool {
        self.powered.as_ref().is_some_and(|powered| powered.progress == Progress::RefusesPolls)
    }

    fn poll_round(&mut self) -> Result<Outputs, String> {
        let mut outputs = if self.refuses_polls() { Outputs::default() } else { self.poll_all_but_the_log()? };
        while let Some(record) =
            self.poll_one("cpb_core_poll_log", cpb_sys::cpb_core_poll_log, |record: &cpb_log_record| {
                // SAFETY: filled by the call that just returned.
                unsafe { LogRecord::from_interface("cpb_core_poll_log", record) }
            })?
        {
            self.flow.note(&record);
            let kept = if record.is_step() { &mut outputs.steps } else { &mut outputs.logs };
            kept.push(record);
        }
        if !self.refuses_polls() {
            outputs.deadline = self.poll_deadline()?;
        }
        Ok(outputs)
    }

    fn poll_all_but_the_log(&mut self) -> Result<Outputs, String> {
        let mut outputs = Outputs { stores: self.poll_stores()?, ..Outputs::default() };
        if !self.leaves_transmits {
            while let Some(transmit) = self.poll_transmit()? {
                outputs.transmits.push(transmit);
            }
        }
        while !self.leaves_events || self.events_to_take > 0 {
            let Some(event) = self.poll_event()? else { break };
            self.events_to_take = self.events_to_take.saturating_sub(1);
            outputs.events.push(event);
        }
        if let Some(polled) = self.layer.as_mut().map(|layer| layer.poll()) {
            outputs.layer = polled.map_err(|violation| self.record(violation))?;
        }
        if !self.leaves_signature_requests {
            outputs.signature_requests = self.poll_signature_requests()?;
        }
        Ok(outputs)
    }

    /// A poll function returned `status`, which it has no reason to: what the core logged of it is taken, too
    /// (api.md 2.7: a defect of the library gives `CPB_STATUS_INTERNAL` with a log record).
    fn unexpected(&mut self, function: &'static str, status: cpb_status) -> String {
        let mut logs = Vec::new();
        while let Ok(core) = self.core() {
            let mut record = cpb_log_record { struct_size: struct_size::<cpb_log_record>(), ..Default::default() };
            // SAFETY: the core is live and the structure is valid for writing.
            if unsafe { cpb_sys::cpb_core_poll_log(core, &raw mut record) } != cpb_status::CPB_STATUS_OK {
                break;
            }
            // SAFETY: filled by the call that just returned.
            match unsafe { LogRecord::from_interface("cpb_core_poll_log", &record) } {
                Ok(record) => logs.push(record),
                Err(violation) => self.violations.push(violation),
            }
        }
        let unfinished = self.powered.as_ref().map(|powered| powered.transmit_parts.unfinished());
        let message = format!(
            "{} (address {}): {function} returned {status:?}, given a structure of the size of the header; bytes of an \
             unfinished message before it: {}; the log records after it: {logs:?}",
            self.name,
            String::from_utf8_lossy(&self.address),
            unfinished.unwrap_or(0)
        );
        self.refused = Some((Call { function, status }, logs));
        message
    }

    /// The call of a poll function that returned a status it has no reason to, and the log records after it, once.
    pub(crate) fn take_refused(&mut self) -> Option<(Call, Vec<LogRecord>)> {
        self.refused.take()
    }

    fn poll_one<T: Default + StructSize, U>(
        &mut self,
        function: &'static str,
        poll: unsafe extern "C" fn(*mut cpb_core, *mut T) -> cpb_status,
        mut copy: impl FnMut(&T) -> Result<U, Violation>,
    ) -> Result<Option<U>, String> {
        let core = self.core()?;
        let mut value = T::default();
        value.set_struct_size();
        // SAFETY: the core is live and the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe { poll(core, &raw mut value) });
        match status {
            cpb_status::CPB_STATUS_EMPTY => Ok(None),
            cpb_status::CPB_STATUS_OK => match copy(&value) {
                Ok(copied) => {
                    self.count_output(function, 0)?;
                    Ok(Some(copied))
                }
                Err(violation) => {
                    let message = violation.to_string();
                    self.violations.push(violation);
                    Err(message)
                }
            },
            other if self.goes_no_further(other) => Ok(None),
            other => Err(self.unexpected(function, other)),
        }
    }

    /// The next event, copied, and given to the layer above the core before the next call.
    /// One event, and what it says of the state after it; nothing else is polled.
    pub(crate) fn poll_event_alone(&mut self) -> Result<Option<Event>, String> {
        let event = self.poll_event()?;
        if let Some(event) = &event {
            self.follow_event_version(event)?;
        }
        Ok(event)
    }

    fn poll_event(&mut self) -> Result<Option<Event>, String> {
        const FUNCTION: &str = "cpb_core_poll_event";
        let (core, now) = (self.core()?, self.now);
        let mut layer = self.layer.take();
        let polled = self.poll_one(FUNCTION, cpb_sys::cpb_core_poll_event, |event: &cpb_event| {
            // SAFETY: filled by the call that just returned.
            let copied = unsafe { Event::from_interface(FUNCTION, event) }?;
            layer.as_mut().map_or(Ok(()), |layer| layer.take_event(core, now, event))?;
            Ok(copied)
        });
        self.layer = layer;
        polled
    }

    /// The store requests the core queued, taken with `cpb_core_poll_store` alone, until it gives
    /// `CPB_STATUS_EMPTY`; they also go to the record store, as pending (api.md 5.2).
    ///
    /// # Errors
    ///
    /// The device has no power, or a request broke a rule of the interface.
    pub fn poll_stores(&mut self) -> Result<Vec<StoreRequest>, String> {
        let mut stores = Vec::new();
        while let Some(store) = self.poll_store()? {
            self.store.request(Pending {
                store_id: store.store_id,
                name: store.name,
                operation: store.operation.clone(),
            });
            stores.push(store);
        }
        Ok(stores)
    }

    fn poll_store(&mut self) -> Result<Option<StoreRequest>, String> {
        const FUNCTION: &str = "cpb_core_poll_store";
        loop {
            let core = self.core()?;
            let mut store = cpb_store { struct_size: struct_size::<cpb_store>(), ..Default::default() };
            // SAFETY: the core is live and the structure is valid for writing.
            let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_poll_store(core, &raw mut store) });
            match status {
                cpb_status::CPB_STATUS_EMPTY => {
                    self.nothing_unfinished(FUNCTION, |powered| &powered.store_parts, "CPB_STATUS_EMPTY")?;
                    return Ok(None);
                }
                cpb_status::CPB_STATUS_OK => {}
                other if self.goes_no_further(other) => return Ok(None),
                other => return Err(self.unexpected(FUNCTION, other)),
            }
            let name = RecordName { kind: store.record_kind.0, index: store.record_index };
            self.count_output(FUNCTION, store.part.length)?;
            if store.operation == cpb_store_operation::CPB_STORE_DELETE {
                self.nothing_unfinished(FUNCTION, |powered| &powered.store_parts, "CPB_STORE_DELETE")?;
                return Ok(Some(StoreRequest { store_id: store.store_id, name, operation: Operation::Delete }));
            }
            if store.operation != cpb_store_operation::CPB_STORE_WRITE {
                return Err(self.record(Violation {
                    function: FUNCTION,
                    detail: format!(
                        "a store request with operation {}, neither CPB_STORE_WRITE nor CPB_STORE_DELETE",
                        store.operation.0
                    ),
                }));
            }
            // SAFETY: lent by the call that just returned.
            let part = unsafe { copy_bytes(FUNCTION, &store.part) }.map_err(|violation| self.record(violation))?;
            let lent = Part {
                whole_length: store.record_length,
                offset: store.offset,
                bytes: &part,
                fields: format!(
                    "record kind {} index {}, store id {}, version {}, secret {}",
                    name.kind, name.index, store.store_id, store.record_version, store.secret
                ),
                largest: self.config.limits.max_message_part,
            };
            let powered = self.powered.as_mut().ok_or("no power")?;
            match powered.store_parts.add(FUNCTION, &lent) {
                Ok(Some(bytes)) => {
                    let record = Record { version: store.record_version, secret: store.secret, bytes };
                    return Ok(Some(StoreRequest {
                        store_id: store.store_id,
                        name,
                        operation: Operation::Write(record),
                    }));
                }
                Ok(None) => {}
                Err(violation) => return Err(self.record(violation)),
            }
        }
    }

    fn poll_transmit(&mut self) -> Result<Option<Transmit>, String> {
        loop {
            match self.poll_transmit_part()? {
                Lent::Nothing => return Ok(None),
                Lent::Part => {}
                Lent::Whole(transmit) => return Ok(Some(transmit)),
            }
        }
    }

    /// One call of `cpb_core_poll_transmit`, which lends a part of a message or the last one of it (api.md 2.6, 5.1).
    ///
    /// # Errors
    ///
    /// The device has no power, or the part broke a rule of the interface.
    pub fn poll_transmit_part(&mut self) -> Result<Lent, String> {
        const FUNCTION: &str = "cpb_core_poll_transmit";
        let core = self.core()?;
        let mut transmit = cpb_transmit { struct_size: struct_size::<cpb_transmit>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_poll_transmit(core, &raw mut transmit) });
        match status {
            cpb_status::CPB_STATUS_EMPTY => {
                self.nothing_unfinished(FUNCTION, |powered| &powered.transmit_parts, "CPB_STATUS_EMPTY")?;
                return Ok(Lent::Nothing);
            }
            cpb_status::CPB_STATUS_OK => {}
            other if self.goes_no_further(other) => return Ok(Lent::Nothing),
            other => return Err(self.unexpected(FUNCTION, other)),
        }
        self.count_output(FUNCTION, transmit.part.length)?;
        let destination =
            Destination::from_interface(FUNCTION, &transmit.destination).map_err(|violation| self.record(violation))?;
        // SAFETY: lent by the call that just returned.
        let part = unsafe { copy_bytes(FUNCTION, &transmit.part) }.map_err(|violation| self.record(violation))?;
        let lent = Part {
            whole_length: transmit.message_length,
            offset: transmit.offset,
            bytes: &part,
            fields: format!("destination {destination:?}"),
            largest: self.config.limits.max_message_part,
        };
        let powered = self.powered.as_mut().ok_or("no power")?;
        match powered.transmit_parts.add(FUNCTION, &lent) {
            Ok(Some(bytes)) => Ok(Lent::Whole(Transmit { destination, bytes })),
            Ok(None) => Ok(Lent::Part),
            Err(violation) => Err(self.record(violation)),
        }
    }

    /// The parts lent so far of a message to send whose last part has not come.
    #[must_use]
    pub fn sent_in_part(&self) -> &[u8] {
        self.powered.as_ref().map_or(&[], |powered| powered.transmit_parts.so_far())
    }

    pub(crate) fn poll_deadline(&mut self) -> Result<Option<u64>, String> {
        let core = self.core()?;
        let mut deadline = 0u64;
        // SAFETY: the core is live.
        match unsafe { cpb_sys::cpb_core_poll_deadline(core, &raw mut deadline) } {
            cpb_status::CPB_STATUS_EMPTY => Ok(None),
            cpb_status::CPB_STATUS_OK => Ok(Some(deadline)),
            other if self.goes_no_further(other) => Ok(None),
            other => Err(self.unexpected("cpb_core_poll_deadline", other)),
        }
    }

    /// An output that comes between the parts of a message or record breaks the rule that the parts
    /// come in order until the whole is complete (api.md 2.6).
    fn nothing_unfinished(
        &mut self,
        function: &'static str,
        parts: impl Fn(&Powered) -> &Parts,
        what: &str,
    ) -> Result<(), String> {
        let powered = self.powered.as_ref().ok_or("no power")?;
        parts(powered).unfinished_before(function, what).map_err(|violation| self.record(violation))
    }

    fn record(&mut self, violation: Violation) -> String {
        let message = format!("{}: {violation}", self.name);
        self.violations.push(violation);
        message
    }

    /// Gives the core one part of a record as `cpb_core_load_record` takes it, at any offset the
    /// test chooses: the call alone, with nothing answered after it (api.md 5.2).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn load_record_part(
        &mut self,
        name: RecordName,
        record_length: u64,
        offset: u64,
        part: &[u8],
    ) -> Result<Call, String> {
        let core = self.core()?;
        // SAFETY: the core is live; the part is valid for the call.
        let status = crate::times::of_library(|| unsafe {
            cpb_sys::cpb_core_load_record(
                core,
                cpb_sys::cpb_record_kind(name.kind),
                name.index,
                record_length,
                offset,
                part.as_ptr(),
                part.len(),
            )
        });
        Ok(self.heeded(call("cpb_core_load_record", status)))
    }

    /// The log record of the last call that failed (api.md 9.2): the call, and the record when it
    /// returned `CPB_STATUS_OK`.
    ///
    /// # Errors
    ///
    /// The device has no power, or the record broke a rule of the interface.
    pub fn last_error(&mut self) -> Result<(Call, Option<LogRecord>), String> {
        let core = self.core()?;
        let mut record = cpb_log_record { struct_size: struct_size::<cpb_log_record>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = unsafe { cpb_sys::cpb_core_last_error(core, &raw mut record) };
        if status != cpb_status::CPB_STATUS_OK {
            return Ok((call("cpb_core_last_error", status), None));
        }
        // SAFETY: filled by the call that just returned.
        match unsafe { LogRecord::from_interface("cpb_core_last_error", &record) } {
            Ok(copied) => Ok((call("cpb_core_last_error", status), Some(copied))),
            Err(violation) => Err(self.record(violation)),
        }
    }

    /// The log records the core queued, those of steps apart, taken with `cpb_core_poll_log` alone, without the other
    /// poll functions: what a core that goes no further still gives (api.md 9.2).
    ///
    /// # Errors
    ///
    /// The device has no power, or `cpb_core_poll_log` returned another status than
    /// `CPB_STATUS_OK` or `CPB_STATUS_EMPTY`.
    pub fn poll_logs(&mut self) -> Result<Vec<LogRecord>, String> {
        let mut records = Vec::new();
        while let Some(record) =
            self.poll_one("cpb_core_poll_log", cpb_sys::cpb_core_poll_log, |record: &cpb_log_record| {
                // SAFETY: filled by the call that just returned.
                unsafe { LogRecord::from_interface("cpb_core_poll_log", record) }
            })?
        {
            self.flow.note(&record);
            if !record.is_step() {
                records.push(record);
            }
        }
        self.is_quiet_now();
        Ok(records)
    }

    /// Calls `cpb_core_get_state` with the structure size `size`, as an application built against
    /// another version of the header would: the call alone (api.md 2.3).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn get_state_sized(&mut self, size: u32) -> Result<Call, String> {
        let core = self.core()?;
        let mut state = cpb_core_state { struct_size: size, ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_get_state(core, &raw mut state) });
        Ok(call("cpb_core_get_state", status))
    }

    /// Whether the device has power and a core that gives its state.
    pub fn gives_a_state(&mut self) -> bool {
        self.get_state_sized(struct_size::<cpb_core_state>()).is_ok_and(Call::is_ok)
    }

    /// The state snapshot (api.md 5.3).
    ///
    /// # Errors
    ///
    /// The device has no power, or the call did not return `CPB_STATUS_OK`.
    pub fn state(&mut self) -> Result<cpb_core_state, String> {
        let core = self.core()?;
        let mut state = cpb_core_state { struct_size: struct_size::<cpb_core_state>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_get_state(core, &raw mut state) });
        if status != cpb_status::CPB_STATUS_OK {
            return Err(self.unexpected("cpb_core_get_state", status));
        }
        if let Ok(reference) = key_reference_bytes("cpb_core_get_state", &state.device) {
            self.key_references.insert(reference);
        }
        match state_contradiction(&state) {
            None => Ok(state),
            Some(detail) => Err(self.record(Violation { function: "cpb_core_get_state", detail })),
        }
    }

    /// The key reference of the device, from its state snapshot.
    ///
    /// # Errors
    ///
    /// As `state`, or the reference does not fit its array.
    pub fn key_reference(&mut self) -> Result<Vec<u8>, String> {
        let state = self.state()?;
        key_reference_bytes("cpb_core_get_state", &state.device).map_err(|violation| self.record(violation))
    }

    /// The device at `position` among those whose sessions the core holds (api.md 5.3).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn peer(&mut self, position: u32) -> Result<(Call, cpb_peer_state), String> {
        let core = self.core()?;
        let mut peer = cpb_peer_state { struct_size: struct_size::<cpb_peer_state>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_get_peer(core, position, &raw mut peer) });
        Ok((call("cpb_core_get_peer", status), peer))
    }

    /// What the core shows of the keys of the devices it gives a state for (api.md 5.3); nothing if it gives no
    /// state of its own.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn keys_shown(&mut self) -> Result<Vec<KeyShown>, String> {
        let Ok(state) = self.state() else { return Ok(Vec::new()) };
        let mut shown = Vec::new();
        for position in 0..state.peer_count {
            let (call, peer) = self.peer(position)?;
            if call.is_ok() {
                let length = usize::from(peer.device.length).min(peer.device.bytes.len());
                let device = peer.device.bytes.get(..length).unwrap_or_default().to_vec();
                shown.push(KeyShown { device, revoked: peer.key_revoked, copied: peer.key_copied });
            }
        }
        Ok(shown)
    }

    /// The state the core gives for the device with this key reference, found among the positions
    /// below `peer_count` of its state (api.md 5.3); none when no position names it.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn peer_named(&mut self, reference: &[u8]) -> Result<Option<cpb_peer_state>, String> {
        let peers = self.state()?.peer_count;
        for position in 0..peers {
            let (given, peer) = self.peer(position)?;
            let length = usize::from(peer.device.length).min(peer.device.bytes.len());
            if given.is_ok() && peer.device.bytes.get(..length) == Some(reference) {
                return Ok(Some(peer));
            }
        }
        Ok(None)
    }

    /// `cpb_core_set_diagnostics_mode` (api.md 9.3).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn set_diagnostics_mode(&mut self, mode: cpb_diagnostics_mode) -> Result<Call, String> {
        let core = self.core()?;
        // SAFETY: the core is live.
        let status = unsafe { cpb_sys::cpb_core_set_diagnostics_mode(core, mode) };
        Ok(call("cpb_core_set_diagnostics_mode", status))
    }

    /// `cpb_core_get_device_key` into a buffer of `capacity` bytes: the call and the length it gives,
    /// the length of the key or, for a buffer too small, the length needed (api.md 2.3).
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub fn device_key_into(&mut self, capacity: usize) -> Result<(Call, usize), String> {
        let core = self.core()?;
        let mut buffer = vec![0u8; capacity];
        let mut length = 0usize;
        // SAFETY: the core is live; the buffer holds `capacity` bytes.
        let status =
            unsafe { cpb_sys::cpb_core_get_device_key(core, buffer.as_mut_ptr(), buffer.len(), &raw mut length) };
        Ok((call("cpb_core_get_device_key", status), length))
    }

    /// The description `cpb_describe_log_record` writes of the log record of the last call that
    /// failed (api.md 9.2, 9.3): the call of `cpb_core_last_error`, then, if it gave a record, the
    /// description.
    ///
    /// # Errors
    ///
    /// The device has no power, or the text is not UTF-8.
    pub fn describe_last_error(&mut self) -> Result<(Call, Option<Description>), String> {
        self.describe_last_error_as(None)
    }

    /// As `describe_last_error`, with the `diagnostics` field of the record set to `diagnostics`
    /// when it is given, as an application that changed the record would pass it.
    ///
    /// # Errors
    ///
    /// As `describe_last_error`.
    pub fn describe_last_error_as(
        &mut self,
        diagnostics: Option<cpb_diagnostics_mode>,
    ) -> Result<(Call, Option<Description>), String> {
        let core = self.core()?;
        let mut record = cpb_log_record { struct_size: struct_size::<cpb_log_record>(), ..Default::default() };
        // SAFETY: the core is live and the structure is valid for writing.
        let status = unsafe { cpb_sys::cpb_core_last_error(core, &raw mut record) };
        if status != cpb_status::CPB_STATUS_OK {
            return Ok((call("cpb_core_last_error", status), None));
        }
        if let Some(diagnostics) = diagnostics {
            record.diagnostics = diagnostics;
        }
        let mut text = vec![UNWRITTEN; DESCRIPTION_CAPACITY];
        let mut length = 0usize;
        // SAFETY: the record was filled by the call above; the buffer holds its capacity.
        let described = unsafe {
            cpb_sys::cpb_describe_log_record(&raw const record, text.as_mut_ptr().cast(), text.len(), &raw mut length)
        };
        let text = if described == cpb_status::CPB_STATUS_OK {
            written_text("cpb_describe_log_record", text, length).map_err(|violation| self.record(violation))?
        } else {
            String::new()
        };
        Ok((call("cpb_core_last_error", status), Some(Description { status: described, of: record.status, text })))
    }

    /// The transport address at `position` from which the core accepted a message of `peer`, most
    /// recent first, and when (api.md 11.1, A.1): the call, the address and the time.
    ///
    /// # Errors
    ///
    /// The device has no power, the reference does not fit its array, or the address is not one.
    pub fn peer_address(&mut self, peer: &[u8], position: u32) -> Result<(Call, Vec<u8>, u64), String> {
        let core = self.core()?;
        let reference = key_reference(peer).ok_or_else(|| format!("key reference of {} bytes", peer.len()))?;
        let mut address = cpb_transport_address::default();
        let mut last_received = 0u64;
        // SAFETY: the core is live; the reference and the outputs are valid for the call.
        let status = unsafe {
            cpb_sys::cpb_core_get_peer_address(
                core,
                &raw const reference,
                position,
                &raw mut address,
                &raw mut last_received,
            )
        };
        let bytes = if status == cpb_status::CPB_STATUS_OK {
            address_bytes("cpb_core_get_peer_address", &address).map_err(|violation| self.record(violation))?
        } else {
            Vec::new()
        };
        Ok((call("cpb_core_get_peer_address", status), bytes, last_received))
    }

    /// Wipes the core (api.md 3.4) and checks that its memory holds nothing but a mark: returns
    /// the call and the number of bytes still not zero.
    ///
    /// # Errors
    ///
    /// The device has no power.
    pub(crate) fn wipe(&mut self) -> Result<(Call, usize), String> {
        let core = self.core()?;
        // SAFETY: the core is live.
        let status = crate::times::of_library(|| unsafe { cpb_sys::cpb_core_wipe(core) });
        let nonzero = self.powered.as_ref().map_or(0, |powered| powered.memory.written_nonzero_bytes());
        Ok((call("cpb_core_wipe", status), nonzero))
    }

    /// Takes the power away at this point: the core is gone without a wipe, and each store
    /// request not confirmed is lost or written whole, as `choose` says (api.md 5.2).
    pub fn lose_power(&mut self, choose: impl FnMut(&Pending) -> AfterPowerLoss) {
        self.power_off();
        self.store.lose_power(choose);
    }

    /// Frees the core after a wipe, keeping the records.
    pub fn power_off(&mut self) {
        self.layer = None;
        self.powered = None;
    }
}

/// A structure whose first field is `struct_size`.
pub trait StructSize {
    /// Sets `struct_size` to `sizeof` the structure.
    fn set_struct_size(&mut self);
}

macro_rules! struct_size_first {
    ($($name:ident),*) => {
        $(impl StructSize for cpb_sys::$name {
            fn set_struct_size(&mut self) {
                self.struct_size = struct_size::<Self>();
            }
        })*
    };
}

struct_size_first!(cpb_event, cpb_signature_request, cpb_log_record, cpb_admission_request);

#[cfg(test)]
mod tests {
    use cpb_sys::cpb_diagnostics_mode;

    use super::{diagnostics_mode_named, follows};

    /// The version of the event before.
    const LAST: u64 = 7;

    #[test]
    fn only_the_two_diagnostics_modes_can_be_named() {
        assert_eq!(diagnostics_mode_named(None), Ok(None));
        assert_eq!(diagnostics_mode_named(Some("debug")), Ok(Some(cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG)));
        assert_eq!(diagnostics_mode_named(Some("release")), Ok(Some(cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE)));
        assert!(diagnostics_mode_named(Some("1")).is_err());
    }

    #[test]
    fn every_event_adds_one() {
        assert!(follows(Some(LAST), LAST + 1));
        assert!(!follows(Some(LAST), LAST));
        assert!(!follows(Some(LAST), LAST + 2));
        assert!(!follows(Some(LAST), LAST - 1));
    }

    #[test]
    fn the_first_event_of_a_device_without_an_earlier_snapshot_is_counted_too() {
        assert!(!follows(None, 0));
        assert!(follows(None, 1));
    }
}
