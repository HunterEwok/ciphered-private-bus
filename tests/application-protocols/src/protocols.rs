// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application protocols of one device: an object of the library under test, the memory the
//! application gives it and what the application defines, with every event and log record copied out
//! of what the library lends. Every call goes through `include/cpb_application_protocols.h`.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::{CString, c_void};
use std::rc::Rc;

use cpb_application_protocols_sys::{
    self as sys, cpb_device_description, cpb_exchange_cause, cpb_exchange_id, cpb_exchange_outcome,
    cpb_mode_of_request, cpb_notifications_taken, cpb_protocol_definition, cpb_protocol_entry, cpb_protocol_form,
    cpb_protocols, cpb_protocols_config, cpb_protocols_event, cpb_protocols_event_kind, cpb_protocols_exchange_ended,
    cpb_protocols_limits, cpb_protocols_log_cause, cpb_protocols_log_record, cpb_protocols_status,
    cpb_request_execution, cpb_request_mode, cpb_transfer_receipt,
};
use cpb_simulator::device::{Device, Layer, struct_size};
use cpb_simulator::flow::MOST_OUTPUTS_BEFORE_QUIET;
use cpb_simulator::interface::{Violation, copy_bytes, key_reference_bytes};
use cpb_simulator::memory::Memory;
use cpb_sys::{cpb_core, cpb_core_limits, cpb_diagnostics_mode, cpb_event, cpb_status, cpb_transfer_end_reason};

use crate::messages::{Description, Entry, ExchangeId, MAX_DIAGNOSTIC_LENGTH};

/// The first byte of a body of the test protocol that asks for the mode idempotent.
pub const IDEMPOTENT: u8 = 0x01;
/// The first byte of a body of the test protocol that asks for the mode at most once.
pub const AT_MOST_ONCE: u8 = 0x02;

/// How a definition tells the mode of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeRule {
    /// Every request has this mode.
    Every(cpb_request_mode),
    /// The first byte of the body tells it: `IDEMPOTENT` or `AT_MOST_ONCE`; any other does not.
    FirstByte,
}

/// One application protocol of a device, as `cpb_protocol_definition` describes it.
#[derive(Clone, Debug)]
pub struct Definition {
    /// Its number.
    pub number: u16,
    /// What its transfers carry.
    pub form: cpb_protocol_form,
    /// The name of a private protocol.
    pub private_name: Option<&'static str>,
    /// The longest request the device takes, in data packets.
    pub longest_request: u32,
    /// The largest `max_response_length` it sends.
    pub longest_response: u32,
    /// The mode of its requests.
    pub mode: ModeRule,
    /// The notifications it takes.
    pub notifications: cpb_notifications_taken,
    /// The longest of them.
    pub longest_notification: u32,
    /// For another form, the longest transfer.
    pub longest_transfer: u32,
}

/// How the host of the group deals with membership requests.
#[derive(Clone, Copy, Debug)]
pub struct HostSetup {
    /// The group members about which its library holds something.
    pub max_members: u32,
    /// How long a code of a group member stays open.
    pub code_seconds: u32,
    /// Whether a device that is leaving is suspended.
    pub suspends_leaving_members: bool,
    /// The places for bootstrapping codes of its core.
    pub max_bootstrapping_codes: u32,
    /// The places for admission requests of its core.
    pub max_admission_requests: u32,
    /// How many the host of Membership Request is told that its core has room for, if it is told another number.
    pub told_admission_requests: Option<u32>,
    /// Whether its application passes each event to the protocols too, before the host of Membership Request takes it.
    pub passes_events_twice: bool,
}

/// How a device takes part in Membership Request.
#[derive(Clone, Copy, Debug)]
pub struct MembershipSetup {
    /// The longest response it takes.
    pub longest_response: u32,
    /// What its application has of a host; none for a group member.
    pub host: Option<HostSetup>,
}

/// How a device takes part in Object Transfer.
#[derive(Clone, Copy, Debug)]
pub struct ObjectSetup {
    /// Whether it takes offers, reads and results.
    pub answers: bool,
    /// The most data packets of a range it asks for.
    pub longest_response: u32,
}

/// How a device takes part in Device Description.
#[derive(Clone, Copy, Debug)]
pub struct DescriptionSetup {
    /// Whether it answers requests.
    pub answers: bool,
    /// The most data packets of a description it asks for.
    pub longest_response: u32,
    /// Which descriptions it takes unasked.
    pub notifications: cpb_notifications_taken,
    /// The longest of them.
    pub longest_notification: u32,
}

/// What a device states of its kind and its operating system.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceKind<'a> {
    /// A value of the registry Appearance Values, or `CPB_APPEARANCE_NOT_STATED`.
    pub appearance: u16,
    /// The name of its operating system, without the version.
    pub os_name: Option<&'a str>,
    /// The version of its operating system.
    pub os_version: Option<&'a str>,
}

/// What a device defines when it makes its protocols.
#[derive(Clone, Debug)]
pub struct Setup {
    /// How much the protocols hold.
    pub limits: cpb_protocols_limits,
    /// The memory they get.
    pub memory: Offered,
    /// The places for open transfers of its core.
    pub max_open_transfers: u32,
    /// The packet numbers of a received transfer that its core keeps.
    pub receive_window: u32,
    /// The outgoing data packets that its core holds.
    pub max_queued_packets: u32,
    /// Echo, and whether it answers.
    pub echo: Option<bool>,
    /// Device Description.
    pub description: Option<DescriptionSetup>,
    /// Transfer Receipt, and whether it answers.
    pub receipt: Option<bool>,
    /// Object Transfer.
    pub objects: Option<ObjectSetup>,
    /// Membership Request.
    pub membership: Option<MembershipSetup>,
    /// The manufacturer, the model and the software version.
    pub texts: [Option<&'static str>; 3],
    /// Its kind and its operating system; without them it is left to state neither.
    pub kind: Option<DeviceKind<'static>>,
    /// The other protocols.
    pub definitions: Vec<Definition>,
    /// The diagnostics mode, or that of the build.
    pub diagnostics: Option<cpb_diagnostics_mode>,
}

/// How often the library asked for the mode of a request, and the longest part it gave.
#[derive(Debug, Default)]
struct ModeCalls {
    longest: Cell<usize>,
}

/// The `mode_of_request` of the test protocol.
unsafe extern "C" fn mode_of_first_byte(
    context: *mut c_void,
    first_part: *const u8,
    length: usize,
) -> cpb_request_mode {
    // SAFETY: the library gives back the mode_context of the definition, which outlives the object.
    if let Some(calls) = unsafe { context.cast::<ModeCalls>().as_ref() } {
        calls.longest.set(calls.longest.get().max(length));
    }
    if length == 0 || first_part.is_null() {
        return cpb_request_mode::CPB_REQUEST_MODE_NOT_TOLD;
    }
    // SAFETY: the library lends `length` bytes at `first_part` for the call.
    match unsafe { *first_part } {
        IDEMPOTENT => cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT,
        AT_MOST_ONCE => cpb_request_mode::CPB_REQUEST_MODE_AT_MOST_ONCE,
        _ => cpb_request_mode::CPB_REQUEST_MODE_NOT_TOLD,
    }
}

/// What the core reported while an exchange waited (`cpb_exchange_cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cause {
    /// What it reported.
    pub kind: sys::cpb_exchange_cause_kind,
    /// Why a transfer ended.
    pub end_reason: cpb_transfer_end_reason,
    /// The status of the core.
    pub core_status: cpb_status,
}

impl From<cpb_exchange_cause> for Cause {
    fn from(cause: cpb_exchange_cause) -> Self {
        Self { kind: cause.kind, end_reason: cause.end_reason, core_status: cause.core_status }
    }
}

/// The outcome of an exchange (`cpb_protocols_exchange_ended`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// How it ended.
    pub outcome: cpb_exchange_outcome,
    /// What the core reported.
    pub cause: Cause,
    /// The body of a response.
    pub response: Vec<u8>,
    /// The time of an echo, where it is known.
    pub round_trip_time: Option<u64>,
    /// A description.
    pub description: Description,
    /// A receipt.
    pub receipt: cpb_transfer_receipt,
    /// The code of an error.
    pub error_code: u16,
    /// Whether the request was executed.
    pub execution: cpb_request_execution,
    /// The text of an error.
    pub diagnostic: Vec<u8>,
}

/// What an event of the protocols says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Detail {
    /// An exchange of this device ended.
    Ended(Box<Ended>),
    /// A request to execute.
    Request {
        /// Its name for the answer.
        request: u64,
        /// Its mode.
        mode: cpb_request_mode,
        /// The most data packets of the response.
        max_response_length: u32,
        /// Its body.
        body: Vec<u8>,
    },
    /// A notification.
    Notification {
        /// Its body.
        body: Vec<u8>,
    },
    /// A description sent unasked.
    Description(Description),
}

/// One event of the protocols (`cpb_protocols_event`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolsEvent {
    /// The other device.
    pub device: Vec<u8>,
    /// The application protocol.
    pub protocol: u16,
    /// The exchange or notification.
    pub exchange: ExchangeId,
    /// What happened.
    pub detail: Detail,
}

/// One log record of the protocols (`cpb_protocols_log_record`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolsLog {
    /// What happened.
    pub cause: cpb_protocols_log_cause,
    /// The other device.
    pub device: Vec<u8>,
    /// The application protocol.
    pub protocol: u16,
    /// The exchange or notification, where it is known.
    pub exchange: Option<ExchangeId>,
    /// The code of the error sent, or 0.
    pub error_code: u16,
    /// The status of the core behind it.
    pub core_status: cpb_status,
    /// The time of the call.
    pub time: u64,
}

impl From<cpb_exchange_id> for ExchangeId {
    fn from(id: cpb_exchange_id) -> Self {
        Self { boot_count: id.boot_count, exchange_number: id.exchange_number }
    }
}

impl From<ExchangeId> for cpb_exchange_id {
    fn from(id: ExchangeId) -> Self {
        Self { boot_count: id.boot_count, exchange_number: id.exchange_number }
    }
}

const POLL_EVENT: &str = "cpb_protocols_poll_event";
const POLL_LOG: &str = "cpb_protocols_poll_log";
const GET_ENTRY: &str = "cpb_get_protocol_entry";

/// Copies a description the library lends, with every entry `cpb_get_protocol_entry` gives.
fn copy_description(lent: &cpb_device_description) -> Result<Description, Violation> {
    let broken = |detail: String| Violation { function: GET_ENTRY, detail };
    let mut entries = Vec::new();
    for position in 0..=lent.entry_count {
        let mut entry = cpb_protocol_entry { struct_size: struct_size::<cpb_protocol_entry>(), ..Default::default() };
        // SAFETY: the description was lent by the call that just returned; the entry is valid for writing.
        let status = unsafe { sys::cpb_get_protocol_entry(lent, position, &raw mut entry) };
        if position == lent.entry_count {
            if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_EMPTY {
                return Err(broken(format!("{status:?} for the position after the last of {position} entries")));
            }
            break;
        }
        if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK {
            return Err(broken(format!("{status:?} for the position {position} of {} entries", lent.entry_count)));
        }
        // SAFETY: lent with the description, whose bytes are still valid.
        let private_name = unsafe { copy_bytes(GET_ENTRY, &entry.private_name) }?;
        entries.push(Entry { number: entry.number, max_transfer_length: entry.max_transfer_length, private_name });
    }
    // SAFETY: lent by the call that just returned, as are the texts below.
    let manufacturer = unsafe { copy_bytes(POLL_EVENT, &lent.manufacturer) }?;
    // SAFETY: as above.
    let model = unsafe { copy_bytes(POLL_EVENT, &lent.model) }?;
    // SAFETY: as above.
    let software_version = unsafe { copy_bytes(POLL_EVENT, &lent.software_version) }?;
    // SAFETY: as above.
    let os_name = unsafe { copy_bytes(POLL_EVENT, &lent.os_name) }?;
    // SAFETY: as above.
    let os_version = unsafe { copy_bytes(POLL_EVENT, &lent.os_version) }?;
    let appearance = lent.appearance;
    Ok(Description { manufacturer, model, software_version, entries, appearance, os_name, os_version })
}

/// Whether the numbers and lengths of a description are zero.
fn states_nothing(description: &cpb_device_description) -> bool {
    let texts = [
        &description.manufacturer,
        &description.model,
        &description.software_version,
        &description.entries,
        &description.os_name,
        &description.os_version,
    ];
    description.entry_count == 0 && description.appearance == 0 && texts.iter().all(|text| text.length == 0)
}

/// Copies an outcome, and checks that the fields of other outcomes are zero.
fn copy_ended(ended: &cpb_protocols_exchange_ended) -> Result<Ended, Violation> {
    type Kind = cpb_exchange_outcome;
    let is_error = ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_ERROR;
    if !Kind::ALL.contains(&ended.outcome) {
        return Err(Violation { function: POLL_EVENT, detail: format!("an exchange ended with {:?}", ended.outcome) });
    }
    // SAFETY: lent by the call that just returned.
    let response = unsafe { copy_bytes(POLL_EVENT, &ended.response) }?;
    // SAFETY: lent by the call that just returned.
    let diagnostic = unsafe { copy_bytes(POLL_EVENT, &ended.diagnostic) }?;
    let description = if ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_DESCRIPTION {
        copy_description(&ended.description)?
    } else {
        Description::default()
    };
    let others = [
        ("response", ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_RESPONSE || response.is_empty()),
        (
            "round_trip_time",
            ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_ECHO
                || (!ended.round_trip_time_known && ended.round_trip_time == 0),
        ),
        ("description", ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_DESCRIPTION || states_nothing(&ended.description)),
        ("receipt", ended.outcome == Kind::CPB_EXCHANGE_OUTCOME_RECEIPT || ended.receipt.0 == 0),
        ("error_code", is_error || ended.error_code == 0),
        ("execution", is_error || ended.execution.0 == 0),
        ("diagnostic", is_error || diagnostic.is_empty()),
    ];
    if let Some((field, _)) = others.iter().find(|(_, zero)| !zero) {
        let detail = format!("the field {field} of another outcome is not zero with {:?}", ended.outcome);
        return Err(Violation { function: POLL_EVENT, detail });
    }
    if diagnostic.len() > MAX_DIAGNOSTIC_LENGTH || String::from_utf8(diagnostic.clone()).is_err() {
        let detail = format!("a diagnostic of {} bytes, too long or not UTF-8", diagnostic.len());
        return Err(Violation { function: POLL_EVENT, detail });
    }
    Ok(Ended {
        outcome: ended.outcome,
        cause: ended.cause.into(),
        response,
        round_trip_time: ended.round_trip_time_known.then_some(ended.round_trip_time),
        description,
        receipt: ended.receipt,
        error_code: ended.error_code,
        execution: ended.execution,
        diagnostic,
    })
}

/// Copies an event out of what the library lends, reading the member its kind names.
fn copy_event(event: &cpb_protocols_event) -> Result<ProtocolsEvent, Violation> {
    let detail = match event.kind {
        cpb_protocols_event_kind::CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED => {
            // SAFETY: the kind names this member as the one the library filled.
            Detail::Ended(Box::new(copy_ended(unsafe { &event.detail.exchange_ended })?))
        }
        cpb_protocols_event_kind::CPB_PROTOCOLS_EVENT_REQUEST => {
            // SAFETY: the kind names this member as the one the library filled.
            let request = unsafe { event.detail.request };
            Detail::Request {
                request: request.request,
                mode: request.mode,
                max_response_length: request.max_response_length,
                // SAFETY: lent by the call that just returned.
                body: unsafe { copy_bytes(POLL_EVENT, &request.body) }?,
            }
        }
        cpb_protocols_event_kind::CPB_PROTOCOLS_EVENT_NOTIFICATION => {
            // SAFETY: the kind names this member as the one the library filled.
            let notification = unsafe { event.detail.notification };
            // SAFETY: lent by the call that just returned.
            Detail::Notification { body: unsafe { copy_bytes(POLL_EVENT, &notification.body) }? }
        }
        cpb_protocols_event_kind::CPB_PROTOCOLS_EVENT_DESCRIPTION => {
            // SAFETY: the kind names this member as the one the library filled.
            Detail::Description(copy_description(unsafe { &event.detail.description })?)
        }
        other => return Err(Violation { function: POLL_EVENT, detail: format!("an event of the kind {other:?}") }),
    };
    Ok(ProtocolsEvent {
        device: key_reference_bytes(POLL_EVENT, &event.device)?,
        protocol: event.protocol,
        exchange: event.exchange.into(),
        detail,
    })
}

/// The object and everything it keeps pointers to.
#[derive(Debug)]
struct Inner {
    object: *mut cpb_protocols,
    core: *mut cpb_core,
    memory: Memory,
    definitions: Vec<Rc<cpb_protocol_definition>>,
    texts: Vec<CString>,
    mode_calls: Box<ModeCalls>,
    events: VecDeque<ProtocolsEvent>,
    every_event: Vec<ProtocolsEvent>,
    logs: Vec<ProtocolsLog>,
}

/// The protocols of a device: a handle the test holds, and the layer above the core of the device.
#[derive(Clone, Debug)]
pub struct Protocols(Rc<RefCell<Inner>>);

/// Memory `cpb_protocols_init` is offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offered {
    /// As large as `cpb_protocols_memory_size` asks.
    Fit,
    /// Twice as large.
    TwiceAsLarge,
    /// One byte less.
    OneByteShort,
    /// One byte off `CPB_MEMORY_ALIGNMENT`.
    OffItsAlignment,
}

/// One byte, by which offered memory is too small or off its alignment.
const ONE_BYTE: usize = 1;

impl Offered {
    /// Where the memory begins in an aligned block, and its size, for an object that asks for `size`.
    #[must_use]
    pub const fn place(self, size: usize) -> (usize, usize) {
        match self {
            Self::Fit => (0, size),
            Self::TwiceAsLarge => (0, size.saturating_mul(2)),
            Self::OneByteShort => (0, size.saturating_sub(ONE_BYTE)),
            Self::OffItsAlignment => (ONE_BYTE, size),
        }
    }
}

/// The configuration of `limits` above a core made with the limits `core`.
#[must_use]
pub fn configuration(limits: cpb_protocols_limits, core: &cpb_core_limits) -> cpb_protocols_config {
    cpb_protocols_config {
        struct_size: struct_size::<cpb_protocols_config>(),
        limits,
        max_open_transfers: core.max_open_transfers,
        receive_window: core.receive_window,
    }
}

impl Protocols {
    /// Asks the size, gives the memory and makes the protocols of the core of `device`, or, without a
    /// device, with no core.
    ///
    /// # Errors
    ///
    /// The status of the call that did not return `CPB_PROTOCOLS_STATUS_OK`.
    pub fn make(
        device: Option<&mut Device>,
        config: &cpb_protocols_config,
        offered: Offered,
    ) -> Result<Self, cpb_protocols_status> {
        let core = device.and_then(|device| device.core().ok()).unwrap_or(std::ptr::null_mut());
        let mut size = 0usize;
        // SAFETY: both pointers are valid for the call.
        let status = unsafe { sys::cpb_protocols_memory_size(config, &raw mut size) };
        if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK {
            return Err(status);
        }
        let too_small = cpb_protocols_status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL;
        let twice = size.saturating_mul(2);
        let mut memory = Memory::new(twice.saturating_add(ONE_BYTE)).ok_or(too_small)?;
        let (start, given) = offered.place(size);
        let mut object: *mut cpb_protocols = std::ptr::null_mut();
        // SAFETY: the block has a byte more than twice `size`, so `start` and `given` stay inside it; the core
        // is live, or NULL, which the library refuses.
        let status = unsafe {
            let first = memory.as_mut_ptr().cast::<u8>().add(start).cast();
            sys::cpb_protocols_init(&raw mut object, first, given, config, core)
        };
        if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK {
            return Err(status);
        }
        Ok(Self(Rc::new(RefCell::new(Inner {
            object,
            core,
            memory,
            definitions: Vec::new(),
            texts: Vec::new(),
            mode_calls: Box::default(),
            events: VecDeque::new(),
            every_event: Vec::new(),
            logs: Vec::new(),
        }))))
    }

    /// Calls a function of the library with the object and its core, and gives its status.
    pub fn call(
        &self,
        function: impl FnOnce(*mut cpb_protocols, *mut cpb_core) -> cpb_protocols_status,
    ) -> cpb_protocols_status {
        let (object, core) = {
            let inner = self.0.borrow();
            (inner.object, inner.core)
        };
        function(object, core)
    }

    /// Defines everything `setup` names; gives the first call that did not return
    /// `CPB_PROTOCOLS_STATUS_OK`, or none.
    #[must_use]
    pub fn define(&self, setup: &Setup) -> Option<(&'static str, cpb_protocols_status)> {
        let mut calls = Vec::new();
        if let Some(mode) = setup.diagnostics {
            // SAFETY: the object is live.
            let status = self.call(|object, _| unsafe { sys::cpb_protocols_set_diagnostics_mode(object, mode) });
            calls.push(("cpb_protocols_set_diagnostics_mode", status));
        }
        if let Some(answers) = setup.echo {
            // SAFETY: the object and its core are live.
            let status = self.call(|object, core| unsafe { sys::cpb_protocols_define_echo(object, core, answers) });
            calls.push(("cpb_protocols_define_echo", status));
        }
        if let Some(description) = setup.description {
            let status = self.call(|object, core| {
                // SAFETY: the object and its core are live.
                unsafe {
                    sys::cpb_protocols_define_device_description(
                        object,
                        core,
                        description.answers,
                        description.longest_response,
                        description.notifications,
                        description.longest_notification,
                    )
                }
            });
            calls.push(("cpb_protocols_define_device_description", status));
            calls.push(("cpb_protocols_set_description_texts", self.set_texts(setup.texts)));
            if let Some(kind) = setup.kind {
                calls.push(("cpb_protocols_set_device_kind", self.set_kind(kind)));
            }
        }
        if let Some(answers) = setup.receipt {
            let status = self.call(|object, core| {
                // SAFETY: the object and its core are live.
                unsafe { sys::cpb_protocols_define_transfer_receipt(object, core, answers) }
            });
            calls.push(("cpb_protocols_define_transfer_receipt", status));
        }
        if let Some(objects) = setup.objects {
            let status = self.call(|object, core| {
                // SAFETY: the object and its core are live.
                unsafe {
                    sys::cpb_protocols_define_object_transfer(object, core, objects.answers, objects.longest_response)
                }
            });
            calls.push(("cpb_protocols_define_object_transfer", status));
        }
        if let Some(membership) = setup.membership {
            let status = self.call(|object, core| {
                // SAFETY: the object and its core are live.
                unsafe { sys::cpb_protocols_define_membership_request(object, core, membership.longest_response) }
            });
            calls.push(("cpb_protocols_define_membership_request", status));
        }
        for definition in &setup.definitions {
            calls.push(("cpb_protocols_define_protocol", self.define_protocol(definition)));
        }
        calls.into_iter().find(|(_, status)| *status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK)
    }

    /// Keeps a text as long as the object, NUL-terminated, and gives a pointer to it; NULL for none.
    fn keep_text(&self, text: Option<impl AsRef<[u8]>>) -> *const core::ffi::c_char {
        let Some(text) = text.and_then(|text| CString::new(text.as_ref()).ok()) else {
            return std::ptr::null();
        };
        // The bytes of a CString stay where they are when the CString itself moves.
        let pointer = text.as_ptr();
        self.0.borrow_mut().texts.push(text);
        pointer
    }

    /// `cpb_protocols_set_description_texts`; the texts may be no UTF-8.
    #[must_use]
    pub fn set_texts<Text: AsRef<[u8]>>(&self, texts: [Option<Text>; 3]) -> cpb_protocols_status {
        let [manufacturer, model, software_version] = texts.map(|text| self.keep_text(text));
        self.call(|object, _| {
            // SAFETY: the object is live; the texts are kept as long as it.
            unsafe { sys::cpb_protocols_set_description_texts(object, manufacturer, model, software_version) }
        })
    }

    /// `cpb_protocols_set_device_kind`.
    #[must_use]
    pub fn set_kind(&self, kind: DeviceKind<'_>) -> cpb_protocols_status {
        self.set_kind_in_bytes(kind.appearance, [kind.os_name, kind.os_version])
    }

    /// `cpb_protocols_set_device_kind` with the name and the version of the operating system, which may be
    /// no UTF-8.
    #[must_use]
    pub fn set_kind_in_bytes<Text: AsRef<[u8]>>(
        &self,
        appearance: u16,
        system: [Option<Text>; 2],
    ) -> cpb_protocols_status {
        let [os_name, os_version] = system.map(|text| self.keep_text(text));
        self.call(|object, _| {
            // SAFETY: the object is live; the texts are kept as long as it.
            unsafe { sys::cpb_protocols_set_device_kind(object, appearance, os_name, os_version) }
        })
    }

    /// `cpb_protocols_define_protocol`, with everything the definition points to kept as long as the
    /// object.
    #[must_use]
    pub fn define_protocol(&self, definition: &Definition) -> cpb_protocols_status {
        let private_name = self.keep_text(definition.private_name);
        let (mode, mode_of_request): (cpb_request_mode, cpb_mode_of_request) = match definition.mode {
            ModeRule::Every(mode) => (mode, None),
            ModeRule::FirstByte => (cpb_request_mode::CPB_REQUEST_MODE_NOT_TOLD, Some(mode_of_first_byte)),
        };
        let mode_context = std::ptr::from_ref(&*self.0.borrow().mode_calls).cast_mut().cast::<c_void>();
        let kept = Rc::new(cpb_protocol_definition {
            struct_size: struct_size::<cpb_protocol_definition>(),
            number: definition.number,
            form: definition.form,
            private_name,
            longest_request: definition.longest_request,
            longest_response: definition.longest_response,
            mode,
            mode_of_request,
            mode_context,
            notifications: definition.notifications,
            longest_notification: definition.longest_notification,
            longest_transfer: definition.longest_transfer,
        });
        let pointer = std::ptr::from_ref(&*kept);
        self.0.borrow_mut().definitions.push(kept);
        self.call(|object, core| {
            // SAFETY: the object and its core are live; the definition is kept as long as the object.
            unsafe { sys::cpb_protocols_define_protocol(object, core, pointer) }
        })
    }

    /// `cpb_protocols_wipe`: the status and the number of bytes the library left that are not zero.
    #[must_use]
    pub fn wipe(&self) -> (cpb_protocols_status, usize) {
        // SAFETY: the object is live.
        let status = self.call(|object, _| unsafe { sys::cpb_protocols_wipe(object) });
        (status, self.0.borrow().memory.written_nonzero_bytes())
    }

    /// The status of the core behind the last refusal, for a text.
    #[must_use]
    pub fn last_core_status(&self) -> (cpb_protocols_status, cpb_status) {
        let mut core_status = cpb_status::default();
        let status = self.call(|object, _| {
            // SAFETY: the object is live; the status is valid for writing.
            unsafe { sys::cpb_protocols_last_core_status(object, &raw mut core_status) }
        });
        (status, core_status)
    }

    /// The events not taken yet, in order.
    #[must_use]
    pub fn take_events(&self) -> Vec<ProtocolsEvent> {
        self.0.borrow_mut().events.drain(..).collect()
    }

    /// Every event so far, those already taken too.
    #[must_use]
    pub fn every_event(&self) -> Vec<ProtocolsEvent> {
        self.0.borrow().every_event.clone()
    }

    /// The log records not taken yet, in order.
    #[must_use]
    pub fn take_logs(&self) -> Vec<ProtocolsLog> {
        std::mem::take(&mut self.0.borrow_mut().logs)
    }

    /// The events from the one with this number on, those already taken too.
    pub(crate) fn events_from(&self, first: usize) -> Vec<ProtocolsEvent> {
        self.0.borrow().every_event.get(first..).unwrap_or_default().to_vec()
    }

    /// Whether the memory of the library holds `bytes` one after another.
    #[must_use]
    pub fn memory_holds(&self, bytes: &[u8]) -> bool {
        self.0.borrow().memory.holds(bytes)
    }

    /// The longest part of a body the library gave to `mode_of_request`.
    #[must_use]
    pub fn longest_part_of_mode(&self) -> usize {
        self.0.borrow().mode_calls.longest.get()
    }

    fn poll_event(&self) -> Result<Option<ProtocolsEvent>, Violation> {
        let mut event = cpb_protocols_event { struct_size: struct_size::<cpb_protocols_event>(), ..Default::default() };
        // SAFETY: the object is live; the event is valid for writing.
        let status = self.call(|object, _| unsafe { sys::cpb_protocols_poll_event(object, &raw mut event) });
        match status {
            cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK => copy_event(&event).map(Some),
            // Once wiped, the protocols give nothing more.
            cpb_protocols_status::CPB_PROTOCOLS_STATUS_EMPTY
            | cpb_protocols_status::CPB_PROTOCOLS_STATUS_WRONG_STATE => Ok(None),
            other => Err(Violation { function: POLL_EVENT, detail: format!("returned {other:?}") }),
        }
    }

    fn poll_log(&self) -> Result<Option<ProtocolsLog>, Violation> {
        let mut record =
            cpb_protocols_log_record { struct_size: struct_size::<cpb_protocols_log_record>(), ..Default::default() };
        // SAFETY: the object is live; the record is valid for writing.
        let status = self.call(|object, _| unsafe { sys::cpb_protocols_poll_log(object, &raw mut record) });
        match status {
            cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK => {}
            cpb_protocols_status::CPB_PROTOCOLS_STATUS_EMPTY
            | cpb_protocols_status::CPB_PROTOCOLS_STATUS_WRONG_STATE => return Ok(None),
            other => return Err(Violation { function: POLL_LOG, detail: format!("returned {other:?}") }),
        }
        if !cpb_protocols_log_cause::ALL.contains(&record.cause) {
            return Err(Violation { function: POLL_LOG, detail: format!("a record of the cause {:?}", record.cause) });
        }
        describe(&record)?;
        Ok(Some(ProtocolsLog {
            cause: record.cause,
            device: key_reference_bytes(POLL_LOG, &record.device)?,
            protocol: record.protocol,
            exchange: record.exchange_known.then(|| record.exchange.into()),
            error_code: record.error_code,
            core_status: record.core_status,
            time: record.time,
        }))
    }
}

/// The line `cpb_describe_protocols_log_record` writes of a record: first with no room, which gives the
/// size the text needs, then with that size.
///
/// # Errors
///
/// The two calls do not agree, or the text is not one line that ends in a NUL.
pub fn describe(record: &cpb_protocols_log_record) -> Result<String, Violation> {
    const FUNCTION: &str = "cpb_describe_protocols_log_record";
    let broken = |detail: String| Violation { function: FUNCTION, detail };
    let mut needed = 0usize;
    let mut nothing = [0u8; 1];
    // SAFETY: the record is whole; the buffer holds one byte, which is its capacity.
    let status = unsafe {
        sys::cpb_describe_protocols_log_record(record, nothing.as_mut_ptr().cast(), nothing.len(), &raw mut needed)
    };
    if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL || needed <= nothing.len() {
        return Err(broken(format!("returned {status:?} and the size {needed} for a buffer of one byte")));
    }
    let mut text = vec![u8::MAX; needed];
    let mut length = 0usize;
    // SAFETY: the record is whole; the buffer holds its capacity.
    let status = unsafe {
        sys::cpb_describe_protocols_log_record(record, text.as_mut_ptr().cast(), text.len(), &raw mut length)
    };
    let ends = text.get(length) == Some(&0) && length.checked_add(1) == Some(needed);
    text.truncate(length);
    let line = String::from_utf8(text).map_err(|_| broken("a text that is not UTF-8".to_owned()))?;
    if status != cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK || !ends || line.is_empty() || line.contains('\n') {
        return Err(broken(format!("returned {status:?}, {length} of {needed} bytes: {line:?}")));
    }
    Ok(line)
}

/// Ends a run in which `function` never gives that nothing is left: `lines` tells what was polled so far.
fn check_that_it_ends(function: &'static str, lines: &[String]) -> Result<(), Violation> {
    const LINES_TOLD: usize = 3;
    if lines.len() <= MOST_OUTPUTS_BEFORE_QUIET {
        return Ok(());
    }
    let first = lines.get(..LINES_TOLD).unwrap_or_default().join("; ");
    Err(Violation { function, detail: format!("{} outputs and more to come, the first: {first}", lines.len()) })
}

impl Layer for Protocols {
    fn take_event(&mut self, _core: *mut cpb_core, now: u64, event: &cpb_event) -> Result<(), Violation> {
        let mut taken = false;
        let status = self.call(|object, core| {
            // SAFETY: the object and the core are live; the core has just given the event.
            unsafe { sys::cpb_protocols_handle_event(object, core, now, event, &raw mut taken) }
        });
        // Once wiped, the protocols take nothing more.
        let wiped = status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_WRONG_STATE;
        if status == cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK || wiped {
            return Ok(());
        }
        let detail =
            format!("returned {status:?}, with the core status {:?}, for {:?}", self.last_core_status(), event.kind);
        Err(Violation { function: "cpb_protocols_handle_event", detail })
    }

    fn poll(&mut self) -> Result<Vec<String>, Violation> {
        let mut lines = Vec::new();
        while let Some(event) = self.poll_event()? {
            lines.push(format!("{event:?}"));
            let mut inner = self.0.borrow_mut();
            inner.every_event.push(event.clone());
            inner.events.push_back(event);
            drop(inner);
            check_that_it_ends(POLL_EVENT, &lines)?;
        }
        while let Some(record) = self.poll_log()? {
            lines.push(format!("{record:?}"));
            self.0.borrow_mut().logs.push(record);
            check_that_it_ends("cpb_protocols_poll_log", &lines)?;
        }
        Ok(lines)
    }
}
