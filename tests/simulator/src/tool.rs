// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The group owner's tool (api.md 8): an object of the same library, with its own memory, records
//! and outputs, driven through `include/cpb.h` as the core is.

use cpb_sys::{
    cpb_cipher_suite, cpb_key_erasure_request, cpb_key_location, cpb_log_record, cpb_signature_request, cpb_status,
    cpb_store, cpb_store_operation, cpb_tool, cpb_tool_config, cpb_tool_event, cpb_transmit,
};

use crate::device::{Call, StoreRequest, StructSize, struct_size};
use crate::interface::{
    Destination, LogRecord, Part, Parts, SignatureRequest, Transmit, Violation, copy_bytes, transport_address,
};
use crate::memory::Memory;
use crate::storage::{AfterPowerLoss, Operation, Pending, Record, RecordName, RecordStore};

/// The most group members the simulator lets a tool hold unless a test chooses otherwise.
pub const DEFAULT_TOOL_MAX_MEMBERS: u32 = 64;
/// The longest part the tool lends at once.
pub const DEFAULT_TOOL_MAX_MESSAGE_PART: u32 = 512;
/// Outputs waiting to be polled.
pub const DEFAULT_TOOL_MAX_QUEUED_OUTPUTS: u32 = 256;
/// Log records waiting to be polled.
pub const DEFAULT_TOOL_MAX_LOG_RECORDS: u32 = 256;

/// An event of the tool (api.md, Appendix A.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolEvent {
    /// `cpb_tool_event_kind`.
    pub kind: u32,
    /// The epoch it names.
    pub epoch: u16,
    /// The group state number it names.
    pub group_state_number: u32,
    /// The device of an admission request, or empty.
    pub admission_device: Vec<u8>,
    /// The public key of that device, or empty.
    pub admission_device_key: Vec<u8>,
    /// The display name it proposed, or empty.
    pub admission_display_name: Vec<u8>,
    /// The number of the bootstrapping code it was bootstrapped with, or empty.
    pub admission_code_number: Vec<u8>,
}

/// A request of the tool to delete an owner key of an ended epoch from its outside store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyErasure {
    /// The number to answer with.
    pub request_id: u32,
    /// The epoch the key was the owner key of.
    pub epoch: u16,
    /// Its public key.
    pub public_key: Vec<u8>,
}

/// Everything the tool gave in one round of polls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolOutputs {
    /// Records to store or delete.
    pub stores: Vec<StoreRequest>,
    /// Messages to send.
    pub transmits: Vec<Transmit>,
    /// Events.
    pub events: Vec<ToolEvent>,
    /// Signatures asked of an owner key held outside the library.
    pub signature_requests: Vec<SignatureRequest>,
    /// Owner keys of ended epochs to erase from an outside store.
    pub key_erasures: Vec<KeyErasure>,
    /// Log records.
    pub logs: Vec<LogRecord>,
}

impl ToolOutputs {
    fn is_quiet(&self) -> bool {
        self.stores.is_empty()
            && self.transmits.is_empty()
            && self.events.is_empty()
            && self.signature_requests.is_empty()
            && self.key_erasures.is_empty()
            && self.logs.is_empty()
    }
}

#[derive(Debug)]
struct Powered {
    memory: Memory,
    tool: *mut cpb_tool,
    transmit_parts: Parts,
    store_parts: Parts,
}

/// The group owner's tool in the simulation.
#[derive(Debug)]
pub struct Tool {
    /// Its name in the trace.
    pub name: String,
    /// The transport address its messages come from.
    pub address: Vec<u8>,
    /// The cipher suite of the group.
    pub cipher_suite: cpb_cipher_suite,
    /// Where the owner key is.
    pub owner_key_location: cpb_key_location,
    /// Its nonvolatile memory.
    pub store: RecordStore,
    /// Rules of the interface its library broke.
    pub violations: Vec<Violation>,
    powered: Option<Powered>,
}

impl Tool {
    /// A tool without power and without records.
    #[must_use]
    pub fn new(name: &str, address: &[u8], cipher_suite: cpb_cipher_suite) -> Self {
        Self {
            name: name.to_owned(),
            address: address.to_vec(),
            cipher_suite,
            owner_key_location: cpb_key_location::CPB_KEY_IN_LIBRARY,
            store: RecordStore::new(),
            violations: Vec::new(),
            powered: None,
        }
    }

    fn config(&self) -> cpb_tool_config {
        cpb_tool_config {
            struct_size: struct_size::<cpb_tool_config>(),
            cipher_suite: self.cipher_suite,
            owner_key_location: self.owner_key_location,
            max_members: DEFAULT_TOOL_MAX_MEMBERS,
            max_message_part: DEFAULT_TOOL_MAX_MESSAGE_PART,
            max_queued_outputs: DEFAULT_TOOL_MAX_QUEUED_OUTPUTS,
            max_log_records: DEFAULT_TOOL_MAX_LOG_RECORDS,
        }
    }

    /// Whether the tool has power and a tool object.
    #[must_use]
    pub fn is_powered(&self) -> bool {
        self.powered.is_some()
    }

    /// The tool object, for a call this type does not wrap.
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub fn tool(&mut self) -> Result<*mut cpb_tool, String> {
        self.powered.as_ref().map(|powered| powered.tool).ok_or_else(|| format!("{} has no power", self.name))
    }

    /// Asks the size, gives the memory and makes the tool.
    ///
    /// # Errors
    ///
    /// The tool already has power, or the allocator gives no memory.
    pub fn power_on(&mut self) -> Result<Call, String> {
        if self.powered.is_some() {
            return Err(format!("{} already has power", self.name));
        }
        let config = self.config();
        let mut size = 0usize;
        // SAFETY: both pointers are valid for the call.
        let status = unsafe { cpb_sys::cpb_tool_memory_size(&raw const config, &raw mut size) };
        if status != cpb_status::CPB_STATUS_OK {
            return Ok(Call { function: "cpb_tool_memory_size", status });
        }
        let mut memory = Memory::new(size).ok_or_else(|| format!("no memory of {size} bytes for {}", self.name))?;
        let mut tool: *mut cpb_tool = std::ptr::null_mut();
        // SAFETY: the memory is aligned, `size` bytes, and outlives the tool.
        let status =
            unsafe { cpb_sys::cpb_tool_init(&raw mut tool, memory.as_mut_ptr(), memory.size(), &raw const config) };
        if status == cpb_status::CPB_STATUS_OK {
            self.powered =
                Some(Powered { memory, tool, transmit_parts: Parts::default(), store_parts: Parts::default() });
        }
        Ok(Call { function: "cpb_tool_init", status })
    }

    /// `cpb_tool_set_diagnostics_mode` (api.md 9.3).
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub fn set_diagnostics_mode(&mut self, mode: cpb_sys::cpb_diagnostics_mode) -> Result<Call, String> {
        let tool = self.tool()?;
        // SAFETY: the tool is live.
        let status = unsafe { cpb_sys::cpb_tool_set_diagnostics_mode(tool, mode) };
        Ok(Call { function: "cpb_tool_set_diagnostics_mode", status })
    }

    /// Gives back the records of `order` that the tool holds, in that order, each whole.
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub fn load_records(&mut self, order: &[RecordName]) -> Result<Call, String> {
        let tool = self.tool()?;
        let records: Vec<(RecordName, Record)> =
            order.iter().filter_map(|name| self.store.get(*name).map(|record| (*name, record.clone()))).collect();
        for (name, record) in records {
            let whole = u64::try_from(record.bytes.len()).unwrap_or(u64::MAX);
            // SAFETY: the tool is live; the bytes are valid for the call.
            let status = unsafe {
                cpb_sys::cpb_tool_load_record(
                    tool,
                    cpb_sys::cpb_record_kind(name.kind),
                    name.index,
                    whole,
                    0,
                    record.bytes.as_ptr(),
                    record.bytes.len(),
                )
            };
            if status != cpb_status::CPB_STATUS_OK {
                return Ok(Call { function: "cpb_tool_load_record", status });
            }
        }
        Ok(Call { function: "cpb_tool_load_record", status: cpb_status::CPB_STATUS_OK })
    }

    /// Gives random bytes of the platform.
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub fn add_entropy(&mut self, bytes: &[u8]) -> Result<Call, String> {
        let tool = self.tool()?;
        // SAFETY: the tool is live; the bytes are valid for the call.
        let status = unsafe { cpb_sys::cpb_tool_add_entropy(tool, bytes.as_ptr(), bytes.len()) };
        Ok(Call { function: "cpb_tool_add_entropy", status })
    }

    /// Gives a message from the transport.
    ///
    /// # Errors
    ///
    /// The tool has no power, or the address does not fit its array.
    pub fn receive(&mut self, from: &[u8], message: &[u8]) -> Result<Call, String> {
        let tool = self.tool()?;
        let address = transport_address(from).ok_or_else(|| format!("address of {} bytes", from.len()))?;
        // SAFETY: the tool is live; the address and bytes are valid for the call.
        let status = unsafe { cpb_sys::cpb_tool_receive(tool, &raw const address, message.as_ptr(), message.len()) };
        Ok(Call { function: "cpb_tool_receive", status })
    }

    /// Confirms a store request.
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub fn confirm_store(&mut self, store_id: u32, written: bool, underlying_code: i32) -> Result<Call, String> {
        let tool = self.tool()?;
        let result = if written { cpb_status::CPB_STATUS_OK } else { cpb_status::CPB_STATUS_STORAGE_FAILED };
        // SAFETY: the tool is live.
        let status = unsafe { cpb_sys::cpb_tool_confirm_store(tool, store_id, result, underlying_code) };
        Ok(Call { function: "cpb_tool_confirm_store", status })
    }

    /// Calls every poll function until each gives `CPB_STATUS_EMPTY`.
    ///
    /// # Errors
    ///
    /// The tool has no power, or a poll function returned an unexpected status.
    pub fn poll(&mut self) -> Result<ToolOutputs, String> {
        let mut outputs = ToolOutputs::default();
        loop {
            let mut round = ToolOutputs::default();
            while let Some(store) = self.poll_store()? {
                self.store.request(Pending {
                    store_id: store.store_id,
                    name: store.name,
                    operation: store.operation.clone(),
                });
                round.stores.push(store);
            }
            while let Some(transmit) = self.poll_transmit()? {
                round.transmits.push(transmit);
            }
            while let Some(event) =
                self.poll_one("cpb_tool_poll_event", cpb_sys::cpb_tool_poll_event, |event: &cpb_tool_event| {
                    Ok(ToolEvent {
                        kind: event.kind.0,
                        epoch: event.epoch,
                        group_state_number: event.group_state_number,
                        admission_device: crate::interface::key_reference_bytes(
                            "cpb_tool_poll_event",
                            &event.admission_request.device,
                        )?,
                        // SAFETY: the event was filled by the call that just returned, and what it
                        // lends stays valid until the next call into the tool.
                        admission_device_key: unsafe {
                            copy_bytes("cpb_tool_poll_event", &event.admission_request.device_key)?
                        },
                        // SAFETY: as above.
                        admission_display_name: unsafe {
                            copy_bytes("cpb_tool_poll_event", &event.admission_request.proposed_display_name)?
                        },
                        // SAFETY: as above.
                        admission_code_number: unsafe {
                            copy_bytes("cpb_tool_poll_event", &event.admission_request.code_number)?
                        },
                    })
                })?
            {
                round.events.push(event);
            }
            while let Some(request) = self.poll_one(
                "cpb_tool_poll_signature_request",
                cpb_sys::cpb_tool_poll_signature_request,
                |request: &cpb_signature_request| {
                    // SAFETY: filled by the call that just returned.
                    unsafe { SignatureRequest::from_interface("cpb_tool_poll_signature_request", request) }
                },
            )? {
                round.signature_requests.push(request);
            }
            while let Some(erasure) = self.poll_one(
                "cpb_tool_poll_key_erasure",
                cpb_sys::cpb_tool_poll_key_erasure,
                |request: &cpb_key_erasure_request| {
                    Ok(KeyErasure {
                        request_id: request.request_id,
                        epoch: request.epoch,
                        // SAFETY: filled by the call that just returned; what it lends stays valid
                        // until the next call into the tool.
                        public_key: unsafe { copy_bytes("cpb_tool_poll_key_erasure", &request.public_key)? },
                    })
                },
            )? {
                round.key_erasures.push(erasure);
            }
            while let Some(record) =
                self.poll_one("cpb_tool_poll_log", cpb_sys::cpb_tool_poll_log, |record: &cpb_log_record| {
                    // SAFETY: filled by the call that just returned.
                    unsafe { LogRecord::from_interface("cpb_tool_poll_log", record) }
                })?
            {
                round.logs.push(record);
            }
            let quiet = round.is_quiet();
            outputs.stores.append(&mut round.stores);
            outputs.transmits.append(&mut round.transmits);
            outputs.events.append(&mut round.events);
            outputs.signature_requests.append(&mut round.signature_requests);
            outputs.key_erasures.append(&mut round.key_erasures);
            outputs.logs.append(&mut round.logs);
            if quiet {
                return Ok(outputs);
            }
        }
    }

    fn poll_one<T: Default + StructSize, U>(
        &mut self,
        function: &'static str,
        poll: unsafe extern "C" fn(*mut cpb_tool, *mut T) -> cpb_status,
        copy: impl Fn(&T) -> Result<U, Violation>,
    ) -> Result<Option<U>, String> {
        let tool = self.tool()?;
        let mut value = T::default();
        value.set_struct_size();
        // SAFETY: the tool is live and the structure is valid for writing.
        match unsafe { poll(tool, &raw mut value) } {
            cpb_status::CPB_STATUS_EMPTY => Ok(None),
            cpb_status::CPB_STATUS_OK => copy(&value).map(Some).map_err(|violation| self.record(violation)),
            other => Err(format!("{}: {function} returned {other:?}", self.name)),
        }
    }

    fn poll_store(&mut self) -> Result<Option<StoreRequest>, String> {
        const FUNCTION: &str = "cpb_tool_poll_store";
        loop {
            let tool = self.tool()?;
            let mut store = cpb_store { struct_size: struct_size::<cpb_store>(), ..Default::default() };
            // SAFETY: the tool is live and the structure is valid for writing.
            match unsafe { cpb_sys::cpb_tool_poll_store(tool, &raw mut store) } {
                cpb_status::CPB_STATUS_EMPTY => {
                    self.nothing_unfinished(FUNCTION, |powered| &powered.store_parts, "CPB_STATUS_EMPTY")?;
                    return Ok(None);
                }
                cpb_status::CPB_STATUS_OK => {}
                other => return Err(format!("{}: {FUNCTION} returned {other:?}", self.name)),
            }
            let name = RecordName { kind: store.record_kind.0, index: store.record_index };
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
                largest: DEFAULT_TOOL_MAX_MESSAGE_PART,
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
        const FUNCTION: &str = "cpb_tool_poll_transmit";
        loop {
            let tool = self.tool()?;
            let mut transmit = cpb_transmit { struct_size: struct_size::<cpb_transmit>(), ..Default::default() };
            // SAFETY: the tool is live and the structure is valid for writing.
            match unsafe { cpb_sys::cpb_tool_poll_transmit(tool, &raw mut transmit) } {
                cpb_status::CPB_STATUS_EMPTY => {
                    self.nothing_unfinished(FUNCTION, |powered| &powered.transmit_parts, "CPB_STATUS_EMPTY")?;
                    return Ok(None);
                }
                cpb_status::CPB_STATUS_OK => {}
                other => return Err(format!("{}: {FUNCTION} returned {other:?}", self.name)),
            }
            let destination = Destination::from_interface(FUNCTION, &transmit.destination)
                .map_err(|violation| self.record(violation))?;
            // SAFETY: lent by the call that just returned.
            let part = unsafe { copy_bytes(FUNCTION, &transmit.part) }.map_err(|violation| self.record(violation))?;
            let lent = Part {
                whole_length: transmit.message_length,
                offset: transmit.offset,
                bytes: &part,
                fields: format!("destination {destination:?}"),
                largest: DEFAULT_TOOL_MAX_MESSAGE_PART,
            };
            let powered = self.powered.as_mut().ok_or("no power")?;
            match powered.transmit_parts.add(FUNCTION, &lent) {
                Ok(Some(bytes)) => return Ok(Some(Transmit { destination, bytes })),
                Ok(None) => {}
                Err(violation) => return Err(self.record(violation)),
            }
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

    /// Wipes the tool and gives the number of bytes of its memory still not zero.
    ///
    /// # Errors
    ///
    /// The tool has no power.
    pub(crate) fn wipe(&mut self) -> Result<(Call, usize), String> {
        let tool = self.tool()?;
        // SAFETY: the tool is live.
        let status = unsafe { cpb_sys::cpb_tool_wipe(tool) };
        let nonzero = self.powered.as_ref().map_or(0, |powered| powered.memory.written_nonzero_bytes());
        Ok((Call { function: "cpb_tool_wipe", status }, nonzero))
    }

    /// Takes the power away, as `Device::lose_power` does.
    pub fn lose_power(&mut self, choose: impl FnMut(&Pending) -> AfterPowerLoss) {
        self.powered = None;
        self.store.lose_power(choose);
    }
}
