// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the application to a core and to the group owner's tool (api.md 4.3 and 8),
//! each followed, as the loop of api.md 3.2 says, by polling until the core or the tool is quiet.

use cpb_sys::{cpb_bytes, cpb_core, cpb_draft_kind, cpb_group_binding, cpb_key_reference, cpb_status, cpb_tool};

use crate::device::Call;
use crate::interface::{UNWRITTEN, Violation, copy_bytes, key_reference, written_bytes};
use crate::network::Participant;
use crate::world::World;

/// The room given for a bootstrapping code written by the core: far above the largest code of any
/// cipher suite (format 8.1), so that a call never fails for want of room.
pub const CODE_CAPACITY: usize = 4096;
/// The room given for a public key copied out of the core: above the largest key of any cipher
/// suite (format 4.2).
pub const PUBLIC_KEY_CAPACITY: usize = 4096;
/// The room given for the digits of a short bootstrapping code, with its terminating NUL.
pub const DIGITS_CAPACITY: usize = 64;
/// The byte that ends a C string; the digits of a short code come without it.
const NUL: u8 = 0;

/// The cipher suite and the Group a tool gives for the first host, copied out of the tool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupBinding {
    /// The cipher suite.
    pub cipher_suite: cpb_sys::cpb_cipher_suite,
    /// The owner key of the epoch.
    pub owner_key: Vec<u8>,
    /// The hash of the next owner key.
    pub next_owner_key_hash: Vec<u8>,
    /// The epoch.
    pub epoch: u16,
}

/// A bootstrapping code the host made or took, and its number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuedCode {
    /// The bytes of the code message (format 8.1), for the other side; empty when the host took a
    /// code it did not make.
    pub code: Vec<u8>,
    /// The number the host gave it (`code_id`).
    pub code_id: u32,
}

fn lent(bytes: &[u8]) -> cpb_bytes {
    cpb_bytes { bytes: if bytes.is_empty() { std::ptr::null() } else { bytes.as_ptr() }, length: bytes.len() }
}

fn reference(bytes: &[u8]) -> Result<cpb_key_reference, String> {
    key_reference(bytes).ok_or_else(|| format!("a key reference of {} bytes does not fit", bytes.len()))
}

impl World {
    /// Calls a function of the core of the device at `position`, records the call and answers
    /// what follows.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or broke a rule of the interface.
    pub fn core_command(
        &mut self,
        position: usize,
        function: &'static str,
        command: impl FnOnce(*mut cpb_core) -> cpb_status,
    ) -> Result<Call, String> {
        let participant = Participant::Device(position);
        let core = self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?.core()?;
        let call = Call { function, status: command(core) };
        self.record_call(participant, call);
        self.settle(participant)?;
        Ok(call)
    }

    /// Calls a function of the tool at `position`, records the call and answers what follows.
    ///
    /// # Errors
    ///
    /// The tool does not exist or has no power, or broke a rule of the interface.
    pub fn tool_command(
        &mut self,
        position: usize,
        function: &'static str,
        command: impl FnOnce(*mut cpb_tool) -> cpb_status,
    ) -> Result<Call, String> {
        let participant = Participant::Tool(position);
        let tool = self.tools.get_mut(position).ok_or_else(|| format!("no tool {position}"))?.tool()?;
        let call = Call { function, status: command(tool) };
        self.record_call(participant, call);
        self.settle(participant)?;
        Ok(call)
    }

    /// The public key of the device (`cpb_core_get_device_key`), for the group owner.
    ///
    /// # Errors
    ///
    /// The device has no power, or the call did not return `CPB_STATUS_OK`.
    pub fn device_key(&mut self, position: usize) -> Result<Vec<u8>, String> {
        let mut buffer = vec![UNWRITTEN; PUBLIC_KEY_CAPACITY];
        let mut length = 0usize;
        let capacity = buffer.len();
        let pointer = buffer.as_mut_ptr();
        let call = self.core_command(position, "cpb_core_get_device_key", |core| {
            // SAFETY: the core is live; the buffer holds `capacity` bytes and outlives the call.
            unsafe { cpb_sys::cpb_core_get_device_key(core, pointer, capacity, &raw mut length) }
        })?;
        if !call.is_ok() {
            return Err(format!("cpb_core_get_device_key returned {:?}", call.status));
        }
        self.given_bytes(position, call, buffer, length)
    }

    /// The key reference of the device at `position`, from its state snapshot.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or `cpb_core_get_state` failed.
    pub fn key_reference_of(&mut self, position: usize) -> Result<Vec<u8>, String> {
        self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?.key_reference()
    }

    /// `cpb_core_bind_group`: the first host takes the cipher suite and the Group.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn bind_group(&mut self, position: usize, group: &GroupBinding) -> Result<Call, String> {
        let binding = cpb_group_binding {
            cipher_suite: group.cipher_suite,
            owner_key: lent(&group.owner_key),
            next_owner_key_hash: lent(&group.next_owner_key_hash),
            epoch: group.epoch,
        };
        self.core_command(position, "cpb_core_bind_group", |core| {
            // SAFETY: the core is live; the binding lends bytes that outlive the call.
            unsafe { cpb_sys::cpb_core_bind_group(core, &raw const binding) }
        })
    }

    /// `cpb_core_set_session_lifetime`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn set_session_lifetime(&mut self, position: usize, seconds: u32) -> Result<Call, String> {
        self.core_command(position, "cpb_core_set_session_lifetime", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_set_session_lifetime(core, seconds) }
        })
    }

    /// `cpb_core_open_transfer`: gives the call and the transfer number.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the receiver's reference does not fit.
    pub fn open_transfer(
        &mut self,
        position: usize,
        receiver: &[u8],
        max_transfer_length: u32,
        application_protocol: u16,
    ) -> Result<(Call, u32), String> {
        let receiver = reference(receiver)?;
        let now = self.now;
        let mut transfer_number = 0u32;
        let call = self.core_command(position, "cpb_core_open_transfer", |core| {
            // SAFETY: the core is live; the pointers are valid for the call.
            unsafe {
                cpb_sys::cpb_core_open_transfer(
                    core,
                    now,
                    &raw const receiver,
                    max_transfer_length,
                    application_protocol,
                    &raw mut transfer_number,
                )
            }
        })?;
        Ok((call, transfer_number))
    }

    /// `cpb_core_send_data`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the receiver's reference does not fit.
    pub fn send_data(
        &mut self,
        position: usize,
        receiver: &[u8],
        transfer_number: u32,
        packet_number: u32,
        end_of_transfer: bool,
        payload: &[u8],
    ) -> Result<Call, String> {
        let receiver = reference(receiver)?;
        let now = self.now;
        self.core_command(position, "cpb_core_send_data", |core| {
            // SAFETY: the core is live; the pointers are valid for the call.
            unsafe {
                cpb_sys::cpb_core_send_data(
                    core,
                    now,
                    &raw const receiver,
                    transfer_number,
                    packet_number,
                    end_of_transfer,
                    payload.as_ptr(),
                    payload.len(),
                )
            }
        })
    }

    /// `cpb_core_cancel_transfer`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the receiver's reference does not fit.
    pub fn cancel_transfer(&mut self, position: usize, receiver: &[u8], transfer_number: u32) -> Result<Call, String> {
        let receiver = reference(receiver)?;
        let now = self.now;
        self.core_command(position, "cpb_core_cancel_transfer", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_cancel_transfer(core, now, &raw const receiver, transfer_number) }
        })
    }

    /// `cpb_core_set_receive_limit`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn set_receive_limit(
        &mut self,
        position: usize,
        application_protocol: u16,
        max_packets: u32,
    ) -> Result<Call, String> {
        self.core_command(position, "cpb_core_set_receive_limit", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_set_receive_limit(core, application_protocol, max_packets) }
        })
    }

    /// `cpb_core_forget_transfers`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the sender's reference does not fit.
    pub fn forget_transfers(&mut self, position: usize, sender: &[u8], threshold: u32) -> Result<Call, String> {
        let sender = reference(sender)?;
        self.core_command(position, "cpb_core_forget_transfers", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_forget_transfers(core, &raw const sender, threshold) }
        })
    }

    /// `cpb_core_forget_packets`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the sender's reference does not fit.
    pub fn forget_packets(
        &mut self,
        position: usize,
        sender: &[u8],
        transfer_number: u32,
        threshold: u32,
    ) -> Result<Call, String> {
        let sender = reference(sender)?;
        self.core_command(position, "cpb_core_forget_packets", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_forget_packets(core, &raw const sender, transfer_number, threshold) }
        })
    }

    /// `cpb_core_suspend_member`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the member's reference does not fit.
    pub fn suspend_member(&mut self, position: usize, member: &[u8]) -> Result<Call, String> {
        let member = reference(member)?;
        let now = self.now;
        self.core_command(position, "cpb_core_suspend_member", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_suspend_member(core, now, &raw const member) }
        })
    }

    /// `cpb_core_cancel_suspension`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the member's reference does not fit.
    pub fn cancel_suspension(&mut self, position: usize, member: &[u8]) -> Result<Call, String> {
        let member = reference(member)?;
        let now = self.now;
        self.core_command(position, "cpb_core_cancel_suspension", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_cancel_suspension(core, now, &raw const member) }
        })
    }

    /// `cpb_core_certify_group_state`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn certify_group_state(&mut self, position: usize) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_certify_group_state", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_certify_group_state(core, now) }
        })
    }

    /// `cpb_core_issue_bootstrapping_code`: the host makes a code, optionally for one device key.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the reference does not fit.
    pub fn issue_bootstrapping_code(
        &mut self,
        position: usize,
        valid_seconds: u32,
        new_device: Option<&[u8]>,
    ) -> Result<(Call, IssuedCode), String> {
        let named = new_device.map(reference).transpose()?;
        let named_pointer = named.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        let mut buffer = vec![UNWRITTEN; CODE_CAPACITY];
        let capacity = buffer.len();
        let pointer = buffer.as_mut_ptr();
        let mut length = 0usize;
        let mut code_id = 0u32;
        let now = self.now;
        let call = self.core_command(position, "cpb_core_issue_bootstrapping_code", |core| {
            // SAFETY: the core is live; the buffer holds `capacity` bytes; the pointers are valid.
            unsafe {
                cpb_sys::cpb_core_issue_bootstrapping_code(
                    core,
                    now,
                    valid_seconds,
                    named_pointer,
                    pointer,
                    capacity,
                    &raw mut length,
                    &raw mut code_id,
                )
            }
        })?;
        let code = self.given_bytes(position, call, buffer, length)?;
        Ok((call, IssuedCode { code, code_id }))
    }

    /// The bytes a command wrote to `buffer`; none unless it returned `CPB_STATUS_OK`.
    fn given_bytes(&mut self, position: usize, call: Call, buffer: Vec<u8>, length: usize) -> Result<Vec<u8>, String> {
        if !call.is_ok() {
            return Ok(Vec::new());
        }
        written_bytes(call.function, buffer, length)
            .map_err(|violation| self.broken(Participant::Device(position), violation))
    }

    /// `cpb_core_accept_bootstrapping_code`: the host takes a code a new device issued.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn accept_bootstrapping_code(
        &mut self,
        position: usize,
        valid_seconds: u32,
        code: &[u8],
    ) -> Result<(Call, IssuedCode), String> {
        let mut code_id = 0u32;
        let now = self.now;
        let call = self.core_command(position, "cpb_core_accept_bootstrapping_code", |core| {
            // SAFETY: the core is live; the code is valid for the call.
            unsafe {
                cpb_sys::cpb_core_accept_bootstrapping_code(
                    core,
                    now,
                    valid_seconds,
                    code.as_ptr(),
                    code.len(),
                    &raw mut code_id,
                )
            }
        })?;
        Ok((call, IssuedCode { code: Vec::new(), code_id }))
    }

    /// `cpb_core_issue_device_bootstrapping_code`: a new device makes a code that names it.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn issue_device_bootstrapping_code(&mut self, position: usize) -> Result<(Call, Vec<u8>), String> {
        let mut buffer = vec![UNWRITTEN; CODE_CAPACITY];
        let capacity = buffer.len();
        let pointer = buffer.as_mut_ptr();
        let mut length = 0usize;
        let call = self.core_command(position, "cpb_core_issue_device_bootstrapping_code", |core| {
            // SAFETY: the core is live; the buffer holds `capacity` bytes.
            unsafe { cpb_sys::cpb_core_issue_device_bootstrapping_code(core, pointer, capacity, &raw mut length) }
        })?;
        Ok((call, self.given_bytes(position, call, buffer, length)?))
    }

    /// `cpb_core_start_bootstrapping`: a new device begins with a code and a proposed name.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn start_bootstrapping(&mut self, position: usize, code: &[u8], proposed_name: &[u8]) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_start_bootstrapping", |core| {
            // SAFETY: the core is live; the code and the name are valid for the call.
            unsafe {
                cpb_sys::cpb_core_start_bootstrapping(
                    core,
                    now,
                    code.as_ptr(),
                    code.len(),
                    proposed_name.as_ptr(),
                    proposed_name.len(),
                )
            }
        })
    }

    /// `cpb_core_issue_short_code`: a new device makes a short code; gives its digits.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn issue_short_code(&mut self, position: usize, pbkdf_iterations: u32) -> Result<(Call, String), String> {
        let mut buffer = vec![UNWRITTEN; DIGITS_CAPACITY];
        let capacity = buffer.len();
        let pointer = buffer.as_mut_ptr().cast::<core::ffi::c_char>();
        let mut length = 0usize;
        let call = self.core_command(position, "cpb_core_issue_short_code", |core| {
            // SAFETY: the core is live; the buffer holds `capacity` bytes.
            unsafe { cpb_sys::cpb_core_issue_short_code(core, pbkdf_iterations, pointer, capacity, &raw mut length) }
        })?;
        let buffer = self.given_bytes(position, call, buffer, length)?;
        if buffer.contains(&NUL) {
            let violation = Violation {
                function: "cpb_core_issue_short_code",
                detail: format!("the {length} digits it gives hold a NUL, where cpb.h gives them without one"),
            };
            return Err(self.broken(Participant::Device(position), violation));
        }
        let digits = buffer.iter().map(|byte| char::from(*byte)).collect();
        Ok((call, digits))
    }

    /// `cpb_core_open_short_code_window`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn open_short_code_window(
        &mut self,
        position: usize,
        window_seconds: u32,
        proposed_name: &[u8],
    ) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_open_short_code_window", |core| {
            // SAFETY: the core is live; the name is valid for the call.
            unsafe {
                cpb_sys::cpb_core_open_short_code_window(
                    core,
                    now,
                    window_seconds,
                    proposed_name.as_ptr(),
                    proposed_name.len(),
                )
            }
        })
    }

    /// `cpb_core_set_external_device_key`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn set_external_device_key(
        &mut self,
        position: usize,
        suite: cpb_sys::cpb_cipher_suite,
        public_key: &[u8],
    ) -> Result<Call, String> {
        self.core_command(position, "cpb_core_set_external_device_key", |core| {
            // SAFETY: the core is live; the key is valid for the call and the core keeps no pointer.
            unsafe { cpb_sys::cpb_core_set_external_device_key(core, suite, public_key.as_ptr(), public_key.len()) }
        })
    }

    /// `cpb_core_close_short_code_window`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn close_short_code_window(&mut self, position: usize) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_close_short_code_window", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_close_short_code_window(core, now) }
        })
    }

    /// `cpb_core_enter_short_code`: the host takes the digits a person typed.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn enter_short_code(
        &mut self,
        position: usize,
        valid_seconds: u32,
        digits: &str,
    ) -> Result<(Call, IssuedCode), String> {
        let mut code_id = 0u32;
        let now = self.now;
        let call = self.core_command(position, "cpb_core_enter_short_code", |core| {
            // SAFETY: the core is live; the digits are valid for the call.
            unsafe {
                cpb_sys::cpb_core_enter_short_code(
                    core,
                    now,
                    valid_seconds,
                    digits.as_ptr().cast::<core::ffi::c_char>(),
                    digits.len(),
                    &raw mut code_id,
                )
            }
        })?;
        Ok((call, IssuedCode { code: Vec::new(), code_id }))
    }

    /// `cpb_core_revoke_bootstrapping_code`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn revoke_bootstrapping_code(&mut self, position: usize, code_id: u32) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_revoke_bootstrapping_code", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_revoke_bootstrapping_code(core, now, code_id) }
        })
    }

    /// `cpb_tool_create_group`, with the public key of the first host and its display name.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn create_group(&mut self, position: usize, host_device_key: &[u8], host_name: &[u8]) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_create_group", |tool| {
            // SAFETY: the tool is live; the key and the name are valid for the call.
            unsafe {
                cpb_sys::cpb_tool_create_group(
                    tool,
                    host_device_key.as_ptr(),
                    host_device_key.len(),
                    host_name.as_ptr(),
                    host_name.len(),
                )
            }
        })
    }

    /// `cpb_tool_get_group`, copied out of the tool before any other call.
    ///
    /// # Errors
    ///
    /// The tool has no power, the call did not return `CPB_STATUS_OK`, or what it lends is malformed.
    pub fn group_of_tool(&mut self, position: usize) -> Result<GroupBinding, String> {
        let tool = self.tools.get_mut(position).ok_or_else(|| format!("no tool {position}"))?.tool()?;
        let mut binding = cpb_group_binding::default();
        // SAFETY: the tool is live; the structure is valid for writing.
        let status = unsafe { cpb_sys::cpb_tool_get_group(tool, &raw mut binding) };
        let call = Call { function: "cpb_tool_get_group", status };
        self.record_call(Participant::Tool(position), call);
        if !call.is_ok() {
            return Err(format!("cpb_tool_get_group returned {status:?}"));
        }
        // SAFETY: filled by the call that just returned; nothing was called on the tool since.
        let owner_key = unsafe { copy_bytes("cpb_tool_get_group", &binding.owner_key) }.map_err(|v| v.detail)?;
        // SAFETY: as above.
        let next_owner_key_hash =
            unsafe { copy_bytes("cpb_tool_get_group", &binding.next_owner_key_hash) }.map_err(|v| v.detail)?;
        Ok(GroupBinding { cipher_suite: binding.cipher_suite, owner_key, next_owner_key_hash, epoch: binding.epoch })
    }

    /// `cpb_tool_draft_begin`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_begin(&mut self, position: usize, kind: cpb_draft_kind) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_draft_begin", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_draft_begin(tool, kind) }
        })
    }

    /// `cpb_tool_draft_add_member`: gives the call and the line index.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_add_member(
        &mut self,
        position: usize,
        device_key: &[u8],
        display_name: &[u8],
    ) -> Result<(Call, u16), String> {
        let mut line_index = 0u16;
        let call = self.tool_command(position, "cpb_tool_draft_add_member", |tool| {
            // SAFETY: the tool is live; the key and the name are valid for the call.
            unsafe {
                cpb_sys::cpb_tool_draft_add_member(
                    tool,
                    device_key.as_ptr(),
                    device_key.len(),
                    display_name.as_ptr(),
                    display_name.len(),
                    &raw mut line_index,
                )
            }
        })?;
        Ok((call, line_index))
    }

    /// `cpb_tool_draft_remove_member`.
    ///
    /// # Errors
    ///
    /// As `tool_command`, or the reference does not fit.
    pub fn draft_remove_member(&mut self, position: usize, device: &[u8]) -> Result<Call, String> {
        let device = reference(device)?;
        self.tool_command(position, "cpb_tool_draft_remove_member", |tool| {
            // SAFETY: the tool is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_tool_draft_remove_member(tool, &raw const device) }
        })
    }

    /// `cpb_tool_draft_find_member`: gives the call and the line index.
    ///
    /// # Errors
    ///
    /// As `tool_command`, or the reference does not fit.
    pub fn draft_find_member(&mut self, position: usize, device: &[u8]) -> Result<(Call, u16), String> {
        let device = reference(device)?;
        let mut line_index = 0u16;
        let call = self.tool_command(position, "cpb_tool_draft_find_member", |tool| {
            // SAFETY: the tool is live; the pointers are valid for the call.
            unsafe { cpb_sys::cpb_tool_draft_find_member(tool, &raw const device, &raw mut line_index) }
        })?;
        Ok((call, line_index))
    }

    /// `cpb_tool_draft_set_permissions`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_set_permissions(
        &mut self,
        position: usize,
        sender_line: u16,
        first_receiver_line: u16,
        receiver_count: u16,
        allowed: bool,
    ) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_draft_set_permissions", |tool| {
            // SAFETY: the tool is live.
            unsafe {
                cpb_sys::cpb_tool_draft_set_permissions(tool, sender_line, first_receiver_line, receiver_count, allowed)
            }
        })
    }

    /// `cpb_tool_draft_set_host`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_set_host(&mut self, position: usize, host_line: u16, host_max_members: u32) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_draft_set_host", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_draft_set_host(tool, host_line, host_max_members) }
        })
    }

    /// `cpb_tool_draft_set_session_lifetime`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_set_session_lifetime(&mut self, position: usize, seconds: u32) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_draft_set_session_lifetime", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_draft_set_session_lifetime(tool, seconds) }
        })
    }

    /// `cpb_tool_draft_set_group_name`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn draft_set_group_name(&mut self, position: usize, name: &[u8]) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_draft_set_group_name", |tool| {
            // SAFETY: the tool is live; the name is valid for the call.
            unsafe { cpb_sys::cpb_tool_draft_set_group_name(tool, name.as_ptr(), name.len()) }
        })
    }

    /// `cpb_tool_approve_draft`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn approve_draft(&mut self, position: usize) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_approve_draft", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_approve_draft(tool) }
        })
    }

    /// `cpb_tool_update_owner_key`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn update_owner_key(&mut self, position: usize) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_update_owner_key", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_update_owner_key(tool) }
        })
    }

    /// `cpb_tool_confirm_key_erasure`: the application's answer to a key erasure request, `result`
    /// being `CPB_STATUS_OK` or `CPB_STATUS_KEY_NOT_ERASED` with the key store's `underlying_code`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn confirm_key_erasure(
        &mut self,
        position: usize,
        request_id: u32,
        result: cpb_status,
        underlying_code: i32,
    ) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_confirm_key_erasure", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_confirm_key_erasure(tool, request_id, result, underlying_code) }
        })
    }

    /// `cpb_tool_set_external_next_owner_key`: the public key of the owner key after the one the
    /// next owner key update reveals, for owner keys held outside the library.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn set_external_next_owner_key(&mut self, position: usize, public_key: &[u8]) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_set_external_next_owner_key", |tool| {
            // SAFETY: the tool is live; the key is valid for the call and the tool keeps no pointer.
            unsafe { cpb_sys::cpb_tool_set_external_next_owner_key(tool, public_key.as_ptr(), public_key.len()) }
        })
    }

    /// `cpb_tool_close_group`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn close_group(&mut self, position: usize) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_close_group", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_close_group(tool) }
        })
    }

    /// `cpb_tool_release_alternate_group_state`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn release_alternate_group_state(&mut self, position: usize) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_release_alternate_group_state", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_release_alternate_group_state(tool) }
        })
    }

    /// `cpb_tool_request_admission_requests`.
    ///
    /// # Errors
    ///
    /// As `tool_command`.
    pub fn request_admission_requests(&mut self, position: usize) -> Result<Call, String> {
        self.tool_command(position, "cpb_tool_request_admission_requests", |tool| {
            // SAFETY: the tool is live.
            unsafe { cpb_sys::cpb_tool_request_admission_requests(tool) }
        })
    }
}
