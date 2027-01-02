// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the application to a core (api.md 4.3 and 8), each followed, as the loop of
//! api.md 3.2 says, by polling until the core is quiet.

use cpb_sys::{
    cpb_admission_request, cpb_cipher_suite, cpb_core, cpb_group_state, cpb_group_state_line, cpb_group_state_source,
    cpb_key_reference, cpb_permission_run, cpb_status,
};

use crate::device::{Call, Device, struct_size};
use crate::interface::{
    UNWRITTEN, Violation, application_data_hash_bytes, copy_bytes, key_reference, key_reference_bytes, written_bytes,
};
use crate::network::Participant;
use crate::world::{Happening, SETUP_PACKET_NUMBER, TransferPacket, TransferStep, World};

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

/// An admission request the host holds, copied out of the core (api.md 8.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// The key reference of the new device.
    pub device: Vec<u8>,
    /// Its public key.
    pub device_key: Vec<u8>,
    /// The display name it proposed.
    pub proposed_display_name: Vec<u8>,
    /// The code number of its bootstrapping code, which names the request.
    pub code_number: Vec<u8>,
    /// The note the application kept with that code; empty if it kept none.
    pub code_note: Vec<u8>,
}

/// A group state the core shows, copied out of it (api.md 8.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShownGroupState {
    /// Its epoch; for the draft, the epoch the core holds.
    pub epoch: u16,
    /// Its group state number; 0 for the draft.
    pub number: u32,
    /// Its application data hash.
    pub application_data_hash: Vec<u8>,
    /// The display name of the group.
    pub group_name: Vec<u8>,
    /// How many lines it has.
    pub line_count: u16,
    /// Its maximum session lifetime, in seconds; 0 in a draft that has none yet.
    pub max_session_lifetime: u32,
}

/// One line of a group state the core shows, copied out of it (api.md 8.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShownLine {
    /// The key reference of the device.
    pub device: Vec<u8>,
    /// Its display name.
    pub display_name: Vec<u8>,
    /// It is the host of the group state, or, in the draft, the device itself.
    pub is_host: bool,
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

fn reference(bytes: &[u8]) -> Result<cpb_key_reference, String> {
    key_reference(bytes).ok_or_else(|| format!("a key reference of {} bytes does not fit", bytes.len()))
}

impl Device {
    /// As `World::admission_request`, without a trace in the history: for an observer of the run.
    pub(crate) fn admission_request(
        &mut self,
        place: u32,
    ) -> Result<(Call, Result<Option<AdmissionRequest>, Violation>), String> {
        const FUNCTION: &str = "cpb_core_get_admission_request";
        let core = self.core()?;
        let mut request =
            cpb_admission_request { struct_size: struct_size::<cpb_admission_request>(), ..Default::default() };
        // SAFETY: the core is live; the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe {
            cpb_sys::cpb_core_get_admission_request(core, place, &raw mut request)
        });
        let call = Call { function: FUNCTION, status };
        // What the core lends is copied before any other call into it.
        // SAFETY: filled by the call that just returned.
        let copied = call.is_ok().then(|| unsafe { AdmissionRequest::from_interface(FUNCTION, &request) }).transpose();
        Ok((call, copied))
    }

    /// The code numbers of the admission requests that the core holds; none if it does not show them.
    #[must_use]
    pub fn admission_numbers(&mut self) -> Vec<Vec<u8>> {
        let mut numbers = Vec::new();
        while let Ok((_, Ok(Some(request)))) = self.admission_request(u32::try_from(numbers.len()).unwrap_or(u32::MAX))
        {
            numbers.push(request.code_number);
        }
        numbers
    }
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
        let device = self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?;
        let core = device.core()?;
        let call = device.heeded(Call { function, status: crate::times::of_library(|| command(core)) });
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
        let mark = self.mark();
        let key_reference = receiver.to_vec();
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
        if call.is_ok() {
            let packet = TransferPacket {
                sender: position,
                receiver: key_reference,
                transfer_number,
                packet_number: SETUP_PACKET_NUMBER,
                is_last: false,
            };
            self.note_transfer_step(position, &packet.receiver, transfer_number, TransferStep::Opened);
            self.note_transfer_packet(mark, packet);
        }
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
        let mark = self.mark();
        let key_reference = receiver.to_vec();
        let receiver = reference(receiver)?;
        let now = self.now;
        let call = self.core_command(position, "cpb_core_send_data", |core| {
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
        })?;
        if call.is_ok() {
            let packet = TransferPacket {
                sender: position,
                receiver: key_reference,
                transfer_number,
                packet_number,
                is_last: end_of_transfer,
            };
            if end_of_transfer {
                self.note_transfer_step(position, &packet.receiver, transfer_number, TransferStep::LastPacketSent);
            }
            self.note_transfer_packet(mark, packet);
        }
        Ok(call)
    }

    /// `cpb_core_cancel_transfer`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the receiver's reference does not fit.
    pub fn cancel_transfer(&mut self, position: usize, receiver: &[u8], transfer_number: u32) -> Result<Call, String> {
        let key_reference = receiver;
        let receiver = reference(receiver)?;
        let now = self.now;
        let call = self.core_command(position, "cpb_core_cancel_transfer", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_cancel_transfer(core, now, &raw const receiver, transfer_number) }
        })?;
        if call.is_ok() {
            self.note_transfer_step(position, key_reference, transfer_number, TransferStep::Cancelled);
        }
        Ok(call)
    }

    fn note_transfer_step(&mut self, position: usize, receiver: &[u8], number: u32, step: TransferStep) {
        let happening = Happening::OutgoingTransfer { receiver: receiver.to_vec(), number, step };
        self.log(Participant::Device(position), happening);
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
        suite: cpb_cipher_suite,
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

    /// `cpb_core_set_code_note`: no bytes are given as NULL with a length of 0.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn set_code_note(&mut self, position: usize, code_id: u32, note: &[u8]) -> Result<Call, String> {
        let pointer = if note.is_empty() { std::ptr::null() } else { note.as_ptr() };
        self.core_command(position, "cpb_core_set_code_note", |core| {
            // SAFETY: the core is live; the note is valid for the call, and NULL only with a length of 0.
            unsafe { cpb_sys::cpb_core_set_code_note(core, code_id, pointer, note.len()) }
        })
    }

    /// `cpb_core_create_group`: a new device takes the cipher suite, the confirming key of epoch 0 and
    /// the recovery key.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn create_group(
        &mut self,
        position: usize,
        suite: cpb_cipher_suite,
        confirming_key: &[u8],
        recovery_key: &[u8],
    ) -> Result<Call, String> {
        self.core_command(position, "cpb_core_create_group", |core| {
            // SAFETY: the core is live; the keys are valid for the call.
            unsafe {
                cpb_sys::cpb_core_create_group(
                    core,
                    suite,
                    confirming_key.as_ptr(),
                    confirming_key.len(),
                    recovery_key.as_ptr(),
                    recovery_key.len(),
                )
            }
        })
    }

    /// `cpb_core_take_group_copy`: gives a group copy in parts of `part_size` bytes, each with the
    /// public recovery key; the call of the last part given.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn take_group_copy(
        &mut self,
        position: usize,
        copy: &[u8],
        part_size: usize,
        recovery_key: &[u8],
    ) -> Result<Call, String> {
        let now = self.now;
        let whole = u64::try_from(copy.len()).unwrap_or(u64::MAX);
        let mut offset = 0usize;
        loop {
            let end = offset.saturating_add(part_size.max(1)).min(copy.len());
            let part = copy.get(offset..end).unwrap_or_default();
            let place = u64::try_from(offset).unwrap_or(u64::MAX);
            let call = self.core_command(position, "cpb_core_take_group_copy", |core| {
                // SAFETY: the core is live; the part and the key are valid for the call.
                unsafe {
                    cpb_sys::cpb_core_take_group_copy(
                        core,
                        now,
                        whole,
                        place,
                        part.as_ptr(),
                        part.len(),
                        recovery_key.as_ptr(),
                        recovery_key.len(),
                    )
                }
            })?;
            offset = end;
            if !call.is_ok() || offset >= copy.len() {
                return Ok(call);
            }
        }
    }

    /// `cpb_core_get_admission_request`: the request at `place` in the order of bootstrapping.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or what it lends is malformed.
    pub fn admission_request(
        &mut self,
        position: usize,
        place: u32,
    ) -> Result<(Call, Option<AdmissionRequest>), String> {
        let participant = Participant::Device(position);
        let device = self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?;
        let (call, copied) = device.admission_request(place)?;
        self.record_call(participant, call);
        let copied = copied.map_err(|violation| self.broken(participant, violation))?;
        self.settle(participant)?;
        Ok((call, copied))
    }

    /// Every admission request the core holds, in the order of bootstrapping, up to the first call
    /// that does not return `CPB_STATUS_OK`, which it gives too.
    ///
    /// # Errors
    ///
    /// As `admission_request`.
    pub fn admission_requests(&mut self, position: usize) -> Result<(Call, Vec<AdmissionRequest>), String> {
        let mut requests = Vec::new();
        loop {
            // Far more than the limits of any test let a host hold.
            let place = u16::try_from(requests.len()).map_err(|_| "a host gives admission requests without end")?;
            match self.admission_request(position, u32::from(place))? {
                (_, Some(request)) => requests.push(request),
                (call, None) => return Ok((call, requests)),
            }
        }
    }

    /// `cpb_core_get_group_state`: the group state `source` names, if the core holds it.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power, or what it lends is malformed.
    pub fn shown_group_state(
        &mut self,
        position: usize,
        source: cpb_group_state_source,
    ) -> Result<(Call, Option<ShownGroupState>), String> {
        const FUNCTION: &str = "cpb_core_get_group_state";
        let participant = Participant::Device(position);
        let core = self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?.core()?;
        let mut state = cpb_group_state { struct_size: struct_size::<cpb_group_state>(), ..Default::default() };
        // SAFETY: the core is live; the structure is valid for writing.
        let status =
            crate::times::of_library(|| unsafe { cpb_sys::cpb_core_get_group_state(core, source, &raw mut state) });
        let call = Call { function: FUNCTION, status };
        // What the core lends is copied before any other call into it.
        // SAFETY: filled by the call that just returned.
        let copied = call.is_ok().then(|| unsafe { ShownGroupState::from_interface(FUNCTION, &state) }).transpose();
        self.record_call(participant, call);
        let copied = copied.map_err(|violation| self.broken(participant, violation))?;
        self.settle(participant)?;
        Ok((call, copied))
    }

    /// `cpb_core_get_group_state_line`: the line `line_index` of the group state `source` names, if there is
    /// one.
    ///
    /// # Errors
    ///
    /// As `shown_group_state`.
    pub fn shown_line(
        &mut self,
        position: usize,
        source: cpb_group_state_source,
        line_index: u16,
    ) -> Result<(Call, Option<ShownLine>), String> {
        const FUNCTION: &str = "cpb_core_get_group_state_line";
        let participant = Participant::Device(position);
        let core = self.devices.get_mut(position).ok_or_else(|| format!("no device {position}"))?.core()?;
        let mut line =
            cpb_group_state_line { struct_size: struct_size::<cpb_group_state_line>(), ..Default::default() };
        // SAFETY: the core is live; the structure is valid for writing.
        let status = crate::times::of_library(|| unsafe {
            cpb_sys::cpb_core_get_group_state_line(core, source, line_index, &raw mut line)
        });
        let call = Call { function: FUNCTION, status };
        // What the core lends is copied before any other call into it.
        // SAFETY: filled by the call that just returned.
        let copied = call.is_ok().then(|| unsafe { ShownLine::from_interface(FUNCTION, &line) }).transpose();
        self.record_call(participant, call);
        let copied = copied.map_err(|violation| self.broken(participant, violation))?;
        self.settle(participant)?;
        Ok((call, copied))
    }

    /// `cpb_core_get_permissions`: whether the member of the line `sender_line` of the group state `source` names may
    /// send transfers to the line `first_receiver_line`, and how many lines from that one on have this answer.
    ///
    /// # Errors
    ///
    /// The device does not exist or has no power.
    pub fn shown_permissions(
        &mut self,
        position: usize,
        source: cpb_group_state_source,
        (sender_line, first_receiver_line): (u16, u16),
    ) -> Result<(Call, Option<(bool, u16)>), String> {
        let mut run = cpb_permission_run { struct_size: struct_size::<cpb_permission_run>(), ..Default::default() };
        let call = self.core_command(position, "cpb_core_get_permissions", |core| {
            // SAFETY: the core is live; the structure is valid for writing.
            unsafe { cpb_sys::cpb_core_get_permissions(core, source, sender_line, first_receiver_line, &raw mut run) }
        })?;
        Ok((call, call.is_ok().then_some((run.allowed, run.receiver_count))))
    }

    /// Every line of the group state `source` names, in the order of the line indexes, up to the first call
    /// that does not return `CPB_STATUS_OK`, which it gives too.
    ///
    /// # Errors
    ///
    /// As `shown_group_state`.
    pub fn shown_lines(
        &mut self,
        position: usize,
        source: cpb_group_state_source,
    ) -> Result<(Call, Vec<ShownLine>), String> {
        let mut lines = Vec::new();
        loop {
            let line_index = u16::try_from(lines.len()).map_err(|_| "more lines than line indexes")?;
            match self.shown_line(position, source, line_index)? {
                (_, Some(line)) => lines.push(line),
                (call, None) => return Ok((call, lines)),
            }
        }
    }

    /// `cpb_core_drop_admission_request`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn drop_admission_request(&mut self, position: usize, code_number: &[u8]) -> Result<Call, String> {
        self.core_command(position, "cpb_core_drop_admission_request", |core| {
            // SAFETY: the core is live; the code number is valid for the call.
            unsafe { cpb_sys::cpb_core_drop_admission_request(core, code_number.as_ptr(), code_number.len()) }
        })
    }

    /// `cpb_core_draft_begin`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_begin(&mut self, position: usize) -> Result<Call, String> {
        self.core_command(position, "cpb_core_draft_begin", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_draft_begin(core) }
        })
    }

    /// `cpb_core_draft_add_member`: gives the call and the line index. Without a code number it adds
    /// the device itself.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_add_member(
        &mut self,
        position: usize,
        code_number: Option<&[u8]>,
        display_name: &[u8],
    ) -> Result<(Call, u16), String> {
        let (number, number_length) = code_number.map_or((std::ptr::null(), 0), |code| (code.as_ptr(), code.len()));
        let mut line_index = 0u16;
        let call = self.core_command(position, "cpb_core_draft_add_member", |core| {
            // SAFETY: the core is live; the number and the name are valid for the call.
            unsafe {
                cpb_sys::cpb_core_draft_add_member(
                    core,
                    number,
                    number_length,
                    display_name.as_ptr(),
                    display_name.len(),
                    &raw mut line_index,
                )
            }
        })?;
        Ok((call, line_index))
    }

    /// `cpb_core_draft_remove_member`.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the reference does not fit.
    pub fn draft_remove_member(&mut self, position: usize, device: &[u8]) -> Result<Call, String> {
        let device = reference(device)?;
        self.core_command(position, "cpb_core_draft_remove_member", |core| {
            // SAFETY: the core is live; the reference is valid for the call.
            unsafe { cpb_sys::cpb_core_draft_remove_member(core, &raw const device) }
        })
    }

    /// `cpb_core_draft_find_member`: gives the call and the line index.
    ///
    /// # Errors
    ///
    /// As `core_command`, or the reference does not fit.
    pub fn draft_find_member(&mut self, position: usize, device: &[u8]) -> Result<(Call, u16), String> {
        let device = reference(device)?;
        let mut line_index = 0u16;
        let call = self.core_command(position, "cpb_core_draft_find_member", |core| {
            // SAFETY: the core is live; the pointers are valid for the call.
            unsafe { cpb_sys::cpb_core_draft_find_member(core, &raw const device, &raw mut line_index) }
        })?;
        Ok((call, line_index))
    }

    /// `cpb_core_draft_set_permissions`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_set_permissions(
        &mut self,
        position: usize,
        sender_line: u16,
        first_receiver_line: u16,
        receiver_count: u16,
        allowed: bool,
    ) -> Result<Call, String> {
        self.core_command(position, "cpb_core_draft_set_permissions", |core| {
            // SAFETY: the core is live.
            unsafe {
                cpb_sys::cpb_core_draft_set_permissions(core, sender_line, first_receiver_line, receiver_count, allowed)
            }
        })
    }

    /// `cpb_core_draft_set_session_lifetime`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_set_session_lifetime(&mut self, position: usize, seconds: u32) -> Result<Call, String> {
        self.core_command(position, "cpb_core_draft_set_session_lifetime", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_draft_set_session_lifetime(core, seconds) }
        })
    }

    /// `cpb_core_draft_set_group_name`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_set_group_name(&mut self, position: usize, name: &[u8]) -> Result<Call, String> {
        self.core_command(position, "cpb_core_draft_set_group_name", |core| {
            // SAFETY: the core is live; the name is valid for the call.
            unsafe { cpb_sys::cpb_core_draft_set_group_name(core, name.as_ptr(), name.len()) }
        })
    }

    /// `cpb_core_draft_set_application_data_hash`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn draft_set_application_data_hash(&mut self, position: usize, hash: &[u8]) -> Result<Call, String> {
        self.core_command(position, "cpb_core_draft_set_application_data_hash", |core| {
            // SAFETY: the core is live; the hash is valid for the call.
            unsafe { cpb_sys::cpb_core_draft_set_application_data_hash(core, hash.as_ptr(), hash.len()) }
        })
    }

    /// `cpb_core_approve_draft` with the public owner key of the epoch. The group owner answers the
    /// signature requests and the application the store requests as `World::settle` does, so without a held answer the core has taken the
    /// group state when this returns.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn approve_draft(&mut self, position: usize, owner_key: &[u8]) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_approve_draft", |core| {
            // SAFETY: the core is live; the key is valid for the call.
            unsafe { cpb_sys::cpb_core_approve_draft(core, now, owner_key.as_ptr(), owner_key.len()) }
        })
    }

    /// `cpb_core_update_owner_key`, with the public recovery key and the public key after it.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn update_owner_key(
        &mut self,
        position: usize,
        recovery_key: &[u8],
        new_recovery_key: &[u8],
    ) -> Result<Call, String> {
        let now = self.now;
        self.core_command(position, "cpb_core_update_owner_key", |core| {
            // SAFETY: the core is live; the keys are valid for the call.
            unsafe {
                cpb_sys::cpb_core_update_owner_key(
                    core,
                    now,
                    recovery_key.as_ptr(),
                    recovery_key.len(),
                    new_recovery_key.as_ptr(),
                    new_recovery_key.len(),
                )
            }
        })
    }

    /// `cpb_core_sign_group_closure`, with the public recovery key. The finished message is the
    /// last of `given_to_application`.
    ///
    /// # Errors
    ///
    /// As `core_command`.
    pub fn sign_group_closure(&mut self, position: usize, recovery_key: &[u8]) -> Result<Call, String> {
        self.core_command(position, "cpb_core_sign_group_closure", |core| {
            // SAFETY: the core is live; the key is valid for the call.
            unsafe { cpb_sys::cpb_core_sign_group_closure(core, recovery_key.as_ptr(), recovery_key.len()) }
        })
    }
}

impl ShownGroupState {
    /// # Safety
    ///
    /// `state` was filled by the library in the call that just returned.
    unsafe fn from_interface(function: &'static str, state: &cpb_group_state) -> Result<Self, Violation> {
        Ok(Self {
            epoch: state.epoch,
            number: state.group_state_number,
            application_data_hash: application_data_hash_bytes(function, &state.application_data_hash)?,
            // SAFETY: lent by the call that just returned.
            group_name: unsafe { copy_bytes(function, &state.group_name) }?,
            line_count: state.line_count,
            max_session_lifetime: state.max_session_lifetime,
        })
    }
}

impl ShownLine {
    /// # Safety
    ///
    /// `line` was filled by the library in the call that just returned.
    unsafe fn from_interface(function: &'static str, line: &cpb_group_state_line) -> Result<Self, Violation> {
        Ok(Self {
            device: key_reference_bytes(function, &line.device)?,
            // SAFETY: lent by the call that just returned.
            display_name: unsafe { copy_bytes(function, &line.display_name) }?,
            is_host: line.is_host,
        })
    }
}

impl AdmissionRequest {
    /// # Safety
    ///
    /// `request` was filled by the library in the call that just returned.
    unsafe fn from_interface(function: &'static str, request: &cpb_admission_request) -> Result<Self, Violation> {
        Ok(Self {
            device: key_reference_bytes(function, &request.device)?,
            // SAFETY: lent by the call that just returned.
            device_key: unsafe { copy_bytes(function, &request.device_key) }?,
            // SAFETY: lent by the call that just returned.
            proposed_display_name: unsafe { copy_bytes(function, &request.proposed_display_name) }?,
            // SAFETY: lent by the call that just returned.
            code_number: unsafe { copy_bytes(function, &request.code_number) }?,
            // SAFETY: lent by the call that just returned.
            code_note: unsafe { copy_bytes(function, &request.code_note) }?,
        })
    }
}
