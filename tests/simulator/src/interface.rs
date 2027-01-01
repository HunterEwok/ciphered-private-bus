// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What crosses `include/cpb.h`, copied out of the structures the library lends, so that it stays
//! valid after the next call (api.md 2.6), and the rules of the interface the simulator checks on
//! the way: parts in order, lengths within their arrays, strings that end.

use std::ffi::CStr;
use std::fmt;

use cpb_sys::{
    CPB_MAX_HASH_LENGTH, CPB_MAX_TRANSPORT_ADDRESS_LENGTH, cpb_application_data_hash, cpb_bytes, cpb_check,
    cpb_cipher_suite, cpb_destination, cpb_destination_kind, cpb_diagnostics_mode, cpb_event, cpb_event_kind,
    cpb_key_reference, cpb_log_level, cpb_log_record, cpb_message_kind, cpb_packet_kind, cpb_signature_request,
    cpb_signing_key, cpb_status, cpb_transport_address,
};

/// A rule of the interface that the library broke, as the simulator saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The function whose output broke it.
    pub function: &'static str,
    /// What was wrong, with the values involved.
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.function, self.detail)
    }
}

/// Copies the bytes a `cpb_bytes` lends.
///
/// # Safety
///
/// `bytes` comes from the library in the call that just returned: its pointer is valid for its
/// length or NULL with length 0 (api.md 2.6).
///
/// # Errors
///
/// The pointer is NULL and the length is not 0.
pub unsafe fn copy_bytes(function: &'static str, bytes: &cpb_bytes) -> Result<Vec<u8>, Violation> {
    if bytes.length == 0 {
        return Ok(Vec::new());
    }
    if bytes.bytes.is_null() {
        return Err(Violation {
            function,
            detail: format!("cpb_bytes of length {} with a NULL pointer", bytes.length),
        });
    }
    // SAFETY: the library lends `length` bytes at `bytes` until the next call into the object.
    Ok(unsafe { std::slice::from_raw_parts(bytes.bytes, bytes.length) }.to_vec())
}

/// What a buffer holds before a call that writes to it: no byte the calls write there, so that what
/// the library leaves out shows.
pub(crate) const UNWRITTEN: u8 = 0xff;
/// The byte that ends a string.
const NUL: u8 = 0;

/// The bytes a call that returned `CPB_STATUS_OK` wrote to `buffer`, whose length it gave.
pub(crate) fn written_bytes(function: &'static str, mut buffer: Vec<u8>, length: usize) -> Result<Vec<u8>, Violation> {
    if length > buffer.len() {
        return Err(Violation {
            function,
            detail: format!("a length of {length} bytes with CPB_STATUS_OK, in a buffer of {}", buffer.len()),
        });
    }
    buffer.truncate(length);
    Ok(buffer)
}

/// The text a call that returned `CPB_STATUS_OK` wrote to `buffer`, whose length without its NUL it
/// gave.
pub(crate) fn written_text(function: &'static str, buffer: Vec<u8>, length: usize) -> Result<String, Violation> {
    let broken = |detail: String| Violation { function, detail };
    if buffer.get(length) != Some(&NUL) {
        return Err(broken(format!("no NUL after the {length} bytes of a text, in a buffer of {}", buffer.len())));
    }
    let text = written_bytes(function, buffer, length)?;
    if text.contains(&NUL) {
        return Err(broken(format!("a NUL inside the {length} bytes of a text")));
    }
    String::from_utf8(text).map_err(|error| broken(format!("a text that is not UTF-8: {error}")))
}

/// Copies a NUL-terminated string the library lends, or gives an empty one for NULL.
///
/// # Safety
///
/// `text` is NULL or points to a NUL-terminated string the library keeps valid until the next call.
#[must_use]
pub unsafe fn copy_text(text: *const core::ffi::c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: as the caller promises.
    unsafe { CStr::from_ptr(text) }.to_string_lossy().into_owned()
}

fn bounded(function: &'static str, what: &str, length: u8, bytes: &[u8]) -> Result<Vec<u8>, Violation> {
    bytes.get(..usize::from(length)).map(<[u8]>::to_vec).ok_or_else(|| Violation {
        function,
        detail: format!("{what} has length {length}, above its array of {}", bytes.len()),
    })
}

/// The bytes of a key reference.
///
/// # Errors
///
/// Its length is above its array.
pub fn key_reference_bytes(function: &'static str, reference: &cpb_key_reference) -> Result<Vec<u8>, Violation> {
    bounded(function, "a key reference", reference.length, &reference.bytes)
}

/// The bytes of an application data hash.
///
/// # Errors
///
/// Its length is above its array.
pub fn application_data_hash_bytes(
    function: &'static str,
    hash: &cpb_application_data_hash,
) -> Result<Vec<u8>, Violation> {
    bounded(function, "an application data hash", hash.length, &hash.bytes)
}

/// The bytes of a transport address.
pub(crate) fn address_bytes(function: &'static str, address: &cpb_transport_address) -> Result<Vec<u8>, Violation> {
    bounded(function, "a transport address", address.length, &address.bytes)
}

/// A `cpb_key_reference` of these bytes, or None if they do not fit.
#[must_use]
pub fn key_reference(bytes: &[u8]) -> Option<cpb_key_reference> {
    let mut reference = cpb_key_reference::default();
    if bytes.len() > CPB_MAX_HASH_LENGTH as usize {
        return None;
    }
    reference.length = u8::try_from(bytes.len()).ok()?;
    reference.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(reference)
}

/// A `cpb_transport_address` of these bytes, or None if they do not fit.
#[must_use]
pub fn transport_address(bytes: &[u8]) -> Option<cpb_transport_address> {
    let mut address = cpb_transport_address::default();
    if bytes.len() > CPB_MAX_TRANSPORT_ADDRESS_LENGTH as usize {
        return None;
    }
    address.length = u8::try_from(bytes.len()).ok()?;
    address.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(address)
}

/// Where a message goes (api.md 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Every device the transport can reach for the group.
    AllDevices,
    /// One device by its key reference, with the address its last message came from, if any.
    Device {
        /// Its key reference.
        key_reference: Vec<u8>,
        /// The address of its last message, or empty.
        address: Vec<u8>,
    },
    /// The address the message being answered came from.
    Reply {
        /// That address.
        address: Vec<u8>,
    },
    /// The application itself, which sends the message to nobody until the group owner says so.
    Application,
}

impl Destination {
    pub(crate) fn from_interface(function: &'static str, destination: &cpb_destination) -> Result<Self, Violation> {
        match destination.kind {
            cpb_destination_kind::CPB_DESTINATION_ALL_DEVICES => Ok(Self::AllDevices),
            cpb_destination_kind::CPB_DESTINATION_DEVICE => Ok(Self::Device {
                key_reference: key_reference_bytes(function, &destination.device)?,
                address: address_bytes(function, &destination.transport_address)?,
            }),
            cpb_destination_kind::CPB_DESTINATION_REPLY => {
                Ok(Self::Reply { address: address_bytes(function, &destination.transport_address)? })
            }
            cpb_destination_kind::CPB_DESTINATION_APPLICATION => Ok(Self::Application),
            other => Err(Violation { function, detail: format!("destination kind {other:?}") }),
        }
    }
}

/// A whole message the core gave to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Where it goes.
    pub destination: Destination,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// What one call of `cpb_core_poll_transmit` gave (api.md 2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lent {
    /// The core has nothing to send.
    Nothing,
    /// A part of a message that goes on.
    Part,
    /// The last part: the message is whole.
    Whole(Transmit),
}

/// A signature the core asks of a key it does not hold: an owner key, or a device key held outside
/// the library (api.md 5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureRequest {
    /// The number to answer with.
    pub request_id: u32,
    /// The cipher suite whose algorithm signs.
    pub cipher_suite: cpb_cipher_suite,
    /// Which key signs.
    pub signing_key: cpb_signing_key,
    /// Its public key.
    pub public_key: Vec<u8>,
    /// The message kind the signature is for.
    pub message_kind: cpb_message_kind,
    /// The short English text of the purpose.
    pub purpose: String,
    /// The content to sign.
    pub signed_content: Vec<u8>,
}

impl SignatureRequest {
    /// # Safety
    ///
    /// `request` was filled by the library in the call that just returned.
    pub(crate) unsafe fn from_interface(
        function: &'static str,
        request: &cpb_signature_request,
    ) -> Result<Self, Violation> {
        Ok(Self {
            request_id: request.request_id,
            cipher_suite: request.cipher_suite,
            signing_key: request.signing_key,
            // SAFETY: lent by the call that just returned.
            public_key: unsafe { copy_bytes(function, &request.public_key) }?,
            message_kind: request.message_kind,
            // SAFETY: lent by the call that just returned.
            purpose: unsafe { copy_text(request.purpose) },
            // SAFETY: lent by the call that just returned.
            signed_content: unsafe { copy_bytes(function, &request.signed_content) }?,
        })
    }
}

/// A log record (api.md 9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// Its level.
    pub level: cpb_log_level,
    /// The status it reports.
    pub status: cpb_status,
    /// The check of the specification involved.
    pub check: cpb_check,
    /// The section of the document that states it.
    pub section: String,
    /// The message kind involved.
    pub message_kind: cpb_message_kind,
    /// The packet kind involved.
    pub packet_kind: cpb_packet_kind,
    /// The device involved, or empty.
    pub device: Vec<u8>,
    /// The transfer number involved.
    pub transfer_number: u32,
    /// The packet number involved.
    pub packet_number: u32,
    /// The code of the platform underneath.
    pub underlying_code: i32,
    /// The place in the source of the library that made it.
    pub source_location: String,
    /// How many records were dropped before this one.
    pub dropped_before: u32,
    /// The time it was made.
    pub time: u64,
    /// The diagnostics mode it was made in.
    pub diagnostics: cpb_diagnostics_mode,
}

impl LogRecord {
    /// # Safety
    ///
    /// `record` was filled by the library in the call that just returned.
    pub(crate) unsafe fn from_interface(function: &'static str, record: &cpb_log_record) -> Result<Self, Violation> {
        Ok(Self {
            level: record.level,
            status: record.status,
            check: record.check,
            // SAFETY: lent by the call that just returned.
            section: unsafe { copy_text(record.section) },
            message_kind: record.message_kind,
            packet_kind: record.packet_kind,
            device: key_reference_bytes(function, &record.device)?,
            transfer_number: record.transfer_number,
            packet_number: record.packet_number,
            underlying_code: record.underlying_code,
            // SAFETY: lent by the call that just returned.
            source_location: unsafe { copy_text(record.source_location) },
            dropped_before: record.dropped_before,
            time: record.time,
            diagnostics: record.diagnostics,
        })
    }

    /// Whether it tells a step, as a core in debug mode does at level `CPB_LOG_DEBUG` (api.md 9.3), and not
    /// what a call returned.
    #[must_use]
    pub fn is_step(&self) -> bool {
        self.level == cpb_log_level::CPB_LOG_DEBUG
    }
}

/// An event of the core (api.md 5.3, Appendix A.2), with the member of its detail that its kind
/// makes valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Its kind.
    pub kind: cpb_event_kind,
    /// The state version after it.
    pub state_version: u64,
    /// Its detail.
    pub detail: EventDetail,
}

/// The detail of an event. The simulator reads only the member of `cpb_event_detail` that the
/// description of the union names for the kind; for a kind it names none for, it reads nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventDetail {
    /// No member is named for this kind.
    None,
    /// A transfer, and what the event adds about it.
    Transfer {
        /// The device at the other end.
        peer: Vec<u8>,
        /// `cpb_transfer_direction`.
        direction: u32,
        /// The transfer number.
        transfer_number: u32,
        /// The numbers the kind gives: for an opened transfer its length, limit and protocol; for
        /// an accepted packet its number and end flag; for a writable transfer the packets and the
        /// next number; for an ended transfer the reason.
        numbers: Vec<u64>,
        /// The payload of an accepted packet.
        payload: Vec<u8>,
    },
    /// A group state or epoch.
    GroupState {
        /// The epoch.
        epoch: u16,
        /// The group state number.
        group_state_number: u32,
        /// `cpb_role`.
        role: u32,
        /// The device's own display name.
        own_display_name: Vec<u8>,
        /// The group's display name.
        group_display_name: Vec<u8>,
        /// The application data hash of the group state the core holds.
        application_data_hash: Vec<u8>,
    },
    /// One device.
    Device {
        /// Its key reference.
        device: Vec<u8>,
        /// Its display name.
        display_name: Vec<u8>,
        /// Whether it is suspended.
        suspended: bool,
    },
    /// Why the core stopped: `cpb_stop_reason`.
    Stopped {
        /// The reason.
        reason: u32,
    },
    /// A bootstrapping.
    Bootstrapping {
        /// The device.
        device: Vec<u8>,
        /// The code number.
        code_number: Vec<u8>,
        /// The proposed display name.
        proposed_display_name: Vec<u8>,
        /// The code identifier.
        code_id: u32,
        /// `cpb_code_close_reason`.
        close_reason: u32,
    },
    /// A short bootstrapping code.
    ShortCode {
        /// Failed attempts.
        failures: u32,
        /// Failed attempts in a row.
        failures_in_a_row: u32,
        /// `cpb_short_code_close_reason`.
        close_reason: u32,
    },
}

/// The member of `cpb_event_detail` each kind makes valid, from the descriptions of the union's
/// members in `docs/spec/api.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Member {
    None,
    TransferOpened,
    PacketAccepted,
    TransferWritable,
    TransferEnded,
    GroupState,
    Device,
    Stopped,
    Bootstrapping,
    ShortCode,
}

fn member_of(kind: cpb_event_kind) -> Member {
    match kind {
        cpb_event_kind::CPB_EVENT_TRANSFER_OPENED => Member::TransferOpened,
        cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED => Member::PacketAccepted,
        cpb_event_kind::CPB_EVENT_TRANSFER_WRITABLE => Member::TransferWritable,
        cpb_event_kind::CPB_EVENT_TRANSFER_ENDED => Member::TransferEnded,
        cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED
        | cpb_event_kind::CPB_EVENT_GROUP_DISPLAY_NAMES
        | cpb_event_kind::CPB_EVENT_EPOCH_CHANGED
        | cpb_event_kind::CPB_EVENT_CONFLICTING_GROUP_STATE => Member::GroupState,
        cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED
        | cpb_event_kind::CPB_EVENT_PEER_DISPLAY_NAME
        | cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED
        | cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE
        | cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED
        | cpb_event_kind::CPB_EVENT_KEY_DROPPED => Member::Device,
        cpb_event_kind::CPB_EVENT_STOPPED => Member::Stopped,
        cpb_event_kind::CPB_EVENT_BOOTSTRAPPED
        | cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD
        | cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED => Member::Bootstrapping,
        cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED | cpb_event_kind::CPB_EVENT_SHORT_CODE_WINDOW_CLOSED => {
            Member::ShortCode
        }
        _ => Member::None,
    }
}

fn transfer(
    function: &'static str,
    transfer: &cpb_sys::cpb_transfer,
    numbers: Vec<u64>,
    payload: Vec<u8>,
) -> Result<EventDetail, Violation> {
    Ok(EventDetail::Transfer {
        peer: key_reference_bytes(function, &transfer.peer)?,
        direction: transfer.direction.0,
        transfer_number: transfer.transfer_number,
        numbers,
        payload,
    })
}

/// The member of the detail that the kind of the event names (api.toml, `cpb_event_detail` and the
/// structures of its members).
///
/// # Safety
///
/// `event` was filled by the library in the call that just returned.
unsafe fn read_detail(function: &'static str, event: &cpb_event) -> Result<EventDetail, Violation> {
    let detail = &event.detail;
    let detail = match member_of(event.kind) {
        Member::None => EventDetail::None,
        Member::TransferOpened => {
            // SAFETY: the event kind names this member as the one the library filled.
            let opened = unsafe { detail.transfer_opened };
            let numbers = vec![
                u64::from(opened.max_transfer_length),
                u64::from(opened.receive_limit),
                u64::from(opened.application_protocol),
            ];
            transfer(function, &opened.transfer, numbers, Vec::new())?
        }
        Member::PacketAccepted => {
            // SAFETY: the event kind names this member as the one the library filled.
            let accepted = unsafe { detail.packet_accepted };
            let numbers = vec![u64::from(accepted.packet_number), u64::from(accepted.end_of_transfer)];
            // SAFETY: the library lent these bytes for this event, until the next call.
            let payload = unsafe { copy_bytes(function, &accepted.payload) }?;
            transfer(function, &accepted.transfer, numbers, payload)?
        }
        Member::TransferWritable => {
            // SAFETY: the event kind names this member as the one the library filled.
            let writable = unsafe { detail.transfer_writable };
            let numbers = vec![u64::from(writable.writable_packets), u64::from(writable.next_packet_number)];
            transfer(function, &writable.transfer, numbers, Vec::new())?
        }
        Member::TransferEnded => {
            // SAFETY: the event kind names this member as the one the library filled.
            let ended = unsafe { detail.transfer_ended };
            transfer(function, &ended.transfer, vec![u64::from(ended.reason.0)], Vec::new())?
        }
        Member::GroupState => {
            // SAFETY: the event kind names this member as the one the library filled.
            let state = unsafe { detail.group_state };
            EventDetail::GroupState {
                epoch: state.epoch,
                group_state_number: state.group_state_number,
                role: state.role.0,
                // SAFETY: the library lent these bytes for this event, until the next call.
                own_display_name: unsafe { copy_bytes(function, &state.own_display_name) }?,
                // SAFETY: the library lent these bytes for this event, until the next call.
                group_display_name: unsafe { copy_bytes(function, &state.group_display_name) }?,
                // SAFETY: the library lent these bytes for this event, until the next call.
                application_data_hash: unsafe { copy_bytes(function, &state.application_data_hash) }?,
            }
        }
        Member::Device => {
            // SAFETY: the event kind names this member as the one the library filled.
            let device = unsafe { detail.device };
            EventDetail::Device {
                device: key_reference_bytes(function, &device.device)?,
                // SAFETY: the library lent these bytes for this event, until the next call.
                display_name: unsafe { copy_bytes(function, &device.display_name) }?,
                suspended: device.suspended,
            }
        }
        // SAFETY: the event kind names this member as the one the library filled.
        Member::Stopped => EventDetail::Stopped { reason: unsafe { detail.stopped }.reason.0 },
        Member::Bootstrapping => {
            // SAFETY: the event kind names this member as the one the library filled.
            let bootstrapping = unsafe { detail.bootstrapping };
            EventDetail::Bootstrapping {
                device: key_reference_bytes(function, &bootstrapping.device)?,
                // SAFETY: the library lent these bytes for this event, until the next call.
                code_number: unsafe { copy_bytes(function, &bootstrapping.code_number) }?,
                // SAFETY: the library lent these bytes for this event, until the next call.
                proposed_display_name: unsafe { copy_bytes(function, &bootstrapping.proposed_display_name) }?,
                code_id: bootstrapping.code_id,
                close_reason: bootstrapping.close_reason.0,
            }
        }
        Member::ShortCode => {
            // SAFETY: the event kind names this member as the one the library filled.
            let short_code = unsafe { detail.short_code };
            EventDetail::ShortCode {
                failures: short_code.failures,
                failures_in_a_row: short_code.failures_in_a_row,
                close_reason: short_code.close_reason.0,
            }
        }
    };
    Ok(detail)
}

impl Event {
    /// # Safety
    ///
    /// `event` was filled by the library in the call that just returned.
    pub(crate) unsafe fn from_interface(function: &'static str, event: &cpb_event) -> Result<Self, Violation> {
        // SAFETY: as the caller promises.
        let detail = unsafe { read_detail(function, event) }.map_err(|violation| Violation {
            function,
            detail: format!(
                "the detail of {:?} does not read as the member the kind names: {}",
                event.kind, violation.detail
            ),
        })?;
        Ok(Self { kind: event.kind, state_version: event.state_version, detail })
    }
}

/// Puts together a message or record the library lends in parts, each with its offset and the
/// length of the whole (api.md 2.6); the parts must come in order.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    whole_length: u64,
    bytes: Vec<u8>,
    open: bool,
    fields: String,
    begins_again: bool,
}

/// One part as a poll function lends it (api.md 2.6).
pub(crate) struct Part<'a> {
    /// The length of the whole message or record.
    pub(crate) whole_length: u64,
    /// The offset of the first byte of the part.
    pub(crate) offset: u64,
    /// The bytes of the part.
    pub(crate) bytes: &'a [u8],
    /// The other fields of the output, which every part of one whole repeats unchanged: the
    /// destination of a message; the kind, index, store id, version and secret flag of a record.
    pub(crate) fields: String,
    /// The longest part the configuration allows (`max_message_part`).
    pub(crate) largest: u32,
}

impl Parts {
    /// The violation of an output, `what`, that comes before the last part of the one begun: the
    /// parts of one whole follow each other until it is complete.
    pub(crate) fn unfinished_before(&self, function: &'static str, what: &str) -> Result<(), Violation> {
        if !self.open {
            return Ok(());
        }
        Err(Violation {
            function,
            detail: format!(
                "{what} after {} of the {} bytes of a whole begun with {}",
                self.bytes.len(),
                self.whole_length,
                self.fields
            ),
        })
    }

    /// A new session began: a whole not yet complete may go on, or come again from its first byte.
    pub(crate) const fn may_begin_again(&mut self) {
        self.begins_again = self.open;
    }

    /// The bytes of a whole whose last part has not come.
    pub(crate) fn so_far(&self) -> &[u8] {
        if self.open { &self.bytes } else { &[] }
    }

    /// How many bytes came of a whole whose last part has not come.
    pub(crate) fn unfinished(&self) -> usize {
        if self.open { self.bytes.len() } else { 0 }
    }

    /// Adds a part; gives the whole once its last part has come.
    pub(crate) fn add(&mut self, function: &'static str, part: &Part<'_>) -> Result<Option<Vec<u8>>, Violation> {
        let Part { whole_length, offset, bytes, ref fields, largest } = *part;
        let begins_again = std::mem::take(&mut self.begins_again);
        let part_length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if part_length > u64::from(largest) {
            return Err(Violation {
                function,
                detail: format!("a part of {part_length} bytes, where max_message_part is {largest}"),
            });
        }
        if part_length == 0 && whole_length != 0 {
            return Err(Violation {
                function,
                detail: format!("a part of no bytes at offset {offset} of a whole of {whole_length} bytes"),
            });
        }
        if offset == 0 {
            if self.open && !begins_again {
                return Err(Violation {
                    function,
                    detail: "a new message began before the last part of the one before".into(),
                });
            }
            self.open = true;
            self.whole_length = whole_length;
            self.fields.clone_from(fields);
            self.bytes.clear();
        }
        let expected = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        if !self.open || offset != expected || whole_length != self.whole_length {
            return Err(Violation {
                function,
                detail: format!(
                    "a part at offset {offset} of a whole of {whole_length} bytes, where offset {expected} of {} was next",
                    self.whole_length
                ),
            });
        }
        if *fields != self.fields {
            return Err(Violation {
                function,
                detail: format!("a part with {fields} continues a whole begun with {}", self.fields),
            });
        }
        self.bytes.extend_from_slice(bytes);
        let length = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        if length > self.whole_length {
            return Err(Violation {
                function,
                detail: format!("parts of {length} bytes for a whole of {whole_length}"),
            });
        }
        if length == self.whole_length {
            self.open = false;
            return Ok(Some(std::mem::take(&mut self.bytes)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, Parts, UNWRITTEN, key_reference, transport_address, written_bytes, written_text};

    /// The longest part the tests of this module allow.
    const LARGEST: u32 = 4;
    /// The fields every part of the first whole repeats.
    const FIELDS: &str = "destination host";

    fn part<'bytes>(whole_length: u64, offset: u64, bytes: &'bytes [u8], fields: &str) -> Part<'bytes> {
        Part { whole_length, offset, bytes, fields: fields.into(), largest: LARGEST }
    }

    #[test]
    fn parts_in_order_make_the_whole() {
        let mut parts = Parts::default();
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert_eq!(parts.add("test", &part(5, 2, &[3, 4, 5], FIELDS)), Ok(Some(vec![1, 2, 3, 4, 5])));
        assert_eq!(parts.add("test", &part(1, 0, &[9], "another destination")), Ok(Some(vec![9])));
    }

    #[test]
    fn a_part_out_of_order_is_a_violation() {
        let mut parts = Parts::default();
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert!(parts.add("test", &part(5, 3, &[4, 5], FIELDS)).is_err());
    }

    #[test]
    fn nothing_comes_between_the_parts_of_a_whole() {
        let mut parts = Parts::default();
        assert_eq!(parts.unfinished_before("test", "nothing more"), Ok(()));
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert!(parts.unfinished_before("test", "nothing more").is_err());
        assert!(parts.add("test", &part(5, 2, &[], FIELDS)).is_err());
        assert_eq!(parts.add("test", &part(5, 2, &[3, 4, 5], FIELDS)), Ok(Some(vec![1, 2, 3, 4, 5])));
        assert_eq!(parts.unfinished_before("test", "nothing more"), Ok(()));
    }

    #[test]
    fn a_whole_begins_again_only_after_a_new_session() {
        let mut parts = Parts::default();
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)).is_err());
        parts.may_begin_again();
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert_eq!(parts.so_far(), &[1, 2]);
        assert_eq!(parts.add("test", &part(5, 2, &[3, 4, 5], FIELDS)), Ok(Some(vec![1, 2, 3, 4, 5])));
        assert!(parts.so_far().is_empty());
    }

    #[test]
    fn a_part_with_other_fields_is_a_violation() {
        let mut parts = Parts::default();
        assert_eq!(parts.add("test", &part(5, 0, &[1, 2], FIELDS)), Ok(None));
        assert!(parts.add("test", &part(5, 2, &[3, 4, 5], "destination another device")).is_err());
    }

    #[test]
    fn a_part_above_the_largest_is_a_violation() {
        let mut parts = Parts::default();
        assert!(parts.add("test", &part(5, 0, &[1, 2, 3, 4, 5], FIELDS)).is_err());
    }

    #[test]
    fn a_text_ends_with_its_nul_inside_the_buffer() {
        assert_eq!(written_text("test", b"no\0\xff".to_vec(), 2), Ok("no".to_owned()));
        assert!(written_text("test", b"no\xff\xff".to_vec(), 2).is_err());
        assert!(written_text("test", b"n\0o\0".to_vec(), 3).is_err());
        assert!(written_text("test", b"none".to_vec(), 4).is_err());
        assert!(written_text("test", b"none".to_vec(), 5).is_err());
    }

    #[test]
    fn a_length_above_the_buffer_is_a_violation() {
        assert_eq!(written_bytes("test", vec![1, 2, UNWRITTEN], 2), Ok(vec![1, 2]));
        assert!(written_bytes("test", vec![UNWRITTEN; 3], 4).is_err());
    }

    #[test]
    fn references_fit_their_arrays() {
        assert!(key_reference(&[0; 64]).is_some());
        assert!(key_reference(&[0; 65]).is_none());
        assert_eq!(transport_address(b"device-1").map(|address| address.length), Some(8));
    }
}
