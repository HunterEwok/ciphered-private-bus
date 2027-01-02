// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The structures of `include/cpb_application_protocols.h`, field for field, and writing them into
//! the memory of the caller: zeros over the whole structure first, then each field by itself. A
//! field is written whole only when its type has no padding, so that no byte the caller can read
//! comes from the stack of the library.

use core::ffi::{c_char, c_void};
use core::num::NonZeroU16;

use cpb::device::log::MAX_HASH_LENGTH;
use cpb::status::Status;
use cpb_application_protocols::{
    APPLICATION_DATA_SALT_LENGTH, ApplicationData, ApplicationDataEntry, Cause, CodeOrigin, DeviceDescription,
    ErrorCode, ExchangeId, LogRecord, MembershipNotice, ObjectHash, ObjectOffer, ObjectReading, ObjectRequest, Outcome,
    ProtocolEntry, ProtocolEvent, ReadingStep, TransferName, Unknown,
};
use cpb_ffi::core_api::{KeyReferenceFields, LentBytes};

use crate::memory::reference;
use crate::status::{self, Failure};

/// Defines structures of the header whose fields the names of the header describe.
macro_rules! structures {
    ($($(#[$doc:meta])* $name:ident { $($field:ident: $type:ty,)* })*) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Copy, Debug)]
            #[repr(C)]
            #[allow(missing_docs, reason = "each field is the one of the same name in the header, described there")]
            pub(crate) struct $name {
                $(pub(crate) $field: $type,)*
            }
        )*
    };
}

structures! {
    /// `cpb_exchange_id`.
    ExchangeIdFields {
        boot_count: u32,
        exchange_number: u32,
    }

    /// `cpb_transfer_name`.
    TransferNameFields {
        boot_count: u32,
        group_state_number: u32,
        transfer_number: u32,
    }

    /// `cpb_protocols_limits`.
    LimitsFields {
        max_exchanges: u32,
        longest_request_sent: u32,
        max_outgoing_messages: u32,
        longest_message_sent: u32,
        max_incoming_messages: u32,
        longest_message_taken: u32,
        max_messages_per_sender: u32,
        max_request_records: u32,
        max_request_sources: u32,
        max_remembered_transfers: u32,
        max_protocols: u32,
        max_exceptions: u32,
        max_log_records: u32,
    }

    /// `cpb_protocols_config`.
    ConfigFields {
        struct_size: u32,
        limits: LimitsFields,
        max_open_transfers: u32,
        receive_window: u32,
    }

    /// `cpb_protocol_definition`.
    DefinitionFields {
        struct_size: u32,
        number: u16,
        form: u32,
        private_name: *const c_char,
        longest_request: u32,
        longest_response: u32,
        mode: u32,
        mode_of_request: Option<ModeOfRequestFunction>,
        mode_context: *mut c_void,
        notifications: u32,
        longest_notification: u32,
        longest_transfer: u32,
    }

    /// `cpb_exchange_cause`.
    CauseFields {
        kind: u32,
        end_reason: u32,
        core_status: u32,
    }

    /// `cpb_unknown_outcome`.
    UnknownFields {
        struct_size: u32,
        copies: u32,
        cause: CauseFields,
    }

    /// `cpb_device_description`.
    DescriptionFields {
        manufacturer: LentBytes,
        model: LentBytes,
        software_version: LentBytes,
        entries: LentBytes,
        entry_count: u32,
        appearance: u16,
        os_name: LentBytes,
        os_version: LentBytes,
    }

    /// `cpb_protocol_entry`.
    EntryFields {
        struct_size: u32,
        number: u16,
        max_transfer_length: u32,
        private_name: LentBytes,
    }

    /// `cpb_protocols_exchange_ended`.
    ExchangeEndedFields {
        outcome: u32,
        cause: CauseFields,
        response: LentBytes,
        round_trip_time_known: bool,
        round_trip_time: u64,
        description: DescriptionFields,
        receipt: u32,
        error_code: u16,
        execution: u32,
        diagnostic: LentBytes,
    }

    /// `cpb_protocols_request`.
    RequestFields {
        request: u64,
        mode: u32,
        max_response_length: u32,
        body: LentBytes,
    }

    /// `cpb_protocols_notification`.
    NotificationFields {
        body: LentBytes,
    }

    /// `cpb_protocols_event`.
    ProtocolsEventFields {
        struct_size: u32,
        kind: u32,
        device: KeyReferenceFields,
        protocol: u16,
        exchange: ExchangeIdFields,
        detail: ProtocolsEventDetail,
    }

    /// `cpb_object_hash`.
    ObjectHashFields {
        length: u8,
        bytes: [u8; MAX_HASH_LENGTH],
    }

    /// `cpb_object_offer`.
    ObjectOfferFields {
        struct_size: u32,
        object: ObjectHashFields,
        object_length: u64,
        name: *const c_char,
        media_type: *const c_char,
    }

    /// `cpb_object_request`.
    ObjectRequestFields {
        struct_size: u32,
        operation: u32,
        object: ObjectHashFields,
        object_length: u64,
        name: LentBytes,
        media_type: LentBytes,
        offset: u64,
        longest_data: usize,
        result: u32,
    }

    /// `cpb_object_reading_state`.
    ReadingStateFields {
        struct_size: u32,
        object: ObjectHashFields,
        object_length_known: bool,
        object_length: u64,
        offset: u64,
    }

    /// `cpb_object_reading_step`.
    ReadingStepFields {
        struct_size: u32,
        kind: u32,
        offset: u64,
        data: LentBytes,
        object_length: u64,
        error_code: u16,
    }

    /// `cpb_application_data`.
    ApplicationDataFields {
        struct_size: u32,
        salt: [u8; APPLICATION_DATA_SALT_LENGTH],
        entries: LentBytes,
        entry_count: u32,
    }

    /// `cpb_application_data_entry`.
    ApplicationDataEntryFields {
        struct_size: u32,
        name: LentBytes,
        value: LentBytes,
    }

    /// `cpb_membership_host_config`.
    MembershipHostConfigFields {
        struct_size: u32,
        max_members: u32,
        max_admission_requests: u32,
        code_seconds: u32,
        suspend_leaving_members: bool,
    }

    /// `cpb_code_origin`.
    CodeOriginFields {
        struct_size: u32,
        member: KeyReferenceFields,
        means: u32,
    }

    /// `cpb_membership_notice`.
    MembershipNoticeFields {
        struct_size: u32,
        kind: u32,
        member: KeyReferenceFields,
    }

    /// `cpb_protocols_log_record`.
    ProtocolsLogRecordFields {
        struct_size: u32,
        cause: u32,
        device: KeyReferenceFields,
        protocol: u16,
        exchange_known: bool,
        exchange: ExchangeIdFields,
        error_code: u16,
        core_status: u32,
        time: u64,
        dropped_before: u32,
    }
}

/// `cpb_mode_of_request`.
pub(crate) type ModeOfRequestFunction = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u32;

/// `cpb_protocols_event_detail`: the member the kind of the event names.
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) union ProtocolsEventDetail {
    /// `exchange_ended`.
    pub(crate) exchange_ended: ExchangeEndedFields,
    /// `request`.
    pub(crate) request: RequestFields,
    /// `notification`.
    pub(crate) notification: NotificationFields,
    /// `description`.
    pub(crate) description: DescriptionFields,
}

impl core::fmt::Debug for ProtocolsEventDetail {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("ProtocolsEventDetail")
    }
}

impl From<ExchangeId> for ExchangeIdFields {
    fn from(exchange: ExchangeId) -> Self {
        Self { boot_count: exchange.boot_count, exchange_number: exchange.exchange_number }
    }
}

impl From<ExchangeIdFields> for ExchangeId {
    fn from(fields: ExchangeIdFields) -> Self {
        Self { boot_count: fields.boot_count, exchange_number: fields.exchange_number }
    }
}

impl From<TransferName> for TransferNameFields {
    fn from(name: TransferName) -> Self {
        Self {
            boot_count: name.boot_count,
            group_state_number: name.group_state_number,
            transfer_number: name.transfer_number,
        }
    }
}

impl From<TransferNameFields> for TransferName {
    fn from(fields: TransferNameFields) -> Self {
        Self {
            boot_count: fields.boot_count,
            group_state_number: fields.group_state_number,
            transfer_number: fields.transfer_number,
        }
    }
}

impl From<&ObjectHash> for ObjectHashFields {
    fn from(object: &ObjectHash) -> Self {
        let mut bytes = [0; MAX_HASH_LENGTH];
        for (place, byte) in bytes.iter_mut().zip(object.as_bytes()) {
            *place = *byte;
        }
        Self { length: u8::try_from(object.as_bytes().len()).unwrap_or(0), bytes }
    }
}

impl From<Option<Cause>> for CauseFields {
    fn from(cause: Option<Cause>) -> Self {
        let end_reason = match cause {
            Some(Cause::RequestCut(reason) | Cause::ResponseCut(reason)) => reason.value(),
            _ => 0,
        };
        let core_status = match cause {
            Some(Cause::RequestRefused(status)) => status,
            _ => Status::Ok,
        };
        Self { kind: status::cause_kind(cause), end_reason, core_status: core_status.value() }
    }
}

/// The bytes the library lends, null when there are none.
pub(crate) const fn lent(bytes: &[u8]) -> LentBytes {
    LentBytes { bytes: if bytes.is_empty() { core::ptr::null() } else { bytes.as_ptr() }, length: bytes.len() }
}

/// A type with no padding: written whole, each byte it covers is a byte of its value.
pub(crate) trait NoPadding: Copy {}

macro_rules! no_padding {
    ($($type:ty = $size:expr;)*) => {
        $(
            impl NoPadding for $type {}
            const _: () = assert!(size_of::<$type>() == $size, "the structure is its fields and nothing more");
        )*
    };
}

no_padding! {
    u8 = 1;
    bool = 1;
    u16 = 2;
    u32 = 4;
    u64 = 8;
    usize = size_of::<*const u8>();
    LentBytes = size_of::<[usize; 2]>();
    KeyReferenceFields = 1 + MAX_HASH_LENGTH;
    ObjectHashFields = 1 + MAX_HASH_LENGTH;
    [u8; APPLICATION_DATA_SALT_LENGTH] = APPLICATION_DATA_SALT_LENGTH;
    ExchangeIdFields = size_of::<[u32; 2]>();
    TransferNameFields = size_of::<[u32; 3]>();
    CauseFields = size_of::<[u32; 3]>();
}

/// Writes `value` into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for a write of a `T`.
#[allow(unsafe_code, reason = "writes a field of a structure the caller passes")]
pub(crate) unsafe fn put<T: NoPadding>(place: *mut T, value: T) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe { place.write(value) };
}

/// Writes zeros over a structure of the caller and then its `struct_size` again.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `T`, whose first field is `struct_size`.
#[allow(unsafe_code, reason = "writes a structure the caller passes")]
unsafe fn clear<T>(place: *mut T, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        place.write_bytes(0, 1);
        put(place.cast::<u32>(), struct_size);
    }
}

/// `put_fields!(place, { field: value, ... })` writes values into fields of `*place`.
///
/// Used in an unsafe block, where `place` is aligned and valid for writes of the structure.
macro_rules! put_fields {
    ($place:expr, { $($field:ident: $value:expr),* $(,)? }) => {{
        let place = $place;
        $( put(&raw mut (*place).$field, $value); )*
    }};
}

/// `CPB_APPEARANCE_NOT_STATED`.
const APPEARANCE_NOT_STATED: u16 = 0;

/// Writes a description into `place`, which holds zeros.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_device_description`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_description(place: *mut DescriptionFields, description: &DeviceDescription<'_>) {
    let entries = description.protocols();
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        put_fields!(place, {
            manufacturer: lent(description.texts.manufacturer.as_bytes()),
            model: lent(description.texts.model.as_bytes()),
            software_version: lent(description.texts.software_version.as_bytes()),
            entries: lent(entries.as_bytes()),
            entry_count: u32::try_from(entries.count()).unwrap_or(u32::MAX),
            appearance: description.kind.appearance.map_or(APPEARANCE_NOT_STATED, NonZeroU16::get),
            os_name: lent(description.kind.os_name.as_bytes()),
            os_version: lent(description.kind.os_version.as_bytes()),
        });
    }
}

/// The kinds of `cpb_protocols_event_kind`.
pub(crate) const EVENT_EXCHANGE_ENDED: u32 = 1;
const EVENT_REQUEST: u32 = 2;
const EVENT_NOTIFICATION: u32 = 3;
const EVENT_DESCRIPTION: u32 = 4;

/// The outcomes of `cpb_exchange_outcome`.
pub(crate) const OUTCOME_RESPONSE: u32 = 1;
const OUTCOME_ECHO: u32 = 2;
const OUTCOME_DESCRIPTION: u32 = 3;
const OUTCOME_RECEIPT: u32 = 4;
pub(crate) const OUTCOME_ERROR: u32 = 5;
const OUTCOME_NOT_UNDERSTOOD: u32 = 6;

/// Writes the outcome of an exchange into `place`, which holds zeros.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_protocols_exchange_ended`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
unsafe fn write_outcome(place: *mut ExchangeEndedFields, outcome: &Outcome<'_>, cause: Option<Cause>) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        put_fields!(place, { cause: CauseFields::from(cause) });
        match outcome {
            Outcome::Response(body) => put_fields!(place, { outcome: OUTCOME_RESPONSE, response: lent(body) }),
            Outcome::Echo { round_trip_time } => put_fields!(place, {
                outcome: OUTCOME_ECHO,
                round_trip_time_known: round_trip_time.is_some(),
                round_trip_time: round_trip_time.unwrap_or(0),
            }),
            Outcome::Description(description) => {
                put_fields!(place, { outcome: OUTCOME_DESCRIPTION });
                write_description(&raw mut (*place).description, description);
            }
            Outcome::Receipt(receipt) => {
                put_fields!(place, { outcome: OUTCOME_RECEIPT, receipt: status::receipt(*receipt) });
            }
            Outcome::Error { code, execution, diagnostic } => put_fields!(place, {
                outcome: OUTCOME_ERROR,
                error_code: code.value(),
                execution: status::execution(*execution),
                diagnostic: lent(diagnostic.as_bytes()),
            }),
            Outcome::NotUnderstood => put_fields!(place, { outcome: OUTCOME_NOT_UNDERSTOOD }),
        }
    }
}

/// Writes an event into `place`, with the caller's `struct_size`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_protocols_event`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_event(place: *mut ProtocolsEventFields, event: &ProtocolEvent<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`; each member written lies inside `place`,
    // and it is the one the kind names.
    unsafe {
        clear(place, struct_size);
        let detail = &raw mut (*place).detail;
        let (kind, device, protocol, exchange) = match event {
            ProtocolEvent::ExchangeEnded { exchange, device, protocol, outcome, cause } => {
                write_outcome(&raw mut (*detail).exchange_ended, outcome, *cause);
                (EVENT_EXCHANGE_ENDED, device, *protocol, *exchange)
            }
            ProtocolEvent::Request { request, device, protocol, exchange, mode, max_response_length, body } => {
                put_fields!(&raw mut (*detail).request, {
                    request: request.value(),
                    mode: status::request_mode(*mode),
                    max_response_length: *max_response_length,
                    body: lent(body),
                });
                (EVENT_REQUEST, device, *protocol, *exchange)
            }
            ProtocolEvent::Notification { device, protocol, exchange, body } => {
                put_fields!(&raw mut (*detail).notification, { body: lent(body) });
                (EVENT_NOTIFICATION, device, *protocol, *exchange)
            }
            ProtocolEvent::Description { device, exchange, description } => {
                write_description(&raw mut (*detail).description, description);
                (EVENT_DESCRIPTION, device, cpb_application_protocols::DEVICE_DESCRIPTION, *exchange)
            }
        };
        put_fields!(place, {
            kind: kind,
            device: KeyReferenceFields::from(device),
            protocol: protocol,
            exchange: exchange.into(),
        });
    }
}

/// Writes a log record into `place`, with the caller's `struct_size`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_protocols_log_record`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_log_record(place: *mut ProtocolsLogRecordFields, record: &LogRecord, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, {
            cause: status::log_cause(record.cause),
            device: KeyReferenceFields::from(&record.device),
            protocol: record.protocol,
            exchange_known: record.exchange.is_some(),
            error_code: record.code.map_or(0, ErrorCode::value),
            core_status: record.status.unwrap_or(Status::Ok).value(),
            time: record.time,
            dropped_before: record.dropped_before,
        });
        if let Some(exchange) = record.exchange {
            put_fields!(place, { exchange: exchange.into() });
        }
    }
}

/// The log record that the caller passes, each field read by itself: a record that the caller made may
/// hold bytes never written.
///
/// # Safety
///
/// `place` is aligned and points to a `cpb_protocols_log_record`.
#[allow(unsafe_code, reason = "reads the fields of a structure the caller passes")]
pub(crate) unsafe fn log_record_of(place: *const ProtocolsLogRecordFields) -> Result<LogRecord, Failure> {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        let core_status = Status::from_value((*place).core_status).ok_or(Failure::ARGUMENT)?;
        let error_code = (*place).error_code;
        Ok(LogRecord {
            cause: status::log_cause_of((*place).cause).ok_or(Failure::ARGUMENT)?,
            device: reference(&raw const (*place).device)?,
            protocol: (*place).protocol,
            exchange: (*place).exchange_known.then(|| (&raw const (*place).exchange).read().into()),
            code: (error_code != 0).then(|| ErrorCode::new(error_code)),
            status: (core_status != Status::Ok).then_some(core_status),
            time: (*place).time,
            dropped_before: (*place).dropped_before,
        })
    }
}

/// Writes what is known of an exchange without an outcome into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_unknown_outcome`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_unknown(place: *mut UnknownFields, unknown: &Unknown, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, { copies: unknown.copies, cause: CauseFields::from(unknown.cause) });
    }
}

/// Writes an entry of a description into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_protocol_entry`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_entry(place: *mut EntryFields, entry: &ProtocolEntry<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, {
            number: entry.number,
            max_transfer_length: entry.max_transfer_length.unwrap_or(0),
            private_name: lent(entry.private_name.as_bytes()),
        });
    }
}

/// The values of `cpb_object_operation`.
pub(crate) const OBJECT_OPERATION_OFFER: u32 = 1;
pub(crate) const OBJECT_OPERATION_READ: u32 = 2;
pub(crate) const OBJECT_OPERATION_RESULT: u32 = 3;

/// Writes a request of Object Transfer into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_object_request`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_object_request(
    place: *mut ObjectRequestFields,
    request: &ObjectRequest<'_>,
    struct_size: u32,
) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        match request {
            ObjectRequest::Offer(ObjectOffer { object, object_length, name, media_type }) => put_fields!(place, {
                operation: OBJECT_OPERATION_OFFER,
                object: ObjectHashFields::from(object),
                object_length: *object_length,
                name: lent(name.as_bytes()),
                media_type: lent(media_type.as_bytes()),
            }),
            ObjectRequest::Read { object, offset, longest_data } => put_fields!(place, {
                operation: OBJECT_OPERATION_READ,
                object: ObjectHashFields::from(object),
                offset: *offset,
                longest_data: *longest_data,
            }),
            ObjectRequest::Result { object, result } => put_fields!(place, {
                operation: OBJECT_OPERATION_RESULT,
                object: ObjectHashFields::from(object),
                result: u32::from(result.value()),
            }),
        }
    }
}

/// Writes what a reading has of its object into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_object_reading_state`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_reading_state(place: *mut ReadingStateFields, reading: &ObjectReading, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, {
            object: ObjectHashFields::from(reading.object()),
            object_length_known: reading.object_length().is_some(),
            object_length: reading.object_length().unwrap_or(0),
            offset: reading.offset(),
        });
    }
}

/// The values of `cpb_object_reading_step_kind`.
pub(crate) const READING_OTHER_EXCHANGE: u32 = 1;
pub(crate) const READING_PART: u32 = 2;
pub(crate) const READING_WHOLE: u32 = 3;
pub(crate) const READING_MISMATCH: u32 = 4;
pub(crate) const READING_TOO_LONG: u32 = 5;
pub(crate) const READING_REFUSED: u32 = 6;
pub(crate) const READING_NOT_UNDERSTOOD: u32 = 7;

/// Writes what came of a range into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_object_reading_step`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_reading_step(place: *mut ReadingStepFields, step: ReadingStep<'_>, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        match step {
            ReadingStep::OfAnotherExchange => put_fields!(place, { kind: READING_OTHER_EXCHANGE }),
            ReadingStep::Part { offset, data } => {
                put_fields!(place, { kind: READING_PART, offset: offset, data: lent(data) });
            }
            ReadingStep::Whole { offset, data } => {
                put_fields!(place, { kind: READING_WHOLE, offset: offset, data: lent(data) });
            }
            ReadingStep::Mismatch => put_fields!(place, { kind: READING_MISMATCH }),
            ReadingStep::TooLong { object_length } => {
                put_fields!(place, { kind: READING_TOO_LONG, object_length: object_length });
            }
            ReadingStep::Refused(code) => put_fields!(place, { kind: READING_REFUSED, error_code: code.value() }),
            ReadingStep::NotUnderstood => put_fields!(place, { kind: READING_NOT_UNDERSTOOD }),
        }
    }
}

/// Writes application data into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_application_data`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_application_data(
    place: *mut ApplicationDataFields,
    data: &ApplicationData<'_>,
    struct_size: u32,
) {
    let entries = data.entries();
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, {
            salt: *data.salt(),
            entries: lent(entries.as_bytes()),
            entry_count: u32::try_from(entries.count()).unwrap_or(u32::MAX),
        });
    }
}

/// Writes an entry of application data into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_application_data_entry`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_application_data_entry(
    place: *mut ApplicationDataEntryFields,
    entry: &ApplicationDataEntry<'_>,
    struct_size: u32,
) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, { name: lent(entry.name.as_bytes()), value: lent(entry.value) });
    }
}

/// Writes who brought a code into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_code_origin`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_code_origin(place: *mut CodeOriginFields, origin: &CodeOrigin, struct_size: u32) {
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, {
            member: KeyReferenceFields::from(&origin.member),
            means: status::code_means(origin.means),
        });
    }
}

/// The values of `cpb_membership_notice_kind`.
pub(crate) const NOTICE_LEAVING: u32 = 1;
pub(crate) const NOTICE_STILL_HERE: u32 = 2;

/// Writes what the application shows the group owner into `place`.
///
/// # Safety
///
/// `place` is aligned and valid for writes of a whole `cpb_membership_notice`.
#[allow(unsafe_code, reason = "writes the fields of a structure the caller passes")]
pub(crate) unsafe fn write_notice(place: *mut MembershipNoticeFields, notice: &MembershipNotice, struct_size: u32) {
    let (kind, member) = match notice {
        MembershipNotice::Leaving { member } => (NOTICE_LEAVING, member),
        MembershipNotice::StillHere { member } => (NOTICE_STILL_HERE, member),
    };
    // SAFETY: the caller keeps the contract of `# Safety`.
    unsafe {
        clear(place, struct_size);
        put_fields!(place, { kind: kind, member: KeyReferenceFields::from(member) });
    }
}
