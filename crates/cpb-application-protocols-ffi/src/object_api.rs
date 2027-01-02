// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of the header for Object Transfer (`object-transfer.md` 2 to 5).

use core::ffi::c_void;

use cpb::codec::CipherSuite;
use cpb_application_protocols::{
    ErrorCode, NotedOffer, ObjectHash, ObjectHasher, ObjectOffer, ObjectReading, OfferAnswer, Outcome,
    ProtocolDefinition, Refusal, RequestHandle, object_range_length,
};
use cpb_ffi::core_api::{CoreHandle, KeyReferenceFields};

use crate::caller_memory::{InCallerMemory, object_of, place, read_object_of, size_in_memory, wipe, wiped};
use crate::memory::{
    ProtocolsHandle, checked, given, reference, status_of, struct_size_of, text, value_of, values, with_core,
    with_protocols_read,
};
use crate::status::{Failure, object_result_of, offer_answer_of};
use crate::structures::{
    EVENT_EXCHANGE_ENDED, ExchangeIdFields, OUTCOME_ERROR, OUTCOME_RESPONSE, ObjectHashFields, ObjectOfferFields,
    ObjectRequestFields, ProtocolsEventFields, ReadingStateFields, ReadingStepFields, write_object_request,
    write_reading_state, write_reading_step,
};

/// `cpb_object_hasher`: the handle, the address of the memory. It has no fields of its own.
#[derive(Debug)]
#[repr(C)]
pub struct ObjectHasherHandle {
    _opaque: [u8; 0],
}

/// `cpb_object_reading`: the handle, the address of the memory. It has no fields of its own.
#[derive(Debug)]
#[repr(C)]
pub struct ObjectReadingHandle {
    _opaque: [u8; 0],
}

impl InCallerMemory for ObjectHasher {
    /// The bytes "CPOH".
    const LIVE_MARK: u32 = 0x4350_4F48;
}

impl InCallerMemory for ObjectReading {
    /// The bytes "CPOR".
    const LIVE_MARK: u32 = 0x4350_4F52;
}

/// The object hash of the caller: its `length` first, then only the bytes it uses.
///
/// # Safety
///
/// `place` is null or points to a `cpb_object_hash`.
#[allow(unsafe_code, reason = "reads a structure the caller passes")]
unsafe fn object_hash(place: *const ObjectHashFields) -> Result<ObjectHash, Failure> {
    const { assert!(size_of::<ObjectHashFields>() == size_of::<KeyReferenceFields>(), "the two have one form") };
    // SAFETY: the caller keeps the contract of `# Safety`; the two structures have the same fields.
    let hash = unsafe { reference(place.cast::<KeyReferenceFields>())? };
    ObjectHash::new(hash.as_bytes()).ok_or(Failure::ARGUMENT)
}

/// The work of [`cpb_object_reading_take`].
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "reads and writes the memory the caller passes")]
unsafe fn take_outcome(
    reading: *mut ObjectReadingHandle,
    event: *const ProtocolsEventFields,
    step: *mut ReadingStepFields,
) -> Result<(), Failure> {
    // SAFETY: the caller keeps the contract of the crate: the member of the detail that the kind names is
    // the one the library wrote.
    unsafe {
        let reading = object_of::<ObjectReading, _>(reading)?;
        let struct_size = struct_size_of(step)?;
        struct_size_of(event)?;
        if (*event).kind != EVENT_EXCHANGE_ENDED {
            return Err(Failure::ARGUMENT);
        }
        let ended = &raw const (*event).detail.exchange_ended;
        let outcome = match (*ended).outcome {
            OUTCOME_RESPONSE => {
                let response = (&raw const (*ended).response).read();
                Outcome::Response(values(response.bytes, response.length)?)
            }
            OUTCOME_ERROR => {
                let code = ErrorCode::new((*ended).error_code);
                Outcome::Error { code, execution: code.execution(), diagnostic: "" }
            }
            _ => Outcome::NotUnderstood,
        };
        let exchange = (&raw const (*event).exchange).read();
        write_reading_step(step, reading.take(exchange.into(), &outcome), struct_size);
    }
    Ok(())
}

/// `cpb_object_hasher_size`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_object_hasher_size() -> usize {
    size_in_memory::<ObjectHasher>()
}

/// `cpb_object_reading_size`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_object_reading_size() -> usize {
    size_in_memory::<ObjectReading>()
}

/// `cpb_object_range_length`.
#[allow(unsafe_code, reason = "the name is the one the header declares, and no other symbol has it")]
#[unsafe(no_mangle)]
pub extern "C" fn cpb_object_range_length(data_packets: u32) -> u32 {
    object_range_length(data_packets)
}

/// `cpb_object_hasher_init`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_hasher_init(
    hasher: *mut *mut ObjectHasherHandle,
    memory: *mut c_void,
    memory_size: usize,
    cipher_suite: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let hasher = checked(hasher)?;
            let suite = u16::try_from(cipher_suite).ok().and_then(CipherSuite::from_value).ok_or(Failure::ARGUMENT)?;
            hasher.write(place(memory, memory_size, ObjectHasher::new(suite)?)?);
            Ok(())
        })
    }
}

/// `cpb_object_hasher_update`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_hasher_update(
    hasher: *mut ObjectHasherHandle,
    content: *const u8,
    length: usize,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            object_of::<ObjectHasher, _>(hasher)?.update(values(content, length)?);
            Ok(())
        })
    }
}

/// `cpb_object_hasher_finish`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_hasher_finish(
    hasher: *mut ObjectHasherHandle,
    object: *mut ObjectHashFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let object = checked(object)?;
            let hash = object_of::<ObjectHasher, _>(hasher)?.finish();
            wipe::<ObjectHasher, _>(hasher)?;
            object.write(ObjectHashFields::from(&hash));
            Ok(())
        })
    }
}

/// `cpb_protocols_define_object_transfer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_define_object_transfer(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    answers: bool,
    longest_response: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            Ok(protocols.define_protocol(core, ProtocolDefinition::object_transfer(answers, longest_response))?)
        })
    }
}

/// `cpb_protocols_send_object_offer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_object_offer(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    recipient: *const KeyReferenceFields,
    offer: *const ObjectOfferFields,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            struct_size_of(offer)?;
            let offered = ObjectOffer {
                object: object_hash(&raw const (*offer).object)?,
                object_length: (*offer).object_length,
                name: text((*offer).name)?,
                media_type: text((*offer).media_type)?,
            };
            exchange.write(protocols.send_object_offer(core, now, &reference(recipient)?, &offered)?.into());
            Ok(())
        })
    }
}

/// `cpb_read_object_offer_answer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_read_object_offer_answer(body: *const u8, length: usize, answer: *mut u32) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let answer = checked(answer)?;
            answer.write(u32::from(OfferAnswer::read(values(body, length)?).ok_or(Failure::ARGUMENT)?.value()));
            Ok(())
        })
    }
}

/// `cpb_protocols_read_object_request`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_read_object_request(
    protocols: *const ProtocolsHandle,
    request: u64,
    object_request: *mut ObjectRequestFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_protocols_read(protocols, |protocols| {
            let struct_size = struct_size_of(object_request)?;
            let held = protocols.object_request(RequestHandle::new(request)).ok_or(Refusal::NotHeld)?;
            write_object_request(object_request, &held, struct_size);
            Ok(())
        })
    }
}

/// `cpb_protocols_answer_object_offer`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_answer_object_offer(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
    answer: u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let answer = offer_answer_of(answer).ok_or(Failure::ARGUMENT)?;
            protocols.answer_object_offer(core, now, RequestHandle::new(request), answer)?;
            Ok(())
        })
    }
}

/// `cpb_protocols_send_object_range`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_object_range(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
    object_length: u64,
    data: *const u8,
    length: usize,
    sent: *mut usize,
    taken: *mut bool,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let (sent, taken) = (checked(sent)?, checked(taken)?);
            let request = RequestHandle::new(request);
            let given = protocols.send_object_range(core, now, request, object_length, values(data, length)?)?;
            sent.write(given.unwrap_or(0));
            taken.write(given.is_some());
            Ok(())
        })
    }
}

/// `cpb_protocols_take_object_result`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_take_object_result(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    request: u64,
    object: *mut ObjectHashFields,
    result: *mut u32,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let (object, result) = (checked(object)?, checked(result)?);
            let (of, ended) = protocols.take_object_result(core, now, RequestHandle::new(request))?;
            object.write(ObjectHashFields::from(&of));
            result.write(u32::from(ended.value()));
            Ok(())
        })
    }
}

/// `cpb_protocols_send_object_result`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_protocols_send_object_result(
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    source: *const KeyReferenceFields,
    object: *const ObjectHashFields,
    result: u32,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let result = object_result_of(result).ok_or(Failure::ARGUMENT)?;
            let offer = NotedOffer::kept(reference(source)?, object_hash(object)?);
            exchange.write(protocols.send_object_result(core, now, &offer, result)?.into());
            Ok(())
        })
    }
}

/// `cpb_object_reading_init`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[allow(clippy::too_many_arguments, reason = "the parameters are those the header declares")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_init(
    reading: *mut *mut ObjectReadingHandle,
    memory: *mut c_void,
    memory_size: usize,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    object: *const ObjectHashFields,
    greatest_length: u64,
    object_length: *const u64,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |_, core| {
            let reading = checked(reading)?;
            let object_length = if object_length.is_null() { None } else { Some(given(object_length)?) };
            let begun = ObjectReading::new(core, object_hash(object)?, greatest_length, object_length)?;
            reading.write(place(memory, memory_size, begun)?);
            Ok(())
        })
    }
}

/// `cpb_object_reading_init_application_data`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_init_application_data(
    reading: *mut *mut ObjectReadingHandle,
    memory: *mut c_void,
    memory_size: usize,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |_, core| {
            let reading = checked(reading)?;
            let begun = ObjectReading::of_application_data(core)?.ok_or(Failure::EMPTY)?;
            reading.write(place(memory, memory_size, begun)?);
            Ok(())
        })
    }
}

/// `cpb_object_reading_get_state`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_get_state(
    reading: *const ObjectReadingHandle,
    state: *mut ReadingStateFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let struct_size = struct_size_of(state)?;
            write_reading_state(state, read_object_of::<ObjectReading, _>(reading)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_object_reading_take_stored`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_take_stored(
    reading: *mut ObjectReadingHandle,
    data: *const u8,
    length: usize,
    step: *mut ReadingStepFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        status_of(|| {
            let struct_size = struct_size_of(step)?;
            let reading = object_of::<ObjectReading, _>(reading)?;
            write_reading_step(step, reading.take_stored(values(data, length)?)?, struct_size);
            Ok(())
        })
    }
}

/// `cpb_object_reading_ask`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_ask(
    reading: *mut ObjectReadingHandle,
    protocols: *mut ProtocolsHandle,
    core: *mut CoreHandle,
    now: u64,
    source: *const KeyReferenceFields,
    length: u32,
    exchange: *mut ExchangeIdFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe {
        with_core(protocols, core, |protocols, core| {
            let exchange = checked(exchange)?;
            let reading = object_of::<ObjectReading, _>(reading)?;
            exchange.write(reading.ask(protocols, core, now, &reference(source)?, length)?.into());
            Ok(())
        })
    }
}

/// `cpb_object_reading_take`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_take(
    reading: *mut ObjectReadingHandle,
    event: *const ProtocolsEventFields,
    step: *mut ReadingStepFields,
) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { value_of(take_outcome(reading, event, step)) }
}

/// `cpb_object_reading_wipe`.
///
/// # Safety
///
/// The caller keeps the contract of the crate.
#[allow(unsafe_code, reason = "the name is the one the header declares, and it uses caller memory")]
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn cpb_object_reading_wipe(reading: *mut ObjectReadingHandle) -> u32 {
    // SAFETY: the caller keeps the contract of the crate.
    unsafe { wiped::<ObjectReading, _>(reading) }
}
