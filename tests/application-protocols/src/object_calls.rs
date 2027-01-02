// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The calls of Object Transfer and of application data in `include/cpb_application_protocols.h`, with
//! everything the library lends copied out of it.

use std::ffi::{CString, c_char};

use cpb_application_protocols_sys::{
    self as sys, cpb_application_data, cpb_application_data_entry, cpb_application_data_state, cpb_exchange_id,
    cpb_object_hash, cpb_object_hasher, cpb_object_offer, cpb_object_offer_answer, cpb_object_operation,
    cpb_object_reading, cpb_object_reading_state, cpb_object_reading_step, cpb_object_reading_step_kind,
    cpb_object_request, cpb_object_result, cpb_protocols_event, cpb_protocols_event_detail, cpb_protocols_event_kind,
    cpb_protocols_exchange_ended, cpb_protocols_status,
};
use cpb_conformance::Failure;
use cpb_conformance::observe::suite_lengths;
use cpb_simulator::device::struct_size;
use cpb_simulator::interface::copy_bytes;
use cpb_simulator::memory::Memory;
use cpb_sys::{cpb_bytes, cpb_cipher_suite};

use crate::messages::ExchangeId;
use crate::objects::{ApplicationData, DataEntry, MAX_APPLICATION_DATA_LENGTH};
use crate::protocols::{Detail, Ended, ProtocolsEvent};
use crate::stand::{OK, Stand, key_reference, pointer_to, suite_of_the_run};

type Status = cpb_protocols_status;

/// What a buffer holds before a call that writes to it.
const UNWRITTEN: u8 = 0xFF;

/// Bytes the library lends, copied.
fn copied(function: &'static str, lent: &cpb_bytes) -> Result<Vec<u8>, Failure> {
    // SAFETY: lent by the call that just returned, or empty as it was before it.
    unsafe { copy_bytes(function, lent) }.map_err(|violation| Failure::from(violation.to_string()))
}

/// The length of the hash of the cipher suite of every test of this package.
///
/// # Errors
///
/// The library supports no cipher suite.
pub fn hash_length() -> Result<usize, Failure> {
    let lengths = suite_lengths(suite_of_the_run()?).ok_or("the library gives no lengths of its cipher suite")?;
    Ok(lengths.hash.try_into().map_err(|_| "a hash longer than memory")?)
}

/// An object hash as the library takes it: cut to the longest one.
#[must_use]
pub fn lent_hash(object: &[u8]) -> cpb_object_hash {
    let mut hash = cpb_object_hash::default();
    for (place, byte) in hash.bytes.iter_mut().zip(object) {
        *place = *byte;
    }
    hash.length = u8::try_from(object.len()).unwrap_or(u8::MAX);
    hash
}

/// The bytes of an object hash the library gave.
fn hash_bytes(hash: &cpb_object_hash) -> Result<Vec<u8>, Failure> {
    let bytes = hash.bytes.get(..usize::from(hash.length));
    bytes.map(<[u8]>::to_vec).ok_or_else(|| Failure::from(format!("an object hash of {} bytes", hash.length)))
}

/// An object hash that is being computed (`cpb_object_hasher`), with its memory.
#[derive(Debug)]
pub struct Hasher {
    object: *mut cpb_object_hasher,
    memory: Memory,
}

impl Hasher {
    /// `cpb_object_hasher_init`, with memory of the size the library asks for.
    ///
    /// # Errors
    ///
    /// The status with which the library refused.
    pub fn begin(suite: cpb_cipher_suite) -> Result<Self, Status> {
        // SAFETY: the function takes nothing.
        let size = unsafe { sys::cpb_object_hasher_size() };
        let mut memory = Memory::new(size).ok_or(Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL)?;
        let mut object = std::ptr::null_mut();
        // SAFETY: the memory has the size given and lives as long as the object.
        let status = unsafe { sys::cpb_object_hasher_init(&raw mut object, memory.as_mut_ptr(), size, suite) };
        if status == OK { Ok(Self { object, memory }) } else { Err(status) }
    }

    /// `cpb_object_hasher_update`.
    pub fn take(&mut self, part: &[u8]) -> Status {
        // SAFETY: the object is live; the part is valid for the call.
        unsafe { sys::cpb_object_hasher_update(self.object, pointer_to(part), part.len()) }
    }

    /// `cpb_object_hasher_finish`: the status and the hash.
    ///
    /// # Errors
    ///
    /// The library gave a hash longer than its field.
    pub fn finish(&mut self) -> Result<(Status, Vec<u8>), Failure> {
        let mut hash = cpb_object_hash::default();
        // SAFETY: the object is live; the hash is valid for writing.
        let status = unsafe { sys::cpb_object_hasher_finish(self.object, &raw mut hash) };
        Ok((status, hash_bytes(&hash)?))
    }

    /// The bytes the library left in the memory that are not zero.
    #[must_use]
    pub fn bytes_left(&self) -> usize {
        self.memory.written_nonzero_bytes()
    }
}

/// The object hash of a content given in parts.
///
/// # Errors
///
/// A call was refused.
pub fn hash_of_parts<'a>(
    suite: cpb_cipher_suite,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, Failure> {
    let mut hasher = Hasher::begin(suite).map_err(|status| format!("cpb_object_hasher_init: {status:?}"))?;
    for part in parts {
        let status = hasher.take(part);
        if status != OK {
            return Err(Failure::from(format!("cpb_object_hasher_update: {status:?}")));
        }
    }
    let (status, hash) = hasher.finish()?;
    if status == OK { Ok(hash) } else { Err(Failure::from(format!("cpb_object_hasher_finish: {status:?}"))) }
}

/// The object hash of a content in the cipher suite of the tests, by the library, whose hash the vectors check.
///
/// # Errors
///
/// A call was refused.
pub fn object_hash(content: &[u8]) -> Result<Vec<u8>, Failure> {
    hash_of_parts(suite_of_the_run()?, [content])
}

/// `cpb_object_range_length`.
#[must_use]
pub fn range_length(data_packets: u32) -> u32 {
    // SAFETY: the function takes any number.
    unsafe { sys::cpb_object_range_length(data_packets) }
}

/// `cpb_read_object_offer_answer`.
#[must_use]
pub fn read_offer_answer(body: &[u8]) -> (Status, cpb_object_offer_answer) {
    let mut answer = cpb_object_offer_answer(0);
    // SAFETY: the body and the answer are valid for the call.
    let status = unsafe { sys::cpb_read_object_offer_answer(pointer_to(body), body.len(), &raw mut answer) };
    (status, answer)
}

/// An object a device offers.
#[derive(Clone, Copy, Debug)]
pub struct Offer<'a> {
    /// Its object hash.
    pub object: &'a [u8],
    /// Its length.
    pub object_length: u64,
    /// Its name, if it has one.
    pub name: Option<&'a str>,
    /// Its type, if it is stated.
    pub media_type: Option<&'a str>,
}

/// What `cpb_protocols_read_object_request` says of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRequest {
    /// What it asks.
    pub operation: cpb_object_operation,
    /// The object.
    pub object: Vec<u8>,
    /// The length of an offered object.
    pub object_length: u64,
    /// The name of an offered object.
    pub name: Vec<u8>,
    /// The type of an offered object.
    pub media_type: Vec<u8>,
    /// The first byte asked for.
    pub offset: u64,
    /// The most bytes of the response.
    pub longest_data: usize,
    /// How a transfer ended.
    pub result: cpb_object_result,
}

/// What came of a range (`cpb_object_reading_step`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// What came of it.
    pub kind: cpb_object_reading_step_kind,
    /// Where its bytes begin in the object.
    pub offset: u64,
    /// The bytes.
    pub data: Vec<u8>,
    /// The length of an object that is too long.
    pub object_length: u64,
    /// The code of an error.
    pub error_code: u16,
}

/// What a reading has (`cpb_object_reading_state`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadingState {
    /// The object.
    pub object: Vec<u8>,
    /// Its length, once it is known.
    pub object_length: Option<u64>,
    /// How many bytes have arrived.
    pub offset: u64,
}

/// An object that a device reads (`cpb_object_reading`), with its memory.
#[derive(Debug)]
pub struct Reading {
    object: *mut cpb_object_reading,
    memory: Memory,
}

/// A call that makes a reading in memory of a size.
type MakesReading<'a> = &'a dyn Fn(*mut *mut cpb_object_reading, *mut core::ffi::c_void, usize) -> Status;

impl Reading {
    fn make(call: MakesReading<'_>) -> Result<Self, Status> {
        // SAFETY: the function takes nothing.
        let size = unsafe { sys::cpb_object_reading_size() };
        let mut memory = Memory::new(size).ok_or(Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL)?;
        let mut object = std::ptr::null_mut();
        let status = call(&raw mut object, memory.as_mut_ptr(), size);
        if status == OK { Ok(Self { object, memory }) } else { Err(status) }
    }

    /// `cpb_object_reading_get_state`.
    ///
    /// # Errors
    ///
    /// The library refused, or gave a hash longer than its field.
    pub fn state(&self) -> Result<ReadingState, Failure> {
        let mut state =
            cpb_object_reading_state { struct_size: struct_size::<cpb_object_reading_state>(), ..Default::default() };
        // SAFETY: the reading is live; the state is valid for writing.
        let status = unsafe { sys::cpb_object_reading_get_state(self.object, &raw mut state) };
        if status != OK {
            return Err(Failure::from(format!("cpb_object_reading_get_state returned {status:?}")));
        }
        let object_length = state.object_length_known.then_some(state.object_length);
        Ok(ReadingState { object: hash_bytes(&state.object)?, object_length, offset: state.offset })
    }

    fn step(call: impl FnOnce(*mut cpb_object_reading_step) -> Status) -> Result<(Status, Step), Failure> {
        let mut step =
            cpb_object_reading_step { struct_size: struct_size::<cpb_object_reading_step>(), ..Default::default() };
        let status = call(&raw mut step);
        if status == OK && !cpb_object_reading_step_kind::ALL.contains(&step.kind) {
            return Err(Failure::from(format!("a step of the kind {:?}", step.kind)));
        }
        let (kind, offset, object_length, error_code) = (step.kind, step.offset, step.object_length, step.error_code);
        Ok((status, Step { kind, offset, data: copied("a reading", &step.data)?, object_length, error_code }))
    }

    /// `cpb_object_reading_take_stored`.
    ///
    /// # Errors
    ///
    /// The library gave something that is no step.
    pub fn take_stored(&mut self, data: &[u8]) -> Result<(Status, Step), Failure> {
        // SAFETY: the reading is live; the data and the step are valid for the call.
        Self::step(|step| unsafe {
            sys::cpb_object_reading_take_stored(self.object, pointer_to(data), data.len(), step)
        })
    }

    /// `cpb_object_reading_take` of an event that the protocols gave.
    ///
    /// # Errors
    ///
    /// The event is not the end of an exchange, or the library gave something that is no step.
    pub fn take(&mut self, event: &ProtocolsEvent) -> Result<(Status, Step), Failure> {
        let Detail::Ended(ended) = &event.detail else {
            return Err(Failure::from("only the end of an exchange is given to a reading"));
        };
        let Ended { response, diagnostic, .. } = &**ended;
        let lent = |bytes: &[u8]| cpb_bytes { bytes: pointer_to(bytes), length: bytes.len() };
        let exchange_ended = cpb_protocols_exchange_ended {
            outcome: ended.outcome,
            response: lent(response),
            error_code: ended.error_code,
            execution: ended.execution,
            diagnostic: lent(diagnostic),
            ..Default::default()
        };
        let given = cpb_protocols_event {
            struct_size: struct_size::<cpb_protocols_event>(),
            kind: cpb_protocols_event_kind::CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED,
            device: key_reference(&event.device)?,
            protocol: event.protocol,
            exchange: event.exchange.into(),
            detail: cpb_protocols_event_detail { exchange_ended },
        };
        // SAFETY: the reading is live; the event, the bytes it points to and the step are valid for the call.
        Self::step(|step| unsafe { sys::cpb_object_reading_take(self.object, &raw const given, step) })
    }

    /// `cpb_object_reading_wipe`: the status and the bytes the library left that are not zero.
    pub fn wipe(&mut self) -> (Status, usize) {
        // SAFETY: the reading is live.
        let status = unsafe { sys::cpb_object_reading_wipe(self.object) };
        (status, self.memory.written_nonzero_bytes())
    }
}

/// Text for the library that ends in a NUL; text with a NUL in it cannot be given.
fn terminated(text: &[u8]) -> Result<CString, Failure> {
    CString::new(text).map_err(|error| Failure::from(error.to_string()))
}

/// The bytes of a structure the library filled, and of each of its entries.
fn copy_application_data(data: &cpb_application_data) -> Result<ApplicationData, Failure> {
    const FUNCTION: &str = "cpb_get_application_data_entry";
    let mut entries = Vec::new();
    for position in 0..=data.entry_count {
        let (status, entry) = entry_with(|entry| {
            // SAFETY: the data were just filled from bytes that live through the call; the entry is valid.
            unsafe { sys::cpb_get_application_data_entry(data, position, entry) }
        })?;
        if position == data.entry_count && status == Status::CPB_PROTOCOLS_STATUS_EMPTY {
            return Ok(ApplicationData { salt: data.salt.to_vec(), entries });
        }
        if status != OK || position == data.entry_count {
            let count = data.entry_count;
            return Err(Failure::from(format!("{FUNCTION} gave {status:?} for the position {position} of {count}")));
        }
        entries.push(entry);
    }
    Err(Failure::from(format!("{FUNCTION} gave an entry too many")))
}

fn entry_with(call: impl FnOnce(*mut cpb_application_data_entry) -> Status) -> Result<(Status, DataEntry), Failure> {
    let mut entry =
        cpb_application_data_entry { struct_size: struct_size::<cpb_application_data_entry>(), ..Default::default() };
    let status = call(&raw mut entry);
    Ok((status, (copied("an entry", &entry.name)?, copied("an entry", &entry.value)?)))
}

fn empty_application_data() -> cpb_application_data {
    cpb_application_data { struct_size: struct_size::<cpb_application_data>(), ..Default::default() }
}

/// `cpb_read_application_data` and every entry; none where the library refused.
///
/// # Errors
///
/// The entries the library gives are not as many as it says.
pub fn read_application_data(bytes: &[u8]) -> Result<(Status, Option<ApplicationData>), Failure> {
    let mut data = empty_application_data();
    // SAFETY: the bytes and the data are valid for the call.
    let status = unsafe { sys::cpb_read_application_data(pointer_to(bytes), bytes.len(), &raw mut data) };
    let read = if status == OK { Some(copy_application_data(&data)?) } else { None };
    Ok((status, read))
}

/// The value of the entry that `cpb_find_application_data_entry` gives for `name`.
///
/// # Errors
///
/// The library refused the bytes, or gave an entry of another name.
pub fn find_entry(bytes: &[u8], name: &[u8]) -> Result<(Status, Option<Vec<u8>>), Failure> {
    let (mut data, text) = (empty_application_data(), terminated(name)?);
    // SAFETY: the bytes and the data are valid for the call.
    let status = unsafe { sys::cpb_read_application_data(pointer_to(bytes), bytes.len(), &raw mut data) };
    if status != OK {
        return Err(Failure::from(format!("cpb_read_application_data returned {status:?}")));
    }
    let (status, (found, value)) = entry_with(|entry| {
        // SAFETY: the data, the name and the entry are valid for the call.
        unsafe { sys::cpb_find_application_data_entry(&raw const data, text.as_ptr(), entry) }
    })?;
    if status == OK && found != name {
        return Err(Failure::from(format!("the entry {} for the name {}", found.escape_ascii(), name.escape_ascii())));
    }
    Ok((status, (status == OK).then_some(value)))
}

/// A change of application data (`cpb_change_application_data`).
#[derive(Clone, Copy, Debug)]
pub struct DataChange<'a> {
    /// The data the group has, if any.
    pub earlier: Option<&'a [u8]>,
    /// The name of the application.
    pub name: &'a [u8],
    /// Its new value, or none to take the entry away.
    pub value: Option<&'a [u8]>,
    /// The new salt.
    pub salt: &'a [u8],
    /// The size of the buffer.
    pub capacity: usize,
}

impl DataChange<'_> {
    /// Makes the change: the status, and the data where it is OK.
    ///
    /// # Errors
    ///
    /// The library says it wrote more than the buffer holds.
    pub fn write(&self) -> Result<(Status, Vec<u8>), Failure> {
        let name = terminated(self.name)?;
        let value = self.value.map(|value| cpb_bytes { bytes: pointer_to(value), length: value.len() });
        let mut buffer = vec![UNWRITTEN; self.capacity];
        let mut length = 0usize;
        let earlier = self.earlier.unwrap_or_default();
        // SAFETY: every pointer is valid for its length through the call, and the salt has the length the
        // header asks for in every test; the buffer lies apart from the rest.
        let status = unsafe {
            sys::cpb_change_application_data(
                pointer_to(earlier),
                earlier.len(),
                name.as_ptr(),
                value.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
                self.salt.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut length,
            )
        };
        if status != OK {
            return Ok((status, Vec::new()));
        }
        if length > buffer.len() {
            return Err(Failure::from(format!("{length} bytes of application data in a buffer of {}", self.capacity)));
        }
        buffer.truncate(length);
        Ok((status, buffer))
    }
}

/// Application data that the library writes entry by entry, each change with the salt `salt` gives for its
/// number.
///
/// # Errors
///
/// The library refused a change.
pub fn written_application_data(
    entries: &[(&str, &[u8])],
    salt: impl Fn(usize) -> Vec<u8>,
) -> Result<Vec<u8>, Failure> {
    let mut data: Option<Vec<u8>> = None;
    for (number, (name, value)) in entries.iter().enumerate() {
        let change = DataChange {
            earlier: data.as_deref(),
            name: name.as_bytes(),
            value: Some(value),
            salt: &salt(number),
            capacity: MAX_APPLICATION_DATA_LENGTH,
        };
        let (status, written) = change.write()?;
        if status != OK {
            return Err(Failure::from(format!("cpb_change_application_data returned {status:?} for {name}")));
        }
        data = Some(written);
    }
    Ok(data.unwrap_or_default())
}

/// What a device has of its application data: the state, and the data where it holds them.
pub type HeldData = (cpb_application_data_state, Option<ApplicationData>);

impl Stand {
    /// `cpb_protocols_send_object_offer`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface, or a text holds a NUL.
    pub fn offer(&mut self, from: usize, to: usize, offer: &Offer<'_>) -> Result<(Status, ExchangeId), Failure> {
        let recipient = key_reference(&self.reference(to)?)?;
        let text = |text: Option<&str>| text.map(|text| terminated(text.as_bytes())).transpose();
        let (name, media_type) = (text(offer.name)?, text(offer.media_type)?);
        let pointer = |text: &Option<CString>| text.as_ref().map_or(std::ptr::null::<c_char>(), |text| text.as_ptr());
        let offer = cpb_object_offer {
            struct_size: struct_size::<cpb_object_offer>(),
            object: lent_hash(offer.object),
            object_length: offer.object_length,
            name: pointer(&name),
            media_type: pointer(&media_type),
        };
        self.call_making(from, "cpb_protocols_send_object_offer", &mut |object, core, now, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_object_offer(
                    object,
                    core,
                    now,
                    &raw const recipient,
                    &raw const offer,
                    exchange,
                )
            }
        })
    }

    /// `cpb_protocols_read_object_request`.
    ///
    /// # Errors
    ///
    /// The library lent no valid bytes.
    pub fn object_request(&self, party: usize, request: u64) -> Result<(Status, ObjectRequest), Failure> {
        const FUNCTION: &str = "cpb_protocols_read_object_request";
        let mut read = cpb_object_request { struct_size: struct_size::<cpb_object_request>(), ..Default::default() };
        let status = self.protocols(party)?.call(|object, _| {
            // SAFETY: the object is live; the request is valid for writing.
            unsafe { sys::cpb_protocols_read_object_request(object, request, &raw mut read) }
        });
        let request = ObjectRequest {
            operation: read.operation,
            object: hash_bytes(&read.object)?,
            object_length: read.object_length,
            name: copied(FUNCTION, &read.name)?,
            media_type: copied(FUNCTION, &read.media_type)?,
            offset: read.offset,
            longest_data: read.longest_data,
            result: read.result,
        };
        Ok((status, request))
    }

    /// `cpb_protocols_answer_object_offer`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn answer_offer(
        &mut self,
        party: usize,
        request: u64,
        answer: cpb_object_offer_answer,
    ) -> Result<Status, Failure> {
        self.call(party, "cpb_protocols_answer_object_offer", &mut |object, core, now| {
            // SAFETY: the object and its core are live.
            unsafe { sys::cpb_protocols_answer_object_offer(object, core, now, request, answer) }
        })
    }

    /// `cpb_protocols_send_object_range`: the status, the bytes sent, and whether the offset is in the object.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_range(
        &mut self,
        party: usize,
        request: u64,
        object_length: u64,
        data: &[u8],
    ) -> Result<(Status, usize, bool), Failure> {
        let (mut sent, mut taken) = (0usize, false);
        let status = self.call(party, "cpb_protocols_send_object_range", &mut |object, core, now| {
            let (bytes, length) = (pointer_to(data), data.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_object_range(
                    object,
                    core,
                    now,
                    request,
                    object_length,
                    bytes,
                    length,
                    &raw mut sent,
                    &raw mut taken,
                )
            }
        })?;
        Ok((status, sent, taken))
    }

    /// `cpb_protocols_take_object_result`: the status, the object and how its transfer ended.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn take_result(&mut self, party: usize, request: u64) -> Result<(Status, Vec<u8>, cpb_object_result), Failure> {
        let (mut hash, mut result) = (cpb_object_hash::default(), cpb_object_result(0));
        let status = self.call(party, "cpb_protocols_take_object_result", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_take_object_result(object, core, now, request, &raw mut hash, &raw mut result) }
        })?;
        Ok((status, hash_bytes(&hash)?, result))
    }

    /// `cpb_protocols_send_object_result`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_result(
        &mut self,
        from: usize,
        to: usize,
        object: &[u8],
        result: cpb_object_result,
    ) -> Result<(Status, ExchangeId), Failure> {
        let (source, hash) = (key_reference(&self.reference(to)?)?, lent_hash(object));
        self.call_making(from, "cpb_protocols_send_object_result", &mut |object, core, now, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_object_result(
                    object,
                    core,
                    now,
                    &raw const source,
                    &raw const hash,
                    result,
                    exchange,
                )
            }
        })
    }

    /// `cpb_object_reading_init`: the reading, or the status with which the library refused.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn begin_reading(
        &self,
        party: usize,
        object: &[u8],
        greatest_length: u64,
        object_length: Option<u64>,
    ) -> Result<Result<Reading, Status>, Failure> {
        let (protocols, hash) = (self.protocols(party)?, lent_hash(object));
        let length = object_length.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        Ok(Reading::make(&|reading, memory, size| {
            // SAFETY: the protocols and their core are live; every pointer is valid for the call, and the
            // memory lives as long as the reading.
            protocols.call(|protocols, core| unsafe {
                sys::cpb_object_reading_init(
                    reading,
                    memory,
                    size,
                    protocols,
                    core,
                    &raw const hash,
                    greatest_length,
                    length,
                )
            })
        }))
    }

    /// `cpb_object_reading_init_application_data`: the reading, or the status with which the library refused.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn begin_reading_application_data(&self, party: usize) -> Result<Result<Reading, Status>, Failure> {
        let protocols = self.protocols(party)?;
        Ok(Reading::make(&|reading, memory, size| {
            // SAFETY: as in `begin_reading`.
            protocols.call(|protocols, core| unsafe {
                sys::cpb_object_reading_init_application_data(reading, memory, size, protocols, core)
            })
        }))
    }

    /// `cpb_object_reading_ask`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn ask_range(
        &mut self,
        (party, source): (usize, usize),
        reading: &mut Reading,
        length: u32,
    ) -> Result<(Status, ExchangeId), Failure> {
        let (source, asked) = (key_reference(&self.reference(source)?)?, reading.object);
        self.call_making(party, "cpb_object_reading_ask", &mut |object, core, now, exchange: *mut cpb_exchange_id| {
            // SAFETY: the reading, the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_object_reading_ask(asked, object, core, now, &raw const source, length, exchange) }
        })
    }

    /// `cpb_protocols_get_application_data_state` of a member that holds `held`.
    ///
    /// # Errors
    ///
    /// The library refused, or gave entries with a state that has none.
    pub fn application_data_state(&mut self, party: usize, held: Option<&[u8]>) -> Result<HeldData, Failure> {
        const FUNCTION: &str = "cpb_protocols_get_application_data_state";
        let (mut state, mut data) = (cpb_application_data_state(0), empty_application_data());
        let bytes = held.unwrap_or_default();
        let status = self.call(party, FUNCTION, &mut |object, core, now| {
            let (pointer, length) = (pointer_to(bytes), bytes.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_get_application_data_state(
                    object,
                    core,
                    now,
                    pointer,
                    length,
                    &raw mut state,
                    &raw mut data,
                )
            }
        })?;
        if status != OK || !cpb_application_data_state::ALL.contains(&state) {
            return Err(Failure::from(format!("{FUNCTION} returned {status:?} and {state:?}")));
        }
        if state == cpb_application_data_state::CPB_APPLICATION_DATA_RECEIVED {
            return Ok((state, Some(copy_application_data(&data)?)));
        }
        if data.entry_count != 0 || data.entries.length != 0 || data.salt.iter().any(|byte| *byte != 0) {
            return Err(Failure::from(format!("{FUNCTION} gave data with {state:?}")));
        }
        Ok((state, None))
    }
}
