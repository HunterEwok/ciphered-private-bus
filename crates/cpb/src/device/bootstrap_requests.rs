// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The record of an admission request (format 8.5; `api.md` 8.3, A.4): what the host holds about a
//! device it bootstrapped until the group owner decides. It is no message and does not leave the
//! host.
//!
//! | Kind | Index | Form | Fields after `kind` (u16) and `form` (u16) | Length | Secret |
//! | --- | --- | --- | --- | --- | --- |
//! | `CPB_RECORD_ADMISSION_REQUEST` (19) | the slot | 1 | `cipher_suite` (u16); `order` (u32), above that of every request bootstrapped before it; `code_number`, Nh bytes; `device_key`, Nkd bytes; `proposed_display_name`, the `DisplayName` (format 5) of the bootstrap acknowledgement | 11 + Nh + Nkd + the name | no |
//!
//! The order of the requests survives a restart with the records, so that the interface gives them in
//! the order of bootstrapping (`cpb_core_get_admission_request`).

use super::config::Config;
use super::group::{close, encode_group_record, open, place, refused, with_header};
use super::names::RecordKind;
use super::records::RecordRefusal;
use crate::codec::{CipherSuite, DisplayName, Element, MAX_DISPLAY_NAME_LENGTH};
use crate::status::Status;

/// The form of `CPB_RECORD_ADMISSION_REQUEST` that this library writes.
pub(crate) const ADMISSION_REQUEST_FORM: u16 = 1;

/// The name of the record in the places of its fields.
const ADMISSION_REQUEST_RECORD: &str = "AdmissionRequestRecord";

/// Bytes of `order`.
const ORDER_LENGTH: usize = 4;
/// Bytes of the length of a `DisplayName` (format 5).
const NAME_LENGTH_FIELD: usize = 1;

/// An admission request as its record holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct AdmissionRequest<'a> {
    /// The cipher suite of the group.
    pub(crate) suite: CipherSuite,
    /// Its place in the order of bootstrapping.
    pub(crate) order: u32,
    /// The code number, Nh bytes.
    pub(crate) code_number: &'a [u8],
    /// The public key of the device, Nkd bytes.
    pub(crate) device_key: &'a [u8],
    /// The display name it proposed.
    pub(crate) proposed_display_name: DisplayName<'a>,
}

/// Bytes of the longest record of an admission request of `suite`.
#[must_use]
pub(crate) fn longest_admission_request_record(suite: CipherSuite) -> usize {
    let lengths = suite.lengths();
    with_header(
        [ORDER_LENGTH, lengths.hash, lengths.device_key, NAME_LENGTH_FIELD, MAX_DISPLAY_NAME_LENGTH]
            .into_iter()
            .fold(0, usize::saturating_add),
    )
}

/// Reads the record of an admission request whose header is checked.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite the configuration does not name;
/// `CPB_STATUS_INVALID_RECORD` for a name out of its range or a length other than that of the
/// fields.
#[doc(hidden)]
pub fn decode_admission_request<'a>(bytes: &'a [u8], config: &Config) -> Result<AdmissionRequest<'a>, RecordRefusal> {
    let record = ADMISSION_REQUEST_RECORD;
    let (mut reader, suite) = open(bytes, record, config)?;
    let lengths = suite.lengths();
    let request = AdmissionRequest {
        suite,
        order: reader.u32(place(record, "order")).map_err(refused)?,
        code_number: reader.bytes(lengths.hash, place(record, "code_number")).map_err(refused)?,
        device_key: reader.bytes(lengths.device_key, place(record, "device_key")).map_err(refused)?,
        proposed_display_name: DisplayName::read(&mut reader, suite).map_err(refused)?,
    };
    close(&reader)?;
    Ok(request)
}

/// Writes the record of `request` in its current form into the start of `out`, and returns its
/// length.
///
/// # Errors
///
/// `CPB_STATUS_INTERNAL` if `out` is too short or a field has a wrong length, which the core never
/// gives.
pub(crate) fn encode_admission_request(request: &AdmissionRequest<'_>, out: &mut [u8]) -> Result<usize, Status> {
    let record = ADMISSION_REQUEST_RECORD;
    let (suite, lengths) = (request.suite, request.suite.lengths());
    if request.code_number.len() != lengths.hash || request.device_key.len() != lengths.device_key {
        return Err(Status::Internal);
    }
    encode_group_record(
        RecordKind::AdmissionRequest,
        suite,
        &|sink| {
            sink.put(&request.order.to_be_bytes(), place(record, "order"))?;
            sink.put(request.code_number, place(record, "code_number"))?;
            sink.put(request.device_key, place(record, "device_key"))?;
            request.proposed_display_name.write(suite, sink)
        },
        out,
    )
}
