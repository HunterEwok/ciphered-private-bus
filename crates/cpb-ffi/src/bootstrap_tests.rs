// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The functions of bootstrapping called as a C program calls them: a host given back from the records
//! of `crates/cpb-ffi/testdata/group-of-four.bin` and a device outside its group, on which the whole
//! bootstrapping runs, and every answer to arguments a function refuses.

#![cfg(all(feature = "suite-0x0001", feature = "key-in-library"))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

#[cfg(feature = "host")]
mod with_host;

use core::ptr::{null, null_mut};

use cpb::status::Status;

use crate::bootstrap_api::{
    AdmissionRequestFields, cpb_core_accept_bootstrapping_code, cpb_core_drop_admission_request,
    cpb_core_get_admission_request, cpb_core_issue_bootstrapping_code, cpb_core_issue_device_bootstrapping_code,
    cpb_core_revoke_bootstrapping_code, cpb_core_start_bootstrapping,
};
use crate::core_api::CoreHandle;

/// The time of the calls.
const TIME: u64 = 1_000;
/// How long a code stays open.
const VALID_SECONDS: u32 = 60;
/// A number no code has.
const NO_CODE: u32 = u32::MAX;

fn status(value: u32) -> Status {
    Status::from_value(value).unwrap()
}

/// What each function of a host gives for `core` and null pointers.
fn host_functions(core: *mut CoreHandle) -> [Status; 5] {
    // SAFETY: `core` is null or live, and every other pointer is null.
    unsafe {
        [
            cpb_core_issue_bootstrapping_code(core, TIME, VALID_SECONDS, null(), null_mut(), 0, null_mut(), null_mut()),
            cpb_core_accept_bootstrapping_code(core, TIME, VALID_SECONDS, null(), 0, null_mut()),
            cpb_core_revoke_bootstrapping_code(core, TIME, NO_CODE),
            cpb_core_get_admission_request(core, 0, null_mut()),
            cpb_core_drop_admission_request(core, null(), 0),
        ]
    }
    .map(status)
}

#[test]
fn a_function_of_a_host_answers_not_built_in_a_build_without_the_host_part() {
    let expected = if cfg!(feature = "host") { Status::InvalidArgument } else { Status::NotBuilt };
    assert_eq!(host_functions(null_mut()), [expected; 5]);
}

#[test]
fn a_function_of_a_new_device_refuses_a_null_core() {
    // SAFETY: every pointer is null.
    let answers = unsafe {
        [
            cpb_core_issue_device_bootstrapping_code(null_mut(), null_mut(), 0, null_mut()),
            cpb_core_start_bootstrapping(null_mut(), TIME, null(), 0, null(), 0),
        ]
    };
    assert_eq!(answers.map(status), [Status::InvalidArgument; 2]);
}

/// An admission request to be filled.
fn empty_request() -> AdmissionRequestFields {
    // SAFETY: plain data, whose size is set as the caller sets it.
    let mut request: AdmissionRequestFields = unsafe { core::mem::zeroed() };
    request.struct_size = u32::try_from(size_of::<AdmissionRequestFields>()).unwrap();
    request
}
