// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of open bootstrapping codes share (api.md 7.2): as many codes as a host has room for, and
//! the codes it reported closed.

use cpb_simulator::interface::EventDetail;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_status};

use crate::Failure;
use crate::group::{CODE_VALID_SECONDS, step_ok};

/// The open codes that the hosts of the tests have room for, at the most.
pub const MOST_CODES: u32 = 40;

/// The codes that `host` reported closed since `mark`, in the order it reported them: the number it gave
/// each, and why it closed.
#[must_use]
pub fn closed_codes(world: &World, host: usize, mark: usize) -> Vec<(u32, u32)> {
    world
        .events_since(Participant::Device(host), mark)
        .iter()
        .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_BOOTSTRAPPING_CODE_CLOSED)
        .filter_map(|event| match &event.detail {
            EventDetail::Bootstrapping { code_id, close_reason, .. } => Some((*code_id, *close_reason)),
            _ => None,
        })
        .collect()
}

/// Issues codes on `host` until it has no place for another; gives their numbers.
///
/// # Errors
///
/// The host refused a code for another reason, or opened more than `MOST_CODES`.
pub fn fill_with_issued_codes(world: &mut World, test: &str, host: usize) -> Result<Vec<u32>, Failure> {
    let mut issued = Vec::new();
    for _ in 0..=MOST_CODES {
        let (call, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        if call.status == cpb_status::CPB_STATUS_CAPACITY {
            return Ok(issued);
        }
        step_ok(world, test, "api.md 7.2", call)?;
        issued.push(code.code_id);
    }
    Err(Failure::from(format!("the host opened more than {MOST_CODES} codes")))
}
