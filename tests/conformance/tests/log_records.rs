// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The weight of the log records of a core and the diagnostics mode they are made in (api.md 9.2, 9.3;
//! `cpb_log_level`).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{group_with_members, settle_network, step_ok};
use cpb_conformance::observe::required;
use cpb_conformance::runs::member_at;
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::LogRecord;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_diagnostics_mode, cpb_log_level, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4c4f_475f_5245_4353;
/// One group member beside the host.
const ONE_MEMBER: usize = 1;
/// A message too short to have a header (format 3.5).
const NO_MESSAGE: &[u8] = &[0];
/// The address it comes from.
const STRANGER: &[u8] = b"stranger";
/// The number of a store request the core did not make.
const NO_STORE: u32 = u32::MAX;
/// No code of the platform.
const NO_PLATFORM_CODE: i32 = 0;

/// Whether one of `logs` has the status and the level.
fn logged(logs: &[LogRecord], status: cpb_status, level: cpb_log_level) -> bool {
    logs.iter().any(|log| log.status == status && log.level == level)
}

/// A group member in release and in debug mode discards a message, refuses a call and begins a session.
/// The discarded message gives a record of level `CPB_LOG_NOTICE` and the refused call one of
/// `CPB_LOG_ERROR`, each with the status the call returned; the steps of the session give records of level
/// `CPB_LOG_DEBUG` in debug mode and none in release mode. Every record names the mode it was made in.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_log_gives_each_record_its_level_and_mode() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/log_records.rs::the_log_gives_each_record_its_level_and_mode";
    let mut failed = Vec::new();
    for mode in [cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE, cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
        let device = member_at(&group, 0)?.device;
        let participant = Participant::Device(device);
        let set = world.core_command(device, "cpb_core_set_diagnostics_mode", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_set_diagnostics_mode(core, mode) }
        })?;
        step_ok(&world, TEST, "api.md 9.3", set)?;
        let mark = world.mark();
        let discarded = world.inject(participant, STRANGER, NO_MESSAGE.to_vec())?;
        let refused = world.core_command(device, "cpb_core_confirm_store", |core| {
            // SAFETY: the core is live.
            unsafe { cpb_sys::cpb_core_confirm_store(core, NO_STORE, cpb_status::CPB_STATUS_OK, NO_PLATFORM_CODE) }
        })?;
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1, 4.3", call)?;
        settle_network(&mut world, TEST)?;
        let logs: Vec<LogRecord> = world.logs_since(participant, mark).into_iter().cloned().collect();
        let noticed = logged(&logs, cpb_status::CPB_STATUS_DISCARDED, cpb_log_level::CPB_LOG_NOTICE);
        let erred = logged(&logs, refused.status, cpb_log_level::CPB_LOG_ERROR);
        let steps = logs.iter().filter(|log| log.level == cpb_log_level::CPB_LOG_DEBUG).count();
        let is_debug = mode == cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG;
        let in_its_mode = logs.iter().all(|log| log.diagnostics == mode);
        let expected = "a discarded message gives a log record of level CPB_LOG_NOTICE with CPB_STATUS_DISCARDED, and a \
                        refused call one of level CPB_LOG_ERROR with its status; records of level CPB_LOG_DEBUG come \
                        in debug mode and not in release mode; each record names the mode it was made in";
        let observed = format!(
            "{mode:?}: message {:?}, logged as notice {noticed}; second call {:?}, logged as error {erred}; {steps} \
             records of level CPB_LOG_DEBUG among {}; all in that mode {in_its_mode}",
            discarded.status,
            refused.status,
            logs.len()
        );
        let held = discarded.status == cpb_status::CPB_STATUS_DISCARDED
            && !refused.is_ok()
            && noticed
            && erred
            && (steps > 0) == is_debug
            && in_its_mode;
        let claim = required(TEST, &[], "api.md 4.1, 9.2, 9.3; cpb_log_level, cpb_log_record", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
