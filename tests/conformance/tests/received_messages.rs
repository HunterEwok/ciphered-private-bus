// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages a device discards (format 3.5 and 3.6, api.md 4.1): every message vector of
//! `vectors/format/` that a receiver discards is given to a started device of its cipher suite
//! from an address the device does not know. The device returns `CPB_STATUS_DISCARDED`, sends,
//! stores and tells nothing, and queues a log record that names the check the format names.
//!
//! The vectors name the rows they show; those whose message vectors this test delivers:
//!
//! Requirement: F-001
//! Requirement: F-002
//! Requirement: F-011
//! Requirement: F-012
//! Requirement: R-012
//! Requirement: R-013
//! Requirement: R-014
//! Requirement: R-020
//! Requirement: R-021
//! Requirement: R-022
//! Requirement: R-025

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs, Vector};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record, supports};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_status};

/// The seed of the runs; each suite mixes in its number.
const SEED: u64 = 0x0044_4953_4341_5244;
/// The address the attacker sends from.
const ATTACKER_ADDRESS: &[u8] = b"attacker";
/// The question this file asks of the text about the order of the checks.
const ORDER_QUESTION: &str = "fork 10 of the conformance suite: which check names a discard when a message also fails a \
                              check of the receiver's state";

/// What a device did after one message, read from the history of the run.
struct Reaction {
    status: cpb_status,
    outputs: Vec<String>,
    checks: Vec<cpb_check>,
}

fn reaction(entries: &[Entry], device: Participant, status: cpb_status) -> Reaction {
    let mut outputs = Vec::new();
    let mut checks = Vec::new();
    for entry in entries.iter().filter(|entry| entry.participant == device) {
        match &entry.happening {
            Happening::Log(log) => checks.push(log.check),
            Happening::Event(event) => outputs.push(format!("event {:?}", event.kind)),
            Happening::Sent { length, .. } => outputs.push(format!("a message of {length} bytes")),
            Happening::Stored { store_id, .. } => outputs.push(format!("store request {store_id}")),
            Happening::SignatureRequest { request_id } => outputs.push(format!("signature request {request_id}")),
            _ => {}
        }
    }
    Reaction { status, outputs, checks }
}

fn check_names(checks: &[cpb_check]) -> String {
    let names: Vec<String> =
        checks.iter().map(|check| check.name().map_or_else(|| format!("{check:?}"), str::to_owned)).collect();
    if names.is_empty() { "no log record".to_owned() } else { names.join(", ") }
}

/// The checks of one vector; gives the identifiers of those that failed.
fn check_vector(world: &World, test: &str, vector: &Vector, seen: &Reaction) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let requirements: Vec<&str> = ["F-001"].into_iter().chain(vector.requirements.iter().map(String::as_str)).collect();
    let section = format!("format {}; api.md 4.1", vector.section);
    let expected = format!(
        "{} ({}): cpb_core_receive returns CPB_STATUS_DISCARDED, and the device sends, stores and tells nothing",
        vector.id, vector.description
    );
    let claim = Claim {
        test,
        requirements: &requirements,
        section: &section,
        expected: &expected,
        strength: Strength::Required,
    };
    let observed = format!(
        "{:?}; outputs: {}",
        seen.status,
        if seen.outputs.is_empty() { "none".to_owned() } else { seen.outputs.join(", ") }
    );
    let held = seen.status == cpb_status::CPB_STATUS_DISCARDED && seen.outputs.is_empty();
    if record(world, claim, &observed, held)? == Outcome::Failed {
        failed.push(format!("{}: {observed}", vector.id));
    }

    if let VectorOutcome::Discard { check: Some(name) } = &vector.outcome {
        // Format 3.6 orders the major version before everything else; for the other checks the
        // order against the checks of the receiver's state is the question of ORDER_QUESTION.
        let strength = if name == "CPB_CHECK_MAJOR_VERSION" { Strength::Required } else { Strength::Unsettled };
        let expected = if strength == Strength::Unsettled {
            format!("{}: the log record of the discard names {name} ({ORDER_QUESTION})", vector.id)
        } else {
            format!("{}: the log record of the discard names {name}", vector.id)
        };
        let claim = Claim { test, requirements: &requirements, section: &section, expected: &expected, strength };
        let named = seen.checks.iter().any(|check| check.name() == Some(name.as_str()));
        let observed = check_names(&seen.checks);
        if record(world, claim, &observed, named)? == Outcome::Failed {
            failed.push(format!("{}: log names {observed}, not {name}", vector.id));
        }
    }
    Ok(failed)
}

fn run_suite(test: &str, suite: cpb_cipher_suite, failed: &mut Vec<String>) -> Result<(), Failure> {
    let mut world = World::new(SEED ^ u64::from(suite.0));
    let device = world.add_device("receiver", DeviceConfig::new(suite));
    let participant = Participant::Device(device);
    let started = world.start_device(device, Start { generate_key: Some(suite), ..Start::default() })?;
    let start_claim = Claim {
        test,
        requirements: &[],
        section: "api.md 3.1",
        expected: "a device of a supported cipher suite starts: every call of api.md 3.1 returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    let observed = format!("{:?}: {} returned {:?}", suite, started.function, started.status);
    if record(&world, start_claim, &observed, started.is_ok())? == Outcome::Failed {
        failed.push(observed);
        return Ok(());
    }
    let discarded = vectors::load(suite)?
        .into_iter()
        .filter(|vector| vector.read_as == ReadAs::Message && matches!(vector.outcome, VectorOutcome::Discard { .. }));
    for vector in discarded {
        let before = world.history.len();
        let call = world.inject(participant, ATTACKER_ADDRESS, vector.bytes.clone())?;
        let seen = reaction(world.history.get(before..).unwrap_or_default(), participant, call.status);
        failed.extend(check_vector(&world, test, &vector, &seen)?);
    }
    Ok(())
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn discarded_message_vectors_change_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/received_messages.rs::discarded_message_vectors_change_nothing";
    let mut failed = Vec::new();
    let supported: Vec<cpb_cipher_suite> =
        cpb_conformance::SUITES.into_iter().filter(|suite| supports(*suite).0).collect();
    if supported.is_empty() {
        failed.push("the library supports no cipher suite, so no vector was given (format 4.11)".to_owned());
    }
    for suite in supported {
        run_suite(TEST, suite, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}
