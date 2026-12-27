// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages a device discards (format 3.5 and 3.6, api.md 4.1): every message vector of
//! `vectors/format/` that a receiver discards is given, from an address the device does not know,
//! to a started new device of its cipher suite, to a group member and to the host of a group of
//! that suite. The device returns `CPB_STATUS_DISCARDED`, sends, stores and tells nothing, and queues a log record
//! that names the check of reading a message the format names; a new device, which in general
//! cannot read the body of a message without the field lengths of a group's cipher suite, names
//! those of the message's own header.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::group_with_members;
use cpb_conformance::states::{message_kind, snapshot};
use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs, Vector};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record, supports};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};

/// The seed of the runs; each suite mixes in its number.
const SEED: u64 = 0x0044_4953_4341_5244;
/// The group members of the group whose member takes the vectors.
const ONE_MEMBER: usize = 1;
/// The address the attacker sends from.
const ATTACKER_ADDRESS: &[u8] = b"attacker";
/// The question this file asks of the text about the order of the checks, for a check that is not
/// one of the checks of reading a message (format 3.5).
const ORDER_QUESTION: &str = "a question the text leaves open: which check names a discard when a message also fails a \
                              check of the receiver's state";
/// The bytes of the message header before `length`: major version, minor version and kind
/// (format 3.6, `MessageHeader`).
const BYTES_BEFORE_LENGTH: usize = 3;
/// The bytes of `length` in the message header (format 3.6: `uint32 length`).
const LENGTH_BYTES: usize = 4;
/// The position of the major version in a message header (format 3.6).
const MAJOR_VERSION_BYTE: usize = 0;
/// What stands before the cipher suite value in the identifier of a vector that names one the
/// receiver does not implement, such as `cipher-suite-0x0007`.
const SUITE_IN_IDENTIFIER: &str = "cipher-suite-0x";
/// The radix of the cipher suite value in such an identifier.
const HEXADECIMAL: u32 = 16;
/// The section of a vector of a message kind the cipher suite does not define (format 4.2).
const KIND_NOT_DEFINED_IN_SUITE: &str = "4.2";

/// The device that takes the vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receiver {
    /// A new device, which holds no group: it has no cipher suite of a group to read the fields by.
    NewDevice,
    /// A group member of a group of the suite of the vectors.
    GroupMember,
    /// The host of a group of the suite of the vectors.
    Host,
}

/// Whether the `length` of the message header matches the bytes delivered after it; a packet has no
/// `length` (format 3.6, 9.1).
fn length_matches(vector: &Vector) -> bool {
    let bytes = &vector.bytes;
    if message_kind(bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET) {
        return true;
    }
    let end_of_header = BYTES_BEFORE_LENGTH + LENGTH_BYTES;
    let declared = bytes
        .get(BYTES_BEFORE_LENGTH..end_of_header)
        .and_then(|field| <[u8; LENGTH_BYTES]>::try_from(field).ok())
        .map(u32::from_be_bytes)
        .and_then(|length| usize::try_from(length).ok());
    declared.is_some_and(|length| bytes.len().checked_sub(end_of_header) == Some(length))
}

/// Whether the check a vector names is a check of the header of the message itself (format 3.6):
/// its major version is not the receiver's, its kind is no message's, or the `length` of a message
/// that has one does not match the bytes delivered. Any other check reads the body of the message,
/// a message inside it or a list in it. A kind of a message that the cipher suite does not define
/// (format 4.2) is a kind of a message all the same: a device that holds no group names no check
/// for it that is asserted.
fn checks_its_own_header(vector: &Vector, name: &str) -> bool {
    match name {
        "CPB_CHECK_UNKNOWN_KIND" => vector.section != KIND_NOT_DEFINED_IN_SUITE,
        "CPB_CHECK_MAJOR_VERSION" => vector
            .bytes
            .get(MAJOR_VERSION_BYTE)
            .is_some_and(|major| u32::from(*major) != cpb_sys::CPB_SPECIFICATION_MAJOR_VERSION),
        "CPB_CHECK_LENGTH" => !length_matches(vector),
        _ => false,
    }
}

/// Whether a vector whose identifier ends with `cipher-suite-0x<hex>` puts in the message a cipher
/// suite the library does not implement: not assigned by the format, private and not built, or
/// assigned and not built.
fn names_a_suite_not_implemented(vector: &Vector) -> bool {
    vector
        .id
        .rsplit_once(SUITE_IN_IDENTIFIER)
        .and_then(|(_, hex)| u32::from_str_radix(hex, HEXADECIMAL).ok())
        .is_some_and(|value| !supports(cpb_cipher_suite(value)).0)
}

/// How strongly the check a vector names is held to. A group member and a host name every check of
/// reading a message, those of a message inside it too, and `CPB_CHECK_CIPHER_SUITE` for a cipher
/// suite the library does not implement, before any check of their state. A suite it implements that
/// the group does not use fails a check of their state, whose order among the others is open, so its
/// name is recorded and not held to (format 3.5, 4.11; api.md A.5 "or the group does not use"). Where the vector leaves the name open (`null`), none is asserted. A
/// new device names the checks of the header of the message itself; whatever it would
/// read from the body it may discard by its state instead, since in general it cannot read the body
/// without the field lengths of a group's cipher suite, so those names are not asserted (format 3.5,
/// 3.6; api.md A.5).
///
/// The same holds for each device and a message the transport never brings, a `FullGroupState`, which goes
/// only inside a group copy (format 6.4, 11.5): it is discarded by its kind, whatever its body says.
fn name_strength(receiver: Receiver, vector: &Vector, name: &str) -> Option<Strength> {
    let is_carried_only = message_kind(&vector.bytes) == Some(cpb_message_kind::CPB_MESSAGE_FULL_GROUP_STATE);
    if (receiver == Receiver::NewDevice || is_carried_only) && !checks_its_own_header(vector, name) {
        return None;
    }
    match name {
        "CPB_CHECK_MAJOR_VERSION" | "CPB_CHECK_UNKNOWN_KIND" | "CPB_CHECK_LENGTH" | "CPB_CHECK_MALFORMED" => {
            Some(Strength::Required)
        }
        "CPB_CHECK_CIPHER_SUITE" if names_a_suite_not_implemented(vector) => Some(Strength::Required),
        _ => Some(Strength::Unsettled),
    }
}

/// What a device did after one message, read from the history of the run.
struct Reaction {
    status: cpb_status,
    outputs: Vec<String>,
    checks: Vec<cpb_check>,
    /// The section each log record names, in the order of `checks`.
    sections: Vec<String>,
}

fn reaction(entries: &[Entry], device: Participant, status: cpb_status) -> Reaction {
    let mut outputs = Vec::new();
    let mut checks = Vec::new();
    let mut sections = Vec::new();
    for entry in entries.iter().filter(|entry| entry.participant == device) {
        match &entry.happening {
            Happening::Log(log) => {
                checks.push(log.check);
                sections.push(log.section.clone());
            }
            Happening::Event(event) => outputs.push(format!("event {:?}", event.kind)),
            Happening::Sent { length, .. } => outputs.push(format!("a message of {length} bytes")),
            Happening::Stored { store_id, .. } => outputs.push(format!("store request {store_id}")),
            Happening::SignatureRequest { request_id, .. } => outputs.push(format!("signature request {request_id}")),
            _ => {}
        }
    }
    Reaction { status, outputs, checks, sections }
}

fn check_names(checks: &[cpb_check]) -> String {
    let names: Vec<String> =
        checks.iter().map(|check| check.name().map_or_else(|| format!("{check:?}"), str::to_owned)).collect();
    if names.is_empty() { "no log record".to_owned() } else { names.join(", ") }
}

/// The checks of one vector; gives the identifiers of those that failed.
fn check_vector(
    world: &World,
    test: &str,
    receiver: Receiver,
    vector: &Vector,
    seen: &Reaction,
) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let requirements: Vec<&str> = ["F-001"].into_iter().chain(vector.requirements.iter().map(String::as_str)).collect();
    let section = format!("format {}; api.md 4.1", vector.section);
    let expected = format!(
        "{} ({}): cpb_core_receive returns CPB_STATUS_DISCARDED, and the device sends, stores and tells nothing; \
         its snapshot and records stay as they were",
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

    if let VectorOutcome::Discard { check: Some(name) } = &vector.outcome
        && let Some(strength) = name_strength(receiver, vector, name)
    {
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

    let expected = format!(
        "{}: the discard queues a log record, and each log record names the section of the document that \
         states its check, such as \"format 9.10\"",
        vector.id
    );
    let log_section = "api.md 9.2, 4.1";
    let claim = Claim { test, requirements: &requirements, section: log_section, expected: &expected, ..claim };
    let observed =
        if seen.sections.is_empty() { "no log record".to_owned() } else { format!("sections {:?}", seen.sections) };
    let named_sections = !seen.sections.is_empty() && seen.sections.iter().all(|section| !section.trim().is_empty());
    if record(world, claim, &observed, named_sections)? == Outcome::Failed {
        failed.push(format!("{}: {observed}", vector.id));
    }
    Ok(failed)
}

fn run_suite(test: &str, receiver: Receiver, suite: cpb_cipher_suite, failed: &mut Vec<String>) -> Result<(), Failure> {
    let mut world = World::new(SEED ^ u64::from(suite.0));
    let device = match receiver {
        Receiver::NewDevice => {
            let device = world.add_device("receiver", DeviceConfig::new(suite));
            let started = world.start_device(device, Start { generate_key: Some(suite), ..Start::default() })?;
            let start_claim = Claim {
                test,
                requirements: &[],
                section: "api.md 3.1",
                expected: "a device of a supported cipher suite starts: every call of api.md 3.1 returns \
                           CPB_STATUS_OK",
                strength: Strength::Required,
            };
            let observed = format!("{:?}: {} returned {:?}", suite, started.function, started.status);
            if record(&world, start_claim, &observed, started.is_ok())? == Outcome::Failed {
                failed.push(observed);
                return Ok(());
            }
            device
        }
        Receiver::GroupMember => {
            let group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
            group.members.first().ok_or("the group has no member")?.device
        }
        Receiver::Host => group_with_members(&mut world, test, suite, ONE_MEMBER)?.host.device,
    };
    let participant = Participant::Device(device);
    let discarded = vectors::load(suite)?
        .into_iter()
        .filter(|vector| vector.read_as == ReadAs::Message && matches!(vector.outcome, VectorOutcome::Discard { .. }));
    for vector in discarded {
        let before = world.history.len();
        let shown_before = snapshot(&mut world, device)?;
        let call = world.inject(participant, ATTACKER_ADDRESS, vector.bytes.clone())?;
        let mut seen = reaction(world.history.get(before..).unwrap_or_default(), participant, call.status);
        if snapshot(&mut world, device)? != shown_before {
            seen.outputs.push("a change of its snapshot or records".to_owned());
        }
        failed.extend(check_vector(&world, test, receiver, &vector, &seen)?);
    }
    Ok(())
}

fn run_every_suite(test: &str, receiver: Receiver) -> Result<(), Failure> {
    let mut failed = Vec::new();
    let supported: Vec<cpb_cipher_suite> =
        cpb_conformance::SUITES.into_iter().filter(|suite| supports(*suite).0).collect();
    if supported.is_empty() {
        failed.push("the library supports no cipher suite, so no vector was given (format 4.11)".to_owned());
    }
    for suite in supported {
        run_suite(test, receiver, suite, &mut failed)?;
    }
    fail_if_any(test, SEED, &failed)
}

/// A new device, which holds no group, discards every message vector the receiver discards, and
/// names the checks of reading a message that need no field length of a cipher suite.
///
/// Requirement: F-001
/// Requirement: F-002
/// Requirement: R-005
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn discarded_message_vectors_change_nothing() -> Result<(), Failure> {
    run_every_suite(
        "tests/conformance/tests/received_messages.rs::discarded_message_vectors_change_nothing",
        Receiver::NewDevice,
    )
}

/// A group member of a group of the suite of the vectors discards every message vector the
/// receiver discards, and names every check of reading a message the vector names.
/// Requirement: R-004
/// Requirement: F-001
/// Requirement: F-002
/// Requirement: F-011
/// Requirement: R-005
/// Requirement: R-006
/// Requirement: R-012
/// Requirement: R-013
/// Requirement: R-014
/// Requirement: R-020
/// Requirement: R-021
/// Requirement: R-022
/// Requirement: R-025
/// Requirement: R-097
/// Requirement: R-098
/// Requirement: R-100
/// Requirement: R-102
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn discarded_message_vectors_change_nothing_in_a_group_member() -> Result<(), Failure> {
    run_every_suite(
        "tests/conformance/tests/received_messages.rs::discarded_message_vectors_change_nothing_in_a_group_member",
        Receiver::GroupMember,
    )
}

/// The host of a group of the suite of the vectors discards every message vector the receiver
/// discards, and names every check of reading a message the vector names.
/// Requirement: R-004
/// Requirement: F-001
/// Requirement: F-002
/// Requirement: F-011
/// Requirement: R-005
/// Requirement: R-006
/// Requirement: R-012
/// Requirement: R-013
/// Requirement: R-014
/// Requirement: R-020
/// Requirement: R-021
/// Requirement: R-022
/// Requirement: R-025
/// Requirement: R-097
/// Requirement: R-098
/// Requirement: R-100
/// Requirement: R-102
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn discarded_message_vectors_change_nothing_in_a_host() -> Result<(), Failure> {
    run_every_suite(
        "tests/conformance/tests/received_messages.rs::discarded_message_vectors_change_nothing_in_a_host",
        Receiver::Host,
    )
}
