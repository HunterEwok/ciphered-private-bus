// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Fuzzers of every path by which bytes enter a core or a tool (api.md 4.1, 5.2, 7.2, 8): messages
//! from the transport, records given back at a start, and bootstrapping codes. Each input is a
//! message, record or code of a run of the bus, changed (`cpb_conformance::fuzz`); a run gives
//! `CPB_FUZZ_INPUTS` inputs to each, 200 unless set.
//!
//! On every input: the call returns within the time limit of the run (`CPB_FUZZ_INPUT_SECONDS`,
//! 5 unless set), else the run ends with the result line of that input, which names the limit; it returns no status the text gives for a defect of the library
//! (`CPB_STATUS_INTERNAL`); the simulator's checks of the interface hold; and the oracle of the bus
//! model holds after it. A message the core does not accept is discarded (api.md 4.1, format 3.5):
//! `cpb_core_receive` returns `CPB_STATUS_DISCARDED` or takes it, and a discarded one changes
//! nothing: no write, event or signature request, the same state snapshot, and no message but at
//! most one of the three answers the format gives to a message the device does not take (a session
//! announcement; `KeyNotInGroup` from the host, to an announcement of a key outside the group, naming
//! that key; a state request to the host). A changed
//! record is checked only by what api.md 5.2 names (`CPB_STATUS_INVALID_RECORD`,
//! `CPB_STATUS_RECORD_TOO_NEW`, `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE`): the text gives no other
//! outcome for a record the core did not write. A message with a tail of a later minor version is
//! neither required to be taken nor to be discarded (format 3.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::fuzz::{self, Watchdog, mutate, too_long};
use cpb_conformance::group::{hosted_group, new_device};
use cpb_conformance::observe::{suite_lengths, supported_suites};
use cpb_conformance::states::{DeviceState, Subject, message_kind, reach, snapshot};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::interface::{Destination, Transmit};
use cpb_simulator::world::Happening;
use cpb_simulator::{Participant, Random, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_status};

/// The seed of every run in this file; each fuzzer mixes in its own number.
const SEED: u64 = 0x4655_5A5A_494E_5055;
/// The address the inputs come from.
const FUZZ_ADDRESS: &[u8] = b"fuzzer";
/// Validity of the codes of these runs, in seconds: longer than any run.
const CODE_SECONDS: u32 = 3600;
/// The proposed display name of the bootstrapping runs.
const PROPOSED_NAME: &[u8] = b"fuzzed device";
/// The function by which a core takes a record.
const LOAD_RECORD: &str = "cpb_core_load_record";

/// The cipher suite of these runs: the first the library supports.
fn run_suite(test: &str) -> Result<cpb_cipher_suite, Failure> {
    supported_suites()
        .first()
        .copied()
        .ok_or_else(|| Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")))
}

/// A check of one input that failed, written as its result line; gives its text for the end of the
/// test.
fn finding(world: &World, claim: Claim<'_>, observed: &str) -> Result<String, Failure> {
    record(world, claim, observed, false)?;
    Ok(format!("{}: {observed}", claim.expected))
}

/// The line that says the fuzzer ran its inputs, with the time limit of each.
fn ran(world: &World, test: &str, section: &str, inputs: u64, watchdog: &Watchdog) -> Result<(), Failure> {
    let claim = Claim {
        test,
        requirements: &[],
        section,
        expected: "every input is judged as the text says",
        strength: Strength::Required,
    };
    let limit = watchdog.limit().as_secs();
    record(world, claim, &format!("{inputs} inputs given, each within a limit of {limit} seconds"), true)?;
    Ok(())
}

/// The bytes of a message header (format 3.6, 5): major and minor version, kind and length.
const MESSAGE_HEADER_LENGTH: usize = 7;
/// The bytes of the epoch between the header and `device` of a session announcement (format 7.1,
/// 7.2).
const EPOCH_LENGTH: usize = 2;

/// The key reference `device` of a session announcement, addressed or not (format 7.1, 7.2); none for
/// a message of another kind or one too short to hold it.
fn announced_device(bytes: &[u8], hash: usize) -> Option<&[u8]> {
    match message_kind(bytes) {
        Some(
            cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
            | cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
        ) => {
            let start = MESSAGE_HEADER_LENGTH.saturating_add(EPOCH_LENGTH);
            bytes.get(start..start.saturating_add(hash))
        }
        _ => None,
    }
}

/// The key reference a `KeyNotInGroup` names in `device` (format 7.6).
fn key_not_in_group_names(bytes: &[u8], hash: usize) -> Option<&[u8]> {
    bytes.get(MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH.saturating_add(hash))
}

/// What a device was given, to judge what it sent with a discard.
struct Given<'a> {
    /// The bytes of the message.
    input: &'a [u8],
    /// The position of the device.
    device: usize,
    /// The device's state and group.
    subject: &'a Subject,
    /// The hash length `Nh` of the group's cipher suite.
    hash: usize,
}

/// Whether what a device sent with a discard is a lawful answer (format 3.5, 7.3,
/// 7.6, 9.6): nothing, or one message that is a session announcement, addressed or not, without a
/// line (7.3); a `KeyNotInGroup` (7.6) only from the host, only to a session announcement whose
/// `device` is no line of the group, and naming that `device`; or a packet of a group member to its
/// host, which is the state request of 9.6.
fn lawful_answer(transmits: &[Transmit], given: &Given<'_>) -> bool {
    let group = &given.subject.group;
    let to_host = |destination: &Destination| matches!(destination, Destination::Device { key_reference, .. } if *key_reference == group.host.reference);
    let in_group = |reference: &[u8]| {
        std::iter::once(&group.host)
            .chain(&group.members)
            .chain(&group.captured)
            .any(|member| member.reference.as_slice() == reference)
    };
    match transmits {
        [] => true,
        [answer] => match message_kind(&answer.bytes) {
            Some(
                cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT
                | cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT,
            ) => true,
            Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP) => {
                given.device == group.host.device
                    && announced_device(given.input, given.hash).is_some_and(|announced| {
                        !in_group(announced) && key_not_in_group_names(&answer.bytes, given.hash) == Some(announced)
                    })
            }
            Some(cpb_message_kind::CPB_MESSAGE_PACKET) => {
                given.device != group.host.device && to_host(&answer.destination)
            }
            _ => false,
        },
        _ => false,
    }
}

/// The bytes of every message the run carried, the seeds of the fuzzer.
fn carried(world: &World) -> Vec<Vec<u8>> {
    world.seen.iter().map(|envelope| envelope.bytes.clone()).filter(|bytes| !bytes.is_empty()).collect()
}

/// Changed messages given to a device in each state of C.1: each is discarded unchanged or taken.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_messages_to_a_device_in_each_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_messages_to_a_device_in_each_state";
    const SECTION: &str = "api.md 4.1; format 3.5";
    let suite = run_suite(TEST)?;
    let hash = suite_lengths(suite)
        .and_then(|lengths| usize::try_from(lengths.hash).ok())
        .ok_or("the library gives no lengths of the run's cipher suite")?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    for (number, state) in (0_u64..).zip(DeviceState::ALL) {
        let mut world = World::new(SEED ^ number);
        let subject = reach(&mut world, TEST, state, suite)?;
        let device = subject.device;
        let mut seeds = carried(&world);
        seeds.extend(subject.held.iter().map(|envelope| envelope.bytes.clone()));
        if seeds.is_empty() {
            continue;
        }
        let mut random = Random::new(world.seed);
        let inputs = fuzz::inputs();
        for input in 0..inputs {
            let index = usize::try_from(random.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0);
            let seed = seeds.get(index).cloned().unwrap_or_default();
            let (bytes, changes) = mutate(&mut random, &seed, &seeds);
            let label = format!("{}, input {input} (message {index} changed by {changes:?})", state.name());
            let before = snapshot(&mut world, device)?;
            watchdog.begin(too_long(TEST, SECTION, world.seed, &label));
            let delivered = world.inject_quietly(device, FUZZ_ADDRESS, &bytes);
            watchdog.end();
            fuzz::progress(TEST, input.saturating_add(1), inputs);
            let delivery = match delivered {
                Ok(delivery) => delivery,
                Err(error) => {
                    let claim = Claim {
                        test: TEST,
                        requirements: &[],
                        section: "api.md 4.1, 9.1",
                        expected: "a call on a message keeps the rules of the interface",
                        strength: Strength::Required,
                    };
                    failed.push(finding(&world, claim, &format!("{label}: {error}"))?);
                    continue;
                }
            };
            world.observe()?;
            world.take_in_flight();
            let status = delivery.call.status;
            if status == cpb_status::CPB_STATUS_DISCARDED {
                let after = snapshot(&mut world, device)?;
                let given = Given { input: &bytes, device, subject: &subject, hash };
                let answer = lawful_answer(&delivery.transmits, &given);
                if delivery.changed || after != before || !answer {
                    let claim = Claim {
                        test: TEST,
                        requirements: &[],
                        section: "api.md 4.1; format 3.5, 7.3, 7.6, 9.6",
                        expected: "a discarded message changes nothing: no write, event or signature request, the same \
                                   state snapshot, and no message but at most one of the answers the format gives to a \
                                   message the device does not take: its session announcement, a KeyNotInGroup of the \
                                   host naming the key of an announcement outside the group, or a packet to its host",
                        strength: Strength::Required,
                    };
                    let kinds: Vec<_> =
                        delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
                    let observed = format!(
                        "{label}: discarded, wrote, reported or asked {}, sent {kinds:?}, same snapshot {}",
                        delivery.changed,
                        after == before
                    );
                    failed.push(finding(&world, claim, &observed)?);
                }
            } else if status != cpb_status::CPB_STATUS_OK && status != cpb_status::CPB_STATUS_CAPACITY {
                let claim = Claim {
                    test: TEST,
                    requirements: &[],
                    section: SECTION,
                    expected: "cpb_core_receive takes a message (CPB_STATUS_OK), discards it (CPB_STATUS_DISCARDED) or \
                               finds a table full (CPB_STATUS_CAPACITY, api.md 2.2); any other status, such as one of a \
                               device that stopped, is listed with the input and the run goes on",
                    strength: Strength::Required,
                };
                failed.push(finding(&world, claim, &format!("{label}: {status:?}"))?);
            }
        }
        ran(&world, TEST, SECTION, inputs, &watchdog)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Changed messages given to the group owner's tool: each is taken or discarded, never a defect.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_messages_to_the_tool() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_messages_to_the_tool";
    const SECTION: &str = "api.md 4.1, 8; format 3.5";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut world = World::new(SEED);
    let subject = reach(&mut world, TEST, DeviceState::Host, suite)?;
    let tool = Participant::Tool(subject.group.tool);
    let seeds = carried(&world);
    let mut random = Random::new(world.seed);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let index = usize::try_from(random.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0);
        let seed = seeds.get(index).cloned().unwrap_or_default();
        let (bytes, changes) = mutate(&mut random, &seed, &seeds);
        let label = format!("input {input} (message {index} changed by {changes:?})");
        watchdog.begin(too_long(TEST, SECTION, world.seed, &label));
        let call = world.inject(tool, FUZZ_ADDRESS, bytes)?;
        watchdog.end();
        fuzz::progress(TEST, input.saturating_add(1), inputs);
        world.take_in_flight();
        let answers = [cpb_status::CPB_STATUS_OK, cpb_status::CPB_STATUS_DISCARDED, cpb_status::CPB_STATUS_CAPACITY];
        if !answers.contains(&call.status) {
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: SECTION,
                expected: "cpb_tool_receive takes a message (CPB_STATUS_OK), discards it (CPB_STATUS_DISCARDED) or \
                           finds a table full (CPB_STATUS_CAPACITY, api.md 2.2)",
                strength: Strength::Required,
            };
            failed.push(finding(&world, claim, &format!("{label}: {:?}", call.status))?);
        }
    }
    ran(&world, TEST, SECTION, inputs, &watchdog)?;
    fail_if_any(TEST, SEED, &failed)
}

/// The statuses of the calls of `cpb_core_load_record` of a device since `mark`, and whether any
/// call returned `CPB_STATUS_INTERNAL`.
fn load_statuses(world: &World, device: usize, mark: usize) -> (Vec<cpb_status>, bool) {
    let mut loads = Vec::new();
    let mut internal = false;
    for entry in world.history.get(mark..).unwrap_or_default() {
        if entry.participant != Participant::Device(device) {
            continue;
        }
        if let Happening::Call(call) = &entry.happening {
            if call.function == LOAD_RECORD {
                loads.push(call.status);
            }
            internal |= call.status == cpb_status::CPB_STATUS_INTERNAL;
        }
    }
    (loads, internal)
}

/// The records of a group member and of the host given back at a start, one of them changed, to a
/// core with the same configuration: it loads each or refuses it as api.md 5.2 names, and no call
/// returns a defect of the library.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_records_given_back_at_a_start() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_records_given_back_at_a_start";
    const SECTION: &str = "api.md 3.1, 5.2, A.5";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    for (number, state) in (0_u64..).zip([DeviceState::Member, DeviceState::Host]) {
        let mut world = World::new(SEED ^ number);
        let subject = reach(&mut world, TEST, state, suite)?;
        let holder = world.devices.get(subject.device).ok_or("no such device")?;
        let config = holder.config.clone();
        let store = holder.store.clone();
        let records: Vec<_> = store.records().map(|(name, record)| (*name, record.clone())).collect();
        let seeds: Vec<Vec<u8>> = records.iter().map(|(_, record)| record.bytes.clone()).collect();
        let mut random = Random::new(world.seed);
        let inputs = fuzz::inputs();
        for input in 0..inputs {
            let index = usize::try_from(random.below(u64::try_from(records.len()).unwrap_or(1))).unwrap_or(0);
            let Some((name, original)) = records.get(index).cloned() else {
                break;
            };
            let (bytes, changes) = mutate(&mut random, &original.bytes, &seeds);
            let label =
                format!("{}, input {input} (record of kind {} changed by {changes:?})", state.name(), name.kind);
            let mut given_back = store.clone();
            given_back.put(name, cpb_simulator::storage::Record { bytes, ..original });
            let copy = world.add_device("device with a changed record", config.clone());
            world.restore_records(copy, &given_back)?;
            let mark = world.mark();
            watchdog.begin(too_long(TEST, SECTION, world.seed, &label));
            world.start_device(copy, Start::default())?;
            watchdog.end();
            fuzz::progress(TEST, input.saturating_add(1), inputs);
            world.take_in_flight();
            let (loads, internal) = load_statuses(&world, copy, mark);
            let named = loads.iter().all(|status| {
                [
                    cpb_status::CPB_STATUS_OK,
                    cpb_status::CPB_STATUS_INVALID_RECORD,
                    cpb_status::CPB_STATUS_RECORD_TOO_NEW,
                    cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE,
                ]
                .contains(status)
            });
            if internal || !named {
                let claim = Claim {
                    test: TEST,
                    requirements: &[],
                    section: SECTION,
                    expected: "cpb_core_load_record takes a record or refuses it with CPB_STATUS_INVALID_RECORD, \
                               CPB_STATUS_RECORD_TOO_NEW or CPB_STATUS_UNSUPPORTED_CIPHER_SUITE, and no call returns \
                               CPB_STATUS_INTERNAL",
                    strength: Strength::Required,
                };
                failed.push(finding(&world, claim, &format!("{label}: load_record {loads:?}, internal {internal}"))?);
            }
            if let Some(device) = world.devices.get_mut(copy) {
                device.power_off();
            }
        }
        ran(&world, TEST, SECTION, inputs, &watchdog)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Changed bootstrapping codes (format 8.1) given to a new device that starts bootstrapping and
/// to the host that takes a code of a new device: no call returns a defect of the library.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_bootstrapping_codes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_bootstrapping_codes";
    const SECTION: &str = "api.md 7.2; format 8.1";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, suite)?;
    let host = group.host.device;
    let device = new_device(&mut world, TEST, "fuzzed new device", suite)?;
    let (_, host_code) = world.issue_bootstrapping_code(host, CODE_SECONDS, None)?;
    let (_, device_code) = world.issue_bootstrapping_code(device, CODE_SECONDS, None)?;
    let seeds = vec![host_code.code, device_code.code];
    let mut random = Random::new(world.seed);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let index = usize::try_from(random.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0);
        let seed = seeds.get(index).cloned().unwrap_or_default();
        let (bytes, changes) = mutate(&mut random, &seed, &seeds);
        let label = format!("input {input} (code {index} changed by {changes:?})");
        watchdog.begin(too_long(TEST, SECTION, world.seed, &label));
        let started = world.start_bootstrapping(device, &bytes, PROPOSED_NAME)?;
        let (accepted, _) = world.accept_bootstrapping_code(host, CODE_SECONDS, &bytes)?;
        watchdog.end();
        fuzz::progress(TEST, input.saturating_add(1), inputs);
        world.take_in_flight();
        if started.status == cpb_status::CPB_STATUS_INTERNAL || accepted.status == cpb_status::CPB_STATUS_INTERNAL {
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: SECTION,
                expected: "no call on a code returns CPB_STATUS_INTERNAL",
                strength: Strength::Required,
            };
            let observed = format!("{label}: start_bootstrapping {:?}, accept {:?}", started.status, accepted.status);
            failed.push(finding(&world, claim, &observed)?);
        }
    }
    ran(&world, TEST, SECTION, inputs, &watchdog)?;
    fail_if_any(TEST, SEED, &failed)
}
