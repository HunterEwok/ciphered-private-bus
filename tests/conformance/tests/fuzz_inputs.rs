// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Fuzzers of every path by which bytes enter a core or a tool (api.md 4.1, 5.2, 7.2, 8): messages
//! from the transport, records given back at a start, and bootstrapping codes. Each input is a
//! message, record or code of a run of the bus, changed (`cpb_conformance::fuzz`); a run gives
//! `CPB_FUZZ_INPUTS` inputs to each, 200 unless set.
//!
//! On every input the calls return within the time limit of the run (`CPB_FUZZ_INPUT_SECONDS`, 5
//! unless set), else the run ends with the result line of that input, which names the limit; the
//! simulator's checks of the interface hold; and the oracle of the bus model holds after it.
//!
//! A message is judged both ways (`cpb_conformance::judge`). One that `cpb_core_receive` discards
//! has its check named in the log and changes nothing: no write, event or signature request, the
//! same state snapshot, and no message but one of the three answers the format gives to a message
//! the device does not take. One that it takes is a message the text lets it take: its header is
//! right, and what a signature or a tag covers is byte for byte what a participant made; a stopped
//! device takes none. Whatever is left of a taken message, such as the tail of a later minor version
//! around a signed announcement (format 3.3), is neither required to be taken nor to be discarded.
//!
//! A changed record is judged by what api.md 5.2 names (`CPB_STATUS_INVALID_RECORD`,
//! `CPB_STATUS_RECORD_TOO_NEW`) and by the cipher suites of the configuration: the core defines the
//! forms of its records, so the text says of no changed record but an empty one that it is refused.
//! A changed code is refused where its header, its fields or its side are wrong; no signature
//! covers a code, so any other may be taken.
//!
//! A library that answers every input alike passes none of them: each fuzzer also gives what is
//! right, a record or a code as it was made or the next step of the bus, and expects it to be taken.
//! An input that was taken may have changed the device, so the next goes to a device made anew.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::core_commands::Refusal;
use cpb_conformance::fuzz::{self, Watchdog, mutate, too_long};
use cpb_conformance::group::{
    Group, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group, new_device,
    settle_network, step_ok,
};
use cpb_conformance::judge::{
    CodeReader, Genuine, Given, Lengths, code_fault, header_fault, lawful_answer, must_discard, named_key,
    names_a_check, tool_must_discard,
};
use cpb_conformance::observe::{suite_lengths, supported_suites};
use cpb_conformance::states::{DeviceState, Snapshot, Subject, expect_state, message_kind, reach, snapshot};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::device::Call;
use cpb_simulator::storage::{Record, RecordName, RecordStore};
use cpb_simulator::world::QuietDelivery;
use cpb_simulator::{DeviceConfig, Participant, Random, Start, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};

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
/// Of every so many inputs of the codes the first are the codes as they were issued.
const UNCHANGED_EVERY: u64 = 10;
/// A tool gets this many inputs before the next takes its place: its world keeps every message it
/// was given.
const INPUTS_OF_ONE_TOOL: u64 = 1000;
/// A world of the codes gets this many devices before the next world takes its place.
const DEVICES_OF_ONE_WORLD: usize = 32;

/// What an input showed that the text does not allow.
struct Broken {
    section: &'static str,
    expected: &'static str,
    observed: String,
}

/// What came of one input: what it broke, and whether the next needs a device made anew.
#[derive(Default)]
struct Judged {
    broken: Vec<Broken>,
    is_spent: bool,
}

impl Judged {
    fn breaks(&mut self, section: &'static str, expected: &'static str, observed: String) {
        self.broken.push(Broken { section, expected, observed });
    }

    /// A call broke a rule of the interface, or the oracle a property: the world is spent, since
    /// every later check in it would fail with this one.
    fn breaks_a_rule(&mut self, error: &str) {
        self.breaks(
            "api.md 4.1, 9.1; models/bus/bus.pyv",
            "the calls on an input keep the rules of the interface and the properties of the bus model",
            error.to_owned(),
        );
        self.is_spent = true;
    }
}

/// Judges the wipe that ends a device or a tool after its inputs, as an application ends it (api.md
/// 3.4).
fn wipe_of(given: Result<(Call, usize), String>) -> Judged {
    let mut judged = Judged::default();
    match given {
        Ok((call, _)) if call.is_ok() => {}
        other => judged.breaks(
            "api.md 3.4",
            "after its inputs the object is wiped: cpb_core_wipe or cpb_tool_wipe returns CPB_STATUS_OK",
            format!("{:?}", other.map(|(call, _)| call)),
        ),
    }
    judged
}

/// The cipher suite of these runs: the first the library supports, with its lengths.
fn run_suite(test: &str) -> Result<(cpb_cipher_suite, Lengths), Failure> {
    let suite = supported_suites()
        .first()
        .copied()
        .ok_or_else(|| Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")))?;
    let lengths = suite_lengths(suite)
        .and_then(|lengths| Lengths::of(&lengths))
        .ok_or("the library gives no lengths of the run's cipher suite")?;
    Ok((suite, lengths))
}

/// Writes the result line of everything an input broke; gives the texts for the end of the test.
fn findings(world: &World, test: &str, label: &str, broken: Vec<Broken>) -> Result<Vec<String>, Failure> {
    let mut texts = Vec::new();
    for Broken { section, expected, observed } in broken {
        let claim = Claim { test, requirements: &[], section, expected, strength: Strength::Required };
        record(world, claim, &format!("{label}: {observed}"), false)?;
        texts.push(format!("{expected}: {label}: {observed}"));
    }
    Ok(texts)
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

/// The bytes of every message the run carried, the seeds of the fuzzer.
fn carried(world: &World) -> Vec<Vec<u8>> {
    world.seen.iter().map(|envelope| envelope.bytes.clone()).filter(|bytes| !bytes.is_empty()).collect()
}

/// One of `seeds`, changed, and what names it in a result line.
fn changed_input(random: &mut Random, seeds: &[Vec<u8>], input: u64) -> (Vec<u8>, String) {
    let index = usize::try_from(random.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0);
    let seed = seeds.get(index).cloned().unwrap_or_default();
    let (bytes, changes) = mutate(random, &seed, seeds);
    (bytes, format!("input {input} (message {index} changed by {changes:?})"))
}

/// A device brought into a state, for the inputs until one changes it.
struct FuzzedDevice {
    world: World,
    subject: Subject,
    own: Vec<u8>,
    seeds: Vec<Vec<u8>>,
    /// The messages made before the inputs. What the device sends to an input it discards is one of
    /// them or serves no later input, and after one it takes comes a device made anew.
    genuine: Genuine,
    /// The keys it has answered with a `KeyNotInGroup` in its session.
    answered: BTreeSet<Vec<u8>>,
}

impl FuzzedDevice {
    /// The same seed makes the same device and the same messages, so the number of an input names
    /// the same bytes whichever inputs came before it.
    fn reach(
        test: &str,
        seed: u64,
        state: DeviceState,
        (suite, lengths): (cpb_cipher_suite, Lengths),
    ) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let subject = reach(&mut world, test, state, suite)?;
        let own = world.key_reference_of(subject.device)?;
        let mut seeds = carried(&world);
        seeds.extend(subject.held.iter().map(|envelope| envelope.bytes.clone()));
        let genuine = Genuine::of(&world, lengths);
        Ok(Self { world, subject, own, seeds, genuine, answered: BTreeSet::new() })
    }

    /// Gives the device one input and judges what it did with it.
    fn judge(&mut self, bytes: &[u8]) -> Result<Judged, Failure> {
        let device = self.subject.device;
        let mut judged = Judged::default();
        let before = snapshot(&mut self.world, device)?;
        let delivery = match self.world.inject_quietly(device, FUZZ_ADDRESS, bytes) {
            Ok(delivery) => delivery,
            Err(error) => {
                judged.breaks_a_rule(&error);
                return Ok(judged);
            }
        };
        if let Err(error) = self.world.observe() {
            judged.breaks_a_rule(&error);
        }
        self.world.take_in_flight();
        let after = snapshot(&mut self.world, device)?;
        judged.is_spent |= delivery.changed || after != before;
        match delivery.call.status {
            cpb_status::CPB_STATUS_OK => {
                judged.is_spent |= delivery.more;
                if let Some(reason) = must_discard(bytes, self.subject.state, &self.own, &self.genuine) {
                    judged.breaks(
                        "api.md 4.1; format 3.5, 3.6",
                        "cpb_core_receive discards a message that every device in this state discards, or whose \
                         signature or tag does not verify",
                        format!("CPB_STATUS_OK, but {reason}"),
                    );
                }
            }
            cpb_status::CPB_STATUS_DISCARDED => {
                self.judge_discard(&mut judged, bytes, (&before, &after), &delivery);
            }
            cpb_status::CPB_STATUS_CAPACITY => {
                let fault = header_fault(bytes);
                let quiet = !delivery.more && after == before;
                if fault.is_some() || self.subject.state == DeviceState::Stopped || !quiet {
                    judged.breaks(
                        "api.md 2.2, 4.1",
                        "a table of the core is full only for a message the device would take otherwise, which \
                         changes nothing then",
                        format!("CPB_STATUS_CAPACITY; its header: {fault:?}; changed nothing: {quiet}"),
                    );
                }
            }
            other => judged.breaks(
                "api.md 4.1",
                "cpb_core_receive takes a message (CPB_STATUS_OK), discards it (CPB_STATUS_DISCARDED) or finds a \
                 table full (CPB_STATUS_CAPACITY, api.md 2.2); any other status, such as one of a device that \
                 stopped, is listed with the input and the run goes on",
                format!("{other:?}"),
            ),
        }
        Ok(judged)
    }

    fn judge_discard(
        &mut self,
        judged: &mut Judged,
        bytes: &[u8],
        (before, after): (&Snapshot, &Snapshot),
        delivery: &QuietDelivery,
    ) {
        let is_lawful = delivery.transmits.is_empty() || {
            let group = &self.subject.group;
            let lines: Vec<&[u8]> = std::iter::once(&group.host)
                .chain(&group.members)
                .chain(&group.captured)
                .map(|member| member.reference.as_slice())
                .collect();
            let given = Given {
                input: bytes,
                state: self.subject.state,
                own: &self.own,
                host: &group.host.reference,
                lines: &lines,
                held: (before.state.2, before.state.3),
                answered: &self.answered,
                checks: &delivery.checks,
                genuine: &self.genuine,
            };
            lawful_answer(&delivery.transmits, &given)
        };
        if delivery.changed || after != before || !is_lawful {
            let kinds: Vec<_> = delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
            judged.breaks(
                "api.md 4.1; format 3.5, 7.2, 7.3, 7.5, 7.6, 9.6",
                "a discarded message changes nothing: no write, event or signature request, the same state snapshot, \
                 and no message but one of the answers the format gives to a message the device does not take: the \
                 later announcement it holds, back to the device of an earlier one; a KeyNotInGroup of the host \
                 naming the key of an announcement outside the group, once in a session; or the state request of a \
                 group member to its host after a later group state number",
                format!(
                    "discarded, checks {:?}, wrote, reported or asked {}, sent {kinds:?}, same snapshot {}",
                    delivery.checks,
                    delivery.changed,
                    after == before
                ),
            );
        }
        if !names_a_check(&delivery.checks) {
            judged.breaks(
                "api.md 4.1, 9.2, A.6",
                "the log record of a discarded message names the check that failed",
                format!("discarded, checks {:?}", delivery.checks),
            );
        }
        for answer in &delivery.transmits {
            if message_kind(&answer.bytes) == Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP) {
                self.answered.extend(named_key(&answer.bytes, self.own.len()).map(<[u8]>::to_vec));
            }
        }
    }

    fn wipe(&mut self) -> Judged {
        wipe_of(self.world.wipe_device(self.subject.device))
    }

    /// The device goes on from its state as the text says, after inputs that changed nothing: a
    /// library that discards everything stops here. A stopped device has no next step, and the two
    /// hosts that certify nothing leave no group member ready.
    fn goes_on(&mut self, test: &str) -> Result<(), Failure> {
        let device = self.subject.device;
        let world = &mut self.world;
        match self.subject.state {
            DeviceState::NewDevice => {
                bootstrap_with_host_code(world, test, &self.subject.group, device, PROPOSED_NAME)?;
                expect_state(world, test, device, DeviceState::Bootstrapped)
            }
            DeviceState::Bootstrapped => {
                admit_held_devices(world, test, &mut self.subject.group)?;
                expect_state(world, test, device, DeviceState::Member)
            }
            DeviceState::FirstHostWithoutGroupState | DeviceState::MemberWithoutCertificate => {
                for envelope in &self.subject.held {
                    for recipient in world.recipients(envelope) {
                        world.deliver_to(envelope, recipient)?;
                    }
                }
                settle_network(world, test)?;
                let next = if self.subject.state == DeviceState::MemberWithoutCertificate {
                    DeviceState::Member
                } else {
                    DeviceState::Host
                };
                expect_state(world, test, device, next)
            }
            DeviceState::Member | DeviceState::Host => begin_member_sessions(world, test, &self.subject.group),
            DeviceState::HostWithoutCertificate | DeviceState::HostAfterClosure | DeviceState::Stopped => Ok(()),
        }
    }
}

/// Changed messages given to a device in each state of C.1: each is discarded unchanged, or is one
/// the text lets it take; afterwards the device goes on.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_messages_to_a_device_in_each_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_messages_to_a_device_in_each_state";
    const SECTION: &str = "api.md 4.1; format 3.5";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    for (number, state) in (0_u64..).zip(DeviceState::ALL) {
        let seed = SEED ^ number;
        let mut fuzzed = FuzzedDevice::reach(TEST, seed, state, suite)?;
        let mut random = Random::new(seed);
        let inputs = fuzz::inputs();
        for input in 0..inputs {
            let (bytes, name) = changed_input(&mut random, &fuzzed.seeds, input);
            let label = format!("{}, {name}", state.name());
            let watched = too_long(TEST, SECTION, seed, &label);
            let judged = watchdog.watch(watched.clone(), || fuzzed.judge(&bytes))?;
            failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
            if judged.is_spent {
                let next = FuzzedDevice::reach(TEST, seed, state, suite)?;
                let mut spent = std::mem::replace(&mut fuzzed, next);
                let ended = watchdog.watch(watched, || spent.wipe());
                failed.extend(findings(&spent.world, TEST, &label, ended.broken)?);
            }
            fuzz::progress(TEST, input.saturating_add(1), inputs);
        }
        fuzzed.goes_on(TEST)?;
        ran(&fuzzed.world, TEST, SECTION, inputs, &watchdog)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner's tool of a group with a host and group members.
struct FuzzedTool {
    world: World,
    group: Group,
    seeds: Vec<Vec<u8>>,
    /// The messages made before the inputs.
    genuine: Genuine,
}

impl FuzzedTool {
    fn reach(test: &str, (suite, lengths): (cpb_cipher_suite, Lengths)) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = reach(&mut world, test, DeviceState::Host, suite)?.group;
        let seeds = carried(&world);
        let genuine = Genuine::of(&world, lengths);
        Ok(Self { world, group, seeds, genuine })
    }

    fn records(&self) -> Vec<(RecordName, Record)> {
        self.world.tools.get(self.group.tool).map(|tool| records_of(&tool.store)).unwrap_or_default()
    }

    fn wipe(&mut self) -> Judged {
        wipe_of(self.world.wipe_tool(self.group.tool))
    }

    /// Gives the tool one input and judges what it did with it.
    fn judge(&mut self, bytes: &[u8]) -> Judged {
        let tool = Participant::Tool(self.group.tool);
        let mut judged = Judged::default();
        let before = self.records();
        let mark = self.world.mark();
        // `inject` runs the oracle as well.
        let call = match self.world.inject(tool, FUZZ_ADDRESS, bytes.to_vec()) {
            Ok(call) => call,
            Err(error) => {
                judged.breaks_a_rule(&error);
                return judged;
            }
        };
        self.world.take_in_flight();
        let sent = self.world.sent_since(tool, mark).len();
        let events = self.world.tool_events_since(tool, mark).len();
        let asked = self.world.signature_requests_since(tool, mark).len()
            + self.world.writes_since(tool, mark).len()
            + self.world.key_erasures_since(tool, mark).len();
        let quiet = sent == 0 && events == 0 && asked == 0 && self.records() == before;
        let checks: Vec<cpb_check> = self.world.logs_since(tool, mark).iter().map(|log| log.check).collect();
        judged.is_spent = !quiet;
        let did = format!(
            "{:?}; checks {checks:?}; sent {sent}, events {events}, writes and requests {asked}, same records {}",
            call.status,
            self.records() == before
        );
        match call.status {
            cpb_status::CPB_STATUS_OK => {
                if let Some(reason) = tool_must_discard(bytes, &self.genuine) {
                    judged.breaks(
                        "api.md 4.1, 8; format 3.5, 11.1, 11.4",
                        "cpb_tool_receive takes the session announcement of the host and a host response, each as it \
                         was made, and discards every other message",
                        format!("{did}; but {reason}"),
                    );
                }
            }
            cpb_status::CPB_STATUS_DISCARDED if !quiet || !names_a_check(&checks) => judged.breaks(
                "api.md 4.1, 8, 9.2; format 3.5",
                "a message the tool discards changes nothing: no message, event, write or request, the same records; \
                 and its log record names the check that failed",
                did,
            ),
            cpb_status::CPB_STATUS_DISCARDED => {}
            cpb_status::CPB_STATUS_CAPACITY if quiet && header_fault(bytes).is_none() => {}
            _ => judged.breaks(
                "api.md 4.1, 8",
                "cpb_tool_receive takes a message (CPB_STATUS_OK), discards it (CPB_STATUS_DISCARDED) or finds a \
                 table full for a well-formed one, which changes nothing then (CPB_STATUS_CAPACITY, api.md 2.2)",
                did,
            ),
        }
        judged
    }
}

/// Changed messages given to the group owner's tool: each is discarded unchanged, or is one it takes;
/// afterwards the tool still admits a device.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_messages_to_the_tool() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_messages_to_the_tool";
    const SECTION: &str = "api.md 4.1, 8; format 3.5";
    let suite = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut fuzzed = FuzzedTool::reach(TEST, suite)?;
    let mut random = Random::new(SEED);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let (bytes, label) = changed_input(&mut random, &fuzzed.seeds, input);
        let watched = too_long(TEST, SECTION, SEED, &label);
        let judged = watchdog.watch(watched.clone(), || fuzzed.judge(&bytes));
        failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
        if judged.is_spent || input % INPUTS_OF_ONE_TOOL == INPUTS_OF_ONE_TOOL - 1 {
            let next = FuzzedTool::reach(TEST, suite)?;
            let mut spent = std::mem::replace(&mut fuzzed, next);
            let ended = watchdog.watch(watched, || spent.wipe());
            failed.extend(findings(&spent.world, TEST, &label, ended.broken)?);
        }
        fuzz::progress(TEST, input.saturating_add(1), inputs);
    }
    let device = new_device(&mut fuzzed.world, TEST, "device after the inputs", suite.0)?;
    bootstrap_with_host_code(&mut fuzzed.world, TEST, &fuzzed.group, device, PROPOSED_NAME)?;
    admit_held_devices(&mut fuzzed.world, TEST, &mut fuzzed.group)?;
    ran(&fuzzed.world, TEST, SECTION, inputs, &watchdog)?;
    fail_if_any(TEST, SEED, &failed)
}

/// The records of a store, with their names.
fn records_of(store: &RecordStore) -> Vec<(RecordName, Record)> {
    store.records().map(|(name, record)| (*name, record.clone())).collect()
}

/// A device that is started again and again with the records of another, one of them changed.
struct FuzzedStart {
    world: World,
    copy: usize,
    store: RecordStore,
}

impl FuzzedStart {
    fn reach(test: &str, seed: u64, state: DeviceState, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let subject = reach(&mut world, test, state, suite)?;
        let holder = world.devices.get(subject.device).ok_or("no such device")?;
        let (config, store): (DeviceConfig, RecordStore) = (holder.config.clone(), holder.store.clone());
        let copy = world.add_device("device with a changed record", config);
        Ok(Self { world, copy, store })
    }

    /// Starts the device with `records`; gives the calls of its start, or what it broke.
    fn start(&mut self, records: &RecordStore) -> Result<(Call, Vec<Call>), String> {
        self.world.restore_records(self.copy, records)?;
        let mark = self.world.mark();
        let started = self.world.start_device(self.copy, Start::default())?;
        self.world.observe()?;
        self.world.take_in_flight();
        let calls = self.world.calls_since(Participant::Device(self.copy), mark).into_iter().copied().collect();
        // A library that gave the device no core has nothing to wipe.
        if self.world.devices.get(self.copy).is_some_and(cpb_simulator::Device::is_powered) {
            let (wiped, _) = self.world.wipe_device(self.copy)?;
            if !wiped.is_ok() {
                return Err(format!("cpb_core_wipe returned {:?}", wiped.status));
            }
        }
        if let Some(device) = self.world.devices.get_mut(self.copy) {
            device.power_off();
        }
        Ok((started, calls))
    }

    /// Starts the device with the record `name` changed to `bytes`, and judges its calls.
    fn judge(&mut self, name: RecordName, bytes: Vec<u8>) -> Judged {
        let mut judged = Judged::default();
        let is_empty = bytes.is_empty();
        let mut given_back = self.store.clone();
        if let Some(original) = self.store.get(name).cloned() {
            given_back.put(name, Record { bytes, ..original });
        }
        let (started, calls) = match self.start(&given_back) {
            Ok(outcome) => outcome,
            Err(error) => {
                judged.breaks_a_rule(&error);
                return judged;
            }
        };
        let loads: Vec<cpb_status> =
            calls.iter().filter(|call| call.function == LOAD_RECORD).map(|call| call.status).collect();
        let is_named = loads.iter().all(|status| {
            [
                cpb_status::CPB_STATUS_OK,
                cpb_status::CPB_STATUS_INVALID_RECORD,
                cpb_status::CPB_STATUS_RECORD_TOO_NEW,
                cpb_status::CPB_STATUS_UNSUPPORTED_CIPHER_SUITE,
            ]
            .contains(status)
        });
        let has_defect = calls.iter().any(|call| call.status == cpb_status::CPB_STATUS_INTERNAL);
        if loads.is_empty() || !is_named || has_defect {
            judged.breaks(
                "api.md 3.1, 5.2, A.5",
                "cpb_core_load_record takes a record or refuses it with CPB_STATUS_INVALID_RECORD, \
                 CPB_STATUS_RECORD_TOO_NEW or CPB_STATUS_UNSUPPORTED_CIPHER_SUITE, and no call returns \
                 CPB_STATUS_INTERNAL",
                format!("load_record {loads:?}; the start ended with {started:?}"),
            );
        }
        if is_empty && !loads.contains(&cpb_status::CPB_STATUS_INVALID_RECORD) {
            judged.breaks(
                "api.md 5.2, A.5",
                "a record begins with its kind and the version of its form, so an empty one is malformed: \
                 CPB_STATUS_INVALID_RECORD",
                format!("load_record {loads:?}"),
            );
        }
        judged
    }
}

/// The records of a group member and of the host given back at a start, one of them changed, to a
/// core with the same configuration: it loads each or refuses it as api.md 5.2 names. The records as
/// they were are taken, before the changed ones and after them.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_records_given_back_at_a_start() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_records_given_back_at_a_start";
    const SECTION: &str = "api.md 3.1, 5.2, A.5";
    let (suite, _) = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    for (number, state) in (0_u64..).zip([DeviceState::Member, DeviceState::Host]) {
        let seed = SEED ^ number;
        let mut fuzzed = FuzzedStart::reach(TEST, seed, state, suite)?;
        let unchanged = fuzzed.store.clone();
        let records = records_of(&unchanged);
        let seeds: Vec<Vec<u8>> = records.iter().map(|(_, record)| record.bytes.clone()).collect();
        let (started, _) = fuzzed.start(&unchanged)?;
        step_ok(&fuzzed.world, TEST, SECTION, started)?;
        let mut random = Random::new(seed);
        let inputs = fuzz::inputs();
        for input in 0..inputs {
            let index = usize::try_from(random.below(u64::try_from(records.len()).unwrap_or(1))).unwrap_or(0);
            let Some((name, original)) = records.get(index) else {
                break;
            };
            // The first input of each state is the one changed record whose outcome the text names.
            let (bytes, changes) =
                if input == 0 { (Vec::new(), Vec::new()) } else { mutate(&mut random, &original.bytes, &seeds) };
            let label = format!(
                "{}, input {input} (record of kind {}, {} bytes, changed by {changes:?})",
                state.name(),
                name.kind,
                bytes.len()
            );
            let watched = too_long(TEST, SECTION, seed, &label);
            let judged = watchdog.watch(watched, || fuzzed.judge(*name, bytes));
            failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
            if judged.is_spent {
                fuzzed = FuzzedStart::reach(TEST, seed, state, suite)?;
            }
            fuzz::progress(TEST, input.saturating_add(1), inputs);
        }
        let (started, _) = fuzzed.start(&unchanged)?;
        step_ok(&fuzzed.world, TEST, SECTION, started)?;
        ran(&fuzzed.world, TEST, SECTION, inputs, &watchdog)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host and a new device, each with a code it issued.
struct FuzzedCodes {
    world: World,
    host: usize,
    host_code: Vec<u8>,
    device: usize,
    own: Vec<u8>,
    device_code: Vec<u8>,
}

impl FuzzedCodes {
    fn reach(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let host = hosted_group(&mut world, test, suite)?.host.device;
        let (issued, code) = world.issue_bootstrapping_code(host, CODE_SECONDS, None)?;
        step_ok(&world, test, "api.md 7.2, format 8.1", issued)?;
        let mut fuzzed =
            Self { world, host, host_code: code.code, device: host, own: Vec::new(), device_code: Vec::new() };
        fuzzed.take_a_new_device(test, suite)?;
        Ok(fuzzed)
    }

    /// The next new device, which has begun nothing, issues a code of its own.
    fn take_a_new_device(&mut self, test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
        self.device = new_device(&mut self.world, test, "fuzzed new device", suite)?;
        self.own = self.world.key_reference_of(self.device)?;
        let (issued, code) = self.world.issue_device_bootstrapping_code(self.device)?;
        step_ok(&self.world, test, "api.md 7.2, format 8.1", issued)?;
        self.device_code = code;
        Ok(())
    }

    /// Gives `code` to the new device, which begins with it or refuses it.
    fn judge_start(&mut self, code: &[u8], is_unchanged: bool, fault: Option<&str>) -> Result<Judged, Failure> {
        let device = Participant::Device(self.device);
        let before = snapshot(&mut self.world, self.device)?;
        let mark = self.world.mark();
        let started = self.world.start_bootstrapping(self.device, code, PROPOSED_NAME)?;
        let kinds: Vec<_> =
            self.world.sent_since(device, mark).iter().map(|envelope| message_kind(&envelope.bytes)).collect();
        let did = format!("start_bootstrapping {:?}, sent {kinds:?}", started.status);
        let begins = kinds == [Some(cpb_message_kind::CPB_MESSAGE_NEW_DEVICE_ANNOUNCEMENT)];
        let mut judged = judge_code(started, is_unchanged, fault, &did);
        judged.is_spent = started.is_ok();
        let is_quiet = kinds.is_empty() && snapshot(&mut self.world, self.device)? == before;
        if (started.is_ok() && !begins) || (!started.is_ok() && !is_quiet) {
            judged.breaks(
                "api.md 4, 7.2; format 8.2",
                "a new device that takes a code sends its new device announcement; one that refuses it changes nothing",
                format!("{did}; changed nothing: {is_quiet}"),
            );
        }
        Ok(judged)
    }

    /// Gives `code` to the host, which keeps it open or refuses it, and closes it again, so that the
    /// open codes of earlier inputs take no place.
    fn judge_acceptance(&mut self, code: &[u8], is_unchanged: bool, fault: Option<&str>) -> Result<Judged, Failure> {
        let before = snapshot(&mut self.world, self.host)?;
        let (accepted, issued) = self.world.accept_bootstrapping_code(self.host, CODE_SECONDS, code)?;
        let did = format!("accept_bootstrapping_code {:?}", accepted.status);
        let mut judged = judge_code(accepted, is_unchanged, fault, &did);
        if accepted.is_ok() {
            let closed = self.world.revoke_bootstrapping_code(self.host, issued.code_id)?;
            if !closed.is_ok() {
                judged.breaks(
                    "api.md 7.2",
                    "the host closes a code it accepted: cpb_core_revoke_bootstrapping_code returns CPB_STATUS_OK",
                    format!("{did}, revoke_bootstrapping_code {:?}", closed.status),
                );
            }
        } else if snapshot(&mut self.world, self.host)? != before {
            judged.breaks("api.md 4", "a host that refuses a code changes nothing", did);
        }
        Ok(judged)
    }

    /// Gives `code` to the new device and to the host.
    fn judge(
        &mut self,
        code: &[u8],
        unchanged: [bool; 2],
        suite: cpb_cipher_suite,
        lengths: Lengths,
    ) -> Result<Judged, Failure> {
        let [of_host, of_device] = unchanged;
        let device_fault = code_fault(code, CodeReader::NewDevice(&self.own), suite, lengths);
        let mut judged = self.judge_start(code, of_host || of_device, device_fault)?;
        let host_fault = code_fault(code, CodeReader::Host, suite, lengths);
        let accepted = self.judge_acceptance(code, of_device, host_fault)?;
        judged.broken.extend(accepted.broken);
        if let Err(error) = self.world.observe() {
            judged.breaks_a_rule(&error);
        }
        self.world.take_in_flight();
        Ok(judged)
    }
}

/// Judges the status a call gave to a code: a code as it was issued is taken, one with a fault
/// refused, and any other taken or refused. A code is a message (format 8.1), so a refusal can say
/// `CPB_STATUS_DISCARDED`.
fn judge_code(call: Call, is_unchanged: bool, fault: Option<&str>, did: &str) -> Judged {
    let mut judged = Judged::default();
    let is_refusal = Refusal::AnyRefusal.admits(call.status) || call.status == cpb_status::CPB_STATUS_DISCARDED;
    if is_unchanged && !call.is_ok() {
        judged.breaks(
            "api.md 7.2; format 8.1",
            "a bootstrapping code is taken as it was issued: CPB_STATUS_OK",
            did.to_owned(),
        );
    }
    if let (Some(fault), true) = (fault, call.is_ok()) {
        judged.breaks("api.md 7.2; format 3.5, 8.1", "a malformed code is refused", format!("{did}, but {fault}"));
    }
    if !call.is_ok() && !is_refusal {
        judged.breaks("api.md 2.7, 7.2, A.5", REFUSES_A_CODE, did.to_owned());
    }
    judged
}

/// What a status given to a code must be when it is not `CPB_STATUS_OK`.
const REFUSES_A_CODE: &str = "a code that is not taken is refused with a status of a command, never with \
                              CPB_STATUS_INTERNAL, CPB_STATUS_NOT_BUILT or CPB_STATUS_EMPTY";

/// Changed bootstrapping codes (format 8.1) given to a new device that starts bootstrapping and
/// to the host that takes a code of a new device, and among them the codes as they were issued.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_bootstrapping_codes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_bootstrapping_codes";
    const SECTION: &str = "api.md 7.2; format 8.1";
    let (suite, lengths) = run_suite(TEST)?;
    let watchdog = Watchdog::start();
    let mut fuzzed = FuzzedCodes::reach(TEST, suite)?;
    let mut random = Random::new(SEED);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let seeds = [fuzzed.host_code.clone(), fuzzed.device_code.clone()];
        // The inputs begin with the two codes as they were issued.
        let turn = input % UNCHANGED_EVERY;
        let (code, name) = match usize::try_from(turn).ok().and_then(|turn| seeds.get(turn)) {
            Some(unchanged) => (unchanged.clone(), format!("input {input} (code {turn} as issued)")),
            None => changed_input(&mut random, &seeds, input),
        };
        let unchanged = seeds.each_ref().map(|seed| *seed == code);
        let watched = too_long(TEST, SECTION, SEED, &name);
        let judged = watchdog.watch(watched, || fuzzed.judge(&code, unchanged, suite, lengths))?;
        failed.extend(findings(&fuzzed.world, TEST, &name, judged.broken)?);
        if judged.is_spent {
            if fuzzed.world.devices.len() < DEVICES_OF_ONE_WORLD && fuzzed.world.violations().is_empty() {
                fuzzed.take_a_new_device(TEST, suite)?;
            } else {
                fuzzed = FuzzedCodes::reach(TEST, suite)?;
            }
        }
        fuzz::progress(TEST, input.saturating_add(1), inputs);
    }
    ran(&fuzzed.world, TEST, SECTION, inputs, &watchdog)?;
    fail_if_any(TEST, SEED, &failed)
}
