// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Fuzzers of the paths by which bytes enter a core (api.md 4.1, 5.2, 7.2, 8.5): messages
//! from the transport, records given back at a start, bootstrapping codes, and group copies. Each
//! input is a message, record, code or copy of a run of the bus, changed (`cpb_conformance::fuzz`); a run gives
//! `CPB_FUZZ_INPUTS` inputs to each, 200 unless set, in every cipher suite the library supports: the inputs
//! go to the suites in turns (`cpb_conformance::fuzz::turn_of`), so a short run of a part meets a few of them
//! and a long one all. Every run has the same seed unless `CPB_FUZZ_SEED` gives another; a result line names
//! the two variables that repeat its input.
//!
//! On every input the calls return within the time limit of the run (`CPB_FUZZ_INPUT_SECONDS`, 5
//! unless set), else the run ends with the result line of that input, which names the limit; the
//! simulator's checks of the interface hold; and the oracle of the bus model holds after it.
//!
//! A message is judged both ways (`cpb_conformance::judge`). One that `cpb_core_receive` discards
//! has its check named in the log, but for one that the second reader of the format (`tools/cpb_format`) reads
//! without an error and the state of the device does not take, and changes nothing: no write, event or signature request, the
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
//! A changed group copy is judged by the second reader of the format (`tools/cpb_device/group_copy.py`),
//! which makes the checks of format 11.5 on it: a copy that fails one for every device is discarded.
//!
//! The messages of the short code exchange (format 8.6) are changed while the side that awaits them stands at
//! that step. Signatures cover all of them but the `ShortCodeConfirmation`, whose changes are judged by its
//! fields: one that names the attempt with another `confirmP` fails it, any other leaves it as it is.
//!
//! A library that answers every input alike passes none of them: each fuzzer also gives what is
//! right, a record, a code, a copy or a message of the exchange as it was made or the next step of the bus, and
//! expects it to be taken.
//! An input that was taken may have changed the device, so the next goes to a device made anew.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::captured::{Captured, CapturedDevice, CheckedCopy, FormatReaders};
use cpb_conformance::catalog::{
    SHORT_CODE_WINDOW_SECONDS, short_code_suites, skip_without_short_code, update_owner_key,
};
use cpb_conformance::core_commands::Refusal;
use cpb_conformance::fuzz::{self, Change, Watchdog, mutate};
use cpb_conformance::group::{
    admit_held_devices, approve_first_state, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, new_device, next_group_state, reported, settle_network, step_ok,
};
use cpb_conformance::judge::{
    CodeReader, Confirmation, Genuine, Given, Lengths, code_fault, header_fault, lawful_answer, must_discard,
    named_session, names_a_check, owes_a_check,
};
use cpb_conformance::manage::{GROUP_COPY_PART, last_group_copy, recovery_keys};
use cpb_conformance::observe::{epoch_of_group_state, suite_lengths, supported_suites};
use cpb_conformance::short_codes::SESPAKE_SUITE;
use cpb_conformance::states::{DeviceState, Snapshot, Subject, expect_state, message_kind, reach, snapshot};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::device::Call;
use cpb_simulator::storage::{Record, RecordName, RecordStore};
use cpb_simulator::world::QuietDelivery;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Random, Start, World};
use cpb_sys::{
    CPB_MIN_PBKDF_ITERATIONS, cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind,
    cpb_status,
};

/// The seed of every run in this file, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x4655_5A5A_494E_5055;
/// The address the inputs come from.
const FUZZ_ADDRESS: &[u8] = b"fuzzer";
/// Validity of the codes of these runs, in seconds: longer than any run.
const CODE_SECONDS: u32 = 3600;
/// The proposed display name of the bootstrapping runs.
const PROPOSED_NAME: &[u8] = b"fuzzed device";
/// The function by which a core takes a record.
const LOAD_RECORD: &str = "cpb_core_load_record";
/// The inputs of a part that go to one cipher suite before the next has its turn: as many as a short run
/// gives, since a device in its state costs more than its inputs.
const INPUTS_OF_A_SUITE: u64 = fuzz::SHORT_RUN_INPUTS;
/// The same of the codes, whose devices cost little: a short run meets every suite.
const CODES_OF_A_SUITE: u64 = 20;
/// Of every so many inputs of the codes, and of the group copies, the first are as they were made.
const UNCHANGED_EVERY: u64 = 10;
/// A world of the codes or of the group copies gets this many devices before the next world takes its place.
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

/// Judges the wipe that ends a device after its inputs, as an application ends it (api.md
/// 3.4).
fn wipe_of(given: Result<(Call, usize), String>) -> Judged {
    let mut judged = Judged::default();
    match given {
        Ok((call, _)) if call.is_ok() => {}
        other => judged.breaks(
            "api.md 3.4",
            "after its inputs the device is wiped: cpb_core_wipe returns CPB_STATUS_OK",
            format!("{:?}", other.map(|(call, _)| call)),
        ),
    }
    judged
}

/// A cipher suite of these runs with its lengths.
type FuzzedSuite = (cpb_cipher_suite, Lengths);

/// `suites` with their lengths.
fn with_lengths(suites: Vec<cpb_cipher_suite>) -> Result<Vec<FuzzedSuite>, Failure> {
    let of_suite = |suite: cpb_cipher_suite| {
        let lengths = suite_lengths(suite).and_then(|lengths| Lengths::of(&lengths));
        lengths.map(|lengths| (suite, lengths)).ok_or_else(|| {
            Failure::from(format!("the library gives no lengths of {}, which it supports", name_of(suite)))
        })
    };
    suites.into_iter().map(of_suite).collect()
}

/// The cipher suites of these runs: every one the library supports.
fn run_suites(test: &str) -> Result<Vec<FuzzedSuite>, Failure> {
    let suites = supported_suites();
    if suites.is_empty() {
        return Err(Failure::from(format!("{test}: the library supports no cipher suite (format 4.11)")));
    }
    with_lengths(suites)
}

/// A cipher suite as the format writes it (4.1).
fn name_of(suite: cpb_cipher_suite) -> String {
    format!("suite 0x{:04X}", suite.0)
}

/// What names an input in a result line, with what repeats it.
fn label(seed: u64, input: u64, suite: cpb_cipher_suite, what: &str) -> String {
    format!("{}: {}, {what}", fuzz::to_repeat(seed, input), name_of(suite))
}

/// What one cipher suite has of a fuzzer: the devices it was brought to, once it had an input, and the number of
/// its inputs.
struct SuiteRun<Devices> {
    suite: FuzzedSuite,
    devices: Option<Devices>,
    given: u64,
}

/// The cipher suites of a part of a fuzzer, whose inputs go to them in turns.
struct Turns<Devices> {
    part: u64,
    turn: u64,
    runs: Vec<SuiteRun<Devices>>,
}

impl<Devices> Turns<Devices> {
    fn new(part: u64, turn: u64, suites: &[FuzzedSuite]) -> Self {
        let runs = suites.iter().map(|suite| SuiteRun { suite: *suite, devices: None, given: 0 }).collect();
        Self { part, turn, runs }
    }

    /// The suite whose turn it is at `input`, its devices, made by `reach` for its first input, and the number
    /// of its inputs before this one.
    fn next(
        &mut self,
        input: u64,
        reach: impl FnOnce(FuzzedSuite) -> Result<Devices, Failure>,
    ) -> Result<(FuzzedSuite, &mut Devices, u64), Failure> {
        let at = fuzz::turn_of(self.part, input, self.turn, self.runs.len());
        let run = self.runs.get_mut(at).ok_or("no cipher suite has a turn")?;
        if run.devices.is_none() {
            run.devices = Some(reach(run.suite)?);
        }
        let before = run.given;
        run.given = before.saturating_add(1);
        let devices = run.devices.as_mut().ok_or("the cipher suite has no devices")?;
        Ok((run.suite, devices, before))
    }

    /// The suites that had an input, with their devices and the number of their inputs.
    fn ended(self) -> impl Iterator<Item = (cpb_cipher_suite, Devices, u64)> {
        self.runs.into_iter().filter_map(|run| run.devices.map(|devices| (run.suite.0, devices, run.given)))
    }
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

/// The line that says the fuzzer gave a cipher suite its inputs, with the time limit of each.
fn ran(
    world: &World,
    (test, section): (&str, &str),
    suite: cpb_cipher_suite,
    inputs: u64,
    watchdog: &Watchdog,
) -> Result<(), Failure> {
    let claim = Claim {
        test,
        requirements: &[],
        section,
        expected: "every input is judged as the text says",
        strength: Strength::Required,
    };
    let limit = watchdog.limit().as_secs();
    record(
        world,
        claim,
        &format!("{}: {inputs} inputs given, each within a limit of {limit} seconds", name_of(suite)),
        true,
    )?;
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
    suite: cpb_cipher_suite,
    subject: Subject,
    own: Vec<u8>,
    seeds: Vec<Vec<u8>>,
    /// The messages made before the inputs. What the device sends to an input it discards is one of
    /// them or serves no later input, and after one it takes comes a device made anew.
    genuine: Genuine,
    /// The keys, each with a session of it, that it has answered with a `KeyNotInGroup` in its session.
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
        Ok(Self { world, suite, subject, own, seeds, genuine, answered: BTreeSet::new() })
    }

    /// Gives the device one input and judges what it did with it.
    fn judge(&mut self, bytes: &[u8], readers: &mut FormatReaders) -> Result<Judged, Failure> {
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
                let is_answered = self.only_names_an_unknown_key(bytes, (&before, &after), &delivery);
                self.keep_answered_sessions(&delivery);
                let reason = must_discard(bytes, self.subject.state, &self.own, &self.genuine);
                if let Some(reason) = reason.filter(|_| !is_answered) {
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
                if !names_a_check(&delivery.checks) {
                    let failed = readers.reading_check(self.suite, bytes)?;
                    self.judge_unnamed_discard(&mut judged, bytes, &delivery.checks, failed.as_deref());
                }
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

    /// Whether what the device sent is an answer the format gives to a message the device does not take.
    fn sends_a_lawful_answer(&self, bytes: &[u8], before: &Snapshot, delivery: &QuietDelivery) -> bool {
        if delivery.transmits.is_empty() {
            return true;
        }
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
            held: (epoch_of_group_state(&self.world, self.subject.device).unwrap_or(before.state.2), before.state.3),
            answered: &self.answered,
            checks: &delivery.checks,
            genuine: &self.genuine,
        };
        lawful_answer(&delivery.transmits, &given)
    }

    /// Keeps the sessions of other keys the device answered with a `KeyNotInGroup`: each once in a session of its own.
    fn keep_answered_sessions(&mut self, delivery: &QuietDelivery) {
        for answer in &delivery.transmits {
            if message_kind(&answer.bytes) == Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP) {
                self.answered.extend(named_session(&answer.bytes).map(<[u8]>::to_vec));
            }
        }
    }

    /// Whether all the device did with an announcement is to tell its sender that the group state does
    /// not name its key: the device cannot check the signature of a key it does not hold (format 7.6).
    fn only_names_an_unknown_key(
        &self,
        bytes: &[u8],
        states: (&Snapshot, &Snapshot),
        delivery: &QuietDelivery,
    ) -> bool {
        let is_told = matches!(delivery.transmits.as_slice(), [answer]
            if message_kind(&answer.bytes) == Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP));
        let (before, after) = states;
        is_told && !delivery.changed && before == after && self.sends_a_lawful_answer(bytes, before, delivery)
    }

    fn judge_discard(
        &mut self,
        judged: &mut Judged,
        bytes: &[u8],
        (before, after): (&Snapshot, &Snapshot),
        delivery: &QuietDelivery,
    ) {
        let is_lawful = self.sends_a_lawful_answer(bytes, before, delivery);
        if delivery.changed || after != before || !is_lawful {
            let kinds: Vec<_> = delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
            judged.breaks(
                "api.md 4.1; format 3.5, 7.2, 7.3, 7.5, 7.6, 9.6",
                "a discarded message changes nothing: no write, event or signature request, the same state snapshot, \
                 and no message but one of the answers the format gives to a message the device does not take: the \
                 later announcement it holds, back to the device of an earlier one; a KeyNotInGroup of the host \
                 naming the key and the session of an announcement outside the group, once in a session; or the state request of a \
                 group member to its host after a later group state number",
                format!(
                    "discarded, checks {:?}, wrote, reported or asked {}, sent {kinds:?}, same snapshot {}",
                    delivery.checks,
                    delivery.changed,
                    after == before
                ),
            );
        }
        self.keep_answered_sessions(delivery);
    }

    /// Judges a discard whose log record names no check; `failed` is the check of the reading the message fails.
    fn judge_unnamed_discard(&self, judged: &mut Judged, bytes: &[u8], checks: &[cpb_check], failed: Option<&str>) {
        if failed.is_some() || owes_a_check(bytes, self.subject.state) {
            let reading = failed.map_or("reads without an error".to_owned(), |check| format!("fails {check}"));
            judged.breaks(
                "api.md 4.1, 9.2, A.5; format 3.3, 3.5, C.3",
                "the log record of a discarded message names the check that failed: CPB_CHECK_NONE is only for a \
                 message that reads without an error and that the state of the device does not take",
                format!(
                    "discarded, checks {checks:?}; {:?} of {} bytes, which {reading}",
                    message_kind(bytes),
                    bytes.len()
                ),
            );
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
            DeviceState::HostWithoutGroupState => {
                approve_first_state(world, test, &self.subject.group)?;
                expect_state(world, test, device, DeviceState::Host)
            }
            DeviceState::MemberWithoutCertificate => {
                for envelope in &self.subject.held {
                    for recipient in world.recipients(envelope) {
                        world.deliver_to(envelope, recipient)?;
                    }
                }
                settle_network(world, test)?;
                expect_state(world, test, device, DeviceState::Member)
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
    let suites = run_suites(TEST)?;
    let seed = fuzz::run_seed(SEED)?;
    let mut readers = FormatReaders::start(seed)?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for (part, state) in (0_u64..).zip(DeviceState::ALL) {
        let mut turns = Turns::new(part, INPUTS_OF_A_SUITE, &suites);
        let mut random = Random::new(seed ^ part);
        for input in 0..inputs {
            let reach = |suite| FuzzedDevice::reach(TEST, seed, state, suite);
            let (suite, fuzzed, _) = turns.next(input, reach)?;
            let (bytes, name) = changed_input(&mut random, &fuzzed.seeds, input);
            let label = label(seed, input, suite.0, &format!("{}, {name}", state.name()));
            let watched = watchdog.too_long(TEST, SECTION, seed, &label);
            let judged = watchdog.watch(watched.clone(), || fuzzed.judge(&bytes, &mut readers))?;
            failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
            if judged.is_spent {
                let next = reach(suite)?;
                let mut spent = std::mem::replace(fuzzed, next);
                let ended = watchdog.watch(watched, || spent.wipe());
                failed.extend(findings(&spent.world, TEST, &label, ended.broken)?);
            }
            fuzz::progress(TEST, input.saturating_add(1), inputs);
        }
        for (suite, mut fuzzed, given) in turns.ended() {
            fuzzed.goes_on(TEST)?;
            ran(&fuzzed.world, (TEST, SECTION), suite, given, &watchdog)?;
        }
    }
    fail_if_any(TEST, seed, &failed)
}

/// The records of a store that a core is given back at a start (api.md 5.2: every one but the group
/// copy), with their names.
fn records_of(store: &RecordStore) -> Vec<(RecordName, Record)> {
    const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
    store
        .records()
        .filter(|(name, _)| name.kind != GROUP_COPY.0)
        .map(|(name, record)| (*name, record.clone()))
        .collect()
}

/// A device that is started again and again with the records of another, one of them changed.
struct FuzzedStart {
    world: World,
    copy: usize,
    store: RecordStore,
    records: Vec<(RecordName, Record)>,
    seeds: Vec<Vec<u8>>,
}

impl FuzzedStart {
    /// The device with the records of one in `state`, which it was started with once as they are.
    fn reach(test: &str, seed: u64, state: DeviceState, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let subject = reach(&mut world, test, state, suite)?;
        let holder = world.devices.get(subject.device).ok_or("no such device")?;
        let (config, store): (DeviceConfig, RecordStore) = (holder.config.clone(), holder.store.clone());
        let copy = world.add_device("device with a changed record", config);
        let records = records_of(&store);
        let seeds = records.iter().map(|(_, record)| record.bytes.clone()).collect();
        let mut fuzzed = Self { world, copy, store, records, seeds };
        fuzzed.takes_its_records(test)?;
        Ok(fuzzed)
    }

    /// The device starts with the records as they are.
    fn takes_its_records(&mut self, test: &str) -> Result<(), Failure> {
        let unchanged = self.store.clone();
        let (started, _) = self.start(&unchanged)?;
        step_ok(&self.world, test, "api.md 3.1, 5.2, A.4", started)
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
                "api.md 3.1, 5.2, A.4",
                "cpb_core_load_record takes a record or refuses it with CPB_STATUS_INVALID_RECORD, \
                 CPB_STATUS_RECORD_TOO_NEW or CPB_STATUS_UNSUPPORTED_CIPHER_SUITE, and no call returns \
                 CPB_STATUS_INTERNAL",
                format!("load_record {loads:?}; the start ended with {started:?}"),
            );
        }
        if is_empty && !loads.contains(&cpb_status::CPB_STATUS_INVALID_RECORD) {
            judged.breaks(
                "api.md 5.2, A.4",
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
    const SECTION: &str = "api.md 3.1, 5.2, A.4";
    let suites = run_suites(TEST)?;
    let seed = fuzz::run_seed(SEED)?;
    let watchdog = Watchdog::start();
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for (part, state) in (0_u64..).zip([DeviceState::Member, DeviceState::Host]) {
        let mut turns = Turns::new(part, INPUTS_OF_A_SUITE, &suites);
        let mut random = Random::new(seed ^ part);
        for input in 0..inputs {
            let reach = |(suite, _): FuzzedSuite| FuzzedStart::reach(TEST, seed, state, suite);
            let (suite, fuzzed, before) = turns.next(input, reach)?;
            let index = usize::try_from(random.below(u64::try_from(fuzzed.records.len()).unwrap_or(1))).unwrap_or(0);
            let (name, original) = fuzzed.records.get(index).cloned().ok_or("the device holds no record")?;
            // The first input of each suite is the one changed record whose outcome the text names.
            let (bytes, changes) = if before == 0 {
                (Vec::new(), Vec::new())
            } else {
                mutate(&mut random, &original.bytes, &fuzzed.seeds)
            };
            let what = format!(
                "{}, input {input} (record of kind {}, {} bytes, changed by {changes:?})",
                state.name(),
                name.kind,
                bytes.len()
            );
            let label = label(seed, input, suite.0, &what);
            let watched = watchdog.too_long(TEST, SECTION, seed, &label);
            let judged = watchdog.watch(watched, || fuzzed.judge(name, bytes));
            failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
            if judged.is_spent {
                *fuzzed = reach(suite)?;
            }
            fuzz::progress(TEST, input.saturating_add(1), inputs);
        }
        for (suite, mut fuzzed, given) in turns.ended() {
            fuzzed.takes_its_records(TEST)?;
            ran(&fuzzed.world, (TEST, SECTION), suite, given, &watchdog)?;
        }
    }
    fail_if_any(TEST, seed, &failed)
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
    fn reach(test: &str, seed: u64, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(seed);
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
    fn judge(&mut self, code: &[u8], unchanged: [bool; 2], (suite, lengths): FuzzedSuite) -> Result<Judged, Failure> {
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
        judged.breaks("api.md 2.7, 7.2, A.4", REFUSES_A_CODE, did.to_owned());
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
    let suites = run_suites(TEST)?;
    let seed = fuzz::run_seed(SEED)?;
    let watchdog = Watchdog::start();
    let mut turns = Turns::new(0, CODES_OF_A_SUITE, &suites);
    let mut random = Random::new(seed);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let reach = |(suite, _): FuzzedSuite| FuzzedCodes::reach(TEST, seed, suite);
        let (suite, fuzzed, before) = turns.next(input, reach)?;
        let seeds = [fuzzed.host_code.clone(), fuzzed.device_code.clone()];
        // The inputs of a suite begin with the two codes as they were issued.
        let turn = before % UNCHANGED_EVERY;
        let (code, name) = match usize::try_from(turn).ok().and_then(|turn| seeds.get(turn)) {
            Some(unchanged) => (unchanged.clone(), format!("input {input} (code {turn} as issued)")),
            None => changed_input(&mut random, &seeds, input),
        };
        let label = label(seed, input, suite.0, &name);
        let unchanged = seeds.each_ref().map(|seed| *seed == code);
        let watched = watchdog.too_long(TEST, SECTION, seed, &label);
        let judged = watchdog.watch(watched, || fuzzed.judge(&code, unchanged, suite))?;
        failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
        if judged.is_spent {
            if fuzzed.world.devices.len() < DEVICES_OF_ONE_WORLD && fuzzed.world.violations().is_empty() {
                fuzzed.take_a_new_device(TEST, suite.0)?;
            } else {
                *fuzzed = reach(suite)?;
            }
        }
        fuzz::progress(TEST, input.saturating_add(1), inputs);
    }
    for (suite, fuzzed, given) in turns.ended() {
        ran(&fuzzed.world, (TEST, SECTION), suite, given, &watchdog)?;
    }
    fail_if_any(TEST, seed, &failed)
}

/// The sizes of the parts a group copy is given in, by the input: small ones, and the whole at once.
const COPY_PARTS: [usize; 3] = [GROUP_COPY_PART, 257, usize::MAX];

/// A group member and a new device, which are given the copies of the host.
struct FuzzedCopies {
    world: World,
    captured: Captured,
    /// The second reader, a captured device outside the group.
    reader: CapturedDevice,
    /// The copies as the host made them: one that ends with an owner key update, and one of the group
    /// state after it.
    copies: Vec<Vec<u8>>,
    /// The public recovery key of both.
    recovery_key: Vec<u8>,
    member: usize,
    new_device: usize,
}

impl FuzzedCopies {
    fn reach(test: &str, seed: u64, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let captured = Captured::attach(&mut world)?;
        let reader = captured.add_detached(&mut world, "reader", suite)?;
        let group = group_with_members(&mut world, test, suite, 1)?;
        let member = group.members.first().ok_or("the group has no member")?.device;
        update_owner_key(&mut world, test, &group)?;
        let mut copies = vec![last_group_copy(&world, &group)?];
        next_group_state(&mut world, test, &group)?;
        copies.push(last_group_copy(&world, &group)?);
        let (recovery_key, _) = recovery_keys(&mut world, &group)?;
        let mut fuzzed = Self { world, captured, reader, copies, recovery_key, member, new_device: member };
        fuzzed.take_a_new_device(test, suite)?;
        Ok(fuzzed)
    }

    fn take_a_new_device(&mut self, test: &str, suite: cpb_cipher_suite) -> Result<(), Failure> {
        self.new_device = new_device(&mut self.world, test, "fuzzed new device", suite)?;
        settle_network(&mut self.world, test)
    }

    /// Whether the full group state of a copy is beyond the limits of the device: it can be read, and says
    /// it has more lines than the device holds.
    fn exceeds_the_limits(&self, device: usize, checked: &CheckedCopy) -> bool {
        let held = self.world.devices.get(device).map(|device| i128::from(device.config.limits.max_hosted_members));
        checked.lines.is_some_and(|lines| held.is_some_and(|held| lines > held))
    }

    /// Gives `copy` to the device, and judges what it did with it by what the second reader found.
    fn judge_copy(
        &mut self,
        device: usize,
        (copy, part_size): (&[u8], usize),
        is_unchanged: bool,
        checked: &CheckedCopy,
    ) -> Result<Judged, Failure> {
        const SECTION: &str = "api.md 8.5; format 3.5, 11.5";
        let mut judged = Judged::default();
        let participant = Participant::Device(device);
        let before = snapshot(&mut self.world, device)?;
        let mark = self.world.mark();
        let call = match self.world.take_group_copy(device, copy, part_size, &self.recovery_key) {
            Ok(call) => call,
            Err(error) => {
                judged.breaks_a_rule(&error);
                return Ok(judged);
            }
        };
        if let Err(error) = self.world.observe() {
            judged.breaks_a_rule(&error);
        }
        let quiet = self.world.sent_since(participant, mark).is_empty()
            && self.world.events_since(participant, mark).is_empty()
            && self.world.signature_requests_since(participant, mark).is_empty()
            && snapshot(&mut self.world, device)? == before;
        let checks: Vec<_> = self.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let did = format!("device {device}: {:?}, checks {checks:?}, changed nothing {quiet}", call.status);
        if is_unchanged && !call.is_ok() {
            judged.breaks(SECTION, "a group copy is taken as the host made it: CPB_STATUS_OK", did.clone());
        }
        if let (Some(fault), true) = (&checked.failed, call.is_ok()) {
            judged.breaks(
                SECTION,
                "a group copy that fails a check of format 11.5 is not taken",
                format!("{did}, but it fails the check {fault:?}"),
            );
        }
        // The text gives no order between the checks and the limits of the core (format 11.5, api.md A.1);
        // bytes that are no group copy, or no bytes at all, are discarded whatever the limits. A core may have
        // no room for the tail of a message of a later minor version, and finds that before what follows it.
        let is_named = call.status == cpb_status::CPB_STATUS_DISCARDED && names_a_check(&checks);
        let is_full = call.status == cpb_status::CPB_STATUS_CAPACITY
            && (checked.holds_a_later_tail || self.exceeds_the_limits(device, checked));
        if !call.is_ok() && !(quiet && (is_named || is_full)) {
            judged.breaks(
                SECTION,
                "a group copy that is not taken gives CPB_STATUS_DISCARDED, or CPB_STATUS_CAPACITY for a group state \
                 beyond the limits of the core or for a message in the copy that has the tail of a later minor \
                 version, changes nothing, and the log record of a discard names the check",
                did,
            );
        }
        judged.is_spent |= call.is_ok();
        Ok(judged)
    }

    /// Gives `copy` to the group member and to the new device.
    fn judge(&mut self, copy: &[u8], part_size: usize) -> Result<Judged, Failure> {
        let checked = self.captured.check_group_copy(&mut self.world, &self.reader, (copy, &self.recovery_key))?;
        let is_unchanged = self.copies.iter().any(|original| original == copy);
        let of_member = self.judge_copy(self.member, (copy, part_size), is_unchanged, &checked)?;
        let mut judged = self.judge_copy(self.new_device, (copy, part_size), is_unchanged, &checked)?;
        judged.broken.extend(of_member.broken);
        judged.is_spent |= of_member.is_spent;
        self.world.take_in_flight();
        Ok(judged)
    }
}

/// Changed group copies (format 11.5) given in parts to a group member and to a new device, and among
/// them the copies as the host made them.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_group_copies() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_group_copies";
    const SECTION: &str = "api.md 8.5; format 11.5";
    let suites = run_suites(TEST)?;
    let seed = fuzz::run_seed(SEED)?;
    let watchdog = Watchdog::start();
    let mut turns = Turns::new(0, INPUTS_OF_A_SUITE, &suites);
    let mut random = Random::new(seed);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    for input in 0..inputs {
        let reach = |(suite, _): FuzzedSuite| FuzzedCopies::reach(TEST, seed, suite);
        let (suite, fuzzed, before) = turns.next(input, reach)?;
        // The inputs of a suite begin with the copies as they were made.
        let turn = before % UNCHANGED_EVERY;
        let (copy, name) = match usize::try_from(turn).ok().and_then(|turn| fuzzed.copies.get(turn)) {
            Some(unchanged) => (unchanged.clone(), format!("input {input} (group copy {turn} as made)")),
            None => changed_input(&mut random, &fuzzed.copies, input),
        };
        let label = label(seed, input, suite.0, &name);
        let choice = random.below(u64::try_from(COPY_PARTS.len()).unwrap_or(1));
        let part_size = usize::try_from(choice).ok().and_then(|at| COPY_PARTS.get(at)).copied().unwrap_or(usize::MAX);
        let watched = watchdog.too_long(TEST, SECTION, seed, &label);
        let judged = watchdog.watch(watched, || fuzzed.judge(&copy, part_size))?;
        failed.extend(findings(&fuzzed.world, TEST, &label, judged.broken)?);
        if judged.is_spent {
            if fuzzed.world.devices.len() < DEVICES_OF_ONE_WORLD && fuzzed.world.violations().is_empty() {
                fuzzed.take_a_new_device(TEST, suite.0)?;
            } else {
                *fuzzed = reach(suite)?;
            }
        }
        fuzz::progress(TEST, input.saturating_add(1), inputs);
    }
    for (suite, fuzzed, given) in turns.ended() {
        ran(&fuzzed.world, (TEST, SECTION), suite, given, &watchdog)?;
    }
    fail_if_any(TEST, seed, &failed)
}

/// The section of the short code exchange.
const EXCHANGE_SECTION: &str = "format 8.6, C.3";
/// The changed messages that one short code exchange gets, at one of its steps.
const INPUTS_OF_AN_EXCHANGE: u64 = 10;
/// One changed message in this many is any message of the exchange so far, and the others the one awaited.
const ANY_MESSAGE_ONE_IN: u64 = 4;

/// A message of the short code exchange that one side awaits (format 8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AwaitedMessage {
    kind: cpb_message_kind,
    name: &'static str,
    /// Whether the host awaits it, else the new device.
    by_host: bool,
}

/// The messages of the exchange in order; only suite 0x0005 has the last.
const EXCHANGE: [AwaitedMessage; 5] = [
    AwaitedMessage {
        kind: cpb_message_kind::CPB_MESSAGE_SHORT_CODE_ANNOUNCEMENT,
        name: "ShortCodeAnnouncement",
        by_host: true,
    },
    AwaitedMessage {
        kind: cpb_message_kind::CPB_MESSAGE_SHORT_CODE_HOST_ANNOUNCEMENT,
        name: "ShortCodeHostAnnouncement",
        by_host: false,
    },
    AwaitedMessage {
        kind: cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_ANNOUNCEMENT,
        name: "ShortCodeDeviceAnnouncement",
        by_host: true,
    },
    AwaitedMessage {
        kind: cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION,
        name: "ShortCodeConfirmation",
        by_host: false,
    },
    AwaitedMessage {
        kind: cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION,
        name: "ShortCodeDeviceConfirmation",
        by_host: true,
    },
];

/// Every step of the exchange in every suite of `suites`, by the place of the suite: the first step in each
/// suite, then the second, so that a short run meets each suite.
fn exchange_steps(suites: &[FuzzedSuite]) -> Vec<(usize, AwaitedMessage)> {
    let has = |suite: cpb_cipher_suite, awaited: AwaitedMessage| {
        suite == SESPAKE_SUITE || awaited.kind != cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION
    };
    let in_each_suite = |awaited: AwaitedMessage| {
        let of_suite = suites.iter().enumerate().filter(move |(_, (suite, _))| has(*suite, awaited));
        of_suite.map(move |(place, _)| (place, awaited))
    };
    EXCHANGE.into_iter().flat_map(in_each_suite).collect()
}

/// The host of a group on which a person types the short codes of new devices, one after another.
struct FuzzedHost {
    /// The side that is given the changed messages: the host, or the new device of the exchange.
    side: FuzzedDevice,
    suite: FuzzedSuite,
    host: usize,
}

/// A new device in a short code exchange with the host, up to a step.
struct FuzzedExchange {
    device: usize,
    code_id: u32,
    /// Where the history stood when the exchange began.
    mark: usize,
    /// The message a side awaits, as it was made, and those in flight with it.
    awaited: Envelope,
    with_it: Vec<Envelope>,
}

impl FuzzedHost {
    fn reach(test: &str, seed: u64, suite: FuzzedSuite) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let group = hosted_group(&mut world, test, suite.0)?;
        let _ = world.take_in_flight();
        let host = group.host.device;
        let own = group.host.reference.clone();
        let subject = Subject { group, device: host, state: DeviceState::Host, held: Vec::new() };
        let genuine = Genuine::of(&world, suite.1);
        let side =
            FuzzedDevice { world, suite: suite.0, subject, own, seeds: Vec::new(), genuine, answered: BTreeSet::new() };
        Ok(Self { side, suite, host })
    }

    /// Gives `envelope` to `device` as it was made.
    fn deliver(&mut self, envelope: &Envelope, device: usize) -> Result<Call, Failure> {
        Ok(self.side.world.deliver_to(envelope, Participant::Device(device))?)
    }

    /// Gives each of `envelopes` to those it is for.
    fn deliver_all(&mut self, envelopes: &[Envelope]) -> Result<(), Failure> {
        for envelope in envelopes {
            for recipient in self.side.world.recipients(envelope) {
                self.side.world.deliver_to(envelope, recipient)?;
            }
        }
        Ok(())
    }

    /// A new device whose code a person typed on the host opens its window, and the two exchange their messages
    /// until one side awaits `until`, which is held back.
    fn begin(&mut self, test: &str, until: AwaitedMessage) -> Result<FuzzedExchange, Failure> {
        const SECTION: &str = "api.md 7.3, format 8.6";
        let world = &mut self.side.world;
        let device = new_device(world, test, "fuzzed new device", self.suite.0)?;
        settle_network(world, test)?;
        let (issued, digits) = world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
        step_ok(world, test, SECTION, issued)?;
        let (entered, code) = world.enter_short_code(self.host, CODE_SECONDS, &digits)?;
        step_ok(world, test, SECTION, entered)?;
        let mark = world.mark();
        let opened = world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, PROPOSED_NAME)?;
        step_ok(world, test, SECTION, opened)?;
        let device_own = world.key_reference_of(device)?;
        let mut seeds = Vec::new();
        for next in EXCHANGE {
            let receiver = if next.by_host { self.host } else { device };
            let mut with_it = self.side.world.take_in_flight();
            let place = with_it.iter().position(|envelope| message_kind(&envelope.bytes) == Some(next.kind));
            let awaited = place.map(|place| with_it.remove(place)).ok_or_else(|| {
                Failure::from(format!(
                    "{test}: {}: no {} in the short code exchange (format 8.6)",
                    name_of(self.suite.0),
                    next.name
                ))
            })?;
            seeds.push(awaited.bytes.clone());
            if next == until {
                self.stand_at(receiver, device_own, seeds);
                return Ok(FuzzedExchange { device, code_id: code.code_id, mark, awaited, with_it });
            }
            self.deliver(&awaited, receiver)?;
            self.deliver_all(&with_it)?;
        }
        Err(Failure::from("the exchange has no such step"))
    }

    /// The changed messages go to `receiver`, the host or the new device whose key reference is `device_own`.
    fn stand_at(&mut self, receiver: usize, device_own: Vec<u8>, seeds: Vec<Vec<u8>>) {
        let is_host = receiver == self.host;
        let side = &mut self.side;
        side.subject.device = receiver;
        side.subject.state = if is_host { DeviceState::Host } else { DeviceState::NewDevice };
        side.own = if is_host { side.subject.group.host.reference.clone() } else { device_own };
        side.genuine = Genuine::of(&side.world, self.suite.1);
        side.seeds = seeds;
    }

    /// The message awaited, or now and then another of the exchange, changed into one that nobody made.
    fn changed(&self, random: &mut Random, input: u64) -> (Vec<u8>, String) {
        let seeds = &self.side.seeds;
        let last = seeds.len().saturating_sub(1);
        let index = if random.chance(1, ANY_MESSAGE_ONE_IN) {
            usize::try_from(random.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(last)
        } else {
            last
        };
        let original = seeds.get(index).cloned().unwrap_or_default();
        let (mut bytes, mut changes) = mutate(random, &original, seeds);
        // A change can leave a message as it was: a number set to the zero it is.
        if self.side.genuine.made(&bytes) {
            fuzz::apply(random, Change::FlipBit, &mut bytes, seeds);
            changes.push(Change::FlipBit);
        }
        let name = EXCHANGE.get(index).map_or("message", |message| message.name);
        (bytes, format!("input {input} ({name} changed by {changes:?})"))
    }

    /// Gives the side one changed message and judges what it did with it; `is_spent` says that the exchange is
    /// over. A `ShortCodeDeviceConfirmation` that fails a check of the host ends the exchange, since each
    /// attempt tests one guess; the text does not say which check comes first (format 8.6).
    fn judge(&mut self, bytes: &[u8], readers: &mut FormatReaders) -> Result<Judged, Failure> {
        if self.side.genuine.confirmation(bytes) == Confirmation::Wrong && self.side.subject.device != self.host {
            if let [.., awaited] = self.side.seeds.as_slice() {
                if message_kind(awaited) == Some(cpb_message_kind::CPB_MESSAGE_SHORT_CODE_CONFIRMATION) {
                    return Ok(self.judge_failed_attempt(bytes));
                }
            }
        }
        let mut judged = self.side.judge(bytes, readers)?;
        judged.is_spent |= header_fault(bytes).is_none()
            && message_kind(bytes) == Some(cpb_message_kind::CPB_MESSAGE_SHORT_CODE_DEVICE_CONFIRMATION);
        Ok(judged)
    }

    /// Gives the new device a `ShortCodeConfirmation` of its attempt with a wrong `confirmP`, which fails the
    /// attempt.
    fn judge_failed_attempt(&mut self, bytes: &[u8]) -> Judged {
        let mut judged = Judged { broken: Vec::new(), is_spent: true };
        let device = self.side.subject.device;
        let participant = Participant::Device(device);
        let world = &mut self.side.world;
        let mark = world.mark();
        let delivery = match world.inject_quietly(device, FUZZ_ADDRESS, bytes) {
            Ok(delivery) => delivery,
            Err(error) => {
                judged.breaks_a_rule(&error);
                return judged;
            }
        };
        if let Err(error) = world.observe() {
            judged.breaks_a_rule(&error);
        }
        let _ = world.take_in_flight();
        let has_failed = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED);
        let is_bootstrapped = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        let is_named = delivery.checks.contains(&cpb_check::CPB_CHECK_SHORT_CODE);
        if !has_failed || is_bootstrapped || !is_named || !delivery.transmits.is_empty() {
            let kinds: Vec<_> = delivery.transmits.iter().map(|transmit| message_kind(&transmit.bytes)).collect();
            judged.breaks(
                "format 8.6, C.3; api.md 7.3, A.5",
                "a ShortCodeConfirmation with a confirmP that is not valid fails the attempt: the new device reports \
                 CPB_EVENT_SHORT_CODE_ATTEMPT_FAILED, its log names CPB_CHECK_SHORT_CODE, it sends nothing and is not \
                 bootstrapped",
                format!(
                    "{:?}, checks {:?}, sent {kinds:?}; {}",
                    delivery.call.status,
                    delivery.checks,
                    event_kinds(world, participant, mark)
                ),
            );
        }
        judged
    }

    /// After changed messages that a side discarded, the exchange goes on with the messages as they were made,
    /// and ends with the new device bootstrapped.
    fn goes_on(&mut self, test: &str, exchange: &FuzzedExchange) -> Judged {
        let mut judged = Judged::default();
        let taken = self.play_on(test, exchange);
        let world = &self.side.world;
        let participant = Participant::Device(exchange.device);
        if !reported(world, participant, exchange.mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED) {
            judged.breaks(
                EXCHANGE_SECTION,
                "a side that discarded changed messages of a short code exchange takes the one it awaits as it was \
                 made, and the exchange ends with CPB_EVENT_BOOTSTRAPPED of the new device",
                format!(
                    "after the inputs of this exchange up to this one: cpb_core_receive returned {:?}; the new \
                     device: {}",
                    taken.map(|call| call.status),
                    event_kinds(world, participant, exchange.mark)
                ),
            );
        }
        judged
    }

    /// Gives the side the message it awaits, and lets the exchange go on by itself.
    fn play_on(&mut self, test: &str, exchange: &FuzzedExchange) -> Result<Call, Failure> {
        let call = self.deliver(&exchange.awaited, self.side.subject.device)?;
        self.deliver_all(&exchange.with_it)?;
        settle_network(&mut self.side.world, test)?;
        Ok(call)
    }

    /// Clears the exchange away, so that the next begins with a host that holds no code, no admission request
    /// and, in a new session, no other device: the new device is wiped, as an application ends it.
    fn end(&mut self, test: &str, exchange: &FuzzedExchange) -> Result<Judged, Failure> {
        let world = &mut self.side.world;
        // The host has closed the code of an exchange that succeeded, so either answer is right.
        let _ = world.revoke_bootstrapping_code(self.host, exchange.code_id)?;
        for request in world.admission_requests(self.host)?.1 {
            let dropped = world.drop_admission_request(self.host, &request.code_number)?;
            step_ok(world, test, "api.md 8.3", dropped)?;
        }
        let judged = wipe_of(world.wipe_device(exchange.device));
        if let Some(device) = world.devices.get_mut(exchange.device) {
            device.power_off();
        }
        let begun = world.start_session(self.host)?;
        step_ok(world, test, "api.md 3.1, 4.3", begun)?;
        settle_network(world, test)?;
        // It answers each session of a key outside its group once in a session of its own.
        self.side.answered.clear();
        Ok(judged)
    }

    /// Whether another new device can take its place in this world.
    fn is_used_up(&self) -> bool {
        self.side.world.devices.len() >= DEVICES_OF_ONE_WORLD || !self.side.world.violations().is_empty()
    }
}

/// Changed messages of the short code exchange (format 8.6), each given to the side that stands at a step of
/// it, in every cipher suite that has a short code: a message that a signature covers is discarded and changes
/// nothing, a confirmation with another `confirmP` fails the attempt, and otherwise the exchange goes on with
/// its messages as they were made until the new device is bootstrapped.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn fuzz_short_code_messages() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/fuzz_inputs.rs::fuzz_short_code_messages";
    let seed = fuzz::run_seed(SEED)?;
    // A library without any cipher suite fails here, and one whose suites have no short code is skipped.
    let _ = run_suites(TEST)?;
    let suites = with_lengths(short_code_suites())?;
    if suites.is_empty() {
        return skip_without_short_code(seed, TEST);
    }
    let mut readers = FormatReaders::start(seed)?;
    let watchdog = Watchdog::start();
    let steps = exchange_steps(&suites);
    let mut hosts: Vec<(u64, Option<FuzzedHost>)> = suites.iter().map(|_| (0, None)).collect();
    let mut random = Random::new(seed);
    let mut failed = Vec::new();
    let inputs = fuzz::inputs();
    let mut input = 0;
    for (place, until) in steps.into_iter().cycle() {
        if input >= inputs {
            break;
        }
        let suite = suites.get(place).copied().ok_or("no such suite")?;
        let (given, slot) = hosts.get_mut(place).ok_or("no such suite")?;
        if slot.as_ref().is_none_or(FuzzedHost::is_used_up) {
            *slot = Some(FuzzedHost::reach(TEST, seed, suite)?);
        }
        let host = slot.as_mut().ok_or("the suite has no host")?;
        let exchange = host.begin(TEST, until)?;
        let mut is_over = false;
        let mut last = String::new();
        for _ in 0..INPUTS_OF_AN_EXCHANGE.min(inputs.saturating_sub(input)) {
            let (bytes, name) = host.changed(&mut random, input);
            last = label(seed, input, suite.0, &format!("awaiting the {}, {name}", until.name));
            let watched = watchdog.too_long(TEST, EXCHANGE_SECTION, seed, &last);
            let judged = watchdog.watch(watched, || host.judge(&bytes, &mut readers))?;
            failed.extend(findings(&host.side.world, TEST, &last, judged.broken)?);
            input = input.saturating_add(1);
            *given = given.saturating_add(1);
            fuzz::progress(TEST, input, inputs);
            is_over = judged.is_spent;
            if is_over {
                break;
            }
        }
        let watched = watchdog.too_long(TEST, EXCHANGE_SECTION, seed, &last);
        let mut broken = Vec::new();
        if !host.side.world.violations().is_empty() {
            // The next exchange of the suite begins in another world.
            continue;
        }
        if !is_over {
            broken.extend(watchdog.watch(watched.clone(), || host.goes_on(TEST, &exchange)).broken);
        }
        broken.extend(watchdog.watch(watched, || host.end(TEST, &exchange))?.broken);
        failed.extend(findings(&host.side.world, TEST, &last, broken)?);
    }
    for ((suite, _), (given, host)) in suites.iter().zip(&hosts) {
        if let Some(host) = host {
            ran(&host.side.world, (TEST, EXCHANGE_SECTION), *suite, *given, &watchdog)?;
        }
    }
    fail_if_any(TEST, seed, &failed)
}
