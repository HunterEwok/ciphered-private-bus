// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The note that the application of a host keeps with an open bootstrapping code (api.md 7.2,
//! `cpb_core_set_code_note`): it comes back with the admission request made with the code, also if the power fails as
//! soon as the record of the request is written; only an open code takes one; it goes to no device, and it is erased
//! with the code and with the request.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{restart, update_owner_key};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, hosted_group, new_device, next_group_state, settle_network, step_ok,
};
use cpb_conformance::observe::{holds_record, required, run_for, supported_suites};
use cpb_conformance::open_codes::{CodeSource, OpenCode, code_sources, fill_with_issued_codes};
use cpb_conformance::runs::run_suite;
use cpb_conformance::vectors::hex;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::commands::AdmissionRequest;
use cpb_simulator::storage::{Record, RecordName};
use cpb_simulator::world::{RecordFault, StoreFault};
use cpb_simulator::{Participant, World};
use cpb_sys::{CPB_MAX_CODE_NOTE_LENGTH, cpb_cipher_suite, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x434f_4445_4e4f_5445;
const REQUEST: cpb_record_kind = cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST;
const LONGEST: usize = CPB_MAX_CODE_NOTE_LENGTH as usize;
const SHORT_NOTE: &[u8] = b"brought by the lamp";
/// The bytes of two notes that differ in each of them.
const ONE_BYTE: u8 = 0xA5;
const OTHER_BYTE: u8 = 0x5A;
/// How much longer than its time a code is waited for.
const TIMES_ITS_TIME: u32 = 2;
/// How often a host starts again from the records it holds.
const RESTARTS: usize = 2;
/// The bytes of a note looked for where none may be left: a note is random for whoever does not know it, so fewer
/// than this can come about without it.
const PART_OF_A_NOTE: usize = 16;

/// Records of an admission request that the library wrote before a code could have a note, with what it gave of them.
const EARLIER_RECORDS: &str = include_str!("../earlier-records/admission-requests.txt");
const HEXADECIMAL: u32 = 16;

/// A record of an admission request in the form without a note.
#[derive(Clone, Debug, Default)]
struct EarlierRecord {
    suite: u16,
    version: u16,
    device: Vec<u8>,
    name: Vec<u8>,
    code: Vec<u8>,
    bytes: Vec<u8>,
}

impl EarlierRecord {
    /// Every record of `EARLIER_RECORDS`.
    fn all() -> Result<Vec<Self>, Failure> {
        let mut records: Vec<Self> = Vec::new();
        for line in EARLIER_RECORDS.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
            let (word, value) = line.split_once(' ').ok_or_else(|| format!("no value in the line {line}"))?;
            if word == "suite" {
                let digits = value.trim_start_matches("0x");
                let suite = u16::from_str_radix(digits, HEXADECIMAL).map_err(|error| format!("{line}: {error}"))?;
                records.push(Self { suite, ..Self::default() });
                continue;
            }
            let record = records.last_mut().ok_or("the file begins with a cipher suite")?;
            match word {
                "version" => record.version = value.parse().map_err(|error| format!("{line}: {error}"))?,
                "device" => record.device = hex(value)?,
                "name" => record.name = hex(value)?,
                "code" => record.code = hex(value)?,
                "bytes" => record.bytes.extend(hex(value)?),
                _ => return Err(Failure::from(format!("no line of a record begins with {word}"))),
            }
        }
        Ok(records)
    }
}

/// A note of `length` bytes that follow each other upwards from `first`, so that it holds no byte as often as another
/// note and a zero among them.
fn note_of(first: u8, length: usize) -> Vec<u8> {
    (0..length).map(|place| first.wrapping_add(u8::try_from(place).unwrap_or_default())).collect()
}

/// A group whose host holds one open code, and the new device the code is for.
struct Bench {
    world: World,
    group: Group,
    device: usize,
    code: OpenCode,
}

impl Bench {
    fn new(test: &str, (suite, source): (cpb_cipher_suite, CodeSource)) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, test, suite)?;
        let device = new_device(&mut world, test, "new device", suite)?;
        let code = OpenCode::of(&mut world, test, source, group.host.device, device)?;
        Ok(Self { world, group, device, code })
    }

    fn host(&self) -> usize {
        self.group.host.device
    }

    /// The application keeps `note` with the code.
    fn notes(&mut self, test: &str, note: &[u8]) -> Result<(), Failure> {
        let call = self.world.set_code_note(self.host(), self.code.code_id, note)?;
        step_ok(&self.world, test, "api.md 7.2", call)
    }

    /// The new device begins with the code, and the network settles.
    fn bootstraps(&mut self, test: &str) -> Result<(), Failure> {
        self.code.begin(&mut self.world, test, self.device)?;
        settle_network(&mut self.world, test)
    }

    /// The notes of the admission requests the host holds.
    fn notes_held(&mut self) -> Result<Vec<Vec<u8>>, Failure> {
        let (_, requests) = self.world.admission_requests(self.host())?;
        Ok(requests.into_iter().map(|request| request.code_note).collect())
    }

    /// The bytes of every message that a device of the world sent, in order.
    fn messages(&self) -> Vec<(usize, Vec<u8>)> {
        let of =
            |device| self.world.sent_since(Participant::Device(device), 0).into_iter().map(move |sent| (device, sent));
        (0..self.world.devices.len()).flat_map(of).map(|(device, sent)| (device, sent.bytes.clone())).collect()
    }
}

/// A note with a code of each kind comes back with the admission request, whole and as it is: of one byte, of the greatest
/// length, and with zeros in it; a code without one gives an empty note. It is the same after each start of the host and
/// after an owner key update, which the request outlasts.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_note_comes_back_with_the_admission_request() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::a_note_comes_back_with_the_admission_request";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, 8.3; format 8.5",
        "cpb_core_get_admission_request gives the note the application kept with the code of the request, also after \
         restarts of the host and an owner key update, and an empty one if it kept none",
    );
    let notes = [
        None,
        Some(note_of(0, 1)),
        Some(SHORT_NOTE.to_vec()),
        Some(note_of(OTHER_BYTE, LONGEST)),
        Some(vec![0; LONGEST]),
    ];
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        for note in &notes {
            let mut bench = Bench::new(TEST, case)?;
            if let Some(note) = note {
                bench.notes(TEST, note)?;
            }
            bench.bootstraps(TEST)?;
            let host = bench.host();
            let mut seen = vec![bench.notes_held()?];
            for _ in 0..RESTARTS {
                restart(&mut bench.world, TEST, host)?;
                seen.push(bench.notes_held()?);
            }
            update_owner_key(&mut bench.world, TEST, &bench.group)?;
            seen.push(bench.notes_held()?);
            restart(&mut bench.world, TEST, host)?;
            seen.push(bench.notes_held()?);
            let expected = vec![note.clone().unwrap_or_default()];
            let is_right = seen.iter().all(|held| *held == expected);
            let observed = format!(
                "{case:?}, note {note:02x?}: at once, after {RESTARTS} restarts, after an owner key update and after a restart {seen:02x?}"
            );
            record(&bench.world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The power of the host fails as soon as the record of the admission request is written: of what the host asked for after
/// it nothing is, and the host starts from the records it holds. The note is in that record; so it is in one that is written
/// only at the second request for it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_note_is_in_the_first_record_of_the_request() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::a_note_is_in_the_first_record_of_the_request";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, 5.2; format 8.5",
        "the note is part of the record of the admission request from the first write on: a host that lost its power \
         right after it gives the request with the note",
    );
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        for (fault, held) in [
            (StoreFault::PowerLostAfter, 1),
            (StoreFault::Fails, 1),
            (StoreFault::FailsYetIsCarriedOutAndPowerIsLost { after: 0 }, 1),
            (StoreFault::PowerLostBefore, 0),
        ] {
            let mut bench = Bench::new(TEST, case)?;
            let note = note_of(ONE_BYTE, LONGEST);
            bench.notes(TEST, &note)?;
            let devices = vec![bench.host()];
            bench.world.planned_record_fault = Some(RecordFault { devices, kind: REQUEST, is_deletion: false, fault });
            bench.bootstraps(TEST)?;
            let mut is_met = bench.world.met_fault.is_some() && bench.world.planned_record_fault.is_none();
            if matches!(fault, StoreFault::Fails) {
                // The core asks for a failed write again when it is told the time (api.md 5.2).
                is_met &= bench.notes_held()?.is_empty();
                let (host, now) = (bench.host(), bench.world.now);
                let call = bench.world.tell_time(host, now)?;
                step_ok(&bench.world, TEST, "api.md 4.2, 5.2", call)?;
                settle_network(&mut bench.world, TEST)?;
            }
            let given = bench.notes_held()?;
            // A request whose record the power took may come again with the next message of the new device, but not with
            // the code, which the host kept in volatile memory only.
            let is_right = is_met && given == vec![note; held];
            let observed = format!("{case:?}, {fault:?} met {is_met}: {} requests, notes {given:02x?}", given.len());
            record(&bench.world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One call of `cpb_core_set_code_note`.
#[derive(Clone, Debug)]
enum Keeps {
    /// This note, which the core takes.
    Taken(Vec<u8>),
    /// A length of 0 with a pointer that is not NULL.
    NothingAtAPlace,
    /// A note that is longer than the longest.
    TooLong(usize),
    /// A note for a number that is not of this code and of no other.
    ForAnotherNumber,
}

/// A note takes the place of the one before, whole, and no bytes take it away; a refused call changes nothing.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_last_note_taken_is_kept() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::the_last_note_taken_is_kept";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, A.4, Appendix B",
        "a note is kept in place of the one kept before, and a length of 0 leaves the code without one; for a longer note \
         than CPB_MAX_CODE_NOTE_LENGTH and for a number of no open code cpb_core_set_code_note returns \
         CPB_STATUS_INVALID_ARGUMENT, and nothing changes",
    );
    let long = note_of(ONE_BYTE, LONGEST);
    let other = note_of(OTHER_BYTE, LONGEST);
    let cases: [(Vec<Keeps>, &[u8]); 9] = [
        (vec![Keeps::Taken(long.clone()), Keeps::Taken(other.clone())], &other),
        (vec![Keeps::Taken(long.clone()), Keeps::Taken(SHORT_NOTE.to_vec())], SHORT_NOTE),
        (vec![Keeps::Taken(SHORT_NOTE.to_vec()), Keeps::Taken(long.clone())], &long),
        (vec![Keeps::Taken(long.clone()), Keeps::Taken(Vec::new())], &[]),
        (vec![Keeps::Taken(long.clone()), Keeps::NothingAtAPlace], &[]),
        (vec![Keeps::Taken(Vec::new()), Keeps::Taken(SHORT_NOTE.to_vec())], SHORT_NOTE),
        (vec![Keeps::Taken(SHORT_NOTE.to_vec()), Keeps::TooLong(LONGEST.saturating_add(1))], SHORT_NOTE),
        (vec![Keeps::Taken(SHORT_NOTE.to_vec()), Keeps::TooLong(usize::from(u16::MAX))], SHORT_NOTE),
        (vec![Keeps::Taken(SHORT_NOTE.to_vec()), Keeps::ForAnotherNumber], SHORT_NOTE),
    ];
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        for (calls, expected) in &cases {
            let mut bench = Bench::new(TEST, case)?;
            let (host, code_id) = (bench.host(), bench.code.code_id);
            let mut statuses = Vec::new();
            for call in calls {
                let (given, status) = match call {
                    Keeps::Taken(note) => (bench.world.set_code_note(host, code_id, note)?, cpb_status::CPB_STATUS_OK),
                    Keeps::NothingAtAPlace => {
                        let place = ONE_BYTE;
                        let given = bench.world.core_command(host, "cpb_core_set_code_note", |core| {
                            // SAFETY: the core is live, and the pointer is valid for no bytes.
                            unsafe { cpb_sys::cpb_core_set_code_note(core, code_id, &raw const place, 0) }
                        })?;
                        (given, cpb_status::CPB_STATUS_OK)
                    }
                    Keeps::TooLong(length) => {
                        let note = vec![OTHER_BYTE; *length];
                        (bench.world.set_code_note(host, code_id, &note)?, cpb_status::CPB_STATUS_INVALID_ARGUMENT)
                    }
                    Keeps::ForAnotherNumber => {
                        let number = code_id.wrapping_add(1);
                        (bench.world.set_code_note(host, number, &long)?, cpb_status::CPB_STATUS_INVALID_ARGUMENT)
                    }
                };
                statuses.push((given.status, given.status == status));
            }
            bench.bootstraps(TEST)?;
            let given = bench.notes_held()?;
            let is_right = statuses.iter().all(|(_, is_right)| *is_right) && given == [expected.to_vec()];
            let observed = format!("{case:?}, {calls:02x?}: {statuses:?}, then the note {given:02x?}");
            record(&bench.world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Why a code is not open any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    /// The new device was bootstrapped with it.
    Used,
    Revoked,
    TimePassed,
    /// The host started again, and its codes were in volatile memory.
    Restarted,
    /// The owner key was updated: this closes only the codes the host issued.
    OwnerKeyUpdated,
}

impl Closed {
    const ALL: [Self; 5] = [Self::Used, Self::Revoked, Self::TimePassed, Self::Restarted, Self::OwnerKeyUpdated];

    fn happens(self, test: &str, bench: &mut Bench) -> Result<(), Failure> {
        let host = bench.host();
        match self {
            Self::Used => bench.bootstraps(test),
            Self::Revoked => {
                let call = bench.world.revoke_bootstrapping_code(host, bench.code.code_id)?;
                step_ok(&bench.world, test, "api.md 7.2", call)?;
                settle_network(&mut bench.world, test)
            }
            Self::TimePassed => run_for(&mut bench.world, CODE_VALID_SECONDS.saturating_mul(TIMES_ITS_TIME)),
            Self::Restarted => restart(&mut bench.world, test, host),
            Self::OwnerKeyUpdated => update_owner_key(&mut bench.world, test, &bench.group),
        }
    }
}

/// A code that was used or has closed takes no note, and the admission request made with it keeps the one it has. An owner
/// key update leaves a code of a new device and a short code open: these take a note still.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn only_an_open_code_takes_a_note() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::only_an_open_code_takes_a_note";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, A.4; format 8.1",
        "cpb_core_set_code_note returns CPB_STATUS_INVALID_ARGUMENT for a code that was used or has closed, and the \
         admission request made with it keeps its note; it returns CPB_STATUS_OK for one that is open",
    );
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        for closed in Closed::ALL {
            let mut bench = Bench::new(TEST, case)?;
            bench.notes(TEST, SHORT_NOTE)?;
            closed.happens(TEST, &mut bench)?;
            let (host, code_id) = (bench.host(), bench.code.code_id);
            let late = note_of(ONE_BYTE, LONGEST);
            let status = bench.world.set_code_note(host, code_id, &late)?.status;
            let is_open = closed == Closed::OwnerKeyUpdated && !case.1.is_the_host();
            if is_open {
                // A host bootstraps no new device before it has a group state of the epoch (format C.3).
                next_group_state(&mut bench.world, TEST, &bench.group)?;
                bench.bootstraps(TEST)?;
            }
            let given = bench.notes_held()?;
            let (expected, notes) = match closed {
                _ if is_open => (cpb_status::CPB_STATUS_OK, vec![late]),
                Closed::Used => (cpb_status::CPB_STATUS_INVALID_ARGUMENT, vec![SHORT_NOTE.to_vec()]),
                _ => (cpb_status::CPB_STATUS_INVALID_ARGUMENT, Vec::new()),
            };
            let is_right = status == expected && given == notes;
            let observed = format!("{case:?}, {closed:?}: {status:?}, notes of the requests {given:02x?}");
            record(&bench.world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host with every place for a code taken keeps the longest note with each of them but one. Three new devices begin with
/// codes in another order than they were issued: each request has the note of its own code. A code that takes the place of
/// one that was revoked has no note.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn each_code_keeps_its_own_note() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::each_code_keeps_its_own_note";
    const WITHOUT_A_NOTE: usize = 1;
    const DEVICES: usize = 3;
    let claim = required(
        TEST,
        &[],
        "api.md 7.2, 8.3",
        "each admission request has the note kept with its own code, and one made with a code that took the place of a \
         closed one has none",
    );
    let mut world = World::new(SEED);
    let suite = run_suite(TEST)?;
    let host = hosted_group(&mut world, TEST, suite)?.host.device;
    let mut devices = Vec::new();
    for place in 0..DEVICES {
        let device = new_device(&mut world, TEST, &format!("new device {place}"), suite)?;
        devices.push((device, OpenCode::of(&mut world, TEST, CodeSource::NewDevice, host, device)?));
    }
    let others = fill_with_issued_codes(&mut world, TEST, host)?;
    let codes: Vec<u32> = devices.iter().map(|(_, code)| code.code_id).chain(others.iter().copied()).collect();
    for (place, code_id) in codes.iter().enumerate().filter(|(place, _)| *place != WITHOUT_A_NOTE) {
        let note = note_of(u8::try_from(place).unwrap_or_default(), LONGEST);
        let call = world.set_code_note(host, *code_id, &note)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
    }
    for code_id in &others {
        let call = world.revoke_bootstrapping_code(host, *code_id)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
    }
    settle_network(&mut world, TEST)?;
    let latecomer = new_device(&mut world, TEST, "latecomer", suite)?;
    let code = OpenCode::of(&mut world, TEST, CodeSource::Host, host, latecomer)?;
    for (device, code) in devices.iter().rev().chain([&(latecomer, code)]) {
        code.begin(&mut world, TEST, *device)?;
        settle_network(&mut world, TEST)?;
    }
    let mut expected = Vec::new();
    for (place, (device, _)) in devices.iter().enumerate() {
        let note = (place != WITHOUT_A_NOTE).then(|| note_of(u8::try_from(place).unwrap_or_default(), LONGEST));
        expected.push((world.key_reference_of(*device)?, note.unwrap_or_default()));
    }
    expected.push((world.key_reference_of(latecomer)?, Vec::new()));
    let (_, requests) = world.admission_requests(host)?;
    let mut given: Vec<_> = requests.into_iter().map(|request| (request.device, request.code_note)).collect();
    expected.sort();
    given.sort();
    let is_right = given == expected;
    let observed = format!("{} codes open, {} requests with the notes {given:02x?}", codes.len(), given.len());
    record(&world, claim, &observed, is_right)?;
    fail_if_any(TEST, SEED, &if is_right { Vec::new() } else { vec![observed] })
}

/// Two runs that differ only in the bytes of the note: every device sends the same messages in both, from the code to the
/// first session of the new group member, so that a note is in none of them, sealed or in the clear.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_note_goes_to_no_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::a_note_goes_to_no_device";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2",
        "the core sends the note to no device: the messages do not depend on it, and none of them holds its bytes",
    );
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        let mut runs = Vec::new();
        let mut is_held = true;
        for first in [ONE_BYTE, OTHER_BYTE] {
            let note = note_of(first, LONGEST);
            let mut bench = Bench::new(TEST, case)?;
            bench.notes(TEST, &note)?;
            bench.bootstraps(TEST)?;
            let host = bench.host();
            restart(&mut bench.world, TEST, host)?;
            is_held &= bench.notes_held()? == [note.clone()];
            admit_held_devices(&mut bench.world, TEST, &mut bench.group)?;
            restart(&mut bench.world, TEST, host)?;
            runs.push((note, bench));
        }
        let [(one, first), (other, second)] = runs.as_slice() else {
            return Err(Failure::from("two runs were made"));
        };
        let (messages, of_the_second) = (first.messages(), second.messages());
        let holds = |bytes: &[u8]| {
            [one, other].iter().any(|note| bytes.windows(PART_OF_A_NOTE).any(|part| note.starts_with(part)))
        };
        let with_a_note = messages.iter().chain(&of_the_second).filter(|(_, bytes)| holds(bytes)).count();
        let is_same = messages == of_the_second;
        let is_right = is_held && is_same && with_a_note == 0 && !messages.is_empty();
        let observed = format!(
            "{case:?}: {} messages, the same with another note {is_same}, {with_a_note} with the beginning of a note; the \
             host gave the notes back {is_held}",
            messages.len()
        );
        record(&first.world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The note is not in the memory of the host once its code has closed unused, once another note took its place, and once the
/// admission request it came with is decided; nor is it then in a record.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_note_is_erased_with_its_code_and_its_request() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/code_notes.rs::a_note_is_erased_with_its_code_and_its_request";
    let claim = required(
        TEST,
        &[],
        "api.md 7.2",
        "the note is erased with the code, and with the admission request: neither the memory of the core nor a record \
         holds it then",
    );
    let mut failed = Vec::new();
    for case in code_sources(TEST)? {
        for ends in [
            Ends::Closes(Closed::Revoked),
            Ends::Closes(Closed::TimePassed),
            Ends::Closes(Closed::OwnerKeyUpdated),
            Ends::IsTakenAway,
            Ends::IsRefused,
            Ends::IsAdmitted,
        ] {
            let mut bench = Bench::new(TEST, case)?;
            let note = note_of(ONE_BYTE, LONGEST);
            bench.notes(TEST, &note)?;
            if ends == Ends::Closes(Closed::OwnerKeyUpdated) && !case.1.is_the_host() {
                continue;
            }
            ends.happens(TEST, &mut bench)?;
            let holder = bench.world.devices.get(bench.host()).ok_or("no such device")?;
            let parts: Vec<&[u8]> = note.chunks_exact(PART_OF_A_NOTE).collect();
            let mut in_memory = 0_usize;
            for part in &parts {
                in_memory = in_memory.saturating_add(usize::from(holder.memory_holds(part)?));
            }
            let holds = |bytes: &[u8]| parts.iter().any(|part| bytes.windows(part.len()).any(|found| found == *part));
            let in_records = holder.store.records().filter(|(_, record)| holds(&record.bytes)).count();
            let is_right = in_memory == 0 && in_records == 0;
            let observed = format!(
                "{case:?}, {ends:?}: {in_memory} of {} parts of the note in the memory, {in_records} records with one",
                parts.len()
            );
            record(&bench.world, claim, &observed, is_right)?;
            failed.extend((!is_right).then_some(observed));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How a note ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ends {
    /// Its code closes unused.
    Closes(Closed),
    /// The application leaves the code without one.
    IsTakenAway,
    /// The group owner refuses the admission request.
    IsRefused,
    /// The group owner admits the new device.
    IsAdmitted,
}

impl Ends {
    fn happens(self, test: &str, bench: &mut Bench) -> Result<(), Failure> {
        let host = bench.host();
        match self {
            Self::Closes(closed) => closed.happens(test, bench),
            Self::IsTakenAway => bench.notes(test, &[]),
            Self::IsRefused => {
                bench.bootstraps(test)?;
                for request in bench.world.admission_requests(host)?.1 {
                    let call = bench.world.drop_admission_request(host, &request.code_number)?;
                    step_ok(&bench.world, test, "api.md 8.3", call)?;
                }
                settle_network(&mut bench.world, test)
            }
            Self::IsAdmitted => {
                bench.bootstraps(test)?;
                admit_held_devices(&mut bench.world, test, &mut bench.group)?;
                settle_network(&mut bench.world, test)
            }
        }
    }
}

/// A host starts from a record of an admission request that the library wrote before a code could have a note: it gives the
/// request as it was, with an empty note, at every start; a request made since then with a note stands beside it; and the
/// group owner decides on the earlier one as on any.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_request_recorded_without_a_note_is_read_with_an_empty_one() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/code_notes.rs::a_request_recorded_without_a_note_is_read_with_an_empty_one";
    let claim = required(
        TEST,
        &[],
        "api.md 5.2, 7.2",
        "a library reads every earlier form of a record: the admission request of one without a note has an empty note, \
         and the rest of it is as it was",
    );
    let records = EarlierRecord::all()?;
    let mut failed = Vec::new();
    for suite in supported_suites() {
        let Some(earlier) = records.iter().find(|record| u32::from(record.suite) == suite.0) else {
            failed.push(format!("no record of an earlier form for {suite:?}"));
            continue;
        };
        let mut bench = Bench::new(TEST, (suite, CodeSource::Host))?;
        let host = bench.host();
        let name = RecordName { kind: REQUEST.0, index: 0 };
        let record = Record { version: earlier.version, secret: false, bytes: earlier.bytes.clone() };
        bench.world.devices.get_mut(host).ok_or("no such device")?.store.put(name, record);
        let was = (earlier.device.clone(), earlier.name.clone(), earlier.code.clone(), Vec::new());
        let given = |bench: &mut Bench| -> Result<Vec<_>, Failure> {
            let (_, requests) = bench.world.admission_requests(host)?;
            let parts = |request: AdmissionRequest| {
                (request.device, request.proposed_display_name, request.code_number, request.code_note)
            };
            Ok(requests.into_iter().map(parts).collect())
        };
        restart(&mut bench.world, TEST, host)?;
        let first = given(&mut bench)?;
        bench.code = OpenCode::of(&mut bench.world, TEST, CodeSource::Host, host, bench.device)?;
        bench.notes(TEST, SHORT_NOTE)?;
        bench.bootstraps(TEST)?;
        restart(&mut bench.world, TEST, host)?;
        let then = given(&mut bench)?;
        let notes: Vec<Vec<u8>> = then.iter().map(|(.., note)| note.clone()).collect();
        let call = bench.world.drop_admission_request(host, &earlier.code)?;
        settle_network(&mut bench.world, TEST)?;
        let left = bench.notes_held()?;
        let is_right = first == [was.clone()]
            && then.contains(&was)
            && notes.len() == first.len().saturating_add(1)
            && notes.iter().any(|note| note == SHORT_NOTE)
            && call.status == cpb_status::CPB_STATUS_OK
            && left == [SHORT_NOTE.to_vec()]
            && holds_record(&bench.world, host, REQUEST);
        let observed = format!(
            "{suite:?}, record of version {}: at the first start {first:02x?}; with another request and after another \
             start notes {notes:02x?}; refused {:?}, then notes {left:02x?}",
            earlier.version, call.status
        );
        cpb_conformance::record(&bench.world, claim, &observed, is_right)?;
        failed.extend((!is_right).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}
