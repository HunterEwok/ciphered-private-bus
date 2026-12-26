// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs whose order comes from a seed: three devices with the library ask, answer, repeat, notify and
//! probe, while the network loses, repeats and reorders packets and sessions and group states change. After
//! each run a judge compares what the requesters learned with what the responders executed.
//!
//! `CPB_FUZZ_INPUTS` sets the number of runs, `CPB_FUZZ_SEED` which they are, and `CPB_FUZZ_SCHEDULE_SEED`
//! plays one again: a finding begins with it. `CPB_FUZZ_INPUT_SECONDS` sets how long a call may take.

use std::collections::BTreeMap;

use cpb_application_protocols_sys::{cpb_exchange_outcome, cpb_request_execution, cpb_transfer_receipt};
use cpb_application_protocols_tests::messages::{ExchangeId, MAX_PAYLOAD_LENGTH, TransferName, code};
use cpb_application_protocols_tests::protocols::{AT_MOST_ONCE, Detail, IDEMPOTENT, ProtocolsEvent};
use cpb_application_protocols_tests::scenes::{answer_to, lamp_body, told_outcome};
use cpb_application_protocols_tests::stand::{FILES, LAMP, OK, SENSOR, Stand, everything};
use cpb_application_protocols_tests::test_name;
use cpb_conformance::Failure;
use cpb_conformance::fuzz::{SCHEDULE_SEED_VARIABLE, Watchdog, inputs, progress, run_seed, schedule_seed_asked};
use cpb_conformance::manage::Change;
use cpb_simulator::{Participant, Random};

/// The seed the seeds of the runs come from, unless `CPB_FUZZ_SEED` gives another.
const SEED: u64 = 0x5343_4845;
/// The section of application-protocols.md the runs are about: the form Request and Response.
const SECTION: &str = "3";
/// The devices of a run.
const DEVICES: usize = 3;
/// The steps of a run before the network is quiet.
const STEPS: u64 = 80;
/// The copies the requesters send at the end for each exchange still open.
const LAST_COPIES: usize = 3;
/// The identifiers the devices remember in every other run, so that they forget some.
const FEW_RECORDS: u32 = 2;
/// The runs a test plays for each input `CPB_FUZZ_INPUTS` asks for: one run in this many inputs.
const INPUTS_PER_RUN: u64 = 4;
/// The most signatures of the group owner in what a run does under one watch: the recovery key proof, the owner
/// key confirmation, the first group state and that of the members, before its steps. Each may take the time limit
/// of a call.
const OWNER_SIGNATURES_OF_A_PART: u32 = 4;

type Outcome = cpb_exchange_outcome;

/// A request on its way, with what its two applications did.
#[derive(Clone, Debug)]
struct Asked {
    from: usize,
    to: usize,
    protocol: u16,
    exchange: ExchangeId,
    body: Vec<u8>,
    /// The application of the requester ended it, or its device restarted.
    given_up: bool,
}

/// A transfer of the other form, with the packets its sender gave its core.
#[derive(Clone, Debug)]
struct File {
    from: usize,
    to: usize,
    name: TransferName,
    /// The question about it, if one was asked, with the packets that were sent by then.
    questions: Vec<ExchangeId>,
    whole: bool,
}

/// A run and what its applications know.
struct Run {
    stand: Stand,
    random: Random,
    asked: Vec<Asked>,
    files: Vec<File>,
    notes: Vec<(usize, usize, u16, ExchangeId)>,
    /// Requests the applications were given and have not answered.
    waiting: Vec<(usize, ProtocolsEvent)>,
    /// What was executed: the device, the requester, the protocol and the exchange, with its times.
    executed: BTreeMap<(usize, Vec<u8>, u16, ExchangeId), usize>,
    /// What the applications refused with an error.
    refused: Vec<(usize, Vec<u8>, u16, ExchangeId)>,
    /// The outcomes, with the device that has each.
    ended: Vec<(usize, ProtocolsEvent)>,
    /// The notifications each device was given in its present run of the library.
    given: Vec<(usize, ProtocolsEvent)>,
    made: u32,
}

impl Run {
    fn new(test: &str, seed: u64) -> Result<Self, Failure> {
        let mut setup = everything();
        if seed % 2 == 0 {
            setup.limits.max_request_records = FEW_RECORDS;
        }
        let stand = Stand::new(test, seed, vec![Some(setup); DEVICES])?;
        Ok(Self {
            stand,
            random: Random::new(seed),
            asked: Vec::new(),
            files: Vec::new(),
            notes: Vec::new(),
            waiting: Vec::new(),
            executed: BTreeMap::new(),
            refused: Vec::new(),
            ended: Vec::new(),
            given: Vec::new(),
            made: 0,
        })
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.random.below(bound)).unwrap_or_default()
    }

    /// Two devices, not the same.
    fn pair(&mut self) -> (usize, usize) {
        let from = self.below(DEVICES);
        let to = (from + 1 + self.below(DEVICES - 1)) % DEVICES;
        (from, to)
    }

    /// Bytes no other message of the run has, of a length that takes one data packet or two.
    fn new_body(&mut self) -> Vec<u8> {
        self.made = self.made.saturating_add(1);
        let mut body = self.made.to_be_bytes().to_vec();
        if self.random.chance(1, 3) {
            body.resize(MAX_PAYLOAD_LENGTH, 0);
        }
        body
    }

    fn ask(&mut self) -> Result<(), Failure> {
        let (from, to) = self.pair();
        let mode = if self.random.chance(2, 3) { AT_MOST_ONCE } else { IDEMPOTENT };
        let protocol = if mode == IDEMPOTENT && self.random.chance(1, 2) { SENSOR } else { LAMP };
        let body = lamp_body(mode, &self.new_body());
        let (status, exchange) = self.stand.request(from, to, protocol, 1, &body)?;
        if status == OK {
            self.asked.push(Asked { from, to, protocol, exchange, body, given_up: false });
        }
        Ok(())
    }

    fn repeat(&mut self) -> Result<(), Failure> {
        if self.asked.is_empty() {
            return Ok(());
        }
        let chosen = self.below(self.asked.len());
        if let Some(asked) = self.asked.get(chosen).cloned() {
            self.stand.repeat(asked.from, asked.exchange)?;
        }
        Ok(())
    }

    fn give_up(&mut self) -> Result<(), Failure> {
        if self.asked.is_empty() {
            return Ok(());
        }
        let chosen = self.below(self.asked.len());
        let Some(asked) = self.asked.get_mut(chosen) else { return Ok(()) };
        let (status, _, _) = self.stand.stop_waiting(asked.from, asked.exchange)?;
        asked.given_up |= status == OK;
        Ok(())
    }

    /// The application of a device answers one of the requests it was given, or refuses it.
    fn answer_one(&mut self) -> Result<(), Failure> {
        self.collect()?;
        if self.waiting.is_empty() {
            return Ok(());
        }
        let chosen = self.below(self.waiting.len());
        let (party, event) = self.waiting.swap_remove(chosen);
        let Detail::Request { request, body, .. } = &event.detail else { return Ok(()) };
        if self.random.chance(1, 8) {
            let codes = [code::NOT_ALLOWED, code::EXECUTION_FAILED];
            let error_code = if self.random.chance(1, 2) { codes[0] } else { codes[1] };
            self.stand.refuse(party, &event, error_code, None)?;
            self.refused.push((party, event.device.clone(), event.protocol, event.exchange));
        } else {
            self.stand.respond(party, *request, &answer_to(body))?;
        }
        Ok(())
    }

    /// Takes the events of every device.
    fn collect(&mut self) -> Result<(), Failure> {
        for party in 0..DEVICES {
            for event in self.stand.events(party)? {
                match &event.detail {
                    Detail::Request { .. } => {
                        let name = (party, event.device.clone(), event.protocol, event.exchange);
                        let times = self.executed.entry(name).or_default();
                        *times = times.saturating_add(1);
                        self.waiting.push((party, event));
                    }
                    Detail::Ended(_) => self.ended.push((party, event)),
                    Detail::Notification { .. } => self.given.push((party, event)),
                    Detail::Description(_) => {}
                }
            }
        }
        Ok(())
    }

    fn notify(&mut self) -> Result<(), Failure> {
        if !self.notes.is_empty() && self.random.chance(1, 2) {
            let chosen = self.below(self.notes.len());
            if let Some((from, _, _, id)) = self.notes.get(chosen).copied() {
                self.stand.repeat_notification(from, id)?;
            }
            return Ok(());
        }
        let (from, to) = self.pair();
        let body = self.new_body();
        let (status, id) = self.stand.notify(from, to, LAMP, &body)?;
        if status == OK {
            self.notes.push((from, to, LAMP, id));
        }
        Ok(())
    }

    /// A device sends a file of one data packet, or half of one of two.
    fn send_file(&mut self) -> Result<(), Failure> {
        let (from, to) = self.pair();
        let whole = self.random.chance(2, 3);
        let (status, name) = self.stand.open_transfer(from, to, 2, FILES)?;
        if status == OK {
            // The setup packet goes first; the core queues the data packet behind it.
            self.stand.plain_packet((from, to), name.transfer_number, 1, whole, b"file")?;
            self.files.push(File { from, to, name, questions: Vec::new(), whole });
        }
        Ok(())
    }

    fn ask_receipt(&mut self) -> Result<(), Failure> {
        if self.files.is_empty() {
            return Ok(());
        }
        let chosen = self.below(self.files.len());
        if let Some(file) = self.files.get_mut(chosen) {
            let (status, question) = self.stand.ask_receipt(file.from, file.to, file.name)?;
            if status == OK {
                file.questions.push(question);
            }
        }
        Ok(())
    }

    /// The network does something with one packet: delivers it, mostly, or loses or repeats it.
    fn network_step(&mut self) -> Result<(), Failure> {
        let waiting = self.stand.world.network.len();
        if waiting == 0 {
            return Ok(());
        }
        // Mostly among the first packets, so that setup packets come before their data often enough.
        let among = if self.random.chance(3, 4) { waiting.min(2) } else { waiting };
        let position = self.below(among);
        let Some(envelope) = self.stand.world.network.in_flight().nth(position).cloned() else { return Ok(()) };
        let from_member = (0..DEVICES)
            .any(|party| self.stand.position(party).is_ok_and(|device| envelope.from == Participant::Device(device)));
        if from_member && self.random.chance(1, 12) {
            self.stand.world.network.take(envelope.id);
            return Ok(());
        }
        if from_member && self.random.chance(1, 12) {
            self.stand.world.network.duplicate(envelope.id);
        }
        self.stand.world.deliver(envelope.id)?;
        Ok(())
    }

    /// Now and then a session or the group state changes; the network is quiet after it.
    fn time_passes(&mut self) -> Result<(), Failure> {
        let party = self.below(DEVICES);
        match self.random.below(4) {
            0 => self.stand.next_group_state(&[Change::GroupName(&self.made.to_be_bytes())])?,
            1 => {
                self.collect()?;
                self.stand.restart(party)?;
                for asked in self.asked.iter_mut().filter(|asked| asked.from == party) {
                    asked.given_up = true;
                }
                self.waiting.retain(|(owner, _)| *owner != party);
                self.given.retain(|(owner, _)| *owner != party);
                self.notes.retain(|(owner, ..)| *owner != party);
            }
            _ => self.stand.new_session(party)?,
        }
        Ok(())
    }

    fn step(&mut self) -> Result<(), Failure> {
        match self.random.below(32) {
            0..=3 => self.ask(),
            4..=5 => self.repeat(),
            6..=9 => self.answer_one(),
            10..=11 => self.notify(),
            12 => self.send_file(),
            13 => self.ask_receipt(),
            14 if self.random.chance(1, 3) => self.time_passes(),
            15 if self.random.chance(1, 3) => self.give_up(),
            _ => self.network_step(),
        }
    }

    /// Whether an exchange has its outcome.
    fn has_ended(&self, asked: &Asked) -> bool {
        self.ended.iter().any(|(party, event)| *party == asked.from && event.exchange == asked.exchange)
    }

    /// The network delivers everything, the applications answer everything, and the requesters send further
    /// copies of what is still open, as often as `LAST_COPIES`.
    fn finish_exchanges(&mut self) -> Result<(), Failure> {
        for _ in 0..LAST_COPIES {
            for asked in self.open() {
                self.stand.repeat(asked.from, asked.exchange)?;
                self.stand.settle()?;
            }
            self.stand.settle()?;
            self.collect()?;
            while !self.waiting.is_empty() {
                self.answer_one()?;
                self.stand.settle()?;
                self.collect()?;
            }
        }
        Ok(())
    }

    /// The exchanges without an outcome that their requesters still wait for.
    fn open(&self) -> Vec<Asked> {
        self.asked.iter().filter(|asked| !asked.given_up && !self.has_ended(asked)).cloned().collect()
    }

    /// The end of a run on a network that loses nothing more. A new group state ends the transfers that lost a
    /// packet, which keep their places until then; where a pipe was lost too, new sessions make it again.
    fn end(&mut self) -> Result<(), Failure> {
        self.stand.next_group_state(&[Change::GroupName(b"the end")])?;
        self.finish_exchanges()?;
        if !self.open().is_empty() {
            for party in 0..DEVICES {
                self.stand.new_session(party)?;
            }
            self.finish_exchanges()?;
        }
        Ok(())
    }

    /// What of one exchange does not agree between its two sides.
    fn disagreement(&self, asked: &Asked) -> Result<Option<String>, Failure> {
        let requester = self.stand.reference(asked.from)?;
        let name = (asked.to, requester, asked.protocol, asked.exchange);
        let times = self.executed.get(&name).copied().unwrap_or_default();
        let refused = self.refused.contains(&name);
        let once = asked.body.first() == Some(&AT_MOST_ONCE);
        let ends: Vec<_> = self
            .ended
            .iter()
            .filter(|(party, event)| *party == asked.from && event.exchange == asked.exchange)
            .filter_map(|(_, event)| if let Detail::Ended(ended) = &event.detail { Some(&**ended) } else { None })
            .collect();
        let said = |what: &str| {
            Some(format!(
                "{} from member {} to {}, executed {times} times, {}: {what}",
                asked.exchange,
                asked.from,
                asked.to,
                told_outcome(ends.first().copied()),
            ))
        };
        if ends.len() > 1 {
            return Ok(said("more than one outcome"));
        }
        if once && times > 1 {
            return Ok(said("a request of the mode at most once executed again"));
        }
        let Some(end) = ends.first() else { return Ok(None) };
        Ok(match end.outcome {
            Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE if times == 0 => said("a response without an execution"),
            Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE if end.response != answer_to(&asked.body) => {
                said("the response to another request")
            }
            Outcome::CPB_EXCHANGE_OUTCOME_ERROR
                if once
                    && times > 0
                    && !refused
                    && end.execution == cpb_request_execution::CPB_REQUEST_EXECUTION_NOT_EXECUTED =>
            {
                said("called not executed, and was")
            }
            Outcome::CPB_EXCHANGE_OUTCOME_ERROR if once && times == 0 && end.error_code == code::RESPONSE_NOT_KEPT => {
                said("called executed, and was not")
            }
            Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE | Outcome::CPB_EXCHANGE_OUTCOME_ERROR => None,
            _ => said("an outcome this exchange cannot have"),
        })
    }

    /// Notifications a device was given twice in one run of its library.
    fn given_twice(&self) -> Vec<String> {
        let mut counted: BTreeMap<_, usize> = BTreeMap::new();
        for (party, event) in &self.given {
            let count = counted.entry((*party, event.device.clone(), event.protocol, event.exchange)).or_default();
            *count = count.saturating_add(1);
        }
        let twice = counted.into_iter().filter(|(_, count)| *count > 1);
        twice.map(|((party, _, _, id), count)| format!("member {party} was given {id} {count} times")).collect()
    }

    /// Receipts that call a transfer complete whose last packet was never sent.
    fn wrong_receipts(&self) -> Vec<String> {
        let complete = cpb_transfer_receipt::CPB_TRANSFER_RECEIPT_COMPLETE;
        let mut wrong = Vec::new();
        for file in self.files.iter().filter(|file| !file.whole) {
            for (party, event) in &self.ended {
                let Detail::Ended(ended) = &event.detail else { continue };
                if *party == file.from && file.questions.contains(&event.exchange) && ended.receipt == complete {
                    wrong.push(format!("{:?} is called complete without its last packet", file.name));
                }
            }
        }
        wrong
    }

    fn judge(self) -> Result<(), Failure> {
        let mut wrong = Vec::new();
        for asked in &self.asked {
            wrong.extend(self.disagreement(asked)?);
        }
        let seed = self.stand.world.seed;
        let told = |found: &[String]| {
            if found.is_empty() {
                "all agree".to_owned()
            } else {
                format!("{SCHEDULE_SEED_VARIABLE}={seed}: {}", found.join("; "))
            }
        };
        self.stand.check(
            &["S-008", "S-012", "L-001", "L-002"],
            "3.4, 3.5, 3.9",
            "each exchange has at most one outcome, which agrees with what its responder executed",
            &told(&wrong),
            wrong.is_empty(),
        )?;
        let twice = self.given_twice();
        self.stand.check(
            &["P-028"],
            "3.8",
            "no notification is given twice while the receiver keeps its memory",
            &told(&twice),
            twice.is_empty(),
        )?;
        let receipts = self.wrong_receipts();
        self.stand.check(
            &["L-026"],
            "6.1",
            "only a whole transfer is complete",
            &told(&receipts),
            receipts.is_empty(),
        )?;
        let open: Vec<String> = self
            .open()
            .iter()
            .filter(|asked| asked.body.first() == Some(&IDEMPOTENT))
            .map(|asked| asked.exchange.to_string())
            .collect();
        self.stand.check_recommended(
            &["S-006"],
            "3.4, B",
            "once the network loses nothing, another copy of every idempotent request is answered",
            &told(&open),
            open.is_empty(),
        )?;
        self.stand.finish()
    }
}

/// Plays one run, whose beginning, steps and end are each held to the time limit of `watchdog`.
fn play(test: &str, seed: u64, watchdog: &Watchdog) -> Result<(), Failure> {
    let too_long =
        |part: &str| watchdog.too_long(test, SECTION, seed, &format!("{SCHEDULE_SEED_VARIABLE}={seed}: a run, {part}"));
    let mut run = watchdog.watch(too_long("before its steps"), || Run::new(test, seed))?;
    for number in 0..STEPS {
        watchdog.watch(too_long(&format!("step {number}")), || run.step())?;
    }
    watchdog.watch(too_long("after its steps"), || {
        run.end()?;
        run.judge()
    })
}

/// However the network treats the packets and whenever sessions begin, what a requester learns agrees with
/// what the responder did.
///
/// Requirement: S-008
/// Requirement: S-012
/// Requirement: P-028
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn both_sides_agree_in_every_run() -> Result<(), Failure> {
    let test = test_name!("both_sides_agree_in_every_run");
    let watchdog = Watchdog::start_for(OWNER_SIGNATURES_OF_A_PART);
    if let Some(seed) = schedule_seed_asked()? {
        return play(test, seed, &watchdog);
    }
    let runs = inputs().div_ceil(INPUTS_PER_RUN);
    let mut seeds = Random::new(run_seed(SEED)?);
    for number in 1..=runs {
        let seed = seeds.next_u64();
        play(test, seed, &watchdog)?;
        progress(test, number, runs);
    }
    Ok(())
}

/// The runs are not empty: they have responses, errors and requests executed for more than one copy.
#[test]
#[ignore = "needs an implementation of include/cpb_application_protocols.h"]
fn a_run_ends_exchanges_in_more_than_one_way() -> Result<(), Failure> {
    const RUNS: u64 = 12;
    let test = test_name!("a_run_ends_exchanges_in_more_than_one_way");
    let mut seeds = Random::new(SEED);
    let (mut responses, mut errors, mut copies) = (0_usize, 0_usize, 0_usize);
    for _ in 0..RUNS {
        let mut run = Run::new(test, seeds.next_u64())?;
        for _ in 0..STEPS {
            run.step()?;
        }
        run.end()?;
        for (_, event) in &run.ended {
            let Detail::Ended(ended) = &event.detail else { continue };
            responses = responses.saturating_add(usize::from(ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_RESPONSE));
            errors = errors.saturating_add(usize::from(ended.outcome == Outcome::CPB_EXCHANGE_OUTCOME_ERROR));
        }
        copies = copies.saturating_add(run.executed.values().filter(|times| **times > 1).count());
        run.judge()?;
    }
    let world = Stand::new(test, SEED, vec![Some(everything())])?;
    world.check(
        &[],
        "3.4",
        "the runs have responses, errors and requests executed for more than one copy",
        &format!("{responses} responses, {errors} errors, {copies} executed more than once"),
        responses > 0 && errors > 0 && copies > 0,
    )
}
