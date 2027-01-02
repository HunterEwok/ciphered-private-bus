// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Any events and bytes, in any order, from a generator with a fixed start: nothing stops the
//! protocols, no request of the mode at most once is executed twice, and every place comes back.

use std::collections::{BTreeSet, HashSet};

use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::events::Event;
use cpb::device::transfers::EndReason;
use cpb::status::Status;

use crate::unit_membership_host::{HostBench, convey, members, newcomer, short};
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

const RUNS: u64 = 120;
const STEPS: usize = 1500;
/// Few exchange and transfer numbers, so that copies and collisions are frequent.
const FEW: u32 = 6;

/// The protocols of the messages; number 9 is none that the device has.
const PROTOCOLS: [u16; 10] =
    [ECHO, LOCK, LOCK, MIXED, FILES, 9, DEVICE_DESCRIPTION, TRANSFER_RECEIPT, OBJECT_TRANSFER, OBJECT_TRANSFER];

/// The generator of G. Marsaglia, "Xorshift RNGs", Journal of Statistical Software 8 (14), 2003.
struct Random(u64);

impl Random {
    fn below(&mut self, end: u32) -> u32 {
        u32::try_from(self.next().checked_rem(u64::from(end)).unwrap()).unwrap()
    }

    fn length_below(&mut self, end: u32) -> usize {
        usize::try_from(self.below(end)).unwrap()
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn one_of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.length_below(u32::try_from(choices.len()).unwrap())]
    }

    fn message(&mut self, boot: u32) -> Vec<u8> {
        let length = self.one_of(&[0, 1, 5, 46, 1007]);
        let body: Vec<u8> = (0..length).map(|_| u8::try_from(self.below(4)).unwrap()).collect();
        let responder = self.one_of(&[boot, boot, boot, BOOT]);
        let mut message = request(self.below(FEW), responder, self.below(4), &body);
        match self.below(8) {
            0 => message[0] = u8::try_from(self.below(7)).unwrap(),
            1 => message.truncate(self.length_below(20)),
            2 => {
                // An answer to an exchange of this device.
                message[0] = self.one_of(&[2, 3]);
                message[1..5].copy_from_slice(&boot.to_be_bytes());
            }
            3 => message[0] = 4,
            _ => {}
        }
        message
    }
}

/// Answers a request of Object Transfer; gives whether it is one.
fn answer_object_request(bench: &mut Bench, request: RequestHandle, random: &mut Random) -> bool {
    let (protocols, device) = (&mut bench.protocols, &mut bench.device);
    match protocols.object_request(request) {
        Some(ObjectRequest::Offer(_)) => {
            let answer = random.one_of(&OfferAnswer::ALL);
            protocols.answer_object_offer(device, NOW, request, answer).unwrap();
        }
        Some(ObjectRequest::Read { .. }) => {
            let data = vec![0; random.length_below(3000)];
            let length = random.next();
            let _ = protocols.send_object_range(device, NOW, request, length, &data);
        }
        Some(ObjectRequest::Result { .. }) => {
            protocols.take_object_result(device, NOW, request).unwrap();
        }
        None => return false,
    }
    true
}

/// Asks `source` for a range and declines the offers that wait for an answer.
fn read_and_decline_offers(bench: &mut Bench, source: u8, random: &mut Random, waiting: &mut Vec<RequestHandle>) {
    let (protocols, core) = (&mut bench.protocols, &mut bench.device);
    let object = ObjectHash::new(&[1; 32]).unwrap();
    let mut reading = ObjectReading::new(core, object, 3000, None).unwrap();
    let _ = reading.ask(protocols, core, NOW, &device(source), random.below(3000));
    waiting.retain(|request| !matches!(protocols.object_request(*request), Some(ObjectRequest::Offer(_))));
    protocols.advance(core, NOW);
}

#[test]
fn no_input_stops_the_protocols_or_repeats_an_execution() {
    let mut executions = 0;
    let mut answers = 0;
    let mut objects = 0;
    for run in 1..=RUNS {
        let mut random = Random(run.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut bench = unit_object_transfer::bench();
        let mut executing = Vec::new();
        let mut executed = HashSet::new();
        for _ in 0..STEPS {
            let sender = random.one_of(&[FIRST, SECOND, THIRD]);
            let number = 1 + random.below(FEW);
            let boot = bench.device.state.boot_count;
            for results in [&mut bench.device.data_results, &mut bench.device.open_results] {
                results.clear();
                if random.below(3) == 0 {
                    results.push_back(random.one_of(&[Status::Blocked, Status::Capacity, Status::NotPermitted]));
                }
            }
            match random.below(20) {
                0..=4 => {
                    let protocol = random.one_of(&PROTOCOLS);
                    let _ = bench.open(sender, number, random.below(4), protocol);
                    if random.below(2) == 0 {
                        let _ = bench.packet(sender, number, 1, true, &random.message(boot));
                    }
                }
                5..=12 => {
                    let message = random.message(boot);
                    let _ = bench.packet(sender, number, 1 + random.below(3), random.below(2) == 0, &message);
                }
                13 => {
                    let reason = random.one_of(&[EndReason::Forgotten, EndReason::PeerRestarted]);
                    let transfer = random.one_of(&[incoming(sender, number), outgoing(sender, number)]);
                    let _ = bench.ended(transfer, reason);
                }
                14 => bench.device.state.group_state_number += random.below(2),
                15 if random.below(8) == 0 => bench.device.state.boot_count += 1,
                16 => {
                    let _ = bench.event(Event::PeerSessionStarted { device: device(sender) });
                }
                17 => {
                    let exchange =
                        bench.protocols.send_request(&mut bench.device, NOW, &device(sender), LOCK, 2, b"open");
                    if let Ok(exchange) = exchange
                        && random.below(2) == 0
                    {
                        let _ = bench.protocols.repeat_request(&mut bench.device, NOW, exchange);
                    } else if let Ok(exchange) = exchange {
                        let _ = bench.protocols.stop_waiting(&mut bench.device, NOW, exchange);
                    }
                }
                18 if random.below(2) == 0 => {
                    let responder = device(sender);
                    let (core, protocols) = (&mut bench.device, &mut bench.protocols);
                    let _ = protocols.request_description(core, NOW, &responder, 2, &[ECHO]);
                    let name = TransferName { boot_count: BOOT, group_state_number: 1, transfer_number: number };
                    let _ = protocols.request_receipt(core, NOW, &responder, name);
                    let _ = protocols.send_description(core, NOW, &responder);
                    let _ = protocols.discard_transfer(core, NOW, &responder, number);
                }
                18 => {
                    let _ = bench.protocols.send_notification(&mut bench.device, NOW, &device(sender), LOCK, b"on");
                }
                19 if random.below(4) == 0 => {
                    read_and_decline_offers(&mut bench, sender, &mut random, &mut executing);
                }
                _ => {
                    if let Some(request) = executing.pop() {
                        objects += u32::from(answer_object_request(&mut bench, request, &mut random));
                        let body = vec![0; random.length_below(4000)];
                        let answered = bench.protocols.send_response(&mut bench.device, NOW, request, &body);
                        if matches!(answered, Err(Refusal::TooLong | Refusal::UnknownProtocol)) {
                            let code = ErrorCode::EXECUTION_FAILED;
                            bench.protocols.send_error(&mut bench.device, NOW, request, code, "").unwrap();
                        }
                        answers += 1;
                    }
                }
            }
            while let Some(event) = bench.protocols.poll_event() {
                if let ProtocolEvent::Request { request, device, protocol, exchange, mode, .. } = event {
                    executing.push(request);
                    let key = (device.as_bytes()[0], protocol, exchange, boot);
                    if mode == RequestMode::AtMostOnce {
                        assert!(executed.insert(key), "executed twice: {key:?}");
                        executions += 1;
                    }
                }
            }
        }
        // Once every request is answered and every exchange ended, no message place is taken but
        // those of answers, which give way.
        for request in executing {
            let code = ErrorCode::NOT_ALLOWED;
            bench.protocols.send_error(&mut bench.device, NOW, request, code, "").unwrap();
        }
        let held = bench.protocols.tables.incoming.iter().flatten();
        assert!(held.into_iter().all(|message| message.stage == slots::IncomingStage::Assembling));
    }
    assert!(executions > 500 && answers > 500 && objects > 100, "{executions} {answers} {objects}");
}

/// The body of a membership request, most of the time of one that follows the specification.
fn membership_body(random: &mut Random) -> Vec<u8> {
    const ISSUE: u8 = 2;
    const STATE: u8 = 3;
    const LEAVE: u8 = 4;
    match random.below(8) {
        0 | 1 => convey(u8::try_from(random.below(3)).unwrap(), newcomer()),
        2 => short(random.one_of(&[b"31415926", b"27182818", b"2718281x"])),
        3 | 4 => vec![ISSUE],
        5 => [&[STATE], &PEER_BOOT.to_be_bytes()[..], &random.below(FEW).to_be_bytes()].concat(),
        6 => vec![LEAVE],
        _ => (0..random.below(10)).map(|_| u8::try_from(random.below(4)).unwrap()).collect(),
    }
}

/// Something that happens in the logical device of a host.
fn change_host(host: &mut HostBench, random: &mut Random) {
    let member = device(random.one_of(&[FIRST, SECOND, THIRD]));
    match random.below(10) {
        0..=3 if !host.bench.device.host.codes.is_empty() => {
            host.close(random.one_of(&CodeCloseReason::ALL));
        }
        4 => host.bench.device.host.waiting.clear(),
        5 => {
            let all = [members().as_slice(), &[newcomer()]].concat();
            let named: Vec<_> = all.into_iter().filter(|_| random.below(4) != 0).collect();
            host.take_group_state(&named);
        }
        6 => host.event(Event::SuspensionChanged { device: member, suspended: random.below(2) == 0 }),
        7 => host.event(Event::PeerSessionStarted { device: member }),
        8 => {
            let Bench { device, protocols } = &mut host.bench;
            let _ = host.host.keep_member(protocols, device, NOW, &member);
        }
        _ => host.host.allow(&member, random.below(3) != 0, random.below(3) != 0).unwrap(),
    }
}

#[test]
fn no_input_makes_the_host_lose_or_leak_a_code() {
    const HOST_STEPS: usize = 400;
    let mut answers = 0;
    let mut codes = 0;
    for run in 1..=RUNS {
        let mut random = Random(run.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut host = HostBench::new();
        for step in 0..HOST_STEPS {
            match random.below(8) {
                0..=3 => {
                    let sender = random.one_of(&[FIRST, SECOND, THIRD]);
                    let exchange = random.below(FEW).checked_add(u32::try_from(step).unwrap() / 10).unwrap();
                    host.give(sender, &request(exchange, BOOT, 1, &membership_body(&mut random)));
                }
                4 => change_host(&mut host, &mut random),
                5 => answers += host.sent().len(),
                _ => {
                    let _ = host.store(random.below(5) != 0);
                }
            }
            // Every open code is the one code of a group member, and no group member has two.
            let open: BTreeSet<_> = host.bench.device.host.codes.iter().map(|(code_id, _)| *code_id).collect();
            assert_eq!(host.host.open_codes(), open);
            assert!(open.len() <= members().len());
            // Of every new device it is known who brought its code.
            assert!(host.bench.device.host.waiting.iter().all(|waiting| waiting.note.is_some()));
            codes += open.len();
        }
        let _ = host.notices();
        // No request is left without an answer once the records are stored.
        while host.store(true).is_some() {}
        let held = host.bench.protocols.tables.incoming.iter().flatten().count();
        assert_eq!(held, 0);
    }
    assert!(answers > 5000 && codes > 5000, "{answers} {codes}");
}
