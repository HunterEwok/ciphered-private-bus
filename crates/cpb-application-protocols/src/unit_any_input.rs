// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Any events and bytes, in any order, from a generator with a fixed start: nothing stops the
//! protocols, no request of the mode at most once is executed twice, and every place comes back.

use std::collections::HashSet;

use cpb::device::events::Event;
use cpb::device::transfers::EndReason;
use cpb::status::Status;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

const RUNS: u64 = 120;
const STEPS: usize = 1500;
/// Few exchange and transfer numbers, so that copies and collisions are frequent.
const FEW: u32 = 6;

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
        let length = self.one_of(&[0, 1, 5, 1007]);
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

#[test]
fn no_input_stops_the_protocols_or_repeats_an_execution() {
    let mut executions = 0;
    let mut answers = 0;
    for run in 1..=RUNS {
        let mut random = Random(run.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut bench = Bench::new(limits());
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
                    let protocol =
                        random.one_of(&[ECHO, LOCK, LOCK, MIXED, FILES, 9, DEVICE_DESCRIPTION, TRANSFER_RECEIPT]);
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
                _ => {
                    if let Some(request) = executing.pop() {
                        let body = vec![0; random.length_below(4000)];
                        let answered = bench.protocols.send_response(&mut bench.device, NOW, request, &body);
                        if answered == Err(Refusal::TooLong) {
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
    assert!(executions > 500 && answers > 500, "{executions} {answers}");
}
