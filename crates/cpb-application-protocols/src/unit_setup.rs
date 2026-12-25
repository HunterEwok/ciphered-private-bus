// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The memory, the definitions and what the application says about other devices.

use cpb::device::names::DiagnosticsMode;
use cpb::status::Status;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

fn take(bench: &mut Bench, sender: u8, protocol: u16, exchange_number: u32) -> bool {
    bench.message(sender, exchange_number, protocol, &request(exchange_number, BOOT, 1, &[READ]));
    !bench.seen().is_empty()
}

#[test]
fn a_table_that_is_too_small_is_refused() {
    let bench = Bench::new(limits());
    let plan = limits().plan(bench.device.max_open_transfers(), bench.device.receive_window()).unwrap();
    let sizes: [fn(&mut Plan) -> &mut usize; 13] = [
        |plan| &mut plan.exchanges,
        |plan| &mut plan.outgoing,
        |plan| &mut plan.incoming,
        |plan| &mut plan.records,
        |plan| &mut plan.sources,
        |plan| &mut plan.transfers,
        |plan| &mut plan.protocols,
        |plan| &mut plan.exceptions,
        |plan| &mut plan.log,
        |plan| &mut plan.request_bytes,
        |plan| &mut plan.outgoing_bytes,
        |plan| &mut plan.incoming_bytes,
        |plan| &mut plan.window_bytes,
    ];
    for size in sizes {
        let mut smaller = plan;
        *size(&mut smaller) = size(&mut smaller).checked_sub(1).unwrap();
        let made = ApplicationProtocols::new(limits(), tables_of(&smaller), &bench.device);
        assert_eq!(made.err(), Some(Refusal::NoRoom), "{smaller:?}");
    }
    let too_long = Limits { longest_message_taken: u32::MAX, max_incoming_messages: usize::MAX, ..limits() };
    assert_eq!(too_long.plan(1, 1), None);
}

#[test]
fn the_memory_given_is_emptied_first() {
    let bench = Bench::new(limits());
    let plan = limits().plan(bench.device.max_open_transfers(), bench.device.receive_window()).unwrap();
    let tables = tables_of(&plan);
    tables.protocols[0] = Some(ProtocolDefinition::echo(true));
    tables.exceptions[0] = Some(Exception { device: device(FIRST), protocol: ECHO });
    tables.requests.fill(1);
    let protocols = ApplicationProtocols::new(limits(), tables, &bench.device).unwrap();
    assert!(protocols.tables.protocols.iter().all(Option::is_none));
    assert!(protocols.tables.exceptions.iter().all(Option::is_none));
    assert!(protocols.tables.requests.iter().all(|byte| *byte == 0));
}

#[test]
fn the_messages_are_erased_with_the_protocols() {
    let mut bench = Bench::new(limits());
    let plan = limits().plan(bench.device.max_open_transfers(), bench.device.receive_window()).unwrap();
    let mut requests = vec![1; plan.request_bytes];
    {
        // The memory outlives the protocols.
        let empty = Plan { request_bytes: 0, ..plan };
        let tables = Tables { requests: &mut requests, ..tables_of(&empty) };
        let mut protocols = ApplicationProtocols::new(limits(), tables, &bench.device).unwrap();
        for definition in definitions() {
            protocols.define_protocol(&mut bench.device, definition).unwrap();
        }
        bench.device.state.boot_count = BOOT + 1;
        let exchange = protocols.send_request(&mut bench.device, NOW, &device(FIRST), LOCK, 1, b"secret").unwrap();
        assert!(protocols.request_message(exchange).unwrap().ends_with(b"secret"));
    }
    assert!(requests.iter().all(|byte| *byte == 0));
}

#[test]
fn a_protocol_can_be_taken_from_some_devices_only() {
    let mut bench = Bench::new(limits());
    let protocols = &mut bench.protocols;
    assert_eq!(protocols.set_taken_from(9, &device(FIRST), false), Err(Refusal::UnknownProtocol));
    // What is so already takes no place.
    for _ in 0..=limits().max_exceptions {
        assert_eq!(protocols.set_taken_from(LOCK, &device(FIRST), false), Ok(()));
        assert_eq!(protocols.set_taken_from(MIXED, &device(FIRST), true), Ok(()));
    }
    assert!(!take(&mut bench, FIRST, LOCK, 1));
    assert_eq!(bench.causes(), [LogCause::ProtocolNotTaken]);
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
    assert!(take(&mut bench, FIRST, MIXED, 2));
    assert!(take(&mut bench, SECOND, LOCK, 1));
    // It holds until the application says otherwise.
    bench.protocols.wipe();
    bench.device.state.boot_count = BOOT + 1;
    bench.message(FIRST, 3, LOCK, &request(3, BOOT + 1, 1, b""));
    assert_eq!(bench.causes(), [LogCause::ProtocolNotTaken]);
    assert_eq!(bench.protocols.set_taken_from(LOCK, &device(FIRST), true), Ok(()));
    bench.message(FIRST, 4, LOCK, &request(3, BOOT + 1, 1, b""));
    assert_eq!(bench.seen().len(), 1);
}

#[test]
fn a_device_that_left_leaves_what_was_said_about_others() {
    let mut bench = Bench::new(limits());
    for number in [FIRST, SECOND] {
        bench.protocols.set_taken_from(LOCK, &device(number), false).unwrap();
    }
    let (reference, peer) = bench.device.peers.remove(0);
    bench.protocols.forget_device(&bench.device, &reference).unwrap();
    bench.device.peers.insert(0, (reference, peer));
    assert!(take(&mut bench, FIRST, LOCK, 1));
    assert!(!take(&mut bench, SECOND, LOCK, 1));
}

#[test]
fn the_receive_limit_is_the_longest_message_of_any_kind() {
    let mut bench = Bench::new(limits());
    let form = |longest_request, longest_response, longest| {
        let modes = RequestModes::All(RequestMode::Idempotent);
        let notifications = if longest == 0 { Notifications::NotTaken } else { Notifications::Every { longest } };
        Form::RequestResponse(RequestResponse { longest_request, longest_response, modes, notifications })
    };
    let longest_transfer = 9;
    let forms = [
        (form(3, 2, 1), 3),
        (form(2, 3, 1), 3),
        (form(1, 2, 3), 3),
        (form(0, 0, 0), 0),
        (Form::Other { longest_transfer }, longest_transfer),
    ];
    for (form, length) in forms {
        let definition = ProtocolDefinition { number: LOCK, private_name: "com.example.lock", form };
        bench.protocols.define_protocol(&mut bench.device, definition).unwrap();
        assert_eq!(core::mem::take(&mut bench.device.calls), [Call::Limit { protocol: LOCK, length }]);
    }
}

/// Every copy of a request says how long a response its sender takes.
#[test]
fn a_new_definition_takes_the_responses_that_were_asked_for() {
    let mut bench = Bench::new(limits());
    let lock = |longest_response| ProtocolDefinition {
        number: LOCK,
        private_name: "com.example.lock",
        form: Form::RequestResponse(RequestResponse {
            longest_request: 1,
            longest_response,
            modes: RequestModes::All(RequestMode::Idempotent),
            notifications: Notifications::NotTaken,
        }),
    };
    let ask = |bench: &mut Bench, protocol, length| {
        bench.protocols.send_request(&mut bench.device, NOW, &device(FIRST), protocol, length, &[READ]).unwrap()
    };
    ask(&mut bench, MIXED, 3);
    let waiting = ask(&mut bench, LOCK, 2);
    let define = |bench: &mut Bench, longest_response| {
        bench.device.calls.clear();
        bench.protocols.define_protocol(&mut bench.device, lock(longest_response)).unwrap();
        core::mem::take(&mut bench.device.calls)
    };
    assert_eq!(define(&mut bench, 1), [Call::Limit { protocol: LOCK, length: 2 }]);
    assert_eq!(define(&mut bench, 3), [Call::Limit { protocol: LOCK, length: 3 }]);
    bench.protocols.stop_waiting(&mut bench.device, NOW, waiting).unwrap();
    assert_eq!(define(&mut bench, 1), [Call::Limit { protocol: LOCK, length: 1 }]);
}

/// The logical device holds a limit for each protocol, and none of them goes by itself.
#[test]
fn a_definition_the_logical_device_has_no_room_for_does_not_pass_later() {
    let mut bench = Bench::new(limits());
    bench.device.limit_results.push_back(Status::Capacity);
    let refused = bench.protocols.define_protocol(&mut bench.device, ProtocolDefinition::echo(true));
    assert_eq!(refused, Err(Refusal::LogicalDevice(Status::Capacity)));
    assert!(!Refusal::LogicalDevice(Status::Capacity).may_pass());
}

#[test]
fn a_protocol_that_is_defined_anew_keeps_its_place() {
    let mut bench = Bench::new(limits());
    for _ in 0..=limits().max_protocols {
        bench.protocols.define_protocol(&mut bench.device, ProtocolDefinition::echo(false)).unwrap();
    }
    assert!(!take(&mut bench, FIRST, ECHO, 1));
    assert_eq!(bench.sent(), Vec::<Vec<u8>>::new());
}

#[test]
fn the_diagnostics_follow_the_build_at_first() {
    let mut bench = Bench::new(limits());
    let of_new_protocols = new_protocols(limits(), &bench.device).diagnostics;
    assert_eq!(of_new_protocols, DiagnosticsMode::FollowBuild);
    bench.protocols.set_diagnostics_mode(of_new_protocols);
    bench.message(FIRST, 1, MIXED, &request(1, BOOT, 1, b""));
    let cause = cfg!(debug_assertions).then_some(LogCause::ModeNotTold);
    assert_eq!(bench.sent(), [error(1, ErrorCode::MALFORMED_REQUEST, cause)]);
}

#[test]
fn a_definition_is_shown_with_the_modes_of_its_requests() {
    let tell = |_: &[u8]| Some(RequestMode::Idempotent);
    assert_eq!(format!("{:?}", RequestModes::All(RequestMode::Idempotent)), "All(Idempotent)");
    assert_eq!(format!("{:?}", RequestModes::ByBody(&tell)), "ByBody");
}
