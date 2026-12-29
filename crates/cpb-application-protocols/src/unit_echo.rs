// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Echo between two devices.

use crate::unit_support::*;
use crate::*;

fn send_echo(network: &mut Network, data: &[u8]) -> Result<ExchangeId, Refusal> {
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    protocols.send_echo(core, now, &lamp, data)
}

#[test]
fn the_same_data_come_back_with_the_round_trip_time() {
    let mut network = Network::new();
    for data in [&[][..], b"data", &[7; MAX_ECHO_DATA_LENGTH]] {
        let exchange = send_echo(&mut network, data).unwrap();
        network.now += 5;
        network.run();
        let answered = Seen::Echo { exchange, round_trip_time: Some(5) };
        assert_eq!(network.devices[PHONE].seen(), [answered]);
    }
    assert_eq!(network.devices[LAMP].seen(), []);
    assert_eq!(network.devices[LAMP].causes(), []);
}

#[test]
fn a_probe_with_two_copies_measures_no_time() {
    let mut network = Network::new();
    let exchange = send_echo(&mut network, b"data").unwrap();
    network.run_losing(PHONE);
    assert_eq!(network.devices[PHONE].seen(), []);
    assert_eq!(network.repeat(exchange), Ok(2));
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [Seen::Echo { exchange, round_trip_time: None }]);
    assert_eq!(network.repeat(exchange), Err(Refusal::NotHeld));
}

#[test]
fn longer_data_are_refused_and_use_no_identifier() {
    let mut network = Network::new();
    let first = send_echo(&mut network, b"").unwrap();
    assert_eq!(send_echo(&mut network, &[0; MAX_ECHO_DATA_LENGTH + 1]), Err(Refusal::TooLong));
    let second = send_echo(&mut network, b"").unwrap();
    assert_eq!(second.exchange_number, first.exchange_number + 1);
    assert_eq!(Some(number_of(second.boot_count)), network.devices[PHONE].core.state().boot_count);
}

#[test]
fn a_device_that_does_not_answer_echo_stays_silent() {
    let mut network = Network::new();
    let phone = network.reference(PHONE);
    let (core, protocols, _) = network.at(LAMP);
    protocols.define_protocol(core, ProtocolDefinition::echo(false)).unwrap();
    let exchange = send_echo(&mut network, b"data").unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), []);
    assert_eq!(network.devices[LAMP].causes(), [LogCause::ProtocolNotTaken]);

    let (core, protocols, _) = network.at(LAMP);
    protocols.define_protocol(core, ProtocolDefinition::echo(true)).unwrap();
    protocols.set_taken_from(ECHO, &phone, false).unwrap();
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), []);

    network.at(LAMP).1.set_taken_from(ECHO, &phone, true).unwrap();
    network.repeat(exchange).unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [Seen::Echo { exchange, round_trip_time: None }]);
}

#[test]
fn both_devices_probe_each_other_at_once() {
    let mut network = Network::new();
    let phone = network.reference(PHONE);
    let asked = send_echo(&mut network, b"to the lamp").unwrap();
    let (core, protocols, now) = network.at(LAMP);
    let asked_back = protocols.send_echo(core, now, &phone, b"to the phone").unwrap();
    network.run();
    assert_eq!(network.devices[PHONE].seen(), [Seen::Echo { exchange: asked, round_trip_time: Some(0) }]);
    assert_eq!(network.devices[LAMP].seen(), [Seen::Echo { exchange: asked_back, round_trip_time: Some(0) }]);
}
