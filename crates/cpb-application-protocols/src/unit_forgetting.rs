// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Which transfers the logical device is told to forget, and which of them it can still take
//! (`application-protocols.md` 7.3).

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::config::Limits as CoreLimits;
use cpb::device::events::{Event, PayloadPlace};
use cpb::device::names::Role;
use cpb::device::transfers::EndReason;

use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

fn new_group_state(bench: &Bench) -> Event {
    Event::GroupStateAccepted {
        epoch: bench.device.state.epoch,
        group_state_number: bench.device.state.group_state_number,
        role: Role::Member,
        own_name: PayloadPlace::default(),
        group_name: PayloadPlace::default(),
        application_data_hash: PayloadPlace::default(),
    }
}

/// Opens transfer `number` of the first device and discards its message after packet 1.
fn discarded(bench: &mut Bench, number: u32) {
    assert_eq!(bench.open(FIRST, number, 3, LOCK), Handled::Taken);
    let too_long = request(number, BOOT, 1, &[0; MAX_PAYLOAD_LENGTH - REQUEST_HEADER_LENGTH]);
    let _ = bench.packet(FIRST, number, 1, false, &too_long);
}

/// The transfer numbers begin again: a transfer of the last group state or session has a number that
/// a new one will have.
#[test]
fn a_transfer_of_an_earlier_numbering_is_not_forgotten() {
    let regrouped: fn(&mut Bench) -> Event = |bench| {
        bench.device.state.group_state_number += 1;
        new_group_state(bench)
    };
    let restarted: fn(&mut Bench) -> Event = |bench| {
        bench.peer(FIRST).boot_count += 1;
        Event::PeerSessionStarted { device: device(FIRST) }
    };
    for (change, reason) in [(regrouped, EndReason::GroupStateChanged), (restarted, EndReason::PeerRestarted)] {
        let mut bench = Bench::new(limits());
        assert_eq!(bench.open(FIRST, 1, 8, FILES), Handled::ForApplication);
        discarded(&mut bench, 100);
        assert_eq!(bench.forgets(), []);
        let event = change(&mut bench);
        let _ = bench.event(event);
        let _ = bench.ended(incoming(FIRST, 1), reason);
        assert_eq!(bench.forgets(), [], "{reason:?}");
        let _ = bench.ended(incoming(FIRST, 100), reason);
        // In the new numbering it goes on as before.
        discarded(&mut bench, 1);
        assert_eq!(bench.forgets(), [Call::Forget { sender: device(FIRST), threshold: 1 }], "{reason:?}");
    }
}

/// A wanted transfer of an earlier numbering is over, and nothing waits for it.
#[test]
fn an_earlier_numbering_holds_nothing_of_the_new_one_back() {
    let mut bench = Bench::new(limits());
    assert_eq!(bench.open(FIRST, 1, 8, FILES), Handled::ForApplication);
    bench.device.state.group_state_number += 1;
    let event = new_group_state(&bench);
    let _ = bench.event(event);
    discarded(&mut bench, 2);
    assert_eq!(bench.forgets(), [Call::Forget { sender: device(FIRST), threshold: 2 }]);
}

/// The logical device can be in the new group state already while the events before it are polled.
#[test]
fn nothing_is_forgotten_while_events_of_the_logical_device_wait() {
    let mut bench = Bench::new(limits());
    let last = bench.device.state.state_version;
    let [opened, taken, changed] = [1, 2, 3].map(|further| last + further);
    bench.device.state.group_state_number += 1;
    bench.device.state.state_version = changed;
    let give = |bench: &mut Bench, event: Event, version| {
        let _ = bench.protocols.handle_event(&mut bench.device, NOW, &event, version);
        assert_eq!(bench.forgets(), []);
    };
    let transfer = incoming(FIRST, 100);
    let opening =
        Event::TransferOpened { transfer, max_transfer_length: 3, receive_limit: 8, application_protocol: FILES };
    give(&mut bench, opening, opened);
    let discarded = bench.protocols.discard_transfer(&mut bench.device, NOW, &device(FIRST), 100);
    assert_eq!((discarded, bench.forgets()), (Ok(()), vec![]));
    give(&mut bench, Event::Ready, taken);
    let event = new_group_state(&bench);
    give(&mut bench, event, changed);
}

/// Sends `packets` of a transfer of [`FILES`] from the phone, whose length is `length`, and gives its
/// name; the network loses every packet that is not among them.
fn send_file(network: &mut Network, length: u32, packets: &[u32]) -> TransferName {
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let name = protocols.open_transfer(core, now, &lamp, length, FILES).unwrap();
    network.run();
    for packet in 1..=length {
        let (core, _, now) = network.at(PHONE);
        core.send_data(now, lamp.as_bytes(), name.transfer_number, packet, packet == length, b"file").unwrap();
        if packets.contains(&packet) {
            network.run();
        } else {
            network.run_losing(PHONE);
        }
    }
    name
}

fn receipt_of(network: &mut Network, name: TransferName) -> TransferReceipt {
    let lamp = network.reference(LAMP);
    let (core, protocols, now) = network.at(PHONE);
    let asked = protocols.request_receipt(core, now, &lamp, name).unwrap();
    network.run();
    match network.devices[PHONE].seen().as_slice() {
        [Seen::Receipt { exchange, receipt }] if *exchange == asked => *receipt,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_new_session_uses_the_numbers_of_the_last_one_again() {
    let mut network = Network::new();
    let phone = network.reference(PHONE);
    // The first goes on, and the third, which is discarded, waits for it.
    send_file(&mut network, 2, &[1]);
    for _ in 0..2 {
        send_file(&mut network, 2, &[1]);
    }
    let (core, protocols, now) = network.at(LAMP);
    protocols.discard_transfer(core, now, &phone, 3).unwrap();
    network.restart_session(PHONE);
    let name = send_file(&mut network, 1, &[1]);
    assert_eq!(name.transfer_number, 1);
    assert_eq!(receipt_of(&mut network, name), TransferReceipt::Complete);
}

/// The logical device remembers a window of packet numbers. A gap that leaves the window is forgotten,
/// and the transfer ends without an event once nothing more can come.
#[test]
fn a_transfer_with_a_gap_past_the_receive_window_is_over() {
    const NARROW: u32 = 2;
    let core_limits = CoreLimits { receive_window: NARROW, ..core_limits() };
    let mut network = Network::with(limits(), core_limits);
    let phone = network.reference(PHONE);
    // The gap of the first is still in the window at its end, that of the second is not.
    for (packets, receipt) in [
        ([1, 2, 3, 4, 6].as_slice(), TransferReceipt::Incomplete),
        ([1, 2, 5, 6].as_slice(), TransferReceipt::Unknown),
        ([1, 2, 3, 4, 5, 6].as_slice(), TransferReceipt::Complete),
    ] {
        let name = send_file(&mut network, 6, packets);
        assert_eq!(receipt_of(&mut network, name), receipt, "{packets:?}");
        let (core, protocols, now) = network.at(LAMP);
        let held = protocols.discard_transfer(core, now, &phone, name.transfer_number);
        let open = receipt == TransferReceipt::Incomplete;
        assert_eq!(held, if open { Ok(()) } else { Err(Refusal::NotHeld) }, "{packets:?}");
        network.run();
    }
}
