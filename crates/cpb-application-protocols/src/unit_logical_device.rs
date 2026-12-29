// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The core as the logical device of the protocols: each function reaches the one of the core.

use cpb::status::Status;

use crate::logical_device::LogicalDevice;
use crate::unit_support::*;

#[test]
fn the_peer_is_the_one_with_the_key_reference() {
    let mut network = Network::new();
    let (lamp, phone) = (network.reference(LAMP), network.reference(PHONE));
    // The boot counts of the two devices differ then.
    network.restart_session(LAMP);
    let boot_count = |device: usize| network.devices[device].core.state().boot_count;
    assert_ne!(boot_count(LAMP), boot_count(PHONE));
    for (here, there, reference) in [(PHONE, LAMP, lamp), (LAMP, PHONE, phone)] {
        let core = &network.devices[here].core;
        assert_eq!(LogicalDevice::peer(core, &reference).unwrap().boot_count, boot_count(there).unwrap().get());
        // A device has no session with itself.
        assert_eq!(LogicalDevice::peer(core, &core.state().device), None);
    }
}

#[test]
fn the_limit_of_open_transfers_is_that_of_the_core() {
    let network = Network::new();
    let core = &network.devices[PHONE].core;
    let limit = core_limits().max_open_transfers;
    assert!(limit > 1);
    assert_eq!(LogicalDevice::max_open_transfers(core), limit);
}

#[test]
fn a_refusal_of_the_core_is_passed_on() {
    let mut network = Network::new();
    let (lamp, phone) = (network.reference(LAMP), network.reference(PHONE));
    let now = network.now;
    let core = &mut network.devices[PHONE].core;
    let transfer = LogicalDevice::open_transfer(core, now, &lamp, 2, FILES).unwrap();
    assert_eq!(LogicalDevice::cancel_transfer(core, now, &lamp, transfer), Ok(()));
    assert_eq!(LogicalDevice::cancel_transfer(core, now, &lamp, transfer), Err(Status::UnknownTransfer));
    assert_eq!(LogicalDevice::forget_transfers(core, &phone, 1), Err(Status::NoPeerSession));
    assert_eq!(LogicalDevice::set_receive_limit(core, FILES, 1), Ok(()));
    core.wipe().unwrap();
    assert_eq!(LogicalDevice::set_receive_limit(core, FILES, 1), Err(Status::WrongState));
}
