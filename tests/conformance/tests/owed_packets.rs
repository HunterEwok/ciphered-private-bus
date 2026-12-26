// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! In a group that nothing disturbs, the oracle holds the devices to every packet whose sender and receiver
//! have opened a packet of each other (`cpb_conformance::owed`). A random run that shows no fault says something
//! about lost packets only if this test passes: otherwise the oracle asks for none.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{group_with_members, settle_network};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::schedules::send_a_transfer;
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record};
use cpb_simulator::World;

const SEED: u64 = 0x4F57_4544;
/// Group members besides the host.
const MEMBERS: usize = 2;
/// A transfer of `send_a_transfer`: its setup packet and its data packets.
const PACKETS_OF_A_TRANSFER: usize = 3;
/// Of the first transfer between two group members the setup packet is not owed: the receiver may lack the line
/// of the sender (format 9.13).
const DATA_PACKETS_OF_A_TRANSFER: usize = 2;

/// Transfers in a quiet group between the host and each group member and between two group members: every packet
/// is owed and taken, but the first between two that opened none of each other before.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn every_packet_in_a_quiet_group_is_owed() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/owed_packets.rs::every_packet_in_a_quiet_group_is_owed";
    let mut failed = Vec::new();
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let [one, other] = group.members.as_slice() else {
            return Err(Failure::from(format!("{TEST}: the group has other members than the test added")));
        };
        let host = &group.host;
        for (sender, receiver, owed) in [
            (host, one, PACKETS_OF_A_TRANSFER),
            (one, host, PACKETS_OF_A_TRANSFER),
            (host, other, PACKETS_OF_A_TRANSFER),
            (other, host, PACKETS_OF_A_TRANSFER),
            (one, other, DATA_PACKETS_OF_A_TRANSFER),
            (one, other, PACKETS_OF_A_TRANSFER),
            (other, one, DATA_PACKETS_OF_A_TRANSFER),
            (other, one, PACKETS_OF_A_TRANSFER),
        ] {
            let before = world.observer.as_ref().map_or(0, |observer| observer.packets_owed());
            send_a_transfer(&mut world, sender.device, &receiver.reference)?;
            world.observe()?;
            settle_network(&mut world, TEST)?;
            let count = world.observer.as_ref().map_or(0, |observer| observer.packets_owed()).saturating_sub(before);
            let reasons = world.observer.as_ref().map(|observer| observer.packets_not_owed()).unwrap_or_default();
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "format 9.5, 9.13, C.3",
                expected: "of a transfer in a quiet group the receiver has to take every packet, but the setup packet \
                           of the first one from a group member to another",
                strength: Strength::Required,
            };
            let observed = format!(
                "suite 0x{:04X}, from device {} to device {}: {count} packets that the receiver had to take, {owed} \
                 expected; the others so far, by the first condition that did not show: {reasons:?}",
                suite.0, sender.device, receiver.device
            );
            record(&world, claim, &observed, count == owed)?;
            if count != owed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
