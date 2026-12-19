// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A message given to `cpb_core_receive` in parts (api.md 2.6, 4.1): a part with offset 0 begins a
//! new message and drops the one not yet whole; a part out of order (another offset, another length
//! of the whole, another transport address) or one beyond the length of the whole gives
//! `CPB_STATUS_INVALID_ARGUMENT` and changes nothing, so the message not yet whole goes on. The
//! receiver is a new device, which holds no group: every message it is given is discarded once it
//! is whole, which shows that the parts made a whole message.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::step_ok;
use cpb_conformance::vectors::{self, Outcome as VectorOutcome, ReadAs};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::device::Call;
use cpb_simulator::{DeviceConfig, Start, World};
use cpb_sys::cpb_status;

/// The seed of every run in this file.
const SEED: u64 = 0x5041_5254_5331;
/// The address the parts come from.
const SENDER_ADDRESS: &[u8] = b"sender";
/// Another transport address.
const OTHER_ADDRESS: &[u8] = b"other";
/// The bytes of the first part: fewer than the three bytes every message begins with (format 3.6),
/// so that no receiver can judge the message by them.
const FIRST_PART_LENGTH: usize = 2;
/// The shortest message this test splits: the first part, a byte skipped and a last part.
const SHORTEST_MESSAGE: usize = FIRST_PART_LENGTH + 2;
/// The offset at which every message begins.
const START: u64 = 0;
/// One byte, for an offset or a length one off.
const ONE_BYTE: u64 = 1;

/// A message a receiver discards, from the vectors of `life_cycle_suite()`.
fn discarded_message() -> Result<Vec<u8>, Failure> {
    vectors::load(life_cycle_suite())?
        .into_iter()
        .find(|vector| {
            vector.read_as == ReadAs::Message
                && matches!(vector.outcome, VectorOutcome::Discard { .. })
                && vector.bytes.len() >= SHORTEST_MESSAGE
        })
        .map(|vector| vector.bytes)
        .ok_or_else(|| Failure::from("the vectors hold no message a receiver discards"))
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// Parts out of order and beyond the whole are refused without changing the message not yet whole,
/// which the right next part then completes; a part with offset 0 begins the message again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn parts_out_of_order_change_nothing() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/message_parts.rs::parts_out_of_order_change_nothing";
    let mut world = World::new(SEED);
    let device = world.add_device("new device", DeviceConfig::new(life_cycle_suite()));
    let call = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let message = discarded_message()?;
    let whole = length_of(&message);
    let (first_bytes, rest) = message.split_at(FIRST_PART_LENGTH);
    let after_head = length_of(first_bytes);
    let now = world.now;
    let core = world.devices.get_mut(device).ok_or("no such device")?;

    let first = core.receive_part(now, SENDER_ADDRESS, whole, START, first_bytes)?;
    let skipped = core.receive_part(now, SENDER_ADDRESS, whole, after_head + ONE_BYTE, rest)?;
    let other_whole = core.receive_part(now, SENDER_ADDRESS, whole + ONE_BYTE, after_head, rest)?;
    let other_address = core.receive_part(now, OTHER_ADDRESS, whole, after_head, rest)?;
    let mut too_long = rest.to_vec();
    too_long.push(0);
    let beyond = core.receive_part(now, SENDER_ADDRESS, whole, after_head, &too_long)?;
    let last = core.receive_part(now, SENDER_ADDRESS, whole, after_head, rest)?;
    let refused = [&skipped, &other_whole, &other_address, &beyond];
    let names = |calls: &[&Call]| calls.iter().map(|call| format!("{:?}", call.status)).collect::<Vec<_>>().join(", ");
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.6, 4.1",
        expected: "the first part returns CPB_STATUS_OK; a part at another offset, with another length of the whole, \
                   from another transport address, or beyond the length of the whole returns \
                   CPB_STATUS_INVALID_ARGUMENT; the right last part then completes the message, which the new \
                   device discards: CPB_STATUS_DISCARDED",
        strength: Strength::Required,
    };
    let observed = format!(
        "first {:?}; another offset, another whole, another address, beyond the whole: {}; last {:?}",
        first.status,
        names(&refused),
        last.status
    );
    let held = first.is_ok()
        && refused.iter().all(|call| call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT)
        && last.status == cpb_status::CPB_STATUS_DISCARDED;
    check(&world, claim, &observed, held)?;

    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let abandoned = core.receive_part(now, SENDER_ADDRESS, whole, START, first_bytes)?;
    let again = core.receive_part(now, OTHER_ADDRESS, whole, START, first_bytes)?;
    let continued_old = core.receive_part(now, SENDER_ADDRESS, whole, after_head, rest)?;
    let completed = core.receive_part(now, OTHER_ADDRESS, whole, after_head, rest)?;
    let claim = Claim {
        expected: "a part with offset 0 begins a new message and drops the one not yet whole: after it, the next \
                   part of the dropped message returns CPB_STATUS_INVALID_ARGUMENT and the new message completes \
                   with CPB_STATUS_DISCARDED",
        ..claim
    };
    let observed = format!(
        "first part {:?}; new first part from another address {:?}; next part of the dropped message {:?}; last \
         part of the new one {:?}",
        abandoned.status, again.status, continued_old.status, completed.status
    );
    let held = abandoned.is_ok()
        && again.is_ok()
        && continued_old.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT
        && completed.status == cpb_status::CPB_STATUS_DISCARDED;
    check(&world, claim, &observed, held)
}
