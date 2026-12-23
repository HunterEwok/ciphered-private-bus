// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a core does when a table whose size the application gave in `cpb_core_limits` is full
//! (api.md 10, A.4, A.5): the log keeps the latest records and says how many it dropped, the addresses of
//! a device are the most recent ones, no bootstrapping code is opened beyond the limit, and a packet
//! there is no room to report is discarded and can be given again.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    CODE_VALID_SECONDS, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, hosted_group,
    hosted_group_with, new_device_with, settle_network, step_ok,
};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, member_at, open_run_transfer, run_suite, send_run_packet, take_sent_by, transfers_taken,
};
use cpb_conformance::{Failure, check};
use cpb_simulator::interface::LogRecord;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4c49_4d49_5453;
/// The log records a core with a small log holds.
const FEW_LOG_RECORDS: u32 = 3;
/// The messages given to the core with a small log between two polls: more than it can log.
const DISCARDED_MESSAGES: usize = 8;
/// A message too short to have a header (format 3.5).
const NO_MESSAGE: &[u8] = &[0];
/// The address the messages without a header come from.
const STRANGER: &[u8] = b"stranger";
/// The addresses the receiver remembers of one device.
const ADDRESSES_REMEMBERED: u32 = 2;
/// The addresses the packets of the sender come from, one after the other: one more than the receiver
/// remembers.
const PATHS: [&[u8]; 3] = [b"first path", b"second path", b"third path"];
/// The time between two packets, in milliseconds.
const LATER_BY: u64 = 5;
/// The positions of the most recent address and of the one before it.
const MOST_RECENT: u32 = 0;
const SECOND_MOST_RECENT: u32 = 1;
/// The bootstrapping codes the host with little room holds open.
const CODES_OPEN: u32 = 2;
/// The outputs a receiver with little room holds between two polls.
const FEW_OUTPUTS: u32 = 32;
/// The data packets given to it between two polls: more than it can report, fewer than its limit of
/// packets of one transfer.
const PACKETS_GIVEN: u32 = 48;

/// The log records a new device whose log holds `max_log_records` gives, after `DISCARDED_MESSAGES`
/// messages it discarded between two polls.
fn logged_after_discards(test: &str, max_log_records: Option<u32>) -> Result<(World, Vec<LogRecord>), Failure> {
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(test)?);
    config.limits.max_log_records = max_log_records.unwrap_or(config.limits.max_log_records);
    let device = new_device_with(&mut world, test, "new device", config)?;
    let participant = Participant::Device(device);
    let mark = world.mark();
    world.unpolled.push(participant);
    for _ in 0..DISCARDED_MESSAGES {
        world.inject(participant, STRANGER, NO_MESSAGE.to_vec())?;
    }
    world.unpolled.retain(|unpolled| *unpolled != participant);
    world.settle(participant)?;
    let logs = world.logs_since(participant, mark).into_iter().cloned().collect();
    Ok((world, logs))
}

/// A core whose log is full drops the oldest records: it gives the latest `max_log_records`, and the
/// first of them says how many were dropped before it (`cpb_log_record.dropped_before`). A second
/// core with room for all of them says how many there were.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_log_keeps_the_latest_records_and_counts_the_dropped() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_full_log_keeps_the_latest_records_and_counts_the_dropped";
    let (_, all) = logged_after_discards(TEST, None)?;
    let (world, kept) = logged_after_discards(TEST, Some(FEW_LOG_RECORDS))?;
    let names = |logs: &[LogRecord]| -> Vec<(cpb_status, cpb_check, String)> {
        logs.iter().map(|log| (log.status, log.check, log.section.clone())).collect()
    };
    let room = usize::try_from(FEW_LOG_RECORDS).unwrap_or(usize::MAX);
    let latest = all.len().saturating_sub(room);
    let dropped: Vec<u32> = kept.iter().map(|log| log.dropped_before).collect();
    let mut expected = vec![0; room];
    if let Some(first) = expected.first_mut() {
        *first = u32::try_from(latest).unwrap_or(u32::MAX);
    }
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 5.5, 9.2; cpb_core_limits.max_log_records, cpb_log_record.dropped_before",
            "a core with room for 3 log records that discards 8 messages between two polls gives the 3 latest \
             records, and the first of them says how many were dropped before it; a core with room for all gives \
             each of them, with none dropped",
        ),
        &format!(
            "with room for all: {} records, dropped before each {:?}; with room for 3: {} records, dropped before \
             each {dropped:?}",
            all.len(),
            all.iter().map(|log| log.dropped_before).collect::<Vec<_>>(),
            kept.len()
        ),
        all.len() >= DISCARDED_MESSAGES
            && all.iter().all(|log| log.dropped_before == 0)
            && dropped == expected
            && all.get(latest..).is_some_and(|tail| names(tail) == names(&kept)),
    )
}

/// A group member that remembers two addresses per device is given the packets of another from three
/// addresses, one after the other: it remembers the two latest, the most recent first.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_remembers_the_latest_addresses_of_a_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_core_remembers_the_latest_addresses_of_a_device";
    let mut run = PacketsInFlight::prepare(TEST, |config| {
        config.limits.max_addresses_per_peer = ADDRESSES_REMEMBERED;
    })?;
    let to_receiver = Participant::Device(run.receiver);
    let mut given = Vec::new();
    for path in PATHS {
        run.world.now = run.world.now.saturating_add(LATER_BY);
        let packet = run.packets.remove(0);
        given.push(run.world.inject(to_receiver, path, packet.bytes)?.status);
    }
    let core = run.world.devices.get_mut(run.receiver).ok_or("no such device")?;
    let (_, first, _) = core.peer_address(&run.sender, MOST_RECENT)?;
    let (_, second, _) = core.peer_address(&run.sender, SECOND_MOST_RECENT)?;
    let mut count = None;
    for position in 0..core.state()?.peer_count {
        let (_, peer) = core.peer(position)?;
        let length = usize::from(peer.device.length).min(peer.device.bytes.len());
        if peer.device.bytes.get(..length) == Some(run.sender.as_slice()) {
            count = Some(peer.address_count);
        }
    }
    let [_, earlier, latest] = PATHS;
    check(
        &run.world,
        required(
            TEST,
            &[],
            "api.md 4.1, 11.1; cpb_core_limits.max_addresses_per_peer",
            "a core that remembers two addresses per device and accepted packets of one device from three addresses \
             gives the two latest, the most recent first",
        ),
        &format!("packets {given:?}; addresses remembered {count:?}: {first:02x?}, {second:02x?}"),
        given.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
            && count == Some(ADDRESSES_REMEMBERED)
            && first == latest
            && second == earlier,
    )
}

/// A host with room for two open bootstrapping codes opens no third, `CPB_STATUS_CAPACITY`, until one
/// of them closes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_opens_no_more_codes_than_it_has_room_for() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_host_opens_no_more_codes_than_it_has_room_for";
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(TEST)?);
    config.limits.max_bootstrapping_codes = CODES_OPEN;
    let host = hosted_group_with(&mut world, TEST, config)?.host.device;
    let mut opened = Vec::new();
    for _ in 0..CODES_OPEN {
        let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        opened.push(issued.code_id);
    }
    let (refused, _) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    let first = *opened.first().ok_or("the host opened no code")?;
    let revoked = world.revoke_bootstrapping_code(host, first)?;
    let (again, _) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 7.2, A.4; cpb_core_limits.max_bootstrapping_codes",
            "with as many bootstrapping codes open as max_bootstrapping_codes, cpb_core_issue_bootstrapping_code \
             returns CPB_STATUS_CAPACITY; once one of them is revoked it returns CPB_STATUS_OK",
        ),
        &format!(
            "one code too many {:?}; revoke {:?}; a code after it {:?}",
            refused.status, revoked.status, again.status
        ),
        refused.status == cpb_status::CPB_STATUS_CAPACITY && revoked.is_ok() && again.is_ok(),
    )
}

/// A transfer whose data packets the network holds, with the receiver and the key reference of the sender.
struct PacketsInFlight {
    world: World,
    receiver: usize,
    sender: Vec<u8>,
    packets: Vec<Envelope>,
}

impl PacketsInFlight {
    /// A group of a sender and a receiver whose core is made with the limits `change` gives; the
    /// receiver took the setup packet, and `PACKETS_GIVEN` data packets are on their way.
    fn prepare(test: &str, change: impl FnOnce(&mut DeviceConfig)) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let suite = run_suite(test)?;
        let mut group = hosted_group(&mut world, test, suite)?;
        let mut changed = DeviceConfig::new(suite);
        change(&mut changed);
        for (name, config) in [("sender", DeviceConfig::new(suite)), ("receiver", changed)] {
            let device = new_device_with(&mut world, test, name, config)?;
            bootstrap_with_host_code(&mut world, test, &group, device, name.as_bytes())?;
            admit_held_devices(&mut world, test, &mut group)?;
        }
        begin_member_sessions(&mut world, test, &group)?;
        let sender = member_at(&group, 0)?;
        let receiver = member_at(&group, 1)?;
        let (status, transfer) = open_run_transfer(&mut world, &sender, &receiver, PACKETS_GIVEN)?;
        settle_network(&mut world, test)?;
        let mut statuses = vec![status];
        for packet in FIRST_DATA_PACKET..=PACKETS_GIVEN {
            statuses.push(send_run_packet(&mut world, &sender, &receiver, transfer, packet, false)?);
        }
        let packets = take_sent_by(&mut world, sender.device);
        if statuses.iter().any(|status| *status != cpb_status::CPB_STATUS_OK)
            || packets.len() != usize::try_from(PACKETS_GIVEN).unwrap_or(usize::MAX)
        {
            return Err(Failure::from(format!("{test}: {} packets sent, statuses {statuses:?}", packets.len())));
        }
        Ok(Self { world, receiver: receiver.device, sender: sender.reference, packets })
    }
}

/// A receiver the application does not poll has no room for the events of all the data packets it is
/// given: it discards those it cannot report, naming `CPB_CHECK_CAPACITY`, and loses none of those it
/// took. A discarded packet changed nothing: given again after the poll, it is accepted.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_packet_there_is_no_room_to_report_can_be_given_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_packet_there_is_no_room_to_report_can_be_given_again";
    let mut run = PacketsInFlight::prepare(TEST, |config| config.limits.max_queued_outputs = FEW_OUTPUTS)?;
    let participant = Participant::Device(run.receiver);
    let mark = run.world.mark();
    run.world.unpolled.push(participant);
    let mut taken = 0usize;
    let mut discarded = Vec::new();
    for packet in &run.packets {
        let status = run.world.deliver_to(packet, participant)?.status;
        if status == cpb_status::CPB_STATUS_OK {
            taken = taken.saturating_add(1);
        } else {
            discarded.push((packet.clone(), status));
        }
    }
    run.world.unpolled.retain(|unpolled| *unpolled != participant);
    run.world.settle(participant)?;
    let (_, reported) = transfers_taken(&run.world, run.receiver, mark, &run.sender);
    let named =
        run.world.logs_since(participant, mark).iter().filter(|log| log.check == cpb_check::CPB_CHECK_CAPACITY).count();
    let named_each = discarded.iter().all(|(_, status)| *status == cpb_status::CPB_STATUS_DISCARDED);
    let mark = run.world.mark();
    let mut again = Vec::new();
    for (packet, _) in &discarded {
        again.push(run.world.deliver_to(packet, participant)?.status);
    }
    let (_, reported_again) = transfers_taken(&run.world, run.receiver, mark, &run.sender);
    check(
        &run.world,
        required(
            TEST,
            &[],
            "api.md 10, A.2, A.5; cpb_core_limits.max_queued_outputs",
            "a receiver with room for 32 outputs, given 48 data packets between two polls, discards those it has no \
             room to report with CPB_STATUS_DISCARDED and a log record naming CPB_CHECK_CAPACITY; it reports every \
             packet it took, and accepts each discarded one when it is given again after the poll",
        ),
        &format!(
            "taken {taken}, reported {}; discarded {}, CPB_CHECK_CAPACITY logged {named} times; given again {again:?}, \
             reported {}",
            reported.len(),
            discarded.len(),
            reported_again.len()
        ),
        !discarded.is_empty()
            && taken == reported.len()
            && named_each
            && named == discarded.len()
            && again.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
            && reported_again.len() == discarded.len(),
    )
}
