// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a core does when a table whose size the application gave in `cpb_core_limits` is full
//! (api.md 10, A.4, A.5): the log keeps the latest records and says how many it dropped, the addresses of
//! a device are the most recent ones, no bootstrapping code is opened beyond the limit, a packet
//! there is no room to report is discarded and can be given again, and a group member whose change of
//! epoch waits for room takes nothing of a long message that leads further than that change.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, supported_suites};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, epochs_changed_to,
    hosted_group, hosted_group_with, new_device_with, next_group_state, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{GROUP_COPY_PART, last_group_copy, recovery_keys};
use cpb_conformance::observe::{required, sent_by_device};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_PROTOCOL, member_at, open_run_transfer, run_suite, send_run_packet, take_sent_by,
    transfers_taken,
};
use cpb_conformance::states::GivenCopy;
use cpb_conformance::{Failure, build_features, check, fail_if_any, record};
use cpb_simulator::interface::LogRecord;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{
    CPB_MAX_EPOCH, cpb_build_feature, cpb_check, cpb_cipher_suite, cpb_diagnostics_mode, cpb_message_kind, cpb_status,
};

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
/// The fewest outputs a core is made to hold, and the most group members one is made to host.
const FEWEST_QUEUED_OUTPUTS: u32 = 3;
const MOST_HOSTED_MEMBERS: u32 = 65_535;
/// The fewest owner key updates that a core that can be a host is made to keep.
const FEWEST_KEPT_UPDATES: u32 = 2;
/// `max_hosted_members` of a device that never hosts.
const NEVER_HOSTS: u32 = 0;
/// The data packets given to it between two polls: more than it can report, fewer than its limit of
/// packets of one transfer.
const PACKETS_GIVEN: u32 = 48;
/// How many of those packets the group member is given before the first part of a long message, one
/// count after the other: all of them, and fewer, for a core that begins no message without room for
/// its events.
const GIVEN_BEFORE_THE_FIRST_PART: [usize; 4] = [48, 28, 24, 20];
/// The transfers it may have open, and the outgoing packets it may hold: each transfer it opens reports
/// that it is writable, so with the fewest of those data packets its queue of events is full too.
const TRANSFERS_THAT_FILL_THE_QUEUE: u32 = 16;
/// The transport address of whoever brings a `HostLine`: it is of no device of the group.
const ANYONE_ADDRESS: &[u8] = b"anyone";
/// Where the kind of a message ends and its length begins (format 3.6).
const KIND_END: usize = 3;
/// The bytes of a `HostLine` before its first owner key update: the versions and the kind, then the length
/// of the message and that of the list (format 3.1, 7.4).
const BEFORE_THE_LIST: usize = KIND_END + 2 * size_of::<u32>();
/// The offset at which every message begins.
const START: u64 = 0;
/// The most bytes of a part of the long message after its first two parts.
const LONG_MESSAGE_PART: usize = 0x4000;
/// By which the owner key update that two parts share is divided between them.
const HALVES: usize = 2;

/// The log records a new device whose log holds `max_log_records` gives, after `DISCARDED_MESSAGES`
/// messages it discarded between two polls.
fn logged_after_discards(test: &str, max_log_records: Option<u32>) -> Result<(World, Vec<LogRecord>), Failure> {
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(test)?);
    config.limits.max_log_records = max_log_records.unwrap_or(config.limits.max_log_records);
    let device = new_device_with(&mut world, test, "new device", config)?;
    // In debug mode the records of steps take room in the log too.
    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let call = core.set_diagnostics_mode(cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE)?;
    step_ok(&world, test, "api.md 9.3", call)?;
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
    group: Group,
    receiver: usize,
    sender: Vec<u8>,
    packets: Vec<Envelope>,
}

impl PacketsInFlight {
    /// A group of a sender and a receiver whose core is made with the limits `change` gives; the
    /// receiver took the setup packet, and `PACKETS_GIVEN` data packets are on their way.
    fn prepare(test: &str, change: impl FnOnce(&mut DeviceConfig)) -> Result<Self, Failure> {
        Self::prepare_in(test, run_suite(test)?, change)
    }

    /// As `prepare`, in a group of `suite`.
    fn prepare_in(
        test: &str,
        suite: cpb_cipher_suite,
        change: impl FnOnce(&mut DeviceConfig),
    ) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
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
        Ok(Self { world, group, receiver: receiver.device, sender: sender.reference, packets })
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

/// Where the first part of a long `HostLine` ends, which a group member is given before the group copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstPart {
    /// After the first owner key update, the one from the epoch of the group member.
    AfterTheFirstUpdate,
    /// Within the second owner key update.
    WithinTheSecondUpdate,
}

/// What the group owner made on the host while the group member was out of reach.
struct EpochsAhead {
    /// The owner key update from the epoch of the group member, and the one after it.
    updates: [Vec<u8>; 2],
    /// The group copy the host made with the first of them: it leads to the next epoch.
    copy: GivenCopy,
    /// The `HostLine` of the group state approved after both, with the line of the group member and
    /// without owner key updates.
    host_line: Vec<u8>,
}

impl EpochsAhead {
    /// The group owner updates the owner key twice and approves a group state.
    fn reach(test: &str, run: &mut PacketsInFlight, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let PacketsInFlight { world, group, receiver, .. } = run;
        world.isolated.push(Participant::Device(*receiver));
        let captured = Captured::attach(world)?;
        let bearer = captured.add_detached(world, "bearer", suite)?;
        let first = next_update(world, test, group)?;
        let copy = GivenCopy { bytes: last_group_copy(world, group)?, recovery_key: recovery_keys(world, group)?.0 };
        let second = next_update(world, test, group)?;
        next_group_state(world, test, group)?;
        let approved = last_group_copy(world, group)?;
        let reference = world.key_reference_of(*receiver)?;
        let host_line = captured.host_line_of_copy(world, &bearer, &approved, &reference)?;
        Ok(Self { updates: [first, second], copy, host_line })
    }

    /// A `HostLine` longer than `longer_than` bytes, which `first_part` divides: its list begins with the
    /// two owner key updates, and the second of them stands in every later place of the list too, so that
    /// the whole message can be taken by nobody, though the first two are as the group owner signed them.
    fn long_host_line(&self, first_part: FirstPart, longer_than: usize) -> Result<LongHostLine, Failure> {
        let [first_update, second_update] = &self.updates;
        let most = usize::try_from(CPB_MAX_EPOCH).unwrap_or(usize::MAX);
        let updates = longer_than.div_ceil(second_update.len().max(1)).max(self.updates.len()).min(most);
        let mut list = first_update.clone();
        for _ in 1..updates {
            list.extend_from_slice(second_update);
        }
        let after_the_list = self.host_line.get(BEFORE_THE_LIST..).ok_or("the HostLine has no list")?;
        let after_the_header = size_of::<u32>().saturating_add(list.len()).saturating_add(after_the_list.len());
        let mut message = self.host_line.get(..KIND_END).ok_or("the HostLine has no header")?.to_vec();
        for length in [after_the_header, list.len()] {
            let length = u32::try_from(length).map_err(|_| "the message is longer than a header can say")?;
            message.extend_from_slice(&length.to_be_bytes());
        }
        message.extend_from_slice(&list);
        message.extend_from_slice(after_the_list);
        let after_the_first = BEFORE_THE_LIST.saturating_add(first_update.len());
        let first_end = match first_part {
            FirstPart::AfterTheFirstUpdate => after_the_first,
            FirstPart::WithinTheSecondUpdate => after_the_first.saturating_add(second_update.len().div_euclid(HALVES)),
        };
        let second_end = after_the_first.saturating_add(second_update.len());
        Ok(LongHostLine { bytes: message, first_end, second_end })
    }
}

/// A long message a group member is given in parts.
struct LongHostLine {
    bytes: Vec<u8>,
    /// Where its first part ends, which comes before the group copy.
    first_end: usize,
    /// Where its second part ends: with the second owner key update.
    second_end: usize,
}

impl LongHostLine {
    fn length(&self) -> u64 {
        length_of(self.bytes.len())
    }

    /// The parts after the first.
    fn later_parts(&self) -> Vec<&[u8]> {
        let second = self.bytes.get(self.first_end..self.second_end).unwrap_or_default();
        let rest = self.bytes.get(self.second_end..).unwrap_or_default();
        std::iter::once(second).chain(rest.chunks(LONG_MESSAGE_PART)).collect()
    }
}

fn length_of(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// The group owner updates the owner key on the host; gives the owner key update the host sent.
fn next_update(world: &mut World, test: &str, group: &Group) -> Result<Vec<u8>, Failure> {
    update_owner_key(world, test, group)?;
    sent_by_device(world, group.host.device, cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)
        .pop()
        .map(|update| update.bytes)
        .ok_or_else(|| Failure::from(format!("{test}: the host sent no owner key update")))
}

/// A group member whose events nobody polls, which took a group copy between two parts of a `HostLine`
/// and stored it, and whose change to the epoch of that copy waits.
struct ChangeThatWaits {
    run: PacketsInFlight,
    ahead: EpochsAhead,
    /// The epoch it is in.
    held: u16,
    /// The `HostLine`, of which it has the first part.
    message: LongHostLine,
    /// Where the history of the run stood before the group member was no longer polled.
    mark: usize,
}

/// What a core answered to the parts of a long message after the first.
struct LaterParts {
    /// How many parts came before the last.
    before_the_last: usize,
    /// The answers to those that were not `CPB_STATUS_OK`.
    refused: Vec<cpb_status>,
    /// The answer to the last part, and the check that its log record names.
    last: Option<cpb_status>,
    check: Option<cpb_check>,
}

impl ChangeThatWaits {
    /// Fills the queue of the group member with the events of data packets before the first part and of
    /// transfers it opens after it, then gives it the group copy and writes the records it asks to store:
    /// the one of `GIVEN_BEFORE_THE_FIRST_PART` with which the core takes both the part and the copy.
    fn reach(test: &str, suite: cpb_cipher_suite, first_part: FirstPart) -> Result<Self, Failure> {
        let mut tried = Vec::new();
        let mut last = None;
        for given in GIVEN_BEFORE_THE_FIRST_PART {
            let (waiting, waits, observed) = Self::try_with(test, suite, first_part, given)?;
            if waits {
                return Ok(waiting);
            }
            tried.push(observed);
            last = Some(waiting);
        }
        let waiting = last.ok_or("no count of data packets was tried")?;
        step(
            &waiting.run.world,
            test,
            "format 11.5; api.md 5.2, 6.1, 8.5, 10; cpb_core_limits.max_queued_outputs",
            "a group member whose queue of events is full takes the first part of a HostLine and a group copy that \
             leads to the next epoch, CPB_STATUS_OK for each, and stays in its epoch until its events are polled, \
             though its records are stored",
            &format!("{suite:?}, {first_part:?}: {}", tried.join("; ")),
            false,
        )?;
        Ok(waiting)
    }

    /// One run in which `given` data packets come before the first part: whether the change waits, and what
    /// the group member did.
    fn try_with(
        test: &str,
        suite: cpb_cipher_suite,
        first_part: FirstPart,
        given: usize,
    ) -> Result<(Self, bool, String), Failure> {
        let mut run = PacketsInFlight::prepare_in(test, suite, |config| {
            config.limits.max_queued_outputs = FEW_OUTPUTS;
            config.limits.max_open_transfers = TRANSFERS_THAT_FILL_THE_QUEUE;
            config.limits.max_queued_packets = TRANSFERS_THAT_FILL_THE_QUEUE;
        })?;
        let ahead = EpochsAhead::reach(test, &mut run, suite)?;
        let PacketsInFlight { world, receiver, sender, packets, .. } = &mut run;
        let (device, participant) = (*receiver, Participant::Device(*receiver));
        let held = state_of(world, device)?.epoch;
        let memory = world.devices.get(device).ok_or("no such device")?.memory_size()?;
        let message = ahead.long_host_line(first_part, memory)?;
        let mark = world.mark();
        world.unpolled.push(participant);
        let mut taken = 0usize;
        for packet in packets.iter().take(given) {
            if world.deliver_to(packet, participant)?.status != cpb_status::CPB_STATUS_OK {
                break;
            }
            taken = taken.saturating_add(1);
        }
        let now = world.now;
        let core = world.devices.get_mut(device).ok_or("no such device")?;
        let part = message.bytes.get(..message.first_end).unwrap_or_default();
        let first = core.receive_part(now, ANYONE_ADDRESS, message.length(), START, part)?;
        let mut opened = 0usize;
        for _ in 0..TRANSFERS_THAT_FILL_THE_QUEUE {
            if !world.open_transfer(device, sender, PACKETS_GIVEN, RUN_TRANSFER_PROTOCOL)?.0.is_ok() {
                break;
            }
            opened = opened.saturating_add(1);
        }
        let copy = world.take_group_copy(device, &ahead.copy.bytes, GROUP_COPY_PART, &ahead.copy.recovery_key)?;
        world.answer_stores_alone(device)?;
        let epoch = state_of(world, device)?.epoch;
        let observed = format!(
            "{taken} data packets taken, first part {:?}, {opened} transfers opened, group copy {:?}, epoch {held} then \
             {epoch}",
            first.status, copy.status
        );
        let waits = first.is_ok() && copy.is_ok() && epoch == held;
        Ok((Self { run, ahead, held, message, mark }, waits, observed))
    }

    /// Gives the group member every part of the `HostLine` after the first, while its change of epoch waits.
    fn give_later_parts(&mut self) -> Result<LaterParts, Failure> {
        let world = &mut self.run.world;
        let now = world.now;
        let core = world.devices.get_mut(self.run.receiver).ok_or("no such device")?;
        let mut offset = length_of(self.message.first_end);
        let mut statuses = Vec::new();
        for part in self.message.later_parts() {
            statuses.push(core.receive_part(now, ANYONE_ADDRESS, self.message.length(), offset, part)?.status);
            offset = offset.saturating_add(length_of(part.len()));
        }
        let last = statuses.pop();
        let check = core.last_error()?.1.map(|error| error.check);
        let before_the_last = statuses.len();
        statuses.retain(|status| *status != cpb_status::CPB_STATUS_OK);
        Ok(LaterParts { before_the_last, refused: statuses, last, check })
    }

    /// The application polls the group member again.
    fn poll_again(&mut self) -> Result<(), Failure> {
        let participant = Participant::Device(self.run.receiver);
        self.run.world.unpolled.retain(|unpolled| *unpolled != participant);
        Ok(self.run.world.settle(participant)?)
    }
}

/// A group member reads the first part of a long `HostLine`, then its application gives it a group copy
/// that leads to the next epoch and stores the records of it, while its queue of events is full, so that
/// the change of epoch waits. The next part of the `HostLine` brings the owner key update of the epoch
/// after that one, signed as it should be: the group member discards the whole message, naming
/// `CPB_CHECK_CAPACITY` at its last part. Once its events are polled it is in the epoch of the group copy,
/// the one its snapshot names, and takes the same owner key update on its own.
///
/// Requirement: R-027
/// Requirement: T-122
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_change_of_epoch_that_waits_is_not_overtaken_by_a_long_message() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/limits.rs::a_change_of_epoch_that_waits_is_not_overtaken_by_a_long_message";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for first_part in [FirstPart::AfterTheFirstUpdate, FirstPart::WithinTheSecondUpdate] {
            let mut waiting = ChangeThatWaits::reach(TEST, suite, first_part)?;
            let participant = Participant::Device(waiting.run.receiver);
            let (next, after_next) = (waiting.held.saturating_add(1), waiting.held.saturating_add(2));

            let parts = waiting.give_later_parts()?;
            let claim = required(
                TEST,
                &["R-027"],
                "format 7.4, 11.5, 13.3; api.md 2.6, 4.1, A.5",
                "a group member whose change to the epoch of a group copy waits for room discards a HostLine it began \
                 to read before, whose next part has an owner key update that leads further: each part but the last \
                 returns CPB_STATUS_OK, the last CPB_STATUS_DISCARDED with a log record that names CPB_CHECK_CAPACITY",
            );
            let observed = format!(
                "{suite:?}, {first_part:?}: {} parts before the last, not CPB_STATUS_OK {:?}; last {:?}, check {:?}",
                parts.before_the_last, parts.refused, parts.last, parts.check
            );
            let held = parts.refused.is_empty()
                && parts.last == Some(cpb_status::CPB_STATUS_DISCARDED)
                && parts.check == Some(cpb_check::CPB_CHECK_CAPACITY);
            if record(&waiting.run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }

            waiting.poll_again()?;
            let reached = state_of(&mut waiting.run.world, waiting.run.receiver)?.epoch;
            let changes = epochs_changed_to(&waiting.run.world, participant, waiting.mark);
            let claim = required(
                TEST,
                &["T-122"],
                "format 11.5, C.3; api.md 5.3, 8.5",
                "once its events are polled, the group member is in the epoch the group copy leads to, one after its \
                 own, and reports CPB_EVENT_EPOCH_CHANGED for that epoch alone",
            );
            let observed = format!(
                "{suite:?}, {first_part:?}: epoch {} then {reached}; changes reported {changes:?}",
                waiting.held
            );
            if record(&waiting.run.world, claim, &observed, reached == next && changes == [next])? == Outcome::Failed {
                failed.push(observed);
            }

            let [_, update] = waiting.ahead.updates.clone();
            let mark = waiting.run.world.mark();
            let status = waiting.run.world.inject(participant, ANYONE_ADDRESS, update)?.status;
            let checks: Vec<cpb_check> =
                waiting.run.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
            let epoch = state_of(&mut waiting.run.world, waiting.run.receiver)?.epoch;
            let changes = epochs_changed_to(&waiting.run.world, participant, mark);
            let claim = required(
                TEST,
                &["T-122"],
                "format 6.5, 11.5; api.md 5.3",
                "the group member then works in the epoch its snapshot names: the owner key update from that epoch, \
                 which it discarded within the HostLine, moves it, given on its own, to the epoch after it: \
                 CPB_STATUS_OK, CPB_EVENT_EPOCH_CHANGED",
            );
            let observed = format!(
                "{suite:?}, {first_part:?}: {status:?}, checks {checks:?}, epoch {epoch}; changes reported {changes:?}"
            );
            let held = status == cpb_status::CPB_STATUS_OK && epoch == after_next && changes == [after_next];
            if record(&waiting.run.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether the build of the library has the part of the host (api.md 2.7).
fn can_host() -> bool {
    build_features() & cpb_build_feature::CPB_BUILD_FEATURE_HOST.0 != 0
}

/// A core is made with room for no fewer than `FEWEST_QUEUED_OUTPUTS` outputs and for no more than
/// `MOST_HOSTED_MEMBERS` group members: past either, the application gets no core and
/// `CPB_STATUS_INVALID_ARGUMENT`. For the most group members the core gives the size of its memory, which the
/// test does not allocate. A build without the host takes no number of them but 0: `CPB_STATUS_NOT_BUILT` (api.md 2.7).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_is_not_made_with_limits_it_cannot_keep() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_core_is_not_made_with_limits_it_cannot_keep";
    let mut world = World::new(SEED);
    let mut failed = Vec::new();
    let suite = run_suite(TEST)?;
    let refused = (0..FEWEST_QUEUED_OUTPUTS)
        .map(|outputs| (outputs, MOST_HOSTED_MEMBERS))
        .chain([MOST_HOSTED_MEMBERS.saturating_add(1), u32::MAX].map(|members| (FEWEST_QUEUED_OUTPUTS, members)));
    for (outputs, members) in refused {
        let mut config = DeviceConfig::new(suite);
        config.limits.max_queued_outputs = outputs;
        if members > MOST_HOSTED_MEMBERS {
            config.limits.max_hosted_members = members;
        }
        let hosted = config.limits.max_hosted_members;
        let position = world.add_device("device with limits past the bounds", config);
        let call = world.devices.get_mut(position).ok_or("no such device")?.power_on()?;
        let observed = format!(
            "max_queued_outputs {outputs}, max_hosted_members {hosted}: {} returned {:?}",
            call.function, call.status
        );
        let claim = required(
            TEST,
            &[],
            "api.md 2.2, 10, A.4; cpb_core_limits",
            "with max_queued_outputs below 3, or max_hosted_members above 65535, no core is made: \
             cpb_core_memory_size or cpb_core_init returns CPB_STATUS_INVALID_ARGUMENT, or for such a \
             max_hosted_members CPB_STATUS_NOT_BUILT in a build without the host",
        );
        let is_not_built = call.status == cpb_status::CPB_STATUS_NOT_BUILT && members > MOST_HOSTED_MEMBERS;
        let held = call.status == cpb_status::CPB_STATUS_INVALID_ARGUMENT || (is_not_built && !can_host());
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    let mut config = DeviceConfig::new(suite);
    config.limits.max_hosted_members = MOST_HOSTED_MEMBERS;
    let position = world.add_device("host of the most members", config);
    let (asked, size) = world.devices.get(position).ok_or("no such device")?.asked_memory();
    let observed = format!("max_hosted_members {MOST_HOSTED_MEMBERS}: {:?}, {size} bytes", asked.status);
    let claim = required(
        TEST,
        &[],
        "api.md 2.2, 10; cpb_core_limits.max_hosted_members",
        "with max_hosted_members of 65535, cpb_core_memory_size returns CPB_STATUS_OK and the size of the memory, or \
         CPB_STATUS_NOT_BUILT in a build without the host",
    );
    let held = if can_host() { asked.is_ok() && size > 0 } else { asked.status == cpb_status::CPB_STATUS_NOT_BUILT };
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host and a group member whose cores hold the fewest outputs, each polled after every input: the group is
/// made, the new device is bootstrapped and admitted, and both take the owner key update.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_works_with_the_fewest_queued_outputs() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_group_works_with_the_fewest_queued_outputs";
    let mut world = World::new(SEED);
    let mut config = DeviceConfig::new(run_suite(TEST)?);
    config.limits.max_queued_outputs = FEWEST_QUEUED_OUTPUTS;
    let mut group = hosted_group_with(&mut world, TEST, config.clone())?;
    let device = new_device_with(&mut world, TEST, "member", config)?;
    bootstrap_with_host_code(&mut world, TEST, &group, device, b"member")?;
    admit_held_devices(&mut world, TEST, &mut group)?;
    let mark = world.mark();
    update_owner_key(&mut world, TEST, &group)?;
    let host = group.host.device;
    let epoch = state_of(&mut world, host)?.epoch;
    let changed = [host, device].map(|changing| epochs_changed_to(&world, Participant::Device(changing), mark));
    check(
        &world,
        required(
            TEST,
            &[],
            "api.md 3.2, 10, A.2; cpb_core_limits.max_queued_outputs",
            "a host and a group member with room for 3 outputs, polled after every input, each report \
             CPB_EVENT_EPOCH_CHANGED once after an owner key update",
        ),
        &format!("the host is in epoch {epoch}; epochs reported by the host and the group member {changed:?}"),
        changed.iter().all(|epochs| *epochs == [epoch]),
    )
}

/// A core that can be a host keeps at least `FEWEST_KEPT_UPDATES` owner key updates, one of them that of a new host
/// (format 11.6, 13.3): with fewer the application gets no core and `CPB_STATUS_INVALID_ARGUMENT`. For a device that
/// never hosts the number says nothing, and the core is made with any. A build without the host makes no core with room
/// for a hosted member.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_that_can_host_keeps_two_owner_key_updates() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/limits.rs::a_core_that_can_host_keeps_two_owner_key_updates";
    const ONE_HOSTED_MEMBER: u32 = 1;
    let mut world = World::new(SEED);
    let mut failed = Vec::new();
    let suite = run_suite(TEST)?;
    let more = DeviceConfig::new(suite).limits.max_hosted_members.saturating_add(ONE_HOSTED_MEMBER);
    let hosted = [NEVER_HOSTS, ONE_HOSTED_MEMBER, more];
    for (members, kept) in
        hosted.into_iter().flat_map(|members| (0..=FEWEST_KEPT_UPDATES).map(move |kept| (members, kept)))
    {
        let mut config = DeviceConfig::new(suite);
        config.limits.max_hosted_members = members;
        config.limits.kept_owner_key_updates = kept;
        let position = world.add_device("device that keeps few owner key updates", config);
        let call = world.devices.get_mut(position).ok_or("no such device")?.power_on()?;
        let observed = format!(
            "max_hosted_members {members}, kept_owner_key_updates {kept}: {} returned {:?}",
            call.function, call.status
        );
        let claim = required(
            TEST,
            &[],
            "format 13.3; api.md 2.2, 10, A.4; cpb_core_limits.kept_owner_key_updates",
            "with max_hosted_members above 0 and kept_owner_key_updates below 2 no core is made: cpb_core_memory_size \
             or cpb_core_init returns CPB_STATUS_INVALID_ARGUMENT; with 2, or with max_hosted_members of 0 and any \
             kept_owner_key_updates, cpb_core_init returns CPB_STATUS_OK; a build without the host returns \
             CPB_STATUS_NOT_BUILT with max_hosted_members above 0",
        );
        let is_made = members == NEVER_HOSTS || kept >= FEWEST_KEPT_UPDATES;
        let due = match (is_made, can_host() || members == NEVER_HOSTS) {
            (_, false) => cpb_status::CPB_STATUS_NOT_BUILT,
            (true, true) => cpb_status::CPB_STATUS_OK,
            (false, true) => cpb_status::CPB_STATUS_INVALID_ARGUMENT,
        };
        if record(&world, claim, &observed, call.status == due)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}
