// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Packets that fail to open (format 9.10, 13.3): each is discarded and counted against its key,
//! and below the limit the key stays; in suite 0x0005 a packet heavier than the longest one is
//! discarded before any key is looked up. A group state update packet whose tag is broken leaves
//! the receiver as if it never came, though the owner key updates in it are valid. The limit of
//! suite 0x0005, 2^21 packets, is reached by a long run; those of the other suites (2^46 and 2^63
//! blocks) are out of reach through the interface. Each failed packet is a real packet of the pipe
//! with its header kept and its sealed bytes replaced.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, new_device, next_group_state, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{
    deliver_holding, held_group_state_update, reported_kind, require_suites, required, supported_suites,
};
use cpb_conformance::states::{discard_claim, discards, message_kind, snapshot};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4641_494C_4544_5041;

const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
/// The suite whose failed packets count one each and whose packets have a longest weight.
const KUZNYECHIK_MGM_SUITE: cpb_cipher_suite = cpb_cipher_suite::CPB_CIPHER_SUITE_GOST256_GOST512_KUZNYECHIKMGM;

/// The bytes of a packet header: versions and kind, the key pointer, the sequence number (format 9.1).
const PACKET_HEADER_LENGTH: usize = 19;
/// Where the 8-byte sequence number begins in the packet header.
const SEQUENCE_NUMBER_OFFSET: usize = 11;
/// Where the key pointer begins in the packet header.
const KEY_POINTER_OFFSET: usize = 3;
/// The tag of every suite, Nt (format 4.2).
const TAG_LENGTH: usize = 16;
/// The bytes of a block in the weight of a packet (format 9.10).
const BLOCK_LENGTH: usize = 16;
/// The blocks a packet's weight adds for its 19 bytes of associated data and the one of the count
/// (format 9.10: 2 + ceil((length of sealed - Nt) / 16)).
const WEIGHT_BEYOND_PLAINTEXT: usize = 2;
/// The weight of the longest packet in suite 0x0005, P (format 9.2).
const LONGEST_PACKET_WEIGHT: usize = 1_889_940;
/// The shortest plaintext of a packet: one byte (format 9.1).
const SHORTEST_PLAINTEXT: usize = 1;
/// The bytes of a part of a packet given in parts.
const PART_LENGTH: usize = 97;
/// The sequence numbers of the failed packets begin here, far above any the sender used.
const FAILED_SEQUENCE_START: u64 = 1 << 40;
/// Short failed packets given under one key: far below any limit, and enough to show that none of
/// them drops it.
const SHORT_FAILED_PACKETS: u64 = 512;
/// The plaintext lengths of the packets heavier than the longest: one byte more, which begins one
/// block more, a whole block more, and a byte beyond it.
const HEAVIER_PLAINTEXTS: [usize; 3] = [
    plaintext_of_weight(LONGEST_PACKET_WEIGHT) + 1,
    plaintext_of_weight(LONGEST_PACKET_WEIGHT + 1),
    plaintext_of_weight(LONGEST_PACKET_WEIGHT + 1) + 1,
];
/// The lengths of a sealed part too short for a packet, whose plaintext is at least one byte: a tag
/// alone, less than a tag, and nothing (format 9.1).
const SEALED_TOO_SHORT: [usize; 3] = [TAG_LENGTH, TAG_LENGTH - 1, 0];
/// Failed packets of weight P given under one key: were their weights counted, they would pass the
/// limit of suite 0x0005 together, which counts packets (format 9.10).
const LONGEST_FAILED_PACKETS: u64 = 2;
/// The first sequence number no sender of suite 0x0005 uses, 2^42 (format 9.2); a receiver counts a
/// packet that has it and fails to open as any other.
const FIRST_SEQUENCE_NUMBER_NOT_SENT: u64 = 1 << 42;
/// A byte of a sealed part that does not open.
const FILLER: u8 = 0;
/// The bit flipped in the last byte of a packet, which is part of its tag.
const TAG_BIT: u8 = 1;

/// The longest weight these tests go by is P of suite 0x0005 as the format gives it (format 9.2).
#[test]
fn the_longest_weight_is_that_of_the_format() -> Result<(), String> {
    const FORMAT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/format.toml");
    const NUMBER: &str = "[numbers.gost_longest_packet_blocks]\n";
    const VALUE: &str = "value = ";
    const DIGIT_SEPARATOR: char = '_';
    let text = std::fs::read_to_string(FORMAT).map_err(|error| format!("{FORMAT}: {error}"))?;
    let (_, number) = text.split_once(NUMBER).ok_or("the format gives no weight of the longest packet")?;
    let weight = number.lines().next().and_then(|line| line.strip_prefix(VALUE)).ok_or("that number has no value")?;
    if weight.replace(DIGIT_SEPARATOR, "") == LONGEST_PACKET_WEIGHT.to_string() {
        return Ok(());
    }
    Err(format!("the format gives P = {weight}, these tests {LONGEST_PACKET_WEIGHT}"))
}

/// A copy of the real packet `real` with the sequence number `sequence` and `plaintext` bytes of
/// filler and a tag of filler as its sealed part: `AEAD-Open` fails on it under the key.
fn failed_packet(real: &[u8], sequence: u64, plaintext: usize) -> Option<Vec<u8>> {
    packet_sealing(real, sequence, plaintext + TAG_LENGTH)
}

/// A copy of the real packet `real` with the sequence number `sequence` and `sealed` bytes of filler
/// as its sealed part.
fn packet_sealing(real: &[u8], sequence: u64, sealed: usize) -> Option<Vec<u8>> {
    let mut packet = real.get(..PACKET_HEADER_LENGTH)?.to_vec();
    packet.get_mut(SEQUENCE_NUMBER_OFFSET..PACKET_HEADER_LENGTH)?.copy_from_slice(&sequence.to_be_bytes());
    packet.resize(PACKET_HEADER_LENGTH + sealed, FILLER);
    Some(packet)
}

/// The plaintext length of a packet of weight `weight`.
const fn plaintext_of_weight(weight: usize) -> usize {
    (weight - WEIGHT_BEYOND_PLAINTEXT) * BLOCK_LENGTH
}

/// The packets `sender` sent since `mark` to the device with `reference`.
fn packets_to(world: &World, sender: usize, mark: usize, reference: &[u8]) -> Vec<Envelope> {
    world
        .sent_since(Participant::Device(sender), mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(PACKET))
        .filter(|envelope| matches!(&envelope.destination, Destination::Device { key_reference, .. } if key_reference == reference))
        .cloned()
        .collect()
}

/// A host and a group member in their sessions, and a real packet the member sent the host.
fn pipe_to_the_host(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(Member, Member, Envelope), Failure> {
    let group = group_with_members(world, test, suite, 1)?;
    begin_member_sessions(world, test, &group)?;
    let member = group.members.first().cloned().ok_or("the group has no member")?;
    let mark = world.mark();
    let accepted = transfer_taken(world, test, &member, &group.host)?;
    if !accepted {
        return Err(Failure::from(format!("{test}: the host took no transfer of the group member to begin with")));
    }
    let real = packets_to(world, member.device, mark, &group.host.reference)
        .pop()
        .ok_or("the group member sent the host no packet")?;
    Ok((group.host, member, real))
}

/// The application protocol of the transfers here, without a limit of its own.
const TRANSFER_PROTOCOL: u16 = 9;
/// The data packets of each transfer.
const TRANSFER_LENGTH: u32 = 1;
/// The payload of the data packet.
const PAYLOAD: &[u8] = b"after";

/// `sender` sends `receiver` a transfer of one data packet; whether the receiver took it.
fn transfer_taken(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<bool, Failure> {
    let mark = world.mark();
    let (call, transfer) =
        world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    step_ok(world, test, "api.md 6.1", call)?;
    let call = world.send_data(sender.device, &receiver.reference, transfer, TRANSFER_LENGTH, true, PAYLOAD)?;
    step_ok(world, test, "api.md 6.1", call)?;
    settle_network(world, test)?;
    Ok(reported_kind(world, receiver.device, mark, cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED))
}

/// Gives `device` the packet `bytes`; whether it discarded it with `expected` named in the log,
/// sending nothing and reporting no dropped key. The result line is written only on failure, with
/// `what` and the observations, so that hundreds of packets give one line each way.
fn discarded_with(
    world: &mut World,
    device: usize,
    from: &[u8],
    bytes: Vec<u8>,
    expected: cpb_check,
) -> Result<Option<String>, Failure> {
    let participant = Participant::Device(device);
    let mark = world.mark();
    let call = world.inject(participant, from, bytes)?;
    let sent = world.sent_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
    let dropped = reported_kind(world, device, mark, cpb_event_kind::CPB_EVENT_KEY_DROPPED);
    let held = call.status == cpb_status::CPB_STATUS_DISCARDED && sent == 0 && !dropped && checks.contains(&expected);
    Ok((!held).then(|| format!("{:?}; sent {sent}; checks logged {checks:?}; key dropped: {dropped}", call.status)))
}

/// A host given many short packets that fail to open under the key of a group member's pipe
/// discards each, naming that no key opens it, and keeps the key: the member's next transfer is
/// taken. A packet with a sequence number no sender uses, and one whose key pointer the host holds no
/// key for, are discarded the same way; one whose sealed part is a tag or less is malformed.
///
/// Requirement: F-028
/// Requirement: F-029
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn short_failed_packets_below_the_limit_leave_the_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::short_failed_packets_below_the_limit_leave_the_key";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let (host, member, real) = pipe_to_the_host(&mut world, TEST, suite)?;
        let mut first_failure = None;
        for offset in 0..SHORT_FAILED_PACKETS {
            let bytes = failed_packet(&real.bytes, FAILED_SEQUENCE_START + offset, SHORTEST_PLAINTEXT)
                .ok_or("the real packet is shorter than its header")?;
            if let Some(observed) =
                discarded_with(&mut world, host.device, &real.from_address, bytes, cpb_check::CPB_CHECK_PACKET_KEY)?
            {
                first_failure.get_or_insert(format!("failed packet {offset}: {observed}"));
            }
        }
        let beyond = failed_packet(&real.bytes, FIRST_SEQUENCE_NUMBER_NOT_SENT, SHORTEST_PLAINTEXT)
            .ok_or("the real packet is shorter than its header")?;
        if let Some(observed) =
            discarded_with(&mut world, host.device, &real.from_address, beyond, cpb_check::CPB_CHECK_PACKET_KEY)?
        {
            first_failure.get_or_insert(format!("packet of sequence number 2^42: {observed}"));
        }
        for sealed in SEALED_TOO_SHORT {
            let short = packet_sealing(&real.bytes, FAILED_SEQUENCE_START, sealed)
                .ok_or("the real packet is shorter than its header")?;
            if let Some(observed) =
                discarded_with(&mut world, host.device, &real.from_address, short, cpb_check::CPB_CHECK_MALFORMED)?
            {
                first_failure.get_or_insert(format!("packet of {sealed} sealed bytes: {observed}"));
            }
        }
        let mut unknown = failed_packet(&real.bytes, FAILED_SEQUENCE_START, SHORTEST_PLAINTEXT)
            .ok_or("the real packet is shorter than its header")?;
        if let Some(byte) = unknown.get_mut(KEY_POINTER_OFFSET) {
            *byte ^= TAG_BIT;
        }
        if let Some(observed) =
            discarded_with(&mut world, host.device, &real.from_address, unknown, cpb_check::CPB_CHECK_PACKET_KEY)?
        {
            first_failure.get_or_insert(format!("packet under an unknown key pointer: {observed}"));
        }
        let taken = transfer_taken(&mut world, TEST, &member, &host)?;
        let held = first_failure.is_none() && taken;
        let claim = required(
            TEST,
            &["F-028", "F-029"],
            "format 9.3, 9.10; api.md A.5",
            "the host discards each of 512 short packets that fail to open under the key of a group member's pipe, \
             one with the sequence number 2^42 and one under a key pointer it holds no key for: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_PACKET_KEY; it discards three whose sealed part is a tag or less naming CPB_CHECK_MALFORMED; \
             nothing is sent, no key is dropped below the limit; the member's next transfer is taken",
        );
        let observed = format!(
            "{}; next transfer taken: {taken}",
            first_failure.as_deref().unwrap_or("every packet discarded as expected")
        );
        record(&world, claim, &observed, held)?;
        if !held {
            failed.push(format!("{suite:?}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Two packets as heavy as the longest one, P blocks, fail to open and leave the key, though their
/// weights together pass the limit that suite 0x0005 sets to the number of packets; in suite 0x0005,
/// packets heavier by one byte and more are discarded as malformed before any key is looked up, at any
/// number of them, and leave the key too. In the other suites no such rule holds, and the heavier
/// packet fails to open as any other.
///
/// Requirement: F-028
/// Requirement: F-029
/// Requirement: F-046
/// Requirement: R-103
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_longest_failed_packet_leaves_the_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::the_longest_failed_packet_leaves_the_key";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let (host, member, real) = pipe_to_the_host(&mut world, TEST, suite)?;
        let mut first_failure = None;
        for (sequence, count) in (FAILED_SEQUENCE_START..).zip(1..=LONGEST_FAILED_PACKETS) {
            let longest = failed_packet(&real.bytes, sequence, plaintext_of_weight(LONGEST_PACKET_WEIGHT))
                .ok_or("the real packet is shorter than its header")?;
            if let Some(observed) =
                discarded_with(&mut world, host.device, &real.from_address, longest, cpb_check::CPB_CHECK_PACKET_KEY)?
            {
                first_failure.get_or_insert(format!("packet {count} of weight P: {observed}"));
            }
        }
        let heavier_check = if suite == KUZNYECHIK_MGM_SUITE {
            cpb_check::CPB_CHECK_MALFORMED
        } else {
            cpb_check::CPB_CHECK_PACKET_KEY
        };
        for (sequence, plaintext) in (FAILED_SEQUENCE_START + LONGEST_FAILED_PACKETS..).zip(HEAVIER_PLAINTEXTS) {
            let heavier =
                failed_packet(&real.bytes, sequence, plaintext).ok_or("the real packet is shorter than its header")?;
            if let Some(observed) = discarded_with(&mut world, host.device, &real.from_address, heavier, heavier_check)?
            {
                first_failure.get_or_insert(format!("packet of {plaintext} bytes, heavier than P: {observed}"));
            }
        }
        let taken = transfer_taken(&mut world, TEST, &member, &host)?;
        let claim = required(
            TEST,
            &["F-028", "F-029", "F-046", "R-103"],
            "format 9.2, 9.3, 9.10",
            "two failed packets of weight P are discarded naming CPB_CHECK_PACKET_KEY and leave the key; \
             three heavier ones, the first by one byte, are discarded naming CPB_CHECK_MALFORMED in suite 0x0005 (before any key is looked \
             up) and CPB_CHECK_PACKET_KEY in the other suites; the member's next transfer is taken",
        );
        let observed = format!(
            "{}; next transfer taken: {taken}",
            first_failure.as_deref().unwrap_or("every packet discarded as expected")
        );
        let held = first_failure.is_none() && taken;
        record(&world, claim, &observed, held)?;
        if !held {
            failed.push(format!("{suite:?}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member misses an owner key update and begins a new session in its old epoch. The network
/// loses the `HostLine` with which the host answers first (format 7.4), and the member takes the
/// certificate packet and asks the host for the later group state. The host's group state update
/// packet, with a valid list of owner key updates, reaches it with its tag broken: the member discards
/// it and stays as it was, epoch, owner key, records and state alike. That packet unbroken then brings
/// it to the new epoch, so it is the one that carries the owner key updates.
///
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_packet_with_a_broken_tag_leaves_the_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::an_update_packet_with_a_broken_tag_leaves_the_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        update_owner_key(&mut world, TEST, &group)?;
        next_group_state(&mut world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let update = held_group_state_update(&mut world, group.host.device, &member)?;
        let mut broken = update.bytes.clone();
        if let Some(last) = broken.last_mut() {
            *last ^= TAG_BIT;
        }
        let before = snapshot(&mut world, member.device)?;
        let mark = world.mark();
        let call = world.inject(participant, &update.from_address, broken)?;
        let after = snapshot(&mut world, member.device)?;
        let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        check(
            &world,
            required(
                TEST,
                &["R-054"],
                "format 9.7, 9.10, 13.3",
                "a group member given the host's group state update packet with valid owner key updates and a broken \
                 tag discards it (CPB_STATUS_DISCARDED, the log names CPB_CHECK_PACKET_KEY) and holds what it held: \
                 the same epoch and owner key, no record written, no event, its state unchanged",
            ),
            &format!(
                "{:?}; checks logged {checks:?}; events: {}; snapshot, records and writes unchanged: {}",
                call.status,
                event_kinds(&world, participant, mark),
                before == after
            ),
            call.status == cpb_status::CPB_STATUS_DISCARDED
                && checks.contains(&cpb_check::CPB_CHECK_PACKET_KEY)
                && world.events_since(participant, mark).is_empty()
                && before == after,
        )?;
        let mark = world.mark();
        let call = world.inject(participant, &update.from_address, update.bytes)?;
        let at_once = reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        settle_network(&mut world, TEST)?;
        let now = state_of(&mut world, member.device)?;
        let host_epoch = state_of(&mut world, group.host.device)?.epoch;
        check(
            &world,
            required(
                TEST,
                &["R-054"],
                "format 9.7, 13.3",
                "the same packet unbroken then brings the member to the host's epoch: on it the member reports \
                 CPB_EVENT_GROUP_STATE_ACCEPTED",
            ),
            &format!(
                "{:?}; the event on the packet: {at_once}; epoch {} (host {host_epoch}); events: {}",
                call.status,
                now.epoch,
                event_kinds(&world, participant, mark)
            ),
            call.is_ok() && at_once && now.epoch == host_epoch,
        )?;
    }
    Ok(())
}

/// The packet of `an_update_packet_with_a_broken_tag_leaves_the_epoch` comes in parts, as a transport with
/// short messages gives it: the member takes each part, and with the last one, which makes the packet whole,
/// discards it. It reports nothing, writes nothing, asks for no signature, sends nothing and shows what it
/// showed; the only trace is the count of failed packets of that key. The unbroken packet in the same parts
/// then brings the member to the host's epoch (format 9.7, 9.10, 13.3; api.md 2.6, 4.1).
///
/// Requirement: R-054
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_packet_in_parts_with_a_broken_tag_leaves_no_trace() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/failed_packets.rs::an_update_packet_in_parts_with_a_broken_tag_leaves_no_trace";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        update_owner_key(&mut world, TEST, &group)?;
        next_group_state(&mut world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != participant);
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let update = held_group_state_update(&mut world, group.host.device, &member)?;
        let mut broken = update.bytes.clone();
        if let Some(last) = broken.last_mut() {
            *last ^= TAG_BIT;
        }
        let before = snapshot(&mut world, member.device)?;
        let mark = world.mark();
        let (parts, last) = given_in_parts(&mut world, member.device, &update.from_address, &broken)?;
        let after = snapshot(&mut world, member.device)?;
        let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let sent = world.sent_since(participant, mark).len();
        let asked = world.signature_requests_since(participant, mark).len();
        let is_quiet = world.events_since(participant, mark).is_empty() && sent == 0 && asked == 0;
        check(
            &world,
            required(
                TEST,
                &["R-054"],
                "format 9.7, 9.10, 13.3; api.md 2.6, 4.1",
                "a group member takes each part of a group state update packet with valid owner key updates and a \
                 broken tag (CPB_STATUS_OK) and discards the packet with the last one (CPB_STATUS_DISCARDED, the log \
                 names CPB_CHECK_PACKET_KEY): no event, no record written, no signature asked for, nothing sent, its \
                 state unchanged",
            ),
            &format!(
                "{suite:?}: {} parts before the last, all CPB_STATUS_OK: {}; the last {last:?}; checks logged \
                 {checks:?}; events: {}; sent {sent}, signatures asked for {asked}; snapshot, records and writes \
                 unchanged: {}",
                parts.len(),
                parts.iter().all(|status| *status == cpb_status::CPB_STATUS_OK),
                event_kinds(&world, participant, mark),
                before == after
            ),
            parts.len() > 1
                && parts.iter().all(|status| *status == cpb_status::CPB_STATUS_OK)
                && last == cpb_status::CPB_STATUS_DISCARDED
                && checks.contains(&cpb_check::CPB_CHECK_PACKET_KEY)
                && is_quiet
                && before == after,
        )?;
        let mark = world.mark();
        let (_, last) = given_in_parts(&mut world, member.device, &update.from_address, &update.bytes)?;
        let at_once = reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        settle_network(&mut world, TEST)?;
        let epoch = state_of(&mut world, member.device)?.epoch;
        let host_epoch = state_of(&mut world, group.host.device)?.epoch;
        check(
            &world,
            required(
                TEST,
                &["R-054"],
                "format 9.7, 13.3",
                "the same packet unbroken, in the same parts, then brings the member to the host's epoch: with its \
                 last part the member reports CPB_EVENT_GROUP_STATE_ACCEPTED",
            ),
            &format!("{suite:?}: the last part {last:?}; the event: {at_once}; epoch {epoch} (host {host_epoch})"),
            last == cpb_status::CPB_STATUS_OK && at_once && epoch == host_epoch,
        )?;
    }
    Ok(())
}

/// Gives `device` a message in parts of `PART_LENGTH` bytes and lets it act on it: the statuses of the
/// parts before the last, and that of the last.
fn given_in_parts(
    world: &mut World,
    device: usize,
    from: &[u8],
    message: &[u8],
) -> Result<(Vec<cpb_status>, cpb_status), Failure> {
    let now = world.now;
    let length_of = |bytes: &[u8]| u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let whole = length_of(message);
    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let mut statuses = Vec::new();
    let mut offset: u64 = 0;
    for part in message.chunks(PART_LENGTH) {
        statuses.push(core.receive_part(now, from, whole, offset, part)?.status);
        offset = offset.saturating_add(length_of(part));
    }
    world.settle(Participant::Device(device))?;
    let last = statuses.pop().ok_or("an empty message has no parts")?;
    Ok((statuses, last))
}

/// The limit of failed packets under one key in suite 0x0005, counted one per packet whatever its
/// length (format 9.10).
const FAILED_PACKET_LIMIT_KUZNYECHIK_MGM: u64 = 1 << 21;
/// The sequence number of the first of them: half of the packets come before 2^42 and half after.
const FLOOD_START: u64 = FIRST_SEQUENCE_NUMBER_NOT_SENT - FAILED_PACKET_LIMIT_KUZNYECHIK_MGM / 2;
/// The sections of the limit of failed packets.
const LIMIT_SECTION: &str = "format 9.1, 9.10, C.3";
/// The display name a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";

/// Gives the host one failed packet quietly; a description of what it did when it did other than
/// discard it with `expected` and nothing more.
fn quietly_discarded(
    world: &mut World,
    host: usize,
    from: &[u8],
    bytes: &[u8],
    allowed: &[cpb_check],
) -> Result<Option<String>, Failure> {
    let delivery = world.inject_quietly(host, from, bytes)?;
    let held = delivery.call.status == cpb_status::CPB_STATUS_DISCARDED
        && !delivery.more
        && allowed.iter().any(|check| delivery.checks.contains(check));
    Ok((!held).then(|| {
        format!(
            "{:?}; checks logged {:?}; did more than discard it: {}",
            delivery.call.status, delivery.checks, delivery.more
        )
    }))
}

/// Whether `host` reported since `mark` that it dropped the key of a pipe with `sender`, and whether
/// a log record since then names the limit of failed packets (format 9.10; api.md A.2, A.5).
fn key_dropped_at_the_limit(world: &World, host: usize, mark: usize, sender: &[u8]) -> (bool, bool) {
    let dropped = world.events_since(Participant::Device(host), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_KEY_DROPPED
            && matches!(&event.detail, EventDetail::Device { device, .. } if device.as_slice() == sender)
    });
    let named_limit = world
        .logs_since(Participant::Device(host), mark)
        .iter()
        .any(|log| log.check == cpb_check::CPB_CHECK_FAILED_AUTHENTICATION_LIMIT);
    (dropped, named_limit)
}

/// A device given failed packets up to the limit: who sealed the packet they copy, and that packet.
struct Flooded {
    /// The device that takes the packets.
    receiver: usize,
    /// The key reference of the device whose key they name.
    sender: Vec<u8>,
    /// The packet of that device whose header they keep.
    real: Envelope,
    /// The plaintext length of the first of the packets; the others have the shortest.
    first_plaintext: usize,
    /// The plaintext lengths of packets longer than the sender may send the receiver, which it does not open
    /// and does not count.
    not_opened: &'static [usize],
    /// The checks its log may name for a packet heavier than P.
    heavier_checks: &'static [cpb_check],
}

/// The weight of a data packet with the largest payload, which any device may send (format 9.5, 9.10).
const LARGEST_DATA_PACKET_WEIGHT: usize = 68;
/// The plaintext length of the longest packet of the suite, a group state update packet. Only the host sends
/// packets this long (format 9.7, 9.9): under the key of another device the receiver does not open one.
const OF_THE_HOST_ALONE: [usize; 1] = [plaintext_of_weight(LONGEST_PACKET_WEIGHT)];

/// The checks a new device may name for a packet heavier than P: that of its form, or that of the room it
/// has for a message, which need not hold more than the longest one. The text does not say which it
/// finds first.
const OUT_OF_BOUNDS: [cpb_check; 2] = [cpb_check::CPB_CHECK_MALFORMED, cpb_check::CPB_CHECK_CAPACITY];

/// Skips a test whose suite the library does not support.
fn skip_without_the_suite(test: &str) -> Result<(), Failure> {
    cpb_conformance::skip(
        SEED,
        test,
        LIMIT_SECTION,
        "suite 0x0005, the one suite whose limit of failed packets a run reaches",
        "the build of the library does not support suite 0x0005: cpb_get_suite_lengths gives no lengths for it",
    )
}

/// Gives the receiver 2^21 - 1 packets that fail to open under the key, the first of the length `flooded`
/// says and the others short, half of them with sequence numbers no sender uses, and then, one below the
/// limit, those that do not count: packets discarded for their form and packets too long for their sender,
/// which are not opened. Each is discarded naming its check, and nothing more happens.
fn one_failed_packet_below_the_limit(world: &mut World, test: &str, flooded: &Flooded) -> Result<(), Failure> {
    const SHORT_REAL: &str = "the real packet is shorter than its header";
    let Flooded { receiver, real, first_plaintext, not_opened, heavier_checks, .. } = flooded;
    let mut first_failure = None;
    for (sequence, count) in (FLOOD_START..).zip(1..FAILED_PACKET_LIMIT_KUZNYECHIK_MGM) {
        let plaintext = if sequence == FLOOD_START { *first_plaintext } else { SHORTEST_PLAINTEXT };
        let bytes = failed_packet(&real.bytes, sequence, plaintext).ok_or(SHORT_REAL)?;
        if let Some(observed) =
            quietly_discarded(world, *receiver, &real.from_address, &bytes, &[cpb_check::CPB_CHECK_PACKET_KEY])?
        {
            first_failure = Some(format!("failed packet {count}: {observed}"));
            break;
        }
    }
    let heavier = HEAVIER_PLAINTEXTS.map(|plaintext| (plaintext + TAG_LENGTH, *heavier_checks));
    let too_short = SEALED_TOO_SHORT.map(|sealed| (sealed, &[cpb_check::CPB_CHECK_MALFORMED][..]));
    let too_long = not_opened.iter().map(|plaintext| (plaintext + TAG_LENGTH, &[cpb_check::CPB_CHECK_PACKET_KEY][..]));
    for (sealed, checks) in too_short.into_iter().chain(heavier).chain(too_long) {
        let bytes = packet_sealing(&real.bytes, FAILED_SEQUENCE_START, sealed).ok_or(SHORT_REAL)?;
        if let Some(observed) = quietly_discarded(world, *receiver, &real.from_address, &bytes, checks)? {
            first_failure.get_or_insert(format!("packet of {sealed} sealed bytes: {observed}"));
        }
    }
    let named: Vec<&str> = heavier_checks.iter().filter_map(|check| check.name()).collect();
    let expected = format!(
        "the receiver discards 2^21 - 1 failed packets under one key naming CPB_CHECK_PACKET_KEY, the first \
         with a plaintext of {first_plaintext} bytes and the others of one, the later half of them with sequence numbers from 2^42 \
         on; then, one below the limit, three packets heavier than P = {LONGEST_PACKET_WEIGHT} blocks, the \
         first by one byte, naming {}; three whose sealed part is a tag or less naming CPB_CHECK_MALFORMED; and {} \
         of weight P, which its sender may not send it, naming CPB_CHECK_PACKET_KEY: none of these counts, it does \
         nothing more and drops no key",
        named.join(" or "),
        not_opened.len()
    );
    let requirements: &[&str] = if not_opened.is_empty() {
        &["T-085", "F-028", "F-029", "F-046"]
    } else {
        &["T-085", "F-028", "F-029", "F-046", "R-103"]
    };
    check(
        world,
        required(test, requirements, LIMIT_SECTION, &expected),
        first_failure.as_deref().unwrap_or("every packet discarded as expected"),
        first_failure.is_none(),
    )
}

/// The failed packet that makes 2^21 drops the key: the receiver reports `CPB_EVENT_KEY_DROPPED` naming
/// the sender, and its log record of the packet names the limit.
fn the_last_failed_packet_drops_the_key(world: &mut World, test: &str, flooded: &Flooded) -> Result<(), Failure> {
    let Flooded { receiver, sender, real, .. } = flooded;
    let last = failed_packet(&real.bytes, FLOOD_START + FAILED_PACKET_LIMIT_KUZNYECHIK_MGM, SHORTEST_PLAINTEXT)
        .ok_or("the real packet is shorter than its header")?;
    let participant = Participant::Device(*receiver);
    let mark = world.mark();
    let call = world.inject(participant, &real.from_address, last)?;
    let (dropped, named_limit) = key_dropped_at_the_limit(world, *receiver, mark, sender);
    check(
        world,
        required(
            test,
            &["T-085"],
            LIMIT_SECTION,
            "the failed packet that makes 2^21 drops the key: CPB_STATUS_DISCARDED, CPB_EVENT_KEY_DROPPED naming \
             the sender, and the log record of that packet names CPB_CHECK_FAILED_AUTHENTICATION_LIMIT",
        ),
        &format!(
            "{:?}; events: {}; limit named in the log: {named_limit}",
            call.status,
            event_kinds(world, participant, mark)
        ),
        call.status == cpb_status::CPB_STATUS_DISCARDED && dropped && named_limit,
    )
}

/// The flood of a pipe between `sender` and `receiver` in suite 0x0005: one failed packet below the
/// limit the sender's next transfer is taken, at the limit its transfer is not, and once it begins a
/// new session its transfer is taken again.
fn flood_of_a_pipe(world: &mut World, test: &str, sender: &Member, receiver: &Member) -> Result<(), Failure> {
    let mark = world.mark();
    let begun = transfer_taken(world, test, sender, receiver)?;
    let real = packets_to(world, sender.device, mark, &receiver.reference)
        .pop()
        .ok_or("the sender sent the receiver no packet")?;
    let flooded = Flooded {
        receiver: receiver.device,
        sender: sender.reference.clone(),
        real,
        first_plaintext: plaintext_of_weight(LARGEST_DATA_PACKET_WEIGHT),
        not_opened: &OF_THE_HOST_ALONE,
        heavier_checks: &[cpb_check::CPB_CHECK_MALFORMED],
    };
    one_failed_packet_below_the_limit(world, test, &flooded)?;
    let kept = transfer_taken(world, test, sender, receiver)?;
    the_last_failed_packet_drops_the_key(world, test, &flooded)?;
    let refused = !transfer_taken(world, test, sender, receiver)?;
    let call = world.start_session(sender.device)?;
    step_ok(world, test, "api.md 4.3", call)?;
    settle_network(world, test)?;
    let taken_again = transfer_taken(world, test, sender, receiver)?;
    check(
        world,
        required(
            test,
            &["T-085"],
            LIMIT_SECTION,
            "a transfer of the sender is taken before the failed packets and after 2^21 - 1 of them; after the packet \
             that makes 2^21 the next transfer under that key is not taken; once the sender begins a new session its \
             transfer is taken again",
        ),
        &format!(
            "taken before {begun}, one below the limit {kept}; refused at the limit {refused}; taken in the new \
             session {taken_again}"
        ),
        begun && kept && refused && taken_again,
    )
}

/// In suite 0x0005 a host counts the packets that fail to open under the key of a group member's
/// pipe, one each whatever their length and their sequence number, and drops the key at 2^21 of them;
/// packets discarded for their form, and those longer than a group member may send, do not count. A long run: `tools/run_conformance.sh` runs it only
/// when asked.
///
/// Requirement: T-085
/// Requirement: F-028
/// Requirement: F-029
/// Requirement: F-046
/// Requirement: R-103
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_failed_packets_reach_the_limit_of_suite_0x0005() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::long_failed_packets_reach_the_limit_of_suite_0x0005";
    if !supported_suites().contains(&KUZNYECHIK_MGM_SUITE) {
        return skip_without_the_suite(TEST);
    }
    let mut world = World::new(SEED);
    let (host, member, _) = pipe_to_the_host(&mut world, TEST, KUZNYECHIK_MGM_SUITE)?;
    flood_of_a_pipe(&mut world, TEST, &member, &host)
}

/// A group member counts as the host does, here under the key of a pipe with another group member.
/// A long run.
///
/// Requirement: T-085
/// Requirement: F-028
/// Requirement: F-029
/// Requirement: F-046
/// Requirement: R-103
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_failed_packets_reach_the_limit_at_a_group_member() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/failed_packets.rs::long_failed_packets_reach_the_limit_at_a_group_member";
    const TWO_MEMBERS: usize = 2;
    if !supported_suites().contains(&KUZNYECHIK_MGM_SUITE) {
        return skip_without_the_suite(TEST);
    }
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, KUZNYECHIK_MGM_SUITE, TWO_MEMBERS)?;
    begin_member_sessions(&mut world, TEST, &group)?;
    let [sender, receiver] = group.members.as_slice() else {
        return Err(Failure::from("the group has not two group members"));
    };
    flood_of_a_pipe(&mut world, TEST, sender, receiver)
}

/// A hosted group in `suite`, a new device that holds the key of its bootstrapping exchange with the
/// host, and the bootstrap packet of the host, which has not arrived.
fn bootstrap_packet_in_flight(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(Group, usize, Envelope), Failure> {
    let group = hosted_group(world, test, suite)?;
    let device = new_device(world, test, "new device", suite)?;
    let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
    step_ok(world, test, "api.md 7.2, format 8.1", call)?;
    let call = world.start_bootstrapping(device, &issued.code, PROPOSED_NAME)?;
    step_ok(world, test, "api.md 7.2, format 8.2", call)?;
    let host = Participant::Device(group.host.device);
    let real =
        deliver_holding(world, |envelope| envelope.from == host && message_kind(&envelope.bytes) == Some(PACKET))?
            .into_iter()
            .next()
            .ok_or("the host sent the new device no bootstrap packet")?;
    Ok((group, device, real))
}

/// The plaintext lengths of long packets that a new device takes nothing from: 64 KiB, more than any
/// bootstrap packet has, and that of the longest packet of suite 0x0005.
const LONG_PLAINTEXTS: [usize; 2] = [1 << 16, plaintext_of_weight(LONGEST_PACKET_WEIGHT)];
/// The checks a new device may name for such a packet. Under the key of its bootstrapping exchange it takes
/// the bootstrap packet alone (format 9.9), so it need not have room for a longer one: it tries to open the
/// packet, or discards it before that, and then does not count it.
const NOT_OPENED: [cpb_check; 2] = [cpb_check::CPB_CHECK_PACKET_KEY, cpb_check::CPB_CHECK_CAPACITY];

/// A new device given a packet far longer than its bootstrap packet, under the key of its bootstrapping
/// exchange, discards it and does nothing more, whether it has room for it or not. In suite 0x0005 one
/// heavier than the longest packet is not opened at all.
///
/// Requirement: F-028
/// Requirement: F-046
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_discards_a_packet_longer_than_it_takes() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::a_new_device_discards_a_packet_longer_than_it_takes";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let (_, device, real) = bootstrap_packet_in_flight(&mut world, TEST, suite)?;
        let [one_byte_more, ..] = HEAVIER_PLAINTEXTS;
        let heavier = (suite == KUZNYECHIK_MGM_SUITE).then_some((one_byte_more, &OUT_OF_BOUNDS));
        let mut first_failure = None;
        for (plaintext, checks) in LONG_PLAINTEXTS.map(|plaintext| (plaintext, &NOT_OPENED)).into_iter().chain(heavier)
        {
            let bytes = failed_packet(&real.bytes, FAILED_SEQUENCE_START, plaintext)
                .ok_or("the real packet is shorter than its header")?;
            if let Some(observed) = quietly_discarded(&mut world, device, &real.from_address, &bytes, checks)? {
                first_failure.get_or_insert(format!("packet with a plaintext of {plaintext} bytes: {observed}"));
            }
        }
        let claim = required(
            TEST,
            &["F-028", "F-046"],
            "format 9.2, 9.9, 9.10",
            "a new device discards failed packets of 64 KiB and of weight P naming CPB_CHECK_PACKET_KEY \
             or CPB_CHECK_CAPACITY, and in suite 0x0005 one heavier than P by a byte naming CPB_CHECK_MALFORMED or \
             CPB_CHECK_CAPACITY; it does nothing more and drops no key",
        );
        let observed = first_failure.as_deref().unwrap_or("every packet discarded as expected");
        if record(&world, claim, observed, first_failure.is_none())? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A long packet that a new device discarded leaves nothing behind: the device takes the bootstrap packet of
/// its host that comes after it and reports that it is bootstrapped.
///
/// Requirement: T-051
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_bootstraps_after_a_long_packet_it_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/failed_packets.rs::a_new_device_bootstraps_after_a_long_packet_it_discarded";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for plaintext in LONG_PLAINTEXTS {
            let mut world = World::new(SEED);
            let (_, device, real) = bootstrap_packet_in_flight(&mut world, TEST, suite)?;
            let participant = Participant::Device(device);
            let bytes = failed_packet(&real.bytes, FAILED_SEQUENCE_START, plaintext)
                .ok_or("the real packet is shorter than its header")?;
            let discarded = world.inject(participant, &real.from_address, bytes)?.status;
            let mark = world.mark();
            let call = world.inject(participant, &real.from_address, real.bytes)?;
            settle_network(&mut world, TEST)?;
            let bootstrapped = reported_kind(&world, device, mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
            let claim = required(
                TEST,
                &["T-051"],
                "format 9.9, C.3; api.md 2.6",
                "a new device that discarded a packet of 64 KiB, or of weight P, takes the bootstrap \
                 packet of the host that comes next and reports CPB_EVENT_BOOTSTRAPPED",
            );
            let observed = format!(
                "plaintext of {plaintext} bytes: {discarded:?}; then the bootstrap packet {:?}, bootstrapped \
                 {bootstrapped}",
                call.status
            );
            let held = discarded == cpb_status::CPB_STATUS_DISCARDED && call.is_ok() && bootstrapped;
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device counts under the key of its bootstrapping exchange with the host: at 2^21 failed
/// packets it drops the key and does not take the bootstrap packet sealed under it, and it bootstraps
/// in a new session with a new code. A long run.
///
/// Requirement: T-085
/// Requirement: F-028
/// Requirement: F-029
/// Requirement: F-046
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_failed_packets_reach_the_limit_at_a_new_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::long_failed_packets_reach_the_limit_at_a_new_device";
    if !supported_suites().contains(&KUZNYECHIK_MGM_SUITE) {
        return skip_without_the_suite(TEST);
    }
    let mut world = World::new(SEED);
    let (group, device, real) = bootstrap_packet_in_flight(&mut world, TEST, KUZNYECHIK_MGM_SUITE)?;
    let flooded = Flooded {
        receiver: device,
        sender: group.host.reference.clone(),
        real,
        first_plaintext: SHORTEST_PLAINTEXT,
        not_opened: &[],
        heavier_checks: &OUT_OF_BOUNDS,
    };
    one_failed_packet_below_the_limit(&mut world, TEST, &flooded)?;
    the_last_failed_packet_drops_the_key(&mut world, TEST, &flooded)?;
    let Flooded { real, .. } = flooded;
    let claim = discard_claim(
        TEST,
        &["T-085"],
        LIMIT_SECTION,
        "the new device takes no further packet under the dropped key: it discards the bootstrap packet of the host",
    );
    let shut = discards(&mut world, claim, device, &real.from_address, real.bytes)?;
    let call = world.start_session(device)?;
    step_ok(&world, TEST, "api.md 4.3", call)?;
    let _ = bootstrap_with_host_code(&mut world, TEST, &group, device, PROPOSED_NAME)?;
    if shut { Ok(()) } else { Err(Failure::from(format!("{TEST}: a packet was taken under a dropped key"))) }
}
