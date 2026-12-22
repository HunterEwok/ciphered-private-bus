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

use std::cell::Cell;

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Member, begin_member_sessions, event_kinds, group_with_members, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{deliver_holding, reported_kind, require_suites, required, supported_suites};
use cpb_conformance::states::{message_kind, snapshot};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::{Destination, EventDetail};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4641_494C_4544_5041;

const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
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
const LONGEST_PACKET_WEIGHT: usize = 1_889_921;
/// The shortest plaintext of a packet: one byte (format 9.1).
const SHORTEST_PLAINTEXT: usize = 1;
/// The sequence numbers of the failed packets begin here, far above any the sender used.
const FAILED_SEQUENCE_START: u64 = 1 << 40;
/// Short failed packets given under one key: far below any limit, and enough to show that none of
/// them drops it.
const SHORT_FAILED_PACKETS: u64 = 512;
/// Packets heavier than the longest given under one key in suite 0x0005: "at any number of them".
const HEAVIER_PACKETS: u64 = 3;
/// A byte of a sealed part that does not open.
const FILLER: u8 = 0;
/// The bit flipped in the last byte of a packet, which is part of its tag.
const TAG_BIT: u8 = 1;

/// A copy of the real packet `real` with the sequence number `sequence` and `plaintext` bytes of
/// filler and a tag of filler as its sealed part: `AEAD-Open` fails on it under the key.
fn failed_packet(real: &[u8], sequence: u64, plaintext: usize) -> Option<Vec<u8>> {
    let mut packet = real.get(..PACKET_HEADER_LENGTH)?.to_vec();
    packet.get_mut(SEQUENCE_NUMBER_OFFSET..PACKET_HEADER_LENGTH)?.copy_from_slice(&sequence.to_be_bytes());
    packet.resize(PACKET_HEADER_LENGTH + plaintext + TAG_LENGTH, FILLER);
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
    step_ok(world, test, "api.md 4.4", call)?;
    let call = world.send_data(sender.device, &receiver.reference, transfer, TRANSFER_LENGTH, true, PAYLOAD)?;
    step_ok(world, test, "api.md 4.4", call)?;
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
/// taken. A packet whose key pointer the host holds no key for is discarded the same way.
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
            "format 9.3, 9.10; api.md A.6",
            "the host discards each of 512 short packets that fail to open under the key of a group member's pipe, \
             and one under a key pointer it holds no key for: CPB_STATUS_DISCARDED, the log names \
             CPB_CHECK_PACKET_KEY, nothing is sent, no key is dropped below the limit; the member's next transfer \
             is taken",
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

/// A packet as heavy as the longest one, P blocks, fails to open and leaves the key; in suite
/// 0x0005, packets one block heavier are discarded as malformed before any key is looked up, at any
/// number of them, and leave the key too. In the other suites no such rule holds, and the heavier
/// packet fails to open as any other.
///
/// Requirement: F-028
/// Requirement: F-029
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
        let longest = failed_packet(&real.bytes, FAILED_SEQUENCE_START, plaintext_of_weight(LONGEST_PACKET_WEIGHT))
            .ok_or("the real packet is shorter than its header")?;
        let mut first_failure =
            discarded_with(&mut world, host.device, &real.from_address, longest, cpb_check::CPB_CHECK_PACKET_KEY)?
                .map(|observed| format!("packet of weight P: {observed}"));
        let heavier_check = if suite == KUZNYECHIK_MGM_SUITE {
            cpb_check::CPB_CHECK_MALFORMED
        } else {
            cpb_check::CPB_CHECK_PACKET_KEY
        };
        for offset in 1..=HEAVIER_PACKETS {
            let heavier = failed_packet(
                &real.bytes,
                FAILED_SEQUENCE_START + offset,
                plaintext_of_weight(LONGEST_PACKET_WEIGHT + 1),
            )
            .ok_or("the real packet is shorter than its header")?;
            if let Some(observed) = discarded_with(&mut world, host.device, &real.from_address, heavier, heavier_check)?
            {
                first_failure.get_or_insert(format!("packet {offset} of weight P + 1: {observed}"));
            }
        }
        let taken = transfer_taken(&mut world, TEST, &member, &host)?;
        let claim = required(
            TEST,
            &["F-028", "F-029"],
            "format 9.2, 9.10",
            "a failed packet of weight P = 1 889 921 is discarded naming CPB_CHECK_PACKET_KEY and leaves the key; \
             three of weight P + 1 are discarded naming CPB_CHECK_MALFORMED in suite 0x0005 (before any key is looked \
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
        world.isolated.retain(|isolated| *isolated != participant);
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let host = Participant::Device(group.host.device);
        let reference = member.reference.clone();
        let to_the_member = |envelope: &Envelope| {
            envelope.from == host
                && matches!(&envelope.destination, Destination::Device { key_reference, .. } if *key_reference == reference)
        };
        let certificate_passed = Cell::new(false);
        let state_requested = Cell::new(false);
        let held = deliver_holding(&mut world, |envelope| {
            let kind = message_kind(&envelope.bytes);
            if envelope.from == participant && kind == Some(PACKET) && certificate_passed.get() {
                state_requested.set(true);
            }
            if !to_the_member(envelope) {
                return false;
            }
            if kind == Some(PACKET) && !state_requested.get() {
                certificate_passed.set(true);
                return false;
            }
            [Some(PACKET), Some(HOST_LINE)].contains(&kind)
        })?;
        let update = held
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(PACKET))
            .ok_or("the host answered the member's state request with no packet")?;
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
        let at_once = reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED)
            && reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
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
                 CPB_EVENT_EPOCH_CHANGED and CPB_EVENT_GROUP_STATE_ACCEPTED",
            ),
            &format!(
                "{:?}; both events on the packet: {at_once}; epoch {} (host {host_epoch}); events: {}",
                call.status,
                now.epoch,
                event_kinds(&world, participant, mark)
            ),
            call.is_ok() && at_once && now.epoch == host_epoch,
        )?;
    }
    Ok(())
}

/// The limit of failed packets under one key in suite 0x0005, counted one per packet whatever its
/// length (format 9.10).
const FAILED_PACKET_LIMIT_KUZNYECHIK_MGM: u64 = 1 << 21;

/// Gives the host one failed packet quietly; a description of what it did when it did other than
/// discard it with `expected` and nothing more.
fn quietly_discarded(
    world: &mut World,
    host: usize,
    from: &[u8],
    bytes: &[u8],
    expected: cpb_check,
) -> Result<Option<String>, Failure> {
    let delivery = world.inject_quietly(host, from, bytes)?;
    let held = delivery.call.status == cpb_status::CPB_STATUS_DISCARDED
        && !delivery.more
        && delivery.checks.contains(&expected);
    Ok((!held).then(|| {
        format!(
            "{:?}; checks logged {:?}; did more than discard it: {}",
            delivery.call.status, delivery.checks, delivery.more
        )
    }))
}

/// Whether `host` reported since `mark` that it dropped the key of a pipe with `sender`, and whether
/// a log record since then names the limit of failed packets (format 9.10; api.md A.2, A.6).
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

/// In suite 0x0005 the host is given 2^21 - 1 short packets that fail to open under the key of a
/// group member's pipe and three heavier than the longest packet, which do not count: it keeps the
/// key, and the member's next transfer is taken. The failed packet that makes 2^21 drops the key:
/// the host reports `CPB_EVENT_KEY_DROPPED` and takes no transfer under it, until the member begins a
/// new session. A long run: `tools/run_conformance.sh` runs it only when asked.
///
/// Requirement: T-085
/// Requirement: F-028
/// Requirement: F-029
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn long_failed_packets_reach_the_limit_of_suite_0x0005() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/failed_packets.rs::long_failed_packets_reach_the_limit_of_suite_0x0005";
    const SECTION: &str = "format 9.10, C.3";
    if !supported_suites().contains(&KUZNYECHIK_MGM_SUITE) {
        return cpb_conformance::skip(
            SEED,
            TEST,
            SECTION,
            "suite 0x0005, the one suite whose limit of failed packets a run reaches",
            "the build of the library does not support suite 0x0005: cpb_get_suite_lengths gives no lengths for it",
        );
    }
    let mut world = World::new(SEED);
    let (host, member, real) = pipe_to_the_host(&mut world, TEST, KUZNYECHIK_MGM_SUITE)?;
    let mut first_failure = None;
    for offset in 0..FAILED_PACKET_LIMIT_KUZNYECHIK_MGM - 1 {
        let bytes = failed_packet(&real.bytes, FAILED_SEQUENCE_START + offset, SHORTEST_PLAINTEXT)
            .ok_or("the real packet is shorter than its header")?;
        if let Some(observed) =
            quietly_discarded(&mut world, host.device, &real.from_address, &bytes, cpb_check::CPB_CHECK_PACKET_KEY)?
        {
            first_failure = Some(format!("failed packet {}: {observed}", offset + 1));
            break;
        }
    }
    for offset in 1..=HEAVIER_PACKETS {
        let heavier = failed_packet(
            &real.bytes,
            FAILED_SEQUENCE_START + FAILED_PACKET_LIMIT_KUZNYECHIK_MGM + offset,
            plaintext_of_weight(LONGEST_PACKET_WEIGHT + 1),
        )
        .ok_or("the real packet is shorter than its header")?;
        if let Some(observed) =
            quietly_discarded(&mut world, host.device, &real.from_address, &heavier, cpb_check::CPB_CHECK_MALFORMED)?
        {
            first_failure.get_or_insert(format!("packet {offset} of weight P + 1: {observed}"));
        }
    }
    let kept = transfer_taken(&mut world, TEST, &member, &host)?;
    check(
        &world,
        required(
            TEST,
            &["T-085"],
            SECTION,
            "the host discards 2^21 - 1 short failed packets under the key of a group member's pipe naming \
             CPB_CHECK_PACKET_KEY, and three of weight P + 1 naming CPB_CHECK_MALFORMED, doing nothing more; it keeps \
             the key: the member's next transfer is taken",
        ),
        &format!(
            "{}; next transfer taken: {kept}",
            first_failure.as_deref().unwrap_or("every packet discarded as expected")
        ),
        first_failure.is_none() && kept,
    )?;
    let last =
        failed_packet(&real.bytes, FAILED_SEQUENCE_START + FAILED_PACKET_LIMIT_KUZNYECHIK_MGM - 1, SHORTEST_PLAINTEXT)
            .ok_or("the real packet is shorter than its header")?;
    let mark = world.mark();
    let call = world.inject(Participant::Device(host.device), &real.from_address, last)?;
    let (dropped, named_limit) = key_dropped_at_the_limit(&world, host.device, mark, &member.reference);
    let refused = !transfer_taken(&mut world, TEST, &member, &host)?;
    check(
        &world,
        required(
            TEST,
            &["T-085"],
            SECTION,
            "the failed packet that makes 2^21 drops the key: CPB_STATUS_DISCARDED, CPB_EVENT_KEY_DROPPED naming \
             the member, the log record of that packet names CPB_CHECK_FAILED_AUTHENTICATION_LIMIT, and the \
             member's next transfer under that key is not taken",
        ),
        &format!(
            "{:?}; events: {}; limit named in the log: {named_limit}; next transfer refused: {refused}",
            call.status,
            event_kinds(&world, Participant::Device(host.device), mark)
        ),
        call.status == cpb_status::CPB_STATUS_DISCARDED && dropped && named_limit && refused,
    )?;
    let call = world.start_session(member.device)?;
    step_ok(&world, TEST, "api.md 4.3", call)?;
    settle_network(&mut world, TEST)?;
    let taken = transfer_taken(&mut world, TEST, &member, &host)?;
    check(
        &world,
        required(
            TEST,
            &["T-085"],
            SECTION,
            "once the member begins a new session, its transfer to the host is taken again",
        ),
        &format!("transfer taken: {taken}"),
        taken,
    )?;
    Ok(())
}
