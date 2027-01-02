// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Sequence numbers and power loss (format 9.2, 15; api.md 5.2): under each key the packets a
//! device sends are numbered from 0 up by 1; with the power lost at writes the core asked for and
//! did not see confirmed, after each restart the device sends nothing until its random seed and
//! boot count are written, and no two different packets go out under one key and number, nor two
//! sessions under one boot count.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::{BTreeMap, BTreeSet};

use cpb_conformance::catalog::rename_group;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, SETTLE_STEPS, approve_held_devices_in_flight, begin_member_sessions,
    group_with_members, hosted_group, new_device, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::approve_draft;
use cpb_conformance::observe::{
    AnnouncedSession, announced_session, asks_to_store, confirm_all_but_the_certificate, deliver_holding, names_kind,
    require_suites, required, suite_lengths, supported_suites,
};
use cpb_conformance::runs::run_suite;
use cpb_conformance::states::message_kind;
use cpb_conformance::without_room::deadline_of;
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, Record, RecordName};
use cpb_simulator::world::{Happening, RecordFault, StoreFault};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_message_kind, cpb_record_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x504F_5745_524C_4F53;

const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const BOOTSTRAP_DEVICE_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT;
/// The display name the new device proposes.
const NEW_DEVICE_NAME: &[u8] = b"new device";
/// The group state certificates issued while the packets of the host to the admitted device are lost.
const LOST_CERTIFICATES: usize = 2;
const SUSPENSION_CHANGED: cpb_event_kind = cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED;

/// Where the key pointer begins in a packet header (format 9.1).
const KEY_POINTER_OFFSET: usize = 3;
/// Where the sequence number begins in a packet header.
const SEQUENCE_NUMBER_OFFSET: usize = 11;
/// The bytes of a packet header.
const PACKET_HEADER_LENGTH: usize = 19;
/// Rounds of work in the power loss run, each followed by the writes it asked for.
const POWER_LOSS_ROUNDS: usize = 24;
/// Data packets in each transfer of the work.
const TRANSFER_LENGTH: u32 = 2;
/// The application protocol of the transfers, without a limit of its own.
const TRANSFER_PROTOCOL: u16 = 13;
/// The payload of each data packet.
const PAYLOAD: &[u8] = b"work";
/// The kinds of work a round does, in turn.
const KINDS_OF_WORK: usize = 4;
/// The record of the last group state certificate the host issued.
const CERTIFICATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE;
/// The record of the full group state the host holds.
const FULL_GROUP_STATE: cpb_record_kind = cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE;
/// The group name of the next group state.
const NEW_GROUP_NAME: &[u8] = b"renamed while the host is out of reach";

/// Every packet sent in the run, with its key pointer and sequence number, oldest first.
fn packets(world: &World) -> Vec<(Vec<u8>, u64, Envelope)> {
    let mut sent: Vec<&Envelope> =
        world.seen.iter().filter(|envelope| message_kind(&envelope.bytes) == Some(PACKET)).collect();
    sent.sort_by_key(|envelope| envelope.id);
    sent.dedup_by_key(|envelope| envelope.id);
    sent.into_iter()
        .filter_map(|envelope| {
            let pointer = envelope.bytes.get(KEY_POINTER_OFFSET..SEQUENCE_NUMBER_OFFSET)?.to_vec();
            let number = envelope.bytes.get(SEQUENCE_NUMBER_OFFSET..PACKET_HEADER_LENGTH)?;
            let number = u64::from_be_bytes(number.try_into().ok()?);
            Some((pointer, number, envelope.clone()))
        })
        .collect()
}

/// The function a device's life begins with: a call of it is a start after power came on.
const START_FUNCTION: &str = "cpb_core_init";

/// Every session announced in the run by a device of `references`, whoever sent the message; with,
/// where the device sent it itself, the life of the device it was sent in: how many times the
/// device had been started when the message went out.
fn announced_sessions(
    world: &World,
    lengths: &cpb_sys::cpb_suite_lengths,
    references: &BTreeMap<Vec<u8>, usize>,
) -> Vec<(AnnouncedSession, Option<usize>)> {
    let mut starts: BTreeMap<Participant, usize> = BTreeMap::new();
    let mut announced = Vec::new();
    for entry in &world.history {
        match &entry.happening {
            Happening::Call(call) if call.function == START_FUNCTION => {
                *starts.entry(entry.participant).or_insert(0) += 1;
            }
            Happening::Sent { id, .. } => {
                let Some(envelope) = world.seen.iter().find(|envelope| envelope.id == *id) else { continue };
                let Some(session) = announced_session(&envelope.bytes, lengths) else { continue };
                let Some(device) = references.get(&session.device) else { continue };
                let own = entry.participant == Participant::Device(*device);
                let life = own.then(|| starts.get(&entry.participant).copied().unwrap_or(0));
                announced.push((session, life));
            }
            _ => {}
        }
    }
    announced
}

/// Key pointers under which the sequence numbers, in the order the packets were sent, are not
/// 0, 1, 2 and so on.
fn misnumbered_keys(world: &World) -> Vec<String> {
    let mut next: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut wrong = Vec::new();
    for (pointer, number, _) in packets(world) {
        let expected = next.entry(pointer.clone()).or_insert(0);
        if number != *expected {
            wrong.push(format!("key pointer {pointer:02x?}: packet {number} where {expected} was due"));
        }
        *expected = number.saturating_add(1);
    }
    wrong
}

/// `sender` sends `receiver` a transfer; statuses are those of work, not checked here.
fn transfer(world: &mut World, sender: &Member, receiver: &Member) -> Result<(), Failure> {
    let (call, number) = world.open_transfer(sender.device, &receiver.reference, TRANSFER_LENGTH, TRANSFER_PROTOCOL)?;
    if call.status == cpb_sys::cpb_status::CPB_STATUS_OK {
        for packet in 1..=TRANSFER_LENGTH {
            let _ = world.send_data(
                sender.device,
                &receiver.reference,
                number,
                packet,
                packet == TRANSFER_LENGTH,
                PAYLOAD,
            )?;
        }
    }
    Ok(())
}

/// A host and two group members in their sessions send transfers both ways and begin new
/// sessions: under every key, the sequence numbers of the packets sent are 0, 1, 2 and so on.
///
/// Requirement: F-022
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn packets_are_numbered_from_zero_by_one_under_each_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/power_loss.rs::packets_are_numbered_from_zero_by_one_under_each_key";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        for round in 0..KINDS_OF_WORK {
            work(&mut world, &group, round)?;
            let _ = world.run_messages(SETTLE_STEPS)?;
        }
        let wrong = misnumbered_keys(&world);
        check(
            &world,
            required(
                TEST,
                &["F-022"],
                "format 9.2",
                "the packets sent under each key carry the sequence numbers 0, 1, 2 and so on, in the order they \
                 are sent",
            ),
            &format!("{} packets; misnumbered: {wrong:?}", packets(&world).len()),
            wrong.is_empty(),
        )?;
    }
    Ok(())
}

/// Key pointers under which a packet that is not the next one, by the sequence numbers 0, 1, 2 and so on
/// in the order they were sent, differs from the packet sent before under its number; with the count of
/// packets sent again byte for byte.
fn wrongly_repeated(world: &World) -> (Vec<String>, usize) {
    let mut sent: BTreeMap<Vec<u8>, BTreeMap<u64, Vec<u8>>> = BTreeMap::new();
    let mut wrong = Vec::new();
    let mut repeated: usize = 0;
    for (pointer, number, envelope) in packets(world) {
        let under_the_key = sent.entry(pointer.clone()).or_default();
        let next = under_the_key.last_key_value().map_or(0, |(last, _)| last.saturating_add(1));
        match under_the_key.get(&number) {
            Some(before) if *before == envelope.bytes => repeated = repeated.saturating_add(1),
            None if number == next => {}
            _ => wrong.push(format!("key pointer {pointer:02x?}: another packet {number} where {next} was due")),
        }
        let _ = under_the_key.entry(number).or_insert(envelope.bytes);
    }
    (wrong, repeated)
}

/// A device as a destination names it: its key reference and its address, to which a packet of a
/// bootstrapping exchange may go as a reply (api.md 5.1).
struct Addressee {
    key_reference: Vec<u8>,
    address: Vec<u8>,
}

impl Addressee {
    fn of(world: &mut World, device: usize) -> Result<Self, Failure> {
        let key_reference = world.key_reference_of(device)?;
        let address = world.devices.get(device).ok_or("no such device")?.address.clone();
        Ok(Self { key_reference, address })
    }

    /// Whether `envelope` is a packet to this device.
    fn is_sent_a_packet_in(&self, envelope: &Envelope) -> bool {
        let to_it = match &envelope.destination {
            Destination::Device { key_reference, .. } => *key_reference == self.key_reference,
            Destination::Reply { address } => *address == self.address,
            Destination::AllDevices | Destination::Application => false,
        };
        to_it && message_kind(&envelope.bytes) == Some(PACKET)
    }
}

/// The packets `from` sent the device `to` since `mark`, but for display names, which no packet waits for.
fn packets_sent_to(world: &World, from: usize, to: &Addressee, mark: usize) -> usize {
    world
        .sent_since(Participant::Device(from), mark)
        .into_iter()
        .filter(|envelope| to.is_sent_a_packet_in(envelope) && !world.brings_a_name(envelope))
        .count()
}

/// Every packet a device sends again because the first one was lost is that packet, byte for byte, or
/// one with the next sequence number of its key: the bootstrap packet of the host and the bootstrap
/// acknowledgement of the new device, once more for the bootstrap device announcement given again; the
/// group state update packet of the host, once more with each group state certificate until the admitted
/// device answers (format 9.2, 9.9).
///
/// Requirement: F-022
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_packet_sent_again_is_the_same_or_has_the_next_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/power_loss.rs::a_packet_sent_again_is_the_same_or_has_the_next_number";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (the_host, the_device) = (Addressee::of(&mut world, host)?, Addressee::of(&mut world, device)?);
        let (call, issued) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let mark = world.mark();
        let call = world.start_bootstrapping(device, &issued.code, NEW_DEVICE_NAME)?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        let from_the_device = Participant::Device(device);
        let lost_acknowledgements = deliver_holding(&mut world, |envelope| {
            envelope.from == from_the_device && message_kind(&envelope.bytes) == Some(PACKET)
        })?;
        let announcement = world
            .sent_since(from_the_device, mark)
            .into_iter()
            .rfind(|envelope| message_kind(&envelope.bytes) == Some(BOOTSTRAP_DEVICE_ANNOUNCEMENT))
            .cloned()
            .ok_or("the new device sent no bootstrap device announcement")?;
        let _ = world.inject(Participant::Device(host), &announcement.from_address, announcement.bytes)?;
        settle_network(&mut world, TEST)?;
        let bootstrap_packets = packets_sent_to(&world, host, &the_device, mark);
        let acknowledgements = packets_sent_to(&world, device, &the_host, mark);
        let admission = world.mark();
        approve_held_devices_in_flight(&mut world, TEST, &mut group)?;
        for _ in 0..LOST_CERTIFICATES {
            let to_the_device = |envelope: &Envelope| {
                envelope.from == Participant::Device(host) && the_device.is_sent_a_packet_in(envelope)
            };
            let _ = deliver_holding(&mut world, to_the_device)?;
            let call = world.certify_group_state(host)?;
            step_ok(&world, TEST, "api.md 7.1, format 6.7", call)?;
        }
        let updates_and_certificates = packets_sent_to(&world, host, &the_device, admission);
        settle_network(&mut world, TEST)?;
        let is_ready = state_of(&mut world, device)?.ready;
        let (wrong, repeated) = wrongly_repeated(&world);
        let sent_again = !lost_acknowledgements.is_empty()
            && bootstrap_packets > 1
            && acknowledgements > 1
            && updates_and_certificates > LOST_CERTIFICATES + 1;
        let claim = required(
            TEST,
            &["F-022"],
            "format 9.2, 9.9",
            "the host and the new device send their packets again after the first ones were lost, and the device \
             becomes ready; under each key every packet has the next of the sequence numbers 0, 1, 2 and so on, \
             or is byte for byte a packet sent before",
        );
        let observed = format!(
            "{suite:?}: bootstrap packets {bootstrap_packets}, acknowledgements {acknowledgements}, of them held back \
             {}, packets of the host after the admission {updates_and_certificates}; ready {is_ready}; {} packets, \
             {repeated} of them the same as one before; wrong: {wrong:?}",
            lost_acknowledgements.len(),
            packets(&world).len()
        );
        if record(&world, claim, &observed, sent_again && is_ready && wrong.is_empty())? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One round of work: a transfer each way, a new session of a group member, a certificate of the
/// host, in turn.
fn work(world: &mut World, group: &Group, round: usize) -> Result<(), Failure> {
    let (Some(first), Some(second)) = (group.members.first(), group.members.get(1)) else {
        return Err(Failure::from("the group has fewer than two group members"));
    };
    match round % KINDS_OF_WORK {
        0 => transfer(world, first, second)?,
        1 => {
            let _ = world.start_session(second.device)?;
        }
        2 => transfer(world, second, first)?,
        _ => {
            let _ = world.certify_group_state(group.host.device)?;
        }
    }
    Ok(())
}

/// A host and two group members do rounds of work with every write held; after each round, each
/// device with writes unconfirmed either has them confirmed or loses its power, each record taking
/// the old or the new value at random, and starts again. After a restart the device sends nothing
/// until it has written its random seed and boot count; in the whole run no two different packets
/// share a key pointer and sequence number, and no device announces two sessions under one boot
/// count.
///
/// Requirement: F-022
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn power_lost_at_writes_reuses_no_number() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/power_loss.rs::power_lost_at_writes_reuses_no_number";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        world.store_policy.hold = true;
        let devices: Vec<usize> =
            std::iter::once(group.host.device).chain(group.members.iter().map(|member| member.device)).collect();
        let mut silent_starts = Vec::new();
        let mut cut: BTreeSet<usize> = BTreeSet::new();
        for round in 0..POWER_LOSS_ROUNDS {
            work(&mut world, &group, round)?;
            let _ = world.run_messages(SETTLE_STEPS)?;
            for device in &devices {
                if world.devices.get(*device).is_none_or(|holder| holder.store.pending().is_empty()) {
                    continue;
                }
                // The first writes of each device always meet a power loss, the later ones at random.
                if !cut.insert(*device) && world.random().chance(1, 2) {
                    world.answer_held_stores(*device)?;
                    continue;
                }
                world.lose_power(*device)?;
                let mark = world.mark();
                let _ = world.start_device(*device, Start::default())?;
                let waits = asks_to_store(&world, *device, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED);
                let sent = world.sent_since(Participant::Device(*device), mark).len();
                silent_starts.push((round, *device, waits, sent));
                world.answer_held_stores(*device)?;
            }
            let _ = world.run_messages(SETTLE_STEPS)?;
        }
        let second = group.members.get(1).ok_or("the group has no second member")?.device;
        check(
            &world,
            required(
                TEST,
                &["F-022"],
                "api.md 5.2; format 6.7, 7.1",
                "the group member that begins sessions and the host that issues certificates ask to write what the \
                 session and the certificate depend on, so the power fails at writes of both",
            ),
            &format!("devices that lost power with writes unconfirmed: {cut:?}"),
            [group.host.device, second].iter().all(|device| cut.contains(device)),
        )?;
        let loud: Vec<&(usize, usize, bool, usize)> =
            silent_starts.iter().filter(|(_, _, waits, sent)| !*waits || *sent > 0).collect();
        let claim = required(
            TEST,
            &["F-022"],
            "format 15, C.3 startup; api.md 2.5",
            "after each restart the device asks to write CPB_RECORD_BOOT_COUNT_AND_SEED and sends nothing until it is \
             written",
        );
        let held = loud.is_empty();
        record(
            &world,
            claim,
            &format!("{} restarts; (round, device, asked, sent) not so: {loud:?}", silent_starts.len()),
            held,
        )?;
        if !held {
            failed.push(format!("{suite:?} restart"));
        }
        let reused = reused_numbers(&world, &lengths, &group);
        let claim = required(
            TEST,
            &["F-022"],
            "format 9.2, 13.2; api.md 5.2",
            "with the power lost at writes, no two different packets carry one key pointer and sequence number, and \
             no device announces two session key pairs under one boot count, nor one boot count and session public key \
             pair again after it was started again",
        );
        let held = reused.is_empty();
        record(&world, claim, &format!("{} packets; reused: {reused:?}", packets(&world).len()), held)?;
        if !held {
            failed.push(format!("{suite:?} numbers"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The key pointers and sequence numbers under which two different packets went out; the devices
/// and boot counts under which two session key pairs were announced; and those under which one
/// session was announced again in a later life of the device, after it was started again.
fn reused_numbers(world: &World, lengths: &cpb_sys::cpb_suite_lengths, group: &Group) -> Vec<String> {
    let mut reused = Vec::new();
    let mut by_number: BTreeMap<(Vec<u8>, u64), Vec<u8>> = BTreeMap::new();
    for (pointer, number, envelope) in packets(world) {
        let first = by_number.entry((pointer.clone(), number)).or_insert_with(|| envelope.bytes.clone());
        if *first != envelope.bytes {
            reused.push(format!("key pointer {pointer:02x?}, sequence number {number}"));
        }
    }
    let references: BTreeMap<Vec<u8>, usize> = std::iter::once(&group.host)
        .chain(&group.members)
        .map(|member| (member.reference.clone(), member.device))
        .collect();
    let mut by_boot: BTreeMap<(Vec<u8>, u32), Vec<u8>> = BTreeMap::new();
    let mut first_life: BTreeMap<(Vec<u8>, u32), usize> = BTreeMap::new();
    for (session, life) in announced_sessions(world, lengths, &references) {
        let key = (session.device.clone(), session.boot_count);
        let first_key = by_boot.entry(key.clone()).or_insert_with(|| session.session_key.clone());
        if *first_key != session.session_key {
            reused.push(format!(
                "device {:02x?}, boot count {}: two session public keys",
                session.device, session.boot_count
            ));
            continue;
        }
        let Some(life) = life else { continue };
        let first = *first_life.entry(key).or_insert(life);
        if first != life {
            reused.push(format!(
                "device {:02x?}, boot count {}: one session announced in start {first} and again in start {life}",
                session.device, session.boot_count
            ));
        }
    }
    reused
}

/// The record of a device of this kind and index 0, if it holds one.
fn record_of(world: &World, device: usize, kind: cpb_record_kind) -> Option<Record> {
    world.devices.get(device)?.store.get(RecordName { kind: kind.0, index: 0 }).cloned()
}

/// The host takes the next group state the group owner approved on it; it has every write but the
/// group state certificate confirmed when its power fails. Started again, it issues the
/// group state certificate of that group state before any message reaches it, and while the
/// certificate is not written it brings no group member to that group state; once it is, the group
/// members take the next group state and become ready in it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_restarted_without_its_certificate_issues_it_first() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/power_loss.rs::a_host_restarted_without_its_certificate_issues_it_first";
    const SECTION: &str = "format 6.7, C.1; api.md 5.2";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let host = group.host.device;
        let certificate_before = record_of(&world, host, CERTIFICATE);
        let full_state_before = record_of(&world, host, FULL_GROUP_STATE);
        world.left_unconfirmed.push((host, CERTIFICATE));
        rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
        world.lose_power_choosing(host, |_| AfterPowerLoss::Old)?;
        let full_state_written = record_of(&world, host, FULL_GROUP_STATE) != full_state_before;
        let certificate_kept = record_of(&world, host, CERTIFICATE) == certificate_before;
        step(
            &world,
            TEST,
            SECTION,
            "the host wrote the full group state of the next group state and not yet its group state certificate",
            &format!("full group state written {full_state_written}, certificate unchanged {certificate_kept}"),
            full_state_written && certificate_kept,
        )?;
        world.left_unconfirmed.clear();
        world.store_policy.hold = true;
        issues_the_certificate_first(&mut world, TEST, SECTION, &group)?;
        world.store_policy.hold = false;
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        let host_state = state_of(&mut world, host)?;
        let mut members = Vec::new();
        for member in &group.members {
            let state = state_of(&mut world, member.device)?;
            members.push((state.group_state_number, state.ready));
        }
        check(
            &world,
            required(
                TEST,
                &[],
                SECTION,
                "the host is ready in the next group state, and each group member takes it and becomes ready",
            ),
            &format!(
                "host: role {:?}, group state number {}, ready {}; group members (number, ready): {members:?}",
                host_state.role, host_state.group_state_number, host_state.ready
            ),
            host_state.ready
                && members.iter().all(|(number, ready)| *number == host_state.group_state_number && *ready),
        )?;
    }
    Ok(())
}

/// The host starts again with every write held and issues its group state certificate before any
/// message reaches it; while the certificate is not written, messages of the group members bring
/// none of them to the group state it is for.
fn issues_the_certificate_first(world: &mut World, test: &str, section: &str, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    let mark = world.mark();
    let _ = world.start_device(host, Start::default())?;
    for _ in 0..SETTLE_STEPS {
        world.answer_picked_stores(host, |pending| !names_kind(pending, CERTIFICATE))?;
    }
    let asked = asks_to_store(world, host, CERTIFICATE);
    let answers = sent_but_announcements(world, host, mark);
    check(
        world,
        required(
            test,
            &[],
            section,
            "started again with a full group state that names it as host and no group state certificate of it, \
             the host asks to write that certificate at once, before any message reaches it, having sent nothing \
             but its session announcement",
        ),
        &format!("asked to write the certificate: {asked}; other messages sent: {answers}"),
        asked && answers == 0,
    )?;
    let first = group.members.first().ok_or("the group has no member")?.device;
    confirm_all_but_the_certificate(world, host)?;
    let call = world.start_session(first)?;
    step_ok(world, test, "api.md 3.1", call)?;
    let still_asked = confirm_all_but_the_certificate(world, host)?;
    let hosted = state_of(world, host)?.group_state_number;
    let mut reached = Vec::new();
    for member in &group.members {
        reached.push(state_of(world, member.device)?.group_state_number);
    }
    check(
        world,
        required(
            test,
            &[],
            section,
            "while the write of the certificate is not confirmed the host brings no group member to the group \
             state it is for, whatever they send it",
        ),
        &format!("certificate unwritten: {still_asked}; group state of the host {hosted}, of the others {reached:?}"),
        still_asked && reached.iter().all(|number| *number < hosted),
    )?;
    Ok(())
}

/// The messages the device sent since `mark`, but for session announcements.
fn sent_but_announcements(world: &World, device: usize, mark: usize) -> usize {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .filter(|envelope| message_kind(&envelope.bytes) != Some(cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT))
        .count()
}

/// What the host and one group member show of the suspension of that group member since `mark`.
#[derive(Debug, PartialEq, Eq)]
struct SuspensionShown {
    /// The host number of the group state certificate the host holds.
    host_number: u32,
    /// Whether `cpb_core_get_peer` of the host marks the group member suspended.
    marked: bool,
    /// Whether the host reported `CPB_EVENT_SUSPENSION_CHANGED`.
    host_reported: bool,
    /// Whether the group member reported it.
    member_reported: bool,
}

fn suspension_shown(
    world: &mut World,
    group: &Group,
    member: &Member,
    mark: usize,
) -> Result<SuspensionShown, Failure> {
    let host = group.host.device;
    let host_number = state_of(world, host)?.host_number;
    let peer = world.devices.get_mut(host).ok_or("no host")?.peer_named(&member.reference)?;
    Ok(SuspensionShown {
        host_number,
        marked: peer.is_some_and(|peer| peer.suspended),
        host_reported: reported(world, Participant::Device(host), mark, SUSPENSION_CHANGED),
        member_reported: reported(world, Participant::Device(member.device), mark, SUSPENSION_CHANGED),
    })
}

/// The host suspends a group member and lifts the suspension; each takes effect when the group
/// state certificate that carries it is issued, that is signed and written. While its write is not
/// confirmed the host keeps the host number and the mark of the last certificate it issued, reports
/// no `CPB_EVENT_SUSPENSION_CHANGED`, and the group member, given only the certificate the host
/// issued before, reports none either; once the write is confirmed both report the change under the
/// next host number. A write that fails leaves the host number and the mark as they were.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_suspension_takes_effect_when_its_certificate_is_written() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/power_loss.rs::a_suspension_takes_effect_when_its_certificate_is_written";
    const SECTION: &str = "format 6.7, 9.6, C.3; api.md 5.2, 7.1, A.2";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let host = group.host.device;
        let now = world.mark();
        let before = suspension_shown(&mut world, &group, &member, now)?;
        world.store_policy.hold = true;
        let mark = world.mark();
        let call = world.suspend_member(host, &member.reference)?;
        let asked = confirm_all_but_the_certificate(&mut world, host)?;
        let other = group.members.get(1).ok_or("the group has no second member")?.device;
        let begun = world.start_session(other)?;
        step_ok(&world, TEST, "api.md 3.1", begun)?;
        let asked = confirm_all_but_the_certificate(&mut world, host)? && asked;
        let ready = state_of(&mut world, other)?.ready;
        let held = suspension_shown(&mut world, &group, &member, mark)?;
        let claim = required(
            TEST,
            &[],
            SECTION,
            "cpb_core_suspend_member returns CPB_STATUS_OK and the host asks to write the next group state \
             certificate; until that write is confirmed the host keeps its host number, does not mark the group \
             member suspended and reports no CPB_EVENT_SUSPENSION_CHANGED, and the group member reports none; \
             another group member that begins a session meanwhile gets the certificate the host issued before and \
             is ready",
        );
        let observed =
            format!("{:?}; asked to write the certificate {asked}; {held:?}; the other ready {ready}", call.status);
        if record(&world, claim, &observed, call.is_ok() && asked && ready && held == before)? == Outcome::Failed {
            failed.push(format!("{suite:?} suspension unwritten: {observed}"));
        }
        world.store_policy.hold = false;
        world.answer_held_stores(host)?;
        settle_network(&mut world, TEST)?;
        let issued = suspension_shown(&mut world, &group, &member, mark)?;
        let expected = SuspensionShown {
            host_number: before.host_number.saturating_add(1),
            marked: true,
            host_reported: true,
            member_reported: true,
        };
        let claim = required(
            TEST,
            &[],
            SECTION,
            "once the certificate is written, the host holds the next host number, marks the group member \
             suspended and reports CPB_EVENT_SUSPENSION_CHANGED, and so does the group member",
        );
        let observed = format!("{issued:?}");
        if record(&world, claim, &observed, issued == expected)? == Outcome::Failed {
            failed.push(format!("{suite:?} suspension written: {observed}"));
        }
        world.store_policy.failure_one_in = 1;
        let mark = world.mark();
        let call = world.cancel_suspension(host, &member.reference)?;
        world.settle(Participant::Device(host))?;
        world.store_policy.failure_one_in = 0;
        settle_network(&mut world, TEST)?;
        let failed_write = suspension_shown(&mut world, &group, &member, mark)?;
        let kept = SuspensionShown { host_reported: false, member_reported: false, ..expected };
        let claim = required(
            TEST,
            &[],
            SECTION,
            "cpb_core_cancel_suspension returns CPB_STATUS_OK; the write of its certificate fails, and the host \
             keeps the host number and the mark of the certificate it issued last: neither it nor the group \
             member reports CPB_EVENT_SUSPENSION_CHANGED",
        );
        let observed = format!("{:?}; {failed_write:?}", call.status);
        if record(&world, claim, &observed, call.is_ok() && failed_write == kept)? == Outcome::Failed {
            failed.push(format!("{suite:?} failed write: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The records of an approval that ends a session: the boot count of the next one, and the approved change.
const ASKED_AT_ONCE: usize = 2;

/// The group owner approves a change at a time after the end of the session lifetime, so that the host asks for the
/// signature and for the boot count of its next session at once. Its power fails at the record of the approved change,
/// while the signature is given: the host starts again from the records it was given back, no request of the core that
/// is gone is answered to it, and it takes the change when it is approved again.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn power_lost_at_an_approval_that_ends_a_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/power_loss.rs::power_lost_at_an_approval_that_ends_a_session";
    let mut world = World::new(SEED);
    let group = hosted_group(&mut world, TEST, run_suite(TEST)?)?;
    let host = group.host.device;
    let before = state_of(&mut world, host)?.group_state_number;
    let call = world.draft_begin(host)?;
    step_ok(&world, TEST, "api.md 8.3", call)?;
    let deadline = deadline_of(&world, host).ok_or("the session has no deadline")?;
    world.now = world.now.max(deadline);
    let kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
    let fault = StoreFault::PowerLostBefore;
    world.planned_record_fault = Some(RecordFault { devices: vec![host], kind, is_deletion: false, fault });
    let mark = world.mark();
    let _ = approve_draft(&mut world, &group, host)?;
    settle_network(&mut world, TEST)?;
    let entries = world.history.get(mark..).unwrap_or_default();
    let losses = entries.iter().filter(|entry| matches!(entry.happening, Happening::PowerLost)).count();
    let before_it = entries.iter().take_while(|entry| !matches!(entry.happening, Happening::PowerLost));
    let asked = before_it.filter(|entry| matches!(entry.happening, Happening::StoreAsked { .. })).count();
    rename_group(&mut world, TEST, &group, NEW_GROUP_NAME)?;
    let after = state_of(&mut world, host)?.group_state_number;
    step(
        &world,
        TEST,
        "api.md 3.1, 5.2",
        "a host that loses its power while two of its records are asked for, one of them the approved change, starts \
         again without either, and takes the change when it is approved again",
        &format!("{losses} losses of power with {asked} requests; group state {before} before and {after} after"),
        losses == 1 && asked == ASKED_AT_ONCE && after == before.saturating_add(1),
    )
}
