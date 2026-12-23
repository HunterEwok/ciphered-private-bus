// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The packets that hold no number of their own (format 9.12): a receiver takes one only if its
//! sequence number is above that of every packet of the same kind it took under the same key. A
//! captured device seals two packets of one kind under the key of its pipe, the transport brings the
//! later first and the earlier after it. The first bootstrap acknowledgement, the sixth such kind,
//! is in `packets.rs`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    BOOTSTRAPPING, Captured, CapturedDevice, Content, bootstrap_with_captured_code, bytes_of, captured_host_group,
    captured_host_with_members, device_with_held_key, join, sealed, supported_suites,
};
use cpb_conformance::group::{
    admit_held_devices, begin_member_sessions, event_kinds, group_with_members, new_device, reported, settle_network,
    step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::states::{
    PacketAgain, discard_claim, discards, discards_and_sends_again, only_waits_for_owner_key_updates, snapshot,
};
use cpb_conformance::{Failure, fail_if_any};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5345_5155_454e_4345;
/// One group member in the core beside the captured device.
const ONE_MEMBER: usize = 1;

/// Two packets of one kind to one receiver, sealed one after the other under one key.
struct InOrder<'a> {
    kind: &'a str,
    earlier: Vec<u8>,
    later: Vec<u8>,
    /// The key reference of the sender, where the receiver may answer the earlier packet with the packet
    /// it sent for the later one (format C.3).
    answered_again: Option<Vec<u8>>,
}

/// Gives the device `receiver` the later of the two packets, which it takes as `taken` sees it, and
/// then the earlier one, which it discards.
#[expect(clippy::too_many_arguments, reason = "one check: which packets, from whom, to whom, and what taking shows")]
fn takes_the_later_alone(
    world: &mut World,
    test: &str,
    receiver: usize,
    from_address: &[u8],
    packets: InOrder<'_>,
    shows: &str,
    taken: impl Fn(&World, usize) -> bool,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let kind = packets.kind;
    let participant = Participant::Device(receiver);
    let mark = world.mark();
    let call = world.inject(participant, from_address, packets.later)?;
    step(
        world,
        test,
        "format 9.12",
        &format!("the receiver takes the later of two {kind}s, given first: CPB_STATUS_OK, {shows}"),
        &format!(
            "{:?}; sent {}; events: {}",
            call.status,
            world.sent_since(participant, mark).len(),
            event_kinds(world, participant, mark)
        ),
        call.status == cpb_status::CPB_STATUS_OK && taken(world, mark),
    )?;
    settle_network(world, test)?;
    let sent = if packets.answered_again.is_some() {
        "nothing sent but the packet it answered the later one with"
    } else {
        "nothing sent"
    };
    let expected = format!(
        "the receiver discards the earlier of two {kind}s given after the later, its sequence number being below \
         that of one it took: CPB_STATUS_DISCARDED, {sent}, nothing stored or reported"
    );
    let claim = discard_claim(test, &["F-031"], "format 9.12", &expected);
    let discarded = match &packets.answered_again {
        Some(sender) => {
            let again = PacketAgain { to: sender, count: 0..=1 };
            discards_and_sends_again(world, claim, receiver, (from_address, packets.earlier), &[], &again)?
        }
        None => discards(world, claim, receiver, from_address, packets.earlier)?,
    };
    if !discarded {
        failed.push(format!("F-031: the earlier of two {kind}s was taken after the later"));
    }
    Ok(())
}

/// Two packets of `content`, one after the other, from `sender` to `peer`.
fn two_of(
    world: &mut World,
    captured: &Captured,
    sender: &CapturedDevice,
    peer: &[u8],
    kind: &'static str,
    content: &Content<'_>,
) -> Result<InOrder<'static>, Failure> {
    let earlier = sealed(world, captured, sender, peer, content.clone())?;
    let later = sealed(world, captured, sender, peer, content.clone())?;
    Ok(InOrder { kind, earlier, later, answered_again: None })
}

/// The host answers the later of two state request packets of a captured group member, and discards
/// the earlier one; a core group member takes the later of two line packets of the captured one, and
/// discards the earlier (format 9.11 to 9.13).
///
/// Requirement: F-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_earlier_state_request_or_line_packet_is_discarded() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sequence_numbers.rs::an_earlier_state_request_or_line_packet_is_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        let sender = join(&mut world, TEST, &captured, &mut group, "captured member")?;
        captured.command(&mut world, &sender, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let (host, member) = (group.host.clone(), group.members.first().cloned().ok_or("the group has no member")?);

        let request = Content::honest("StateRequestPacketContent", json::object([]));
        let packets = two_of(&mut world, &captured, &sender, &host.reference, "state request packet", &request)?;
        let answers = |world: &World, mark| !world.sent_since(Participant::Device(host.device), mark).is_empty();
        takes_the_later_alone(
            &mut world,
            TEST,
            host.device,
            &sender.address,
            packets,
            "and answers it",
            answers,
            &mut failed,
        )?;

        let line = Content::honest("LinePacketContent", json::object([]));
        let packets = two_of(&mut world, &captured, &sender, &member.reference, "line packet", &line)?;
        // The group member holds that line already, so the status alone shows that it took the packet.
        takes_the_later_alone(
            &mut world,
            TEST,
            member.device,
            &sender.address,
            packets,
            "with no other step due",
            |_, _| true,
            &mut failed,
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A core device that bootstraps with the captured host and whose device key a captured device holds
/// too; gives that captured device.
fn bootstrapped_with_held_key(
    world: &mut World,
    test: &str,
    captured: &Captured,
    host: &CapturedDevice,
    suite: cpb_cipher_suite,
    name: &str,
) -> Result<CapturedDevice, Failure> {
    let (device, key_holder) = device_with_held_key(world, test, captured, name, suite)?;
    bootstrap_with_captured_code(world, test, captured, host, device, name.as_bytes())?;
    Ok(key_holder)
}

/// A group member takes the later of two evidence packets of its host, each about another device it
/// exchanges packets with, and discards the earlier one, though it holds nothing yet of what that one
/// says; the same evidence in a packet sealed after both it takes, so the number alone was the reason
/// (format 9.12, 9.14).
///
/// Requirement: F-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_earlier_evidence_packet_about_another_device_is_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sequence_numbers.rs::an_earlier_evidence_packet_about_another_device_is_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_group(&mut world, TEST, &captured, suite)?;
        let device = new_device(&mut world, TEST, "receiver", suite)?;
        bootstrap_with_captured_code(&mut world, TEST, &captured, &host, device, b"receiver")?;
        let reference = world.key_reference_of(device)?;
        let mut key_holders = Vec::new();
        for name in ["first copied", "second copied"] {
            key_holders.push(bootstrapped_with_held_key(&mut world, TEST, &captured, &host, suite, name)?);
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let binding = captured.group_of(&mut world, &group)?;
        let mut evidence = Vec::new();
        for key_holder in &key_holders {
            captured.command(&mut world, key_holder, "bind_group", [("group", binding.clone())])?;
            captured.quietly(&mut world, key_holder, "start_session", [])?;
            evidence.push(bytes_of(&captured.command(&mut world, key_holder, "evidence", [])?, "bytes")?);
        }
        let [about_the_first, about_the_second] = evidence.as_slice() else {
            return Err(Failure::from("the two key holders made no two pieces of evidence"));
        };
        let packets = InOrder {
            kind: "evidence packet",
            earlier: evidence_packet(&mut world, &captured, &host, &reference, about_the_first)?,
            later: evidence_packet(&mut world, &captured, &host, &reference, about_the_second)?,
            answered_again: None,
        };
        let participant = Participant::Device(device);
        let copied =
            |world: &World, mark| reported(world, participant, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
        let shows = "and CPB_EVENT_COPIED_KEY_EVIDENCE";
        takes_the_later_alone(&mut world, TEST, device, &host.address, packets, shows, copied, &mut failed)?;
        let again = evidence_packet(&mut world, &captured, &host, &reference, about_the_first)?;
        let mark = world.mark();
        world.inject(participant, &host.address, again)?;
        step(
            &world,
            TEST,
            "format 9.12, 9.14",
            "the same evidence in a packet with a sequence number above both is taken: CPB_EVENT_COPIED_KEY_EVIDENCE",
            &event_kinds(&world, participant, mark),
            copied(&world, mark),
        )?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// An evidence packet of the captured host with `evidence`, not sent.
fn evidence_packet(
    world: &mut World,
    captured: &Captured,
    host: &CapturedDevice,
    peer: &[u8],
    evidence: &[u8],
) -> Result<Vec<u8>, Failure> {
    let fields = [("peer", json::hex(peer)), ("evidence", json::hex(evidence))];
    let (result, _) = captured.quietly(world, host, "evidence_packet_to", fields)?;
    Ok(bytes_of(&result, "packet")?)
}

/// A group member that fell behind is told so twice in one session, in two update unavailable packets
/// under two sequence numbers: it takes both, each once. The first makes it wait, the second changes
/// nothing more, and it discards each of them given again (format 9.8, 9.12).
///
/// Requirement: F-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn two_update_unavailable_packets_are_taken_each_once() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_sequence_numbers.rs::two_update_unavailable_packets_are_taken_each_once";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let content = Content::honest("UpdateUnavailablePacketContent", json::object([]));
        let packets = two_of(&mut world, &captured, &host, &member.reference, "update unavailable packet", &content)?;
        let in_order = [("first", packets.earlier), ("second", packets.later)];
        for (which, packet) in &in_order {
            let before = snapshot(&mut world, member.device)?;
            let mark = world.mark();
            let call = world.inject(Participant::Device(member.device), &host.address, packet.clone())?;
            step(
                &world,
                TEST,
                "format 9.12; api.md 4.1",
                &format!("the group member takes the {which} of two update unavailable packets: CPB_STATUS_OK"),
                &format!("{:?}", call.status),
                call.status == cpb_status::CPB_STATUS_OK,
            )?;
            let is_first = !before.waits_for_owner_key_updates;
            only_waits_for_owner_key_updates(&mut world, TEST, (member.device, mark), &before, is_first)?;
        }
        for (which, packet) in in_order {
            let expected = format!(
                "a group member that took two update unavailable packets under two sequence numbers discards the \
                 {which} of them given again: CPB_STATUS_DISCARDED, nothing sent, stored or reported"
            );
            let claim = discard_claim(TEST, &["F-031"], "format 9.12", &expected);
            if !discards(&mut world, claim, member.device, &host.address, packet)? {
                failed.push(format!("F-031 {suite:?}: the {which} update unavailable packet was taken twice"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A new device takes the later of two bootstrap packets of its host, and a group member the later
/// of two update unavailable packets; each discards the earlier one after it. Of the bootstrap
/// packets the state alone would discard the second as well, a bootstrapped device takes none and may send
/// its acknowledgement once more (format C.3, 9.9); a group member that waits for owner key updates takes a further update unavailable packet, so
/// there the number is the reason.
///
/// Requirement: F-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_earlier_bootstrap_or_update_unavailable_packet_is_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/captured_sequence_numbers.rs::an_earlier_bootstrap_or_update_unavailable_packet_is_discarded";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, ONE_MEMBER)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;

        captured.set(&mut world, &host, "send_bootstrap", Value::Bool(false))?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let issued = captured.command(&mut world, &host, "issue_code", [])?;
        let call = world.start_bootstrapping(device, &bytes_of(&issued, "code")?, b"new device")?;
        step_ok(&world, TEST, "api.md 7.2, format 8.2", call)?;
        settle_network(&mut world, TEST)?;
        let reference = world.key_reference_of(device)?;
        let content = Content::under("BootstrapPacketContent", BOOTSTRAPPING, json::object([]));
        let mut packets = two_of(&mut world, &captured, &host, &reference, "bootstrap packet", &content)?;
        packets.answered_again = Some(host.reference.clone());
        let bootstrapped = |world: &World, mark| {
            reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED)
        };
        let shows = "and CPB_EVENT_BOOTSTRAPPED";
        takes_the_later_alone(&mut world, TEST, device, &host.address, packets, shows, bootstrapped, &mut failed)?;

        let content = Content::honest("UpdateUnavailablePacketContent", json::object([]));
        let packets = two_of(&mut world, &captured, &host, &member.reference, "update unavailable packet", &content)?;
        let waits = |world: &World, mark| {
            reported(world, Participant::Device(member.device), mark, cpb_event_kind::CPB_EVENT_UPDATE_UNAVAILABLE)
        };
        let shows = "and CPB_EVENT_UPDATE_UNAVAILABLE";
        takes_the_later_alone(&mut world, TEST, member.device, &host.address, packets, shows, waits, &mut failed)?;
    }
    fail_if_any(TEST, SEED, &failed)
}
