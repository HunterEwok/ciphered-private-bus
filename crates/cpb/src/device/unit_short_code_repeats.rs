// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping by a short code over a transport that loses and repeats messages, with several new devices
//! and several codes at once, and with device keys held outside the library (format 8.6; RFC 9147, Section
//! 5.8.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use core::num::NonZeroU32;

use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_device::{FIRST_REPEAT_INTERVAL, LONGEST_REPEAT_INTERVAL};
use super::bootstrap_exchange::OWN_EXCHANGE;
use super::names::{Role, Rule};
use super::short_code_device::WindowCloseReason;
use super::short_code_host::ABANDONED_AFTER;
use super::short_code_records::{
    MAX_SHORT_CODE_DIGITS, ShortCodeFailures, ShortCodeRegistration, counts_in_a_row, decode_short_code_registration,
    encode_short_code_registration, short_code_registration_length,
};
use super::transmit::{Destination, TransportAddress};
use super::unit_bootstrap_support::*;
use super::unit_group_support::{TestGroup, key_pair_from};
use super::unit_pipes_support::{Node, Passed, collect, memories};
use super::unit_session_support::{START, external_core_of, join_as_host};
use super::unit_short_code_support::*;
use super::unit_support::Memory;
use crate::codec::{CipherSuite, MIN_PBKDF_ITERATIONS, MessageKind};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// A host and two new devices.
const THREE: usize = 3;
/// How often the time to send a message again comes before the application takes it.
const TIMES_WAITED: [u32; 2] = [1, 2];
/// A window of the tests in which a minute passes, in seconds.
const LONG_WINDOW_SECONDS: u32 = 600;

/// The messages of the exchange in `suite`, in order, with the side that sends each.
fn messages_of(suite: CipherSuite) -> Vec<(usize, MessageKind)> {
    let mut messages = vec![
        (NEW, MessageKind::ShortCodeAnnouncement),
        (HOST, MessageKind::ShortCodeHostAnnouncement),
        (NEW, MessageKind::ShortCodeDeviceAnnouncement),
        (HOST, MessageKind::ShortCodeConfirmation),
        (NEW, MessageKind::ShortCodeDeviceConfirmation),
        (HOST, MessageKind::Packet),
        (NEW, MessageKind::Packet),
    ];
    if !counts_in_a_row(suite) {
        messages.retain(|(_, kind)| *kind != MessageKind::ShortCodeDeviceConfirmation);
    }
    messages
}

/// Passes the messages of a pair until `from` sends one of `kind`, and those sent before it: that message,
/// and those sent after it.
fn round(nodes: &mut [Node<'_>], disk: &mut Disk, from: usize, kind: MessageKind) -> (Passed, Vec<Passed>) {
    for _ in 0..MOST_ROUNDS {
        let mut messages = messages_now(nodes, disk);
        let found = messages.iter().position(|message| message.from == from && kind_of(&message.bytes) == kind);
        if let Some(position) = found {
            let after = messages.split_off(position.checked_add(1).unwrap());
            let message = messages.remove(position);
            for before in &messages {
                assert_eq!(pass(nodes, before), Ok(()));
            }
            return (message, after);
        }
        for message in &messages {
            assert_eq!(pass(nodes, message), Ok(()));
        }
    }
    panic!("no message {kind:?} of {from}");
}

/// Checks that the pair is bootstrapped, each side with keys for its pipe to the other, after one attempt.
fn assert_bootstrapped(nodes: &mut [Node<'_>], disk: &mut Disk, what: &str) {
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice, "{what}");
    assert!(nodes[HOST].core.admission_request(0).is_ok(), "{what}");
    for (node, other) in [(HOST, NEW), (NEW, HOST)] {
        let other = nodes[other].device();
        let slot = nodes[node].core.peer_slot(other.as_bytes());
        let keys = slot.and_then(|slot| nodes[node].core.peer_table[slot].peer.as_ref()?.pipe.keys.as_ref());
        assert!(keys.is_some(), "node {node} has no pipe: {what}");
    }
    store_to(&mut nodes[NEW], disk);
    let succeeded = [(ShortCodeFailures::default(), Some(WindowCloseReason::Succeeded))];
    assert_eq!(short_code_events(&mut nodes[NEW]), succeeded, "{what}");
    assert_eq!(nodes[NEW].core.own_repeat_time(), None, "{what}");
}

#[test]
fn a_lost_message_is_made_up_for_within_the_attempt() {
    for suite in short_code_suites() {
        for (from, kind) in messages_of(suite) {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
            let (_, after) = round(&mut nodes, &mut disk, from, kind);
            for message in &after {
                // Without the confirmation the new device has no key for the bootstrap packet yet.
                let needs_it = kind == MessageKind::ShortCodeConfirmation;
                assert_eq!(pass(&mut nodes, message), if needs_it { Err(Rule::PacketKey) } else { Ok(()) });
            }
            assert!(messages_now(&mut nodes, &mut disk).is_empty(), "{from} {kind:?}");
            // The new device sends its last message again, at its time and not before.
            nodes[NEW].take_events();
            let at = nodes[NEW].core.poll_deadline().unwrap().unwrap();
            assert_eq!(at, START + FIRST_REPEAT_INTERVAL, "{from} {kind:?}");
            wait_until(&mut nodes, at - 1);
            assert!(collect(&mut nodes).is_empty(), "{from} {kind:?}");
            wait_until(&mut nodes, at);
            settle_pair(&mut nodes, &mut disk, at);
            assert_bootstrapped(&mut nodes, &mut disk, &format!("{from} {kind:?} lost"));
        }
    }
}

#[test]
fn a_message_that_waits_to_be_sent_again_is_not_sent_once_the_host_has_answered_it() {
    for suite in short_code_suites() {
        let messages = messages_of(suite);
        let answers = messages.iter().enumerate().filter(|(_, (from, _))| *from == HOST);
        for (position, (_, kind)) in answers {
            // What the new device sends next: nothing while the next message is of the host too, and its
            // session announcement beside the acknowledgement.
            let mut next: Vec<_> = messages[position + 1..].iter().take(1).filter(|(from, _)| *from == NEW).collect();
            if *kind == MessageKind::Packet {
                next.push(&(NEW, MessageKind::AddressedSessionAnnouncement));
            }
            for times in TIMES_WAITED {
                let what = format!("{suite:?}, {kind:?} after {times}");
                let mut memories = memories(&bootstrap_config(), PAIR);
                let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
                let (answer, after) = round(&mut nodes, &mut disk, HOST, *kind);
                let mut now = START;
                for _ in 0..times {
                    now += LONGEST_REPEAT_INTERVAL;
                    nodes[NEW].core.handle_timeout(now).unwrap();
                }
                assert_eq!(pass_at(&mut nodes, &answer, now), Ok(()), "{what}");
                let sent = messages_now(&mut nodes, &mut disk);
                let kinds: Vec<_> = sent.iter().map(|message| (message.from, kind_of(&message.bytes))).collect();
                assert_eq!(kinds.iter().collect::<Vec<_>>(), next, "{what}");
                for message in after.iter().chain(&sent) {
                    assert_eq!(pass_at(&mut nodes, message, now), Ok(()), "{what}");
                }
                assert_eq!(settle_pair(&mut nodes, &mut disk, now), [], "{what}");
                assert_bootstrapped(&mut nodes, &mut disk, &what);
            }
        }
    }
}

/// Passes what a pair sends until it is silent; the checks of what is discarded.
fn settle_pair(nodes: &mut [Node<'_>], disk: &mut Disk, now: u64) -> Vec<Rule> {
    let mut discarded = Vec::new();
    for _ in 0..MOST_ROUNDS {
        let messages = messages_now(nodes, disk);
        if messages.is_empty() {
            return discarded;
        }
        for message in &messages {
            discarded.extend(pass_at(nodes, message, now).err());
            // Without room for an event no keys are derived.
            nodes.iter_mut().for_each(Node::take_events);
        }
    }
    panic!("messages without end");
}

#[test]
fn a_message_that_comes_again_changes_nothing() {
    for suite in short_code_suites() {
        for (from, kind) in messages_of(suite) {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
            let (message, after) = round(&mut nodes, &mut disk, from, kind);
            assert_eq!(pass(&mut nodes, &message), Ok(()));
            let counts = counts_of(&nodes[HOST]);
            // At once, before anything is sent or stored, and once the answer to it is on its way.
            let again = pass(&mut nodes, &message);
            assert!(again.is_err(), "{from} {kind:?}: {again:?}");
            for other in &after {
                assert_eq!(pass(&mut nodes, other), Ok(()));
            }
            let answers = messages_now(&mut nodes, &mut disk);
            // Nothing is taken from it: it is discarded, with the check in the log, also where the answer goes
            // again. An announcement alone is answered once more (C.3, host, `short_code_announcement`).
            let again = pass(&mut nodes, &message);
            assert_eq!(again.is_ok(), kind == MessageKind::ShortCodeAnnouncement, "{from} {kind:?}: {again:?}");
            assert!(counts_of(&nodes[HOST]).len() <= counts.len());
            assert!(counts_of(&nodes[HOST]).iter().all(|now| counts.contains(now)), "{from} {kind:?}");
            for answer in &answers {
                nodes.iter_mut().for_each(Node::take_events);
                assert_eq!(pass(&mut nodes, answer), Ok(()), "{from} {kind:?}");
            }
            settle_pair(&mut nodes, &mut disk, START);
            assert_bootstrapped(&mut nodes, &mut disk, &format!("{from} {kind:?} twice"));
        }
    }
}

/// A host with `new_devices` new devices, each with its code issued, and the digits of these.
fn several(suite: CipherSuite, memories: &mut [Memory]) -> (Vec<Node<'_>>, Vec<Vec<u8>>) {
    let (mut nodes, _) = host_and_new_of(suite, memories);
    let digits = nodes[NEW..].iter_mut().map(|node| issue_short(node, &mut Disk::default())).collect();
    (nodes, digits)
}

/// Opens a window of `node` and gives the announcement it sends.
fn announcement_of(nodes: &mut [Node<'_>], node: usize, now: u64) -> Passed {
    nodes[node].core.open_short_code_window(now, LONG_WINDOW_SECONDS, PROPOSED_NAME).unwrap();
    next_of(nodes, node)
}

/// The message `from` sends now, its records written before.
fn next_of(nodes: &mut [Node<'_>], from: usize) -> Passed {
    store_to(&mut nodes[from], &mut Disk::default());
    let mut messages: Vec<Passed> = collect(nodes).into_iter().filter(|message| message.from == from).collect();
    assert!(!messages.is_empty(), "no message of {from}");
    messages.remove(0)
}

/// Gives `message` to node `to` at `now`; the check, if it was discarded.
fn give(nodes: &mut [Node<'_>], message: &Passed, to: usize, now: u64) -> Result<(), Rule> {
    let address: TransportAddress = nodes[message.from].address;
    let length = u64::try_from(message.bytes.len()).unwrap();
    let taken = nodes[to].core.receive(now, &address, length, 0, &message.bytes);
    taken.map_err(|_| super::unit_pipes_support::discarded_by(&nodes[to].core))
}

#[test]
fn a_code_is_held_for_the_device_that_tries_it_until_that_one_is_silent() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        type_code(&mut nodes[HOST], &digits[1]);
        // The first device announces itself and is answered; its code is not the one that was typed.
        let first = announcement_of(&mut nodes, NEW, START);
        assert_eq!(give(&mut nodes, &first, HOST, START), Ok(()));
        next_of(&mut nodes, HOST);
        let second = announcement_of(&mut nodes, OTHER, START);
        assert_eq!(give(&mut nodes, &second, HOST, START), Err(Rule::Once));
        assert_eq!(give(&mut nodes, &second, HOST, START + ABANDONED_AFTER - 1), Err(Rule::Once));
        // A repeated announcement of the first holds it for as long again.
        assert_eq!(give(&mut nodes, &first, HOST, START + ABANDONED_AFTER - 1), Ok(()));
        next_of(&mut nodes, HOST);
        assert_eq!(give(&mut nodes, &second, HOST, START + ABANDONED_AFTER), Err(Rule::Once));
        let later = START + ABANDONED_AFTER - 1 + ABANDONED_AFTER;
        assert_eq!(give(&mut nodes, &second, HOST, later), Ok(()));
        assert_eq!(give(&mut nodes, &first, HOST, later), Err(Rule::Once));
        let answer = next_of(&mut nodes, HOST);
        assert_eq!(give(&mut nodes, &answer, OTHER, later), Ok(()));
        let answer = next_of(&mut nodes, OTHER);
        assert_eq!(give(&mut nodes, &answer, HOST, later), Ok(()));
        let confirmation = next_of(&mut nodes, HOST);
        assert_eq!(give(&mut nodes, &confirmation, OTHER, later), Ok(()));
        if counts_in_a_row(suite) {
            let answer = next_of(&mut nodes, OTHER);
            assert_eq!(give(&mut nodes, &answer, HOST, later), Ok(()));
        }
        // It showed that it knows the code: no other device takes its place, however long it is silent.
        let much_later = later + ABANDONED_AFTER + LONGEST_REPEAT_INTERVAL;
        assert_eq!(give(&mut nodes, &first, HOST, much_later), Err(Rule::Once));
    }
}

#[test]
fn an_attempt_with_the_code_of_another_device_leads_to_the_next_code() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        // The host answers with the code typed first, which is that of the other device.
        let of_other = type_code(&mut nodes[HOST], &digits[1]);
        let of_new = type_code(&mut nodes[HOST], &digits[0]);
        assert!(of_other < of_new);
        let announcement = announcement_of(&mut nodes, NEW, START);
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        let answer = next_of(&mut nodes, HOST);
        assert_eq!(give(&mut nodes, &answer, NEW, START), Ok(()));
        let answer = next_of(&mut nodes, NEW);
        let mut now = START;
        let again = if counts_in_a_row(suite) {
            assert_eq!(give(&mut nodes, &answer, HOST, now), Ok(()));
            let confirmation = next_of(&mut nodes, HOST);
            assert_eq!(give(&mut nodes, &confirmation, NEW, now), Err(Rule::ShortCode));
            // The device announces itself again after the first interval, in the same session.
            now += FIRST_REPEAT_INTERVAL;
            assert_eq!(give(&mut nodes, &announcement, HOST, now - 1), Err(Rule::Once));
            wait_until(&mut nodes[NEW..=NEW], now);
            next_of(&mut nodes, NEW)
        } else {
            assert_eq!(give(&mut nodes, &answer, HOST, now), Err(Rule::ShortCode));
            // The device does not learn that the code was wrong: a person opens the window again.
            nodes[NEW].take_events();
            announcement_of(&mut nodes, NEW, now)
        };
        assert_eq!(counts_of(&nodes[HOST]), [all_in_a_row(suite, 1), ShortCodeFailures::default()]);
        assert_eq!(give(&mut nodes, &again, HOST, now), Ok(()));
        // One exchange with the device at a time: that with the first code ended.
        let of_device = nodes[HOST].core.exchange_slots().filter(|slot| nodes[HOST].core.exchange(*slot).is_some());
        assert_eq!(of_device.count(), 1);
        let mut disk = Disk::default();
        let mut pair: Vec<Node<'_>> = nodes.into_iter().take(PAIR).collect();
        assert_eq!(settle_pair(&mut pair, &mut disk, now), []);
        assert_eq!(pair[NEW].core.state().role, Role::NewDevice);
        assert_eq!(closed_codes(&mut pair[HOST]), [(of_new, CodeCloseReason::Used)]);
        assert_eq!(counts_of(&pair[HOST]), [all_in_a_row(suite, 1)]);
    }
}

/// Gives the short code of node `to`, whose digits are `digits`, the salt of that of node `from`: a new
/// device chooses its salt and sends it in the clear, so another one can take it (format 8.6).
fn take_salt_of(nodes: &mut [Node<'_>], suite: CipherSuite, to: usize, from: usize, digits: &[u8]) {
    let length = short_code_registration_length(suite);
    let held = nodes[from].core.areas.own_short_code[..length].to_vec();
    let read = decode_short_code_registration(&held, &bootstrap_config()).unwrap();
    let short_code = suite_crypto(suite).unwrap().short_code().unwrap();
    let mut registration = vec![0; short_code.lengths().registration];
    short_code.register(digits, read.salt, read.iterations, &mut registration).unwrap();
    let record = ShortCodeRegistration { registration: &registration, ..read };
    assert_eq!(encode_short_code_registration(&record, nodes[to].core.areas.own_short_code), Ok(length));
}

/// The admission requests the host holds, by their code numbers.
fn requested_numbers(nodes: &[Node<'_>]) -> Vec<Vec<u8>> {
    (0..TEST_REQUESTS)
        .map_while(|position| nodes[HOST].core.admission_request(position).ok())
        .map(|request| request.code_number.to_vec())
        .collect()
}

#[test]
fn a_short_code_announcement_with_the_code_number_of_an_admission_request_held_is_discarded() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        take_salt_of(&mut nodes, suite, OTHER, NEW, &digits[1]);
        let codes = [type_code(&mut nodes[HOST], &digits[0]), type_code(&mut nodes[HOST], &digits[1])];
        let announcement = announcement_of(&mut nodes, NEW, START);
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        assert_eq!(settle_all(&mut nodes).1, []);
        assert_eq!(closed_codes(&mut nodes[HOST]), [(codes[0], CodeCloseReason::Used)]);
        let requested = requested_numbers(&nodes);
        assert_eq!(requested.len(), 1);
        // The other device announces itself with the same salt: its request would have the same code number.
        let announcement = announcement_of(&mut nodes, OTHER, START);
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Err(Rule::Once));
        assert!(collect(&mut nodes).iter().all(|message| message.from != HOST));
        // Its code stays open, and the request of the first device is the one the host holds.
        assert_eq!(closed_codes(&mut nodes[HOST]), []);
        assert_eq!(requested_numbers(&nodes), requested);
        assert_eq!(nodes[HOST].core.revoke_bootstrapping_code(START, codes[1]), Ok(()));
    }
}

#[test]
fn of_two_devices_that_come_to_one_code_number_the_host_holds_the_admission_request_of_the_first() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        take_salt_of(&mut nodes, suite, OTHER, NEW, &digits[1]);
        let codes = [type_code(&mut nodes[HOST], &digits[0]), type_code(&mut nodes[HOST], &digits[1])];
        // Both attempts go on side by side, until the bootstrap acknowledgement of each.
        let announcements = [NEW, OTHER].map(|new| announcement_of(&mut nodes, new, START));
        for announcement in announcements {
            assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        }
        let (_, discarded) = settle_all(&mut nodes);
        assert_eq!(discarded, [(HOST, Rule::Once)], "the acknowledgement that came second");
        assert_eq!(requested_numbers(&nodes).len(), 1);
        let first = nodes[HOST].core.admission_request(0).unwrap().device;
        assert_eq!(first, nodes[NEW].device());
        // The code of the second device stays open.
        assert_eq!(closed_codes(&mut nodes[HOST]), [(codes[0], CodeCloseReason::Used)]);
        assert_eq!(nodes[HOST].core.revoke_bootstrapping_code(START, codes[1]), Ok(()));
    }
}

#[test]
fn two_devices_with_two_codes_are_bootstrapped_side_by_side() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        let codes = [type_code(&mut nodes[HOST], &digits[0]), type_code(&mut nodes[HOST], &digits[1])];
        // In the order the codes were typed.
        let announcements = [NEW, OTHER].map(|new| announcement_of(&mut nodes, new, START));
        for announcement in announcements {
            assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        }
        assert_eq!(settle_all(&mut nodes).1, []);
        for new in [NEW, OTHER] {
            assert_eq!(nodes[new].core.state().role, Role::NewDevice);
        }
        let mut closed = closed_codes(&mut nodes[HOST]);
        closed.sort_by_key(|(code_id, _)| *code_id);
        assert_eq!(closed, codes.map(|code_id| (code_id, CodeCloseReason::Used)));
        assert!(nodes[HOST].core.admission_request(1).is_ok());
    }
}

/// Puts in place of what the host `node` made of the code of its one exchange what it makes of
/// `digits`; returns that.
fn change_code_keys(node: &mut Node<'_>, suite: CipherSuite, digits: &[u8]) -> Vec<u8> {
    let slot = node.core.exchange_slots().find(|slot| node.core.exchange(*slot).is_some()).unwrap();
    let short = node.core.exchange_mut(slot).unwrap().short.as_mut().unwrap();
    let length = short.code_keys.as_bytes().len();
    let bytes = short.code_keys.of_length(length).unwrap();
    let iterations = NonZeroU32::new(short.iterations).unwrap();
    let crypto = suite_crypto(suite).unwrap().short_code().unwrap();
    crypto.code_keys(digits, short.salt.as_bytes(), iterations, bytes).unwrap();
    bytes.to_vec()
}

#[test]
fn the_keys_of_a_code_are_made_once_for_a_device_and_its_salt() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, digits, _) = typed_pair(suite, &mut memories);
        let first = next_message(&mut nodes, &mut disk);
        assert_eq!(pass(&mut nodes, &first), Ok(()));
        let keys = |node: &Node<'_>| {
            let slot = node.core.exchange_slots().find(|slot| node.core.exchange(*slot).is_some()).unwrap();
            let short = node.core.exchange(slot).unwrap().short.as_ref().unwrap();
            (short.code_keys.as_bytes().to_vec(), short.share_p.as_bytes().to_vec())
        };
        let (made, share) = keys(&nodes[HOST]);
        // Those of other digits show that they are kept, and not made again from the code.
        let other_digits: Vec<u8> = digits.iter().rev().copied().collect();
        assert_ne!(other_digits, digits);
        let code_keys = change_code_keys(&mut nodes[HOST], suite, &other_digits);
        assert_ne!(code_keys, made);
        // A new session of the same device: the share is another, what is made of the code is the same.
        store_to(&mut nodes[NEW], &mut disk);
        nodes[NEW].take_events();
        open_window(&mut nodes[NEW]);
        let second = messages_now(&mut nodes, &mut disk).into_iter().find(|message| message.from == NEW).unwrap();
        assert_eq!(pass(&mut nodes, &second), Ok(()));
        let (same_keys, other_share) = keys(&nodes[HOST]);
        assert_eq!(code_keys, same_keys);
        assert_ne!(share, other_share);
        // Another registration has another salt, which the host makes keys for only once this one is silent.
        nodes[NEW].take_events();
        let digits = {
            let mut digits = [0; MAX_SHORT_CODE_DIGITS];
            let count = nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
            digits[..count].to_vec()
        };
        assert!(!digits.is_empty());
        store_to(&mut nodes[NEW], &mut disk);
        open_window(&mut nodes[NEW]);
        let third = messages_now(&mut nodes, &mut disk).into_iter().find(|message| message.from == NEW).unwrap();
        assert_eq!(pass_at(&mut nodes, &third, START + ABANDONED_AFTER - 1), Err(Rule::Once));
        assert_eq!(pass_at(&mut nodes, &third, START + ABANDONED_AFTER), Ok(()));
        let of_another_salt = keys(&nodes[HOST]).0;
        assert_ne!(of_another_salt, code_keys);
        assert_ne!(of_another_salt, made);
    }
}

#[test]
fn the_secrets_of_a_code_are_erased_once_the_keys_of_the_exchange_are_derived() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let exchange_of = |node: &Node<'_>| {
            let slot = node.core.exchange_slots().find(|slot| node.core.exchange(*slot).is_some())?;
            let exchange = node.core.exchange(slot)?;
            let short = exchange.short.as_ref()?;
            let shared = short.keys.as_ref().is_some_and(crate::crypto::short_code::ShortCodeKeys::holds_shared_key);
            Some((exchange.keys.is_some(), shared, !short.code_keys.as_bytes().is_empty()))
        };
        // The host derives the keys once the tag of the device verifies, and the device those of its side.
        while [HOST, NEW].iter().any(|at| exchange_of(&nodes[*at]).is_none_or(|(derived, ..)| !derived)) {
            // The host may send its bootstrap packet beside its confirmation, which gives the keys.
            let message = messages_now(&mut nodes, &mut disk).swap_remove(0);
            assert_eq!(pass(&mut nodes, &message), Ok(()));
            for at in [HOST, NEW] {
                if let Some((true, shared, code_keys)) = exchange_of(&nodes[at]) {
                    assert!(!shared && !code_keys, "node {at}");
                }
            }
        }
        // The host makes them of the code again for a new session of the device.
        store_to(&mut nodes[NEW], &mut disk);
        nodes[NEW].take_events();
        open_window(&mut nodes[NEW]);
        let again = messages_now(&mut nodes, &mut disk).into_iter().find(|message| message.from == NEW).unwrap();
        assert_eq!(pass(&mut nodes, &again), Ok(()));
        assert_eq!(exchange_of(&nodes[HOST]), Some((false, false, true)));
    }
}

#[test]
fn an_answer_goes_to_the_address_the_last_message_of_the_attempt_came_from() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        type_code(&mut nodes[HOST], &digits[0]);
        let announcement = announcement_of(&mut nodes, NEW, START);
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        // The answer is on its way: the same announcement once more changes nothing.
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Err(Rule::Once));
        next_of(&mut nodes, HOST);
        let moved = Destination::Reply { address: nodes[OTHER].address };
        let from_elsewhere = |message: &Passed| Passed { from: OTHER, ..message.clone() };
        assert_eq!(give(&mut nodes, &from_elsewhere(&announcement), HOST, START), Ok(()));
        let answer = next_of(&mut nodes, HOST);
        assert_eq!(answer.destination, moved);
        assert_eq!(give(&mut nodes, &answer, NEW, START), Ok(()));
        let answer = next_of(&mut nodes, NEW);
        assert_eq!(answer.destination, Destination::Reply { address: nodes[HOST].address });
        assert_eq!(give(&mut nodes, &answer, HOST, START), Ok(()));
        let confirmation = next_of(&mut nodes, HOST);
        assert_eq!(confirmation.destination, Destination::Reply { address: nodes[NEW].address });
        // The new device takes the address of the confirmation in the same way, whatever it sends next.
        assert_eq!(give(&mut nodes, &from_elsewhere(&confirmation), NEW, START), Ok(()));
        if !counts_in_a_row(suite) {
            store_to(&mut nodes[NEW], &mut Disk::default());
            nodes[NEW].take_events();
            let at = nodes[NEW].core.poll_deadline().unwrap().unwrap();
            nodes[NEW].core.handle_timeout(at).unwrap();
        }
        assert_eq!(next_of(&mut nodes, NEW).destination, moved);
    }
}

#[test]
fn keys_held_outside_the_library_sign_the_exchange_with_a_short_code() {
    for suite in short_code_suites() {
        let config = external_bootstrap_config();
        let mut memories = memories(&config, PAIR);
        let crypto = suite_crypto(suite).unwrap();
        let keys = FIRST_KEY_BYTES.map(|first| key_pair_from(crypto, Signer::Device, first));
        let mut nodes: Vec<Node<'_>> = memories
            .iter_mut()
            .zip(&keys)
            .enumerate()
            .map(|(position, (memory, (_, public)))| Node {
                core: external_core_of(suite, memory, config, public),
                public: public.clone(),
                address: TransportAddress::new(format!("device {position}").as_bytes()).unwrap(),
                events: Vec::new(),
                payloads: Vec::new(),
            })
            .collect();
        let group = TestGroup::new(suite, &[nodes[HOST].public.clone()], HOST_LINE);
        join_as_host(&mut nodes[HOST].core, &group);
        let digits = issue_short(&mut nodes[NEW], &mut Disk::default());
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let mut signed = [Vec::new(), Vec::new()];
        for _ in 0..MOST_ROUNDS {
            for (node, (private, _)) in keys.iter().enumerate() {
                store_all(&mut nodes[node]);
                signed[node].extend(sign_requests(&mut nodes[node], private));
            }
            let messages = sent(&mut nodes);
            deliver_all(&mut nodes, &messages);
        }
        let mut of_new = vec![MessageKind::ShortCodeAnnouncement, MessageKind::ShortCodeDeviceAnnouncement];
        if counts_in_a_row(suite) {
            of_new.push(MessageKind::ShortCodeDeviceConfirmation);
        }
        of_new.push(MessageKind::AddressedSessionAnnouncement);
        assert_eq!(signed[NEW], of_new);
        signed[HOST].retain(|kind| *kind != MessageKind::GroupStateCertificate);
        assert_eq!(
            signed[HOST],
            [
                MessageKind::SessionAnnouncement,
                MessageKind::ShortCodeHostAnnouncement,
                MessageKind::AddressedSessionAnnouncement,
            ]
        );
        assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, nodes[NEW].device());
        assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
    }
}

#[test]
fn an_announcement_that_comes_again_after_the_packet_of_the_device_is_not_answered() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let (announcement, _) = round(&mut nodes, &mut disk, NEW, MessageKind::ShortCodeDeviceAnnouncement);
        assert_eq!(pass(&mut nodes, &announcement), Ok(()));
        let (packet, _) = round(&mut nodes, &mut disk, NEW, MessageKind::Packet);
        assert_eq!(pass(&mut nodes, &packet), Ok(()));
        // The record of the admission request is not written yet, and the exchange not over.
        collect(&mut nodes);
        assert!(nodes[HOST].core.exchange_slots().any(|slot| nodes[HOST].core.exchange(slot).is_some()));
        assert_eq!(pass(&mut nodes, &announcement), Err(Rule::Once));
        assert!(collect(&mut nodes).iter().all(|message| message.from != HOST));
    }
}

#[test]
fn a_confirmation_that_no_device_signed_ends_the_attempt_of_the_address_it_came_from_alone() {
    let Some(suite) = sespake() else { return };
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, digits) = several(suite, &mut memories);
    for digits in &digits {
        type_code(&mut nodes[HOST], digits);
    }
    let [of_new, of_other] = [NEW, OTHER].map(|new| {
        let announcement = announcement_of(&mut nodes, new, START);
        assert_eq!(give(&mut nodes, &announcement, HOST, START), Ok(()));
        // The announcement of the host, that of the device and the tag of the host.
        for (from, to) in [(HOST, new), (new, HOST), (HOST, new)] {
            let message = next_of(&mut nodes, from);
            assert_eq!(give(&mut nodes, &message, to, START), Ok(()));
        }
        let confirmation = next_of(&mut nodes, new);
        assert_eq!(kind_of(&confirmation.bytes), MessageKind::ShortCodeDeviceConfirmation);
        confirmation
    });
    // From the address of no device that tries a code it ends no attempt.
    let forged = changed_at_end(&of_other);
    let elsewhere = TransportAddress::new(b"elsewhere").unwrap();
    let length = u64::try_from(forged.bytes.len()).unwrap();
    let host = &mut nodes[HOST].core;
    assert_eq!(host.receive(START, &elsewhere, length, 0, &forged.bytes), Err(Status::Discarded));
    assert_eq!(super::unit_pipes_support::discarded_by(host), Rule::Signature);
    let trying = |core: &super::Core<'_>| core.exchange_slots().filter(|slot| core.exchange(*slot).is_some()).count();
    assert_eq!(trying(host), digits.len());
    assert_eq!(give(&mut nodes, &forged, HOST, START), Err(Rule::Signature));
    assert_eq!(trying(&nodes[HOST].core), digits.len() - 1);
    // The attempt of the other device goes on, and no exchange waits for the confirmation of this one.
    assert_eq!(give(&mut nodes, &of_new, HOST, START), Ok(()));
    assert_eq!(give(&mut nodes, &of_other, HOST, START), Err(Rule::BootstrappingCode));
}

#[test]
fn a_device_silent_since_it_tried_a_short_code_gives_its_place_for_a_request_to_another() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), THREE);
        let (mut nodes, digits) = several(suite, &mut memories);
        type_code(&mut nodes[HOST], &digits[0]);
        // One place for a request is left.
        nodes[HOST].core.request_table = core::mem::take(&mut nodes[HOST].core.request_table).split_at_mut(1).0;
        let first = announcement_of(&mut nodes, NEW, START);
        assert_eq!(give(&mut nodes, &first, HOST, START), Ok(()));
        next_of(&mut nodes, HOST);
        let second = announcement_of(&mut nodes, OTHER, START);
        // The only code is in an exchange; another code would lead to a request that has no place.
        assert_eq!(give(&mut nodes, &second, HOST, START), Err(Rule::Once), "{suite:?}");
        type_code(&mut nodes[HOST], &digits[1]);
        assert_eq!(give(&mut nodes, &second, HOST, START + ABANDONED_AFTER - 1), Err(Rule::Capacity), "{suite:?}");
        let later = START + ABANDONED_AFTER;
        assert_eq!(give(&mut nodes, &second, HOST, later), Ok(()), "{suite:?}");
        let core = &nodes[HOST].core;
        let devices: Vec<_> =
            core.exchange_slots().filter_map(|slot| core.exchange(slot)).map(|exchange| exchange.device).collect();
        assert_eq!(devices, [nodes[OTHER].device()], "{suite:?}: the exchange of the silent one has ended");
        assert_eq!(give(&mut nodes, &first, HOST, later), Err(Rule::Capacity), "{suite:?}");
    }
}

#[test]
fn a_confirmation_that_comes_again_while_the_answer_to_it_waits_for_a_signature_is_one_taken_before() {
    let Some(suite) = sespake() else { return };
    let crypto = suite_crypto(suite).unwrap();
    let (private, public) = key_pair_from(crypto, Signer::Device, FIRST_KEY_BYTES[NEW]);
    for cancelled in [false, true] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut outside = Memory::new(&external_bootstrap_config(), 0);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        nodes[NEW].core = external_core_of(suite, &mut outside, external_bootstrap_config(), &public);
        nodes[NEW].public.clone_from(&public);
        let digits = issue_short(&mut nodes[NEW], &mut Disk::default());
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        let mut confirmation = None;
        for _ in 0..MOST_ROUNDS {
            store_all(&mut nodes[HOST]);
            store_all(&mut nodes[NEW]);
            sign_requests(&mut nodes[NEW], &private);
            let messages = sent(&mut nodes);
            deliver_all(&mut nodes, &messages);
            confirmation =
                messages.into_iter().find(|message| kind_of(&message.bytes) == MessageKind::ShortCodeConfirmation);
            if confirmation.is_some() {
                break;
            }
        }
        let confirmation = confirmation.unwrap();
        assert_eq!(give(&mut nodes, &confirmation, NEW, START), Err(Rule::Once), "its signature is not asked for yet");
        store_all(&mut nodes[NEW]);
        let request = nodes[NEW].core.poll_signature_request().unwrap().unwrap();
        assert_eq!(request.message_kind, MessageKind::ShortCodeDeviceConfirmation);
        let request_id = request.request_id;
        if cancelled {
            nodes[NEW].core.cancel_signature_request(request_id).unwrap();
        }
        assert_eq!(give(&mut nodes, &confirmation, NEW, START), Err(Rule::Once), "cancelled: {cancelled}");
    }
}
