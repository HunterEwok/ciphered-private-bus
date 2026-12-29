// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A new device on a transport that loses any one message, from its code until it follows the group as a
//! group member: whichever is lost, the device gets there with the next certificate at the latest, and after
//! an addressed session announcement, which each side makes once for a pipe, with the next session of the
//! host (format 7.1, 7.2, 8.4 to 8.6, 9.6, 9.7, 9.9, 9.13; RFC 9147, Section 5.8.2).

// The signatures of 0x0002 are too slow for so many runs, and the rules are the same in every suite.
#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::Role;
use super::session::{MILLISECONDS_PER_SECOND, SIGNING_KEY_OWNER};
use super::unit_bootstrap_managed::{config, created_group, request_number, stands};
use super::unit_bootstrap_support::{HOST, HOST_LINE, NEW, PROPOSED_NAME, comes_to, issue, kind_of, start};
use super::unit_manage_support::{NEW_LIFETIME, OwnerKeys, Storage};
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::START;
use super::unit_support::{Memory, first_suite};
use crate::codec::{FIRST_EPOCH, FIRST_GROUP_STATE_NUMBER, MIN_PBKDF_ITERATIONS, MessageKind};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// More rounds of messages than any run needs.
const MOST_ROUNDS: usize = 400;
/// How long a code and the window for it stay open, in seconds.
const OPEN_SECONDS: u32 = 600;
/// Within this time after a step every message lost has gone again, in milliseconds.
const REPEATS_TIME: u64 = 30 * MILLISECONDS_PER_SECOND;
/// The display name the group owner gives the device.
const GIVEN_NAME: &[u8] = b"lamp";

/// A pair whose transport loses one message.
struct Pair<'n, 'm> {
    nodes: &'n mut [Node<'m>],
    storages: &'n mut [Storage],
    keys: &'n OwnerKeys,
    /// The time.
    now: u64,
    /// The messages passed so far.
    passed: usize,
    /// The position of the message lost; none if past the last.
    lost: usize,
    /// The kind of the message lost, once it is.
    lost_kind: Option<MessageKind>,
}

impl Pair<'_, '_> {
    /// Passes messages, writes records and lets time pass, up to `time` from now.
    fn go_on(&mut self, time: u64) {
        let end = self.now.checked_add(time).unwrap();
        for _ in 0..MOST_ROUNDS {
            for (node, storage) in self.nodes.iter_mut().zip(self.storages.iter_mut()) {
                storage.store_all(node);
            }
            let messages = collect(self.nodes);
            for message in &messages {
                let is_lost = self.passed == self.lost;
                if is_lost {
                    self.lost_kind = Some(kind_of(&message.bytes));
                }
                self.passed = self.passed.checked_add(1).unwrap();
                for to in 0..self.nodes.len() {
                    if !is_lost && comes_to(self.nodes, message, to) {
                        let length = u64::try_from(message.bytes.len()).unwrap();
                        let from = self.nodes[message.from].address;
                        let taken = self.nodes[to].core.receive(self.now, &from, length, 0, &message.bytes);
                        assert!(matches!(taken, Ok(()) | Err(Status::Discarded)), "{taken:?}");
                    }
                }
            }
            if !messages.is_empty() {
                continue;
            }
            let next = self.nodes.iter_mut().filter_map(|node| node.core.poll_deadline().unwrap()).min();
            let Some(next) = next.filter(|next| *next <= end) else {
                self.now = end;
                return;
            };
            self.now = self.now.max(next);
            for node in self.nodes.iter_mut() {
                node.core.handle_timeout(self.now).unwrap();
            }
        }
        panic!("messages without end");
    }

    /// Has the group owner approve a group state on the host, with the device in it if it is `admitted` now.
    fn approve(&mut self, admitted: bool) {
        let number = admitted.then(|| request_number(self.nodes, NEW));
        let host = &mut self.nodes[HOST];
        host.core.draft_begin().unwrap();
        if let Some(number) = number {
            let line = host.core.draft_add_member(Some(&number), GIVEN_NAME).unwrap();
            host.core.draft_set_permissions(line.get(), HOST_LINE.get(), 1, true).unwrap();
        }
        host.core.approve_draft(self.now, &self.keys.owner_of(&host.core)).unwrap();
        assert_eq!(self.keys.answer(&mut host.core), [(MessageKind::GroupState, SIGNING_KEY_OWNER)]);
        self.go_on(REPEATS_TIME);
        // The next certificate, as each session lifetime brings one.
        self.nodes[HOST].core.certify_group_state(self.now).unwrap();
        self.go_on(REPEATS_TIME);
    }
}

/// Bootstraps the new device with a short code if `short`, or one of the host, admits it and approves another
/// group state, with the message at `lost` lost; how many messages went.
fn run(memories: &mut [Memory], short: bool, lost: usize) -> usize {
    let keys = OwnerKeys::new();
    let (mut nodes, mut storages) = created_group(memories, &keys);
    if short {
        let mut digits = vec![0; first_suite().lengths().short_code_digits.unwrap()];
        nodes[NEW].core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits).unwrap();
        storages[NEW].store_all(&mut nodes[NEW]);
        nodes[HOST].core.enter_short_code(START, OPEN_SECONDS, &digits).unwrap();
        nodes[NEW].core.open_short_code_window(START, OPEN_SECONDS, PROPOSED_NAME).unwrap();
    } else {
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
    }
    let mut pair =
        Pair { nodes: &mut nodes, storages: &mut storages, keys: &keys, now: START, passed: 0, lost, lost_kind: None };
    pair.go_on(REPEATS_TIME);
    assert!(pair.nodes[NEW].core.is_bootstrapped(), "message {lost} lost, short code: {short}");
    let mut number = FIRST_GROUP_STATE_NUMBER;
    for admitted in [true, false] {
        pair.approve(admitted);
        if admitted && pair.lost_kind == Some(MessageKind::AddressedSessionAnnouncement) {
            assert_eq!(pair.nodes[NEW].core.state().role, Role::NewDevice, "message {lost} lost, short code: {short}");
            // The host has begun its next session once this one has lasted as long as it may.
            pair.go_on(u64::from(NEW_LIFETIME).checked_mul(MILLISECONDS_PER_SECOND).unwrap());
        }
        number = number.plus(1);
        let what = format!("message {lost} lost, short code: {short}, group state {number:?}");
        assert_eq!(stands(&pair.nodes[NEW]), (Role::Member, FIRST_EPOCH, Some(number)), "{what}");
        assert!(pair.nodes.iter().all(|node| node.core.state().ready), "{what}");
    }
    let passed = pair.passed;
    let peer = nodes[HOST].core.peer_table.iter().find_map(|entry| entry.peer.as_ref()).unwrap();
    assert_eq!((peer.unnamed_from, peer.update_owed), (None, None), "message {lost} lost, short code: {short}");
    passed
}

#[test]
fn whichever_message_is_lost_the_new_device_becomes_a_group_member_and_follows() {
    for short in [false, true] {
        if short && first_suite().lengths().short_code_digits.is_none() {
            continue;
        }
        let messages = run(&mut memories(&config(), PAIR), short, usize::MAX);
        for lost in 0..messages {
            run(&mut memories(&config(), PAIR), short, lost);
        }
    }
}
