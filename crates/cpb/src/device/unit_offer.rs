// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of each check of an offered group state (format 6.7, 7.4, 9.7): an offer that
//! breaks one check, and only that one, is discarded with the name of that check and writes
//! nothing.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::Rule;
use super::unit_chain::host_line_with;
use super::unit_group_support::EPOCH_STEP;
use super::unit_packets_support::device_private;
use super::unit_pipes_support::*;
use super::unit_session_support::join;
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, host_line_of_lines, members_behind, number_and_ready, numbered,
    sealed_between, settle_apart, update_with,
};
use super::unit_support::*;
use crate::codec::{LineIndex, Number};
use crate::status::Status;

/// A bit flipped in the last byte of an encoded line: a byte of the path of its proof.
const FLIPPED_BIT: u8 = 1;
/// The group state number after [`LATER`].
const AHEAD: Number = LATER.plus(1);
/// The lines a group state is counted longer by.
const ONE_LINE: u16 = 1;
/// A display name no line of the group of the tests has.
const OTHER_NAME: &[u8] = b"another device";

/// `bytes` with a bit of its last byte flipped.
fn last_flipped(bytes: &[u8]) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    *flipped.last_mut().unwrap() ^= FLIPPED_BIT;
    flipped
}

/// Gives the `HostLine` `message` to the first group member and checks that it is discarded by
/// `rule` and writes nothing.
fn assert_host_line_refused(nodes: &mut [Node<'_>], message: &[u8], rule: Rule) {
    assert_eq!(give(&mut nodes[FIRST].core, &anyone(), message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), rule);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "a refused offer writes nothing");
}

#[test]
fn a_host_line_of_another_epoch_or_another_group_state_under_the_number_held_is_refused() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = members_behind(&mut memories);
    let own = LineIndex::at(FIRST).unwrap();

    // A group state of the next epoch, signed with the owner key over its own Group.
    let mut next_epoch = group_of(&nodes, HOST_LINE);
    next_epoch.epoch = next_epoch.epoch.checked_add(EPOCH_STEP).unwrap();
    let next_epoch = numbered(next_epoch, LATER);
    let message =
        host_line_of_lines(&next_epoch, &next_epoch.proven_line(next_epoch.host), &next_epoch.proven_line(own));
    assert_host_line_refused(&mut nodes, &message, Rule::Epoch);

    // Another group state signed under the number the member holds (goal 2).
    let mut conflicting = group_of(&nodes, HOST_LINE);
    conflicting.lines[SECOND].name = OTHER_NAME.to_vec();
    let conflicting = numbered(conflicting, EARLIER);
    let message =
        host_line_of_lines(&conflicting, &conflicting.proven_line(conflicting.host), &conflicting.proven_line(own));
    assert_host_line_refused(&mut nodes, &message, Rule::ConflictingGroupState);
    // The group state it holds changes nothing either, under its own name.
    let held = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let message = host_line_of_lines(&held, &held.proven_line(held.host), &held.proven_line(own));
    assert_host_line_refused(&mut nodes, &message, Rule::GroupStateNumber);
}

#[test]
fn a_host_line_whose_lines_do_not_lead_to_its_group_state_is_refused() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let own = LineIndex::at(FIRST).unwrap();
    let second = LineIndex::at(SECOND).unwrap();
    let (host_bytes, own_bytes) = (later.proven_line(later.host), later.proven_line(own));

    // A line that may be a host's, proven at another index than the host's.
    let mut bare = group_of(&nodes, HOST_LINE);
    bare.lines[SECOND].permissions.clear();
    let bare = numbered(bare, LATER);
    let message = host_line_of_lines(&bare, &bare.proven_line(second), &bare.proven_line(own));
    assert_host_line_refused(&mut nodes, &message, Rule::Host);

    // Another device as the host of the epoch, the member itself or a third one.
    for host in [own, second] {
        let other_host = numbered(group_of(&nodes, host), LATER);
        let message = host_line_of_lines(&other_host, &other_host.proven_line(host), &other_host.proven_line(own));
        assert_host_line_refused(&mut nodes, &message, Rule::OtherHostInEpoch);
    }

    // The host's line or the own line with a path that does not lead to the root.
    let message = host_line_of_lines(&later, &last_flipped(&host_bytes), &own_bytes);
    assert_host_line_refused(&mut nodes, &message, Rule::InclusionProof);
    let message = host_line_of_lines(&later, &host_bytes, &last_flipped(&own_bytes));
    assert_host_line_refused(&mut nodes, &message, Rule::InclusionProof);

    // The offer that breaks none is taken.
    let message = host_line_of_lines(&later, &host_bytes, &own_bytes);
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST).0, Some(LATER));
}

#[test]
fn a_host_line_proven_for_another_line_count_is_refused() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    let own = LineIndex::at(FIRST).unwrap();
    let own_bytes = later.proven_line(own);

    // The same lines under the same root, whose number the group owner signed as one more.
    let mut miscounted = later.clone();
    miscounted.line_count_override = Some(later.line_count().checked_add(ONE_LINE).unwrap());
    let miscounted = numbered(miscounted, LATER);
    let message = host_line_of_lines(&miscounted, &later.proven_line(later.host), &own_bytes);
    assert_host_line_refused(&mut nodes, &message, Rule::InclusionProof);

    // The line of the host in a group state of one line more.
    let mut longer = later.clone();
    longer.lines.push(later.lines[SECOND].clone());
    let message = host_line_of_lines(&later, &longer.proven_line(longer.host), &own_bytes);
    assert_host_line_refused(&mut nodes, &message, Rule::InclusionProof);
}

#[test]
fn a_host_line_that_makes_the_member_itself_the_host_of_the_next_epoch_is_refused() {
    let mut memories = memories(&host_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, host_config());
    let own = LineIndex::at(FIRST).unwrap();
    let held = numbered(group_of(&nodes, HOST_LINE), EARLIER).naming_recovery_key();
    join(&mut nodes[FIRST].core, &held, own);
    // It is a group state of its own epoch that a third device may be the host of then.
    for (host, refused) in [(own, true), (LineIndex::at(SECOND).unwrap(), false)] {
        let next = group_of(&nodes, host).in_next_epoch(LATER);
        let message = host_line_of_lines(&next, &next.proven_line(host), &next.proven_line(own));
        let message = host_line_with(&message, &[held.owner_key_update(&next)]);
        if refused {
            assert_host_line_refused(&mut nodes, &message, Rule::Host);
        } else {
            give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
        }
    }
}

#[test]
fn an_update_whose_certificate_is_not_of_its_group_state_or_host_is_refused_whole() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = members_behind(&mut memories);
    settle_apart(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    let ahead = numbered(later, AHEAD);
    let host_private = device_private(&nodes[HOST].core);
    let second_private = device_private(&nodes[SECOND].core);
    let offer = |change: &dyn Fn(&mut super::unit_state::UpdateParts)| {
        update_with(&host_private, &ahead, FIRST, |parts| {
            parts.number = LATER.get();
            change(parts);
        })
    };
    let refused = [
        (offer(&|parts| parts.certificate.group_state_number = LATER), Rule::GroupStateNumber),
        (
            offer(&|parts| {
                parts.certificate.recovery_key_hash = last_flipped(&parts.certificate.recovery_key_hash);
            }),
            Rule::GroupStateNumber,
        ),
        (offer(&|parts| parts.certificate.host = LineIndex::at(SECOND).unwrap()), Rule::Host),
        (offer(&|parts| parts.certificate_private.clone_from(&second_private)), Rule::Signature),
        // Another group state under the number the member holds (goal 2).
        (
            {
                let mut conflicting = group_of(&nodes, HOST_LINE);
                conflicting.lines[SECOND].name = OTHER_NAME.to_vec();
                let conflicting = numbered(conflicting, LATER);
                update_with(&host_private, &conflicting, FIRST, |parts| parts.number = LATER.get())
            },
            Rule::ConflictingGroupState,
        ),
    ];
    for (update, rule) in refused {
        let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
        assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert!(poll_record(&mut nodes[FIRST].core).is_none(), "a refused update writes nothing");
        assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    }
}
