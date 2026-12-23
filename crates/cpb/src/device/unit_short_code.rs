// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping by a short bootstrapping code between two cores, with SPAKE2+ and with SESPAKE (format 8.6;
//! C.3, rows of the new device and of the host).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::bootstrap_codes::CodeCloseReason;
use super::bootstrap_exchange::OWN_EXCHANGE;
use super::events::Event;
use super::names::{RecordKind, Role, Rule, StoreOperation};
use super::short_code_device::WindowCloseReason;
use super::short_code_exchange::{
    announcement_length, confirmation_length, device_message_length, host_announcement_length,
};
use super::short_code_records::{ShortCodeFailures, counts_in_a_row, decode_short_code_failures};
use super::transmit::Destination;
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::memories;
use super::unit_short_code_support::*;
use crate::codec::MessageKind;

/// A host and one new device.
const PAIR: usize = 2;

#[test]
fn a_new_device_is_bootstrapped_with_the_digits_a_person_typed() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, code_id) = typed_pair(suite, &mut memories);

        // The new device announces itself to every device; the host answers the address of the announcement.
        let first = next_message(&mut nodes, &mut disk);
        assert_eq!((first.from, first.destination), (NEW, Destination::AllDevices));
        assert_eq!(kind_of(&first.bytes), MessageKind::ShortCodeAnnouncement);
        assert_eq!(first.bytes.len(), announcement_length(suite));
        assert_eq!(pass(&mut nodes, &first), Ok(()));
        let second = next_message(&mut nodes, &mut disk);
        assert_eq!((second.from, kind_of(&second.bytes)), (HOST, MessageKind::ShortCodeHostAnnouncement));
        assert_eq!(second.destination, Destination::Reply { address: nodes[NEW].address });
        assert_eq!(second.bytes.len(), host_announcement_length(suite));
        assert_eq!(pass(&mut nodes, &second), Ok(()));

        // It counts the attempt in nonvolatile memory before it answers.
        assert!(super::unit_pipes_support::collect(&mut nodes).is_empty());
        let counted = record_of(&mut nodes[NEW], RecordKind::ShortCodeFailures);
        assert_eq!((counted.index, counted.secret, counted.operation), (0, false, StoreOperation::Write));
        assert_eq!(decode_short_code_failures(&counted.bytes), Ok(all_in_a_row(suite, 1)));
        assert!(super::unit_pipes_support::collect(&mut nodes).is_empty());
        nodes[NEW].core.confirm_store(counted.store_id, crate::status::Status::Ok.value(), 0).unwrap();
        disk.apply(counted);
        let third = next_message(&mut nodes, &mut disk);
        assert_eq!((third.from, kind_of(&third.bytes)), (NEW, MessageKind::ShortCodeDeviceAnnouncement));
        assert_eq!(third.destination, Destination::Reply { address: nodes[HOST].address });
        assert!(third.bytes.len() <= device_message_length(suite));
        assert_eq!(pass(&mut nodes, &third), Ok(()));

        // The confirmation of the host; with SPAKE2+ the bootstrap packet goes with it, and with SESPAKE it
        // waits for the confirmation of the new device.
        let mut fourth = messages_now(&mut nodes, &mut disk);
        let confirmation = fourth.remove(0);
        assert_eq!((confirmation.from, kind_of(&confirmation.bytes)), (HOST, MessageKind::ShortCodeConfirmation));
        assert_eq!(confirmation.destination, Destination::Reply { address: nodes[NEW].address });
        assert_eq!(confirmation.bytes.len(), confirmation_length(suite));
        assert_eq!(pass(&mut nodes, &confirmation), Ok(()));
        // The count is lowered again once the tag of the host verified.
        store_to(&mut nodes[NEW], &mut disk);
        let lowered = disk.bytes_mut(RecordKind::ShortCodeFailures);
        assert_eq!(decode_short_code_failures(lowered), Ok(ShortCodeFailures::default()));
        if counts_in_a_row(suite) {
            assert!(fourth.is_empty(), "{:?}", kinds_of(&fourth));
            let fifth = next_message(&mut nodes, &mut disk);
            assert_eq!((fifth.from, kind_of(&fifth.bytes)), (NEW, MessageKind::ShortCodeDeviceConfirmation));
            assert_eq!(fifth.destination, Destination::Reply { address: nodes[HOST].address });
            assert_eq!(pass(&mut nodes, &fifth), Ok(()));
            fourth = messages_now(&mut nodes, &mut disk);
        }
        assert_eq!(kinds_of(&fourth), [MessageKind::Packet]);
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
        assert_eq!(pass(&mut nodes, &fourth[0]), Ok(()));
        store_to(&mut nodes[NEW], &mut disk);
        assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);

        // The window closes after the event of the bootstrapping, and the registration is erased.
        let (host, new) = (nodes[HOST].device(), nodes[NEW].device());
        nodes[NEW].take_events();
        let count = nodes[NEW].events.len();
        let [Event::Bootstrapped { device, code_number }, Event::ShortCodeWindowClosed { counts, reason }] =
            nodes[NEW].events[count.checked_sub(2).unwrap()..]
        else {
            panic!("{:?}", nodes[NEW].events)
        };
        assert_eq!((device, reason, counts), (host, WindowCloseReason::Succeeded, ShortCodeFailures::default()));
        assert!(nodes[NEW].core.areas.own_short_code.iter().all(|byte| *byte == 0));

        // From here on as with any code: the admission request, then the code that closed.
        let (_, discarded) = settle_all(&mut nodes);
        assert_eq!(discarded, []);
        let closed = nodes[HOST].events.iter().find_map(|event| match event {
            Event::BootstrappingCodeClosed { device, code_number, code_id, reason } => {
                Some((*device, *code_number, *code_id, *reason))
            }
            _ => None,
        });
        assert_eq!(closed, Some((new, code_number, code_id, CodeCloseReason::Used)));
        let request = nodes[HOST].core.admission_request(0).unwrap();
        assert_eq!((request.device, request.device_key), (new, &nodes[NEW].public[..]));
        assert_eq!((request.proposed_display_name, request.code_number), (PROPOSED_NAME, code_number.as_bytes()));
        for (node, other) in [(HOST, new), (NEW, host)] {
            let slot = nodes[node].core.peer_slot(other.as_bytes()).unwrap();
            assert!(nodes[node].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
            assert!(nodes[node].core.exchange_slots().all(|slot| nodes[node].core.exchange(slot).is_none()));
            assert!(nodes[node].core.areas.exchange_bytes.iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn a_wrong_code_is_counted_and_bootstraps_nobody() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        let digits = issue_short(&mut nodes[NEW], &mut disk);
        type_code(&mut nodes[HOST], &other_code(&digits));
        open_window(&mut nodes[NEW]);
        let answer = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceAnnouncement);
        if counts_in_a_row(suite) {
            // With SESPAKE the host shows its tag first, and the new device finds the code wrong.
            assert_eq!(pass(&mut nodes, &answer), Ok(()));
            let confirmation = next_message(&mut nodes, &mut disk);
            assert_eq!(pass(&mut nodes, &confirmation), Err(Rule::ShortCode));
            assert_eq!(short_code_events(&mut nodes[NEW]), [(all_in_a_row(suite, 1), None)]);
            assert!(nodes[NEW].core.exchange(OWN_EXCHANGE).is_none());
        } else {
            // With SPAKE2+ the new device shows its tag first, and the host finds the code wrong.
            assert_eq!(pass(&mut nodes, &answer), Err(Rule::ShortCode));
        }
        assert_eq!(settle_all(&mut nodes), (vec![], vec![]));
        assert!(!disk.holds(RecordKind::Group));
        assert_eq!(nodes[NEW].core.state().role, Role::Outside);
        let kept = decode_short_code_failures(disk.bytes_mut(RecordKind::ShortCodeFailures)).unwrap();
        assert_eq!(kept, all_in_a_row(suite, 1));
    }
}
