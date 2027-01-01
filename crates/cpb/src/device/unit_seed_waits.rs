// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages that come before the random seed of this startup is stored, and to a host whose session has no
//! record (`api.md` 2.5, 5.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::names::{RecordKind, Rule};
use super::unit_bootstrap_support::*;
use super::unit_pipes_support::{Node, collect, discarded_by, from_node, give_to, memories};
use super::unit_session_support::START;
use super::unit_support::{Memory, poll_record};
use crate::codec::{MessageKind, Number};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The group state of the host when it bootstraps the device.
const SHOWN: Number = Number::of(2);
/// The code of the platform for a write that failed.
const PLATFORM_CODE: i32 = 28;

/// What became of the record of the boot count and the random seed of a session.
#[derive(Clone, Copy, Debug)]
enum SeedRecord {
    /// The application has not confirmed it yet.
    Waits,
    /// Its write failed.
    Failed,
}

/// Confirms the one record that waits in `node`, that of a boot count and a random seed, as not written.
fn fail_seed_record(node: &mut Node<'_>) {
    let polled = poll_record(&mut node.core).unwrap();
    assert_eq!(polled.kind, RecordKind::BootCountAndSeed);
    node.core.confirm_store(polled.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    assert!(poll_record(&mut node.core).is_none());
}

/// A host started again whose record of the boot count and the random seed of its session is `record`, and the
/// device it bootstrapped before; with them the announcement of a later session of that device.
fn host_without_stored_seed<'m>(
    memories: &'m mut [Memory],
    again: &'m mut Memory,
    record: SeedRecord,
) -> (Vec<Node<'m>>, Vec<Disk>, Vec<u8>) {
    let (mut nodes, mut disks, _) = pair_on_disks(memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    nodes[HOST] = disks[HOST].restart(again, &nodes[HOST]);
    nodes[HOST].core.start_session(START).unwrap();
    if matches!(record, SeedRecord::Failed) {
        fail_seed_record(&mut nodes[HOST]);
    }
    nodes[NEW].core.start_session(START).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let announcement = from_node(&collect(&mut nodes), NEW);
    (nodes, disks, announcement)
}

#[test]
fn an_announcement_taken_before_the_seed_of_this_startup_is_stored_waits_for_it() {
    for record in [SeedRecord::Waits, SeedRecord::Failed] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, announcement) = host_without_stored_seed(&mut memories, &mut again, record);
        let before = nodes[HOST].core.peer_count();
        // The trial encapsulation to the session public key needs a random value.
        assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement), Err(Status::SeedNotStored), "{record:?}");
        assert_eq!(nodes[HOST].core.peer_count(), before, "{record:?}");
        // One record of the seed waits, and with it stored the same message is taken.
        assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed], "{record:?}");
        assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement), Ok(()), "{record:?}");
        assert_eq!(nodes[HOST].core.peer_count(), before + 1, "{record:?}");
    }
}

#[test]
fn a_code_asked_for_with_too_little_room_takes_no_random_byte() {
    for record in [SeedRecord::Waits, SeedRecord::Failed] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = host_without_stored_seed(&mut memories, &mut again, record);
        let length = nodes[HOST].core.issued_code_length(false).unwrap();
        let mut code = vec![0; length];
        // The room is checked before the code is made, as an application that asks for the length
        // first expects: without a stored seed the answer is that of a core that has one.
        for room in [0, length - 1] {
            let issued = nodes[HOST].core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code[..room]);
            assert_eq!(issued, Err(Status::BufferTooSmall), "{record:?} {room}");
        }
        // With room for it the code waits for the seed.
        let issued = nodes[HOST].core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code);
        assert_eq!(issued, Err(Status::SeedNotStored), "{record:?}");
        assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed], "{record:?}");
        let issued = nodes[HOST].core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code);
        assert_eq!(issued.map(|(written, _)| written), Ok(length), "{record:?}");
    }
}

#[test]
fn a_session_whose_record_is_stored_after_the_seed_was_erased_is_announced_with_a_new_seed() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    // Two sessions begin before the record of the first is confirmed: both records hold the seed of this
    // startup, and the write of the first fails. The second is lent once the first is confirmed.
    nodes[HOST].core.start_session(START).unwrap();
    nodes[HOST].core.start_session(START).unwrap();
    let first = poll_record(&mut nodes[HOST].core).unwrap();
    assert!(poll_record(&mut nodes[HOST].core).is_none());
    nodes[HOST].core.confirm_store(first.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    let second = poll_record(&mut nodes[HOST].core).unwrap();
    assert_eq!([first.kind, second.kind], [RecordKind::BootCountAndSeed; 2]);
    nodes[HOST].core.confirm_store(second.store_id, Status::Ok.value(), 0).unwrap();
    disks[HOST].apply(second);
    // Room for the event of the session, which the request given back at the start took.
    nodes[HOST].take_events();
    // The session is not announced with a seed that is not stored: a new one is made and written first.
    assert_eq!(collect(&mut nodes).len(), 0);
    assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed]);
    let announced = collect(&mut nodes);
    assert_eq!(announced.iter().map(|message| message.from).collect::<Vec<_>>(), [HOST]);
    // The wait is no failure of the core: the log holds the write that failed alone.
    let logged = core::iter::from_fn(|| nodes[HOST].core.poll_log().unwrap()).map(|record| record.status);
    let failed: Vec<Status> = logged.filter(|status| *status != Status::Ok).collect();
    assert_eq!(failed, [Status::StorageFailed]);
}

#[test]
fn a_host_without_a_session_discards_the_answer_to_an_exchange_of_the_session_that_ended() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let (answer, _) = round_with(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    // The next session of the host ends the exchange, and the write of its record fails: the host has no
    // session the answer could be for.
    nodes[HOST].core.start_session(START).unwrap();
    fail_seed_record(&mut nodes[HOST]);
    assert_eq!(give_to(&mut nodes, HOST, NEW, &answer.bytes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::BootstrappingCode);
}

/// Gives the host of `nodes`, the write of whose session's record failed, the announcement `announcement` of a
/// new device: it discards it, changes nothing and asks for no record, also as time passes.
fn refused_without_a_session(nodes: &mut [Node<'_>], announcement: &[u8]) {
    let codes = |host: &Node<'_>| host.core.code_table.iter().filter(|slot| !slot.is_free()).count();
    let before = codes(&nodes[HOST]);
    for _ in [NEW; 2] {
        assert_eq!(give_to(nodes, HOST, NEW, announcement), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[HOST].core), Rule::None);
        assert!(poll_record(&mut nodes[HOST].core).is_none());
        nodes[HOST].core.handle_timeout(START).unwrap();
    }
    assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
    assert_eq!((before, codes(&nodes[HOST])), (1, 1), "the code stays open");
}

#[test]
fn a_host_without_a_session_takes_no_new_device_until_the_next_one_begins() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    nodes[HOST].core.start_session(START).unwrap();
    fail_seed_record(&mut nodes[HOST]);
    refused_without_a_session(&mut nodes, &announcement.bytes);
    // Its next session answers the same announcement.
    nodes[HOST].core.start_session(START).unwrap();
    assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed]);
    collect(&mut nodes);
    assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
    message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement);
}

/// The same on a host that takes short bootstrapping codes, in the cipher suites that have them.
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
mod with_short_codes {
    use super::*;
    use crate::device::unit_short_code_support::{
        issue_short, open_window, pass, sespake, type_code, typed_pair, until,
    };

    #[test]
    fn a_host_without_a_session_discards_the_confirmation_of_a_short_code_exchange() {
        let Some(suite) = sespake() else { return };
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disk, _, _) = typed_pair(suite, &mut memories);
        let confirmation = until(&mut nodes, &mut disk, MessageKind::ShortCodeDeviceConfirmation);
        nodes[HOST].core.start_session(START).unwrap();
        fail_seed_record(&mut nodes[HOST]);
        assert_eq!(pass(&mut nodes, &confirmation), Err(Rule::Addressee));
    }

    /// A host started again whose record of the boot count and the random seed of its session is `record`, with
    /// the short code of the new device typed; and the announcement of that device.
    fn typed_without_stored_seed<'m>(
        memories: &'m mut [Memory],
        again: &'m mut Memory,
        record: SeedRecord,
    ) -> (Vec<Node<'m>>, Vec<Disk>, Vec<u8>) {
        let (mut nodes, mut disks, _) = pair_on_disks(memories, SHOWN);
        let digits = issue_short(&mut nodes[NEW], &mut disks[NEW]);
        nodes[HOST] = disks[HOST].restart(again, &nodes[HOST]);
        nodes[HOST].core.start_session(START).unwrap();
        if matches!(record, SeedRecord::Failed) {
            fail_seed_record(&mut nodes[HOST]);
        }
        type_code(&mut nodes[HOST], &digits);
        open_window(&mut nodes[NEW]);
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        let announcement = from_node(&collect(&mut nodes), NEW);
        assert_eq!(kind_of(&announcement), MessageKind::ShortCodeAnnouncement, "{record:?}");
        (nodes, disks, announcement)
    }

    #[test]
    fn a_short_code_announcement_taken_before_the_seed_of_this_startup_is_stored_waits_for_it() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, announcement) =
            typed_without_stored_seed(&mut memories, &mut again, SeedRecord::Waits);
        // The share of the host needs a random value.
        assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement), Err(Status::SeedNotStored));
        assert!(nodes[HOST].core.exchange_slots().all(|slot| nodes[HOST].core.exchange(slot).is_none()));
        assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed]);
        assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement), Ok(()));
    }

    #[test]
    fn a_host_without_a_session_takes_no_new_device_with_a_short_code_until_the_next_one_begins() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, announcement) =
            typed_without_stored_seed(&mut memories, &mut again, SeedRecord::Failed);
        refused_without_a_session(&mut nodes, &announcement);
        nodes[HOST].core.start_session(START).unwrap();
        assert_eq!(store_on(&mut nodes[HOST], &mut disks[HOST]), [RecordKind::BootCountAndSeed]);
        collect(&mut nodes);
        assert_eq!(give_to(&mut nodes, HOST, NEW, &announcement), Ok(()));
        until(&mut nodes, &mut disks[NEW], MessageKind::ShortCodeHostAnnouncement);
    }
}
