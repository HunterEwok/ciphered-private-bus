// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of sessions: cores of real devices in one test group, and the messages
//! they give to send.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::Config;
use super::names::{KeyLocation, RecordKind};
use super::transmit::Destination;
use super::unit_group_support::TestGroup;
use super::unit_support::*;
use crate::codec::{CipherSuite, LineIndex};

/// A byte of the application's random source in the tests of sessions.
pub(super) const SESSION_ENTROPY_BYTE: u8 = 0x5E;
/// A byte the memory of the cores is filled with.
pub(super) const SESSION_FILL_BYTE: u8 = 0xAB;
/// The time at which the tests start the sessions, in milliseconds.
pub(super) const START: u64 = 10_000;
/// Parts of a record given back.
pub(super) const SESSION_LOAD_PART: usize = 29;

/// A core of a device with its device key made in the library and stored; its public key.
pub(super) fn keyed_core(memory: &mut Memory, config: Config) -> (Core<'_>, Vec<u8>) {
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    assert!(core.generate_device_key(suite).is_err(), "the seed of the startup is stored first");
    store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    take_records_again(&mut core);
    store_next(&mut core);
    let public = core.device_public_key().unwrap().to_vec();
    (core, public)
}

/// A core of a device whose device key is held outside the library, with the public key `public`.
pub(super) fn external_core<'m>(memory: &'m mut Memory, config: Config, public: &[u8]) -> Core<'m> {
    external_core_of(first_suite(), memory, config, public)
}

/// The same with a device key of `suite`.
pub(super) fn external_core_of<'m>(
    suite: CipherSuite,
    memory: &'m mut Memory,
    config: Config,
    public: &[u8],
) -> Core<'m> {
    assert_eq!(config.device_key_location(), KeyLocation::External);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    core.set_external_device_key(u32::from(suite.value()), public).unwrap();
    take_records_again(&mut core);
    store_next(&mut core);
    core
}

/// Gives `core` the records of line `index` of `group`, starts its session at [`START`] and
/// confirms the record of its boot count. The records of the seed come with it when the startup
/// has made no seed yet.
pub(super) fn join(core: &mut Core<'_>, group: &TestGroup, index: LineIndex) {
    for (kind, bytes) in group.member_records(index) {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(core);
}

/// Gives `core` the records of the host of `group` that holds its full group state, starts its
/// session at [`START`] and confirms the records waiting.
pub(super) fn join_as_host(core: &mut Core<'_>, group: &TestGroup) {
    for (kind, bytes) in group.host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_records(core);
}

/// Gives `core` the records of the host of `group` that holds its full group state and starts its
/// session at [`START`]; its first certificate is dropped with its record, so that it issues none
/// and the tests give the certificates they need.
pub(super) fn join_as_uncertified_host(core: &mut Core<'_>, group: &TestGroup) {
    for (kind, bytes) in group.host_records() {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    while let Some(polled) = poll_record(core) {
        let result = match polled.kind {
            RecordKind::GroupStateCertificate => crate::status::Status::StorageFailed,
            _ => crate::status::Status::Ok,
        };
        core.confirm_store(polled.store_id, result.value(), 0).unwrap();
    }
    core.hosted.as_mut().unwrap().signed = None;
}

/// Polls and confirms every record waiting.
pub(super) fn confirm_records(core: &mut Core<'_>) {
    while let Some(polled) = poll_record(core) {
        assert!(matches!(
            polled.kind,
            RecordKind::BootCountAndSeed
                | RecordKind::DeviceKey
                | RecordKind::CertificateNumber
                | RecordKind::GroupStateCertificate
        ));
        core.confirm_store(polled.store_id, crate::status::Status::Ok.value(), 0).unwrap();
    }
}

/// One message polled whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Sent {
    pub(super) destination: Destination,
    pub(super) bytes: Vec<u8>,
}

/// Polls the parts of the next message and checks that they come in order, none longer than the
/// limit, each with the same length of the whole; `None` if none waits.
pub(super) fn poll_message(core: &mut Core<'_>) -> Option<Sent> {
    let most = usize::try_from(core.config().limits().max_message_part).unwrap();
    let first = in_a_row(core.poll_transmit().unwrap())?;
    assert_eq!(first.offset, 0);
    assert!(!first.part.is_empty() && first.part.len() <= most);
    let length = usize::try_from(first.message_length).unwrap();
    let mut sent = Sent { destination: first.destination, bytes: first.part.to_vec() };
    while sent.bytes.len() < length {
        let part = core.poll_transmit().unwrap().unwrap();
        assert_eq!(part.destination, sent.destination);
        assert_eq!(usize::try_from(part.offset).unwrap(), sent.bytes.len());
        assert_eq!(usize::try_from(part.message_length).unwrap(), length);
        assert!(!part.part.is_empty() && part.part.len() <= most);
        sent.bytes.extend_from_slice(part.part);
    }
    Some(sent)
}

/// Every event waiting, as values of `cpb_event_kind`.
pub(super) fn event_kinds(core: &mut Core<'_>) -> Vec<u32> {
    core::iter::from_fn(|| in_a_row(core.poll_event().unwrap())).map(|(event, _)| event.kind()).collect()
}
