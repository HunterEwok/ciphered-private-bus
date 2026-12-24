// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reads any bytes as a record that the store of the application gives back to a core, by the kind its
//! header names. A store can be damaged, so a record is refused and never stops the core.

#![no_main]

use std::sync::OnceLock;

use cpb::codec::REGISTERED_SUITES;
use cpb::device::config::{Config, Limits, MIN_ADDRESSES_PER_PEER, MIN_MESSAGE_PART};
use cpb::device::names::{KeyLocation, RecordKind};
use cpb::device::records::{self, RecordHeader};
use cpb::device::{bootstrap_requests, group, host, short_code_records};
use libfuzzer_sys::fuzz_target;

/// The configuration of a device that has every cipher suite; no other part of it bears on the reading.
fn config() -> &'static Config {
    static CONFIG: OnceLock<Config> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let limits = Limits {
            max_message_part: MIN_MESSAGE_PART,
            max_addresses_per_peer: MIN_ADDRESSES_PER_PEER,
            ..Limits::default()
        };
        Config::new(&REGISTERED_SUITES, limits, KeyLocation::InLibrary, 0).expect("the configuration is valid")
    })
}

/// Reads `record` as the kind its header names, once the header is checked, as a core does.
fn read(record: &[u8]) -> Option<()> {
    let header = RecordHeader::read(record)?;
    let kind = RecordKind::from_value(header.kind.into())?;
    header.check(kind).ok()?;
    let config = config();
    match kind {
        RecordKind::DeviceKey => drop(records::decode_device_key(record, config)),
        RecordKind::BootCountAndSeed => drop(records::decode_boot_count_and_seed(record)),
        RecordKind::Group => drop(group::decode_group(record, config)),
        RecordKind::GroupState => drop(group::decode_group_state(record, config)),
        RecordKind::OwnLine => drop(group::decode_own_line(record, config)),
        RecordKind::HostLine => drop(group::decode_host_line(record, config)),
        RecordKind::CertificateNumber => drop(group::decode_certificate_number(record, config)),
        RecordKind::ShownGroupState => drop(records::decode_shown_group_state(record)),
        RecordKind::Removed => drop(records::decode_removed(record)),
        RecordKind::FullGroupState => drop(host::decode_full_group_state(record, config)),
        RecordKind::GroupStateCertificate => drop(host::decode_issued_certificate(record, config)),
        RecordKind::AdmissionRequest => drop(bootstrap_requests::decode_admission_request(record, config)),
        RecordKind::ShortCodeRegistration => drop(short_code_records::decode_short_code_registration(record, config)),
        RecordKind::ShortCodeFailures => drop(short_code_records::decode_short_code_failures(record)),
        // The readers of these kinds are not public; the conformance suite gives a core such records.
        RecordKind::CopiedKeyEvidence
        | RecordKind::CopiedKeyReference
        | RecordKind::GroupClosure
        | RecordKind::OwnerKeyUpdate
        | RecordKind::OldestKeptEpoch
        | RecordKind::HostedGroup
        | RecordKind::NextOwnerKeyProof
        | RecordKind::ApprovedChange
        | RecordKind::GroupCopy => {}
    }
    Some(())
}

fuzz_target!(|input: &[u8]| {
    let _ = read(input);
});
