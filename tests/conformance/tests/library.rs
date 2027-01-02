// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the library says about itself (api.md 2.3, 2.7): the version of the interface it was built
//! with, and the parts of the interface its build has; a function of a part left out returns
//! `CPB_STATUS_NOT_BUILT`. One seed repeats what it does (api.md 11.3).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::core_commands::short_code_of;
use cpb_conformance::group::{
    CODE_VALID_SECONDS, GROUP_NAME, GROUP_SESSION_LIFETIME_SECONDS, HOST_NAME, begin_member_sessions,
    group_with_members, new_device,
};
use cpb_conformance::observe::{require_suites, suite_lengths, supported_suites};
use cpb_conformance::{Claim, Failure, Strength, build_features, check, library_version, status_class, status_text};
use cpb_simulator::device::Call;
use cpb_simulator::owner::OwnerKeyPair;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::Happening;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{
    CPB_API_VERSION, CPB_API_VERSION_MAJOR, CPB_API_VERSION_MAJOR_SHIFT, CPB_API_VERSION_MINOR,
    CPB_API_VERSION_MINOR_SHIFT, cpb_build_feature, cpb_cipher_suite, cpb_diagnostics_mode, cpb_error_class,
    cpb_group_state_source, cpb_key_location, cpb_record_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4c49_4252_4152_5931;
/// A value of `cpb_diagnostics_mode` the header does not name, one above the last it names.
const UNASSIGNED_DIAGNOSTICS_MODE: cpb_diagnostics_mode =
    cpb_diagnostics_mode(cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG.0 + 1);
/// A buffer with no room at all.
const NO_ROOM: usize = 0;
/// The key reference of no device.
const NO_DEVICE: [u8; 32] = [0; 32];
/// Bytes that are no bootstrapping code.
const NOT_A_CODE: [u8; 1] = [0];
/// Bytes that are no group copy.
const NOT_A_COPY: [u8; 1] = [0];
/// The first of the admission requests a host holds.
const FIRST_PLACE: u32 = 0;
/// The first line of a draft, and a count of one line.
const HOST_LINE: u16 = 0;
const ONE_LINE: u16 = 1;
/// The random bytes an owner key pair is made from here: the key signs nothing.
const OWNER_KEY_RANDOM: [u8; 32] = [1; 32];
/// A code number the host gave no code.
const NO_CODE_ID: u32 = 0;
/// The platform code of a store confirmation that reports no failure.
const NO_PLATFORM_CODE: i32 = 0;

/// Whether the build has `feature`.
const fn has(features: u32, feature: cpb_build_feature) -> bool {
    features & feature.0 != 0
}

/// Whether a function of a part returned what api.md 2.7 says for a build that has the part or not:
/// `CPB_STATUS_NOT_BUILT` exactly when the part is left out.
fn as_built(built: bool, call: Call) -> bool {
    (call.status == cpb_status::CPB_STATUS_NOT_BUILT) != built
}

/// The library states the version of the interface it was built with: its major version is the
/// one of this header, and its minor version is not below the header's, since a later minor version
/// only adds (api.md 2.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_library_states_the_version_of_its_interface() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/library.rs::the_library_states_the_version_of_its_interface";
    let world = World::new(SEED);
    let version = library_version();
    let major = version >> CPB_API_VERSION_MAJOR_SHIFT;
    let minor = (version & !(major << CPB_API_VERSION_MAJOR_SHIFT)) >> CPB_API_VERSION_MINOR_SHIFT;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.3",
        expected: "cpb_api_version gives a major version equal to CPB_API_VERSION_MAJOR and a minor version not \
                   below CPB_API_VERSION_MINOR",
        strength: Strength::Required,
    };
    let observed =
        format!("cpb_api_version {version:#x}: major {major}, minor {minor}; the header {CPB_API_VERSION:#x}");
    check(&world, claim, &observed, major == CPB_API_VERSION_MAJOR && minor >= CPB_API_VERSION_MINOR)
}

/// The build states which parts of the interface it has (api.md 2.7): hosting a group, with which the
/// group owner manages it, and private keys held in the library, with which the functions for owner
/// keys kept as bytes go. Every function of a part returns `CPB_STATUS_NOT_BUILT` exactly when the
/// build leaves the part out.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_function_of_a_part_the_build_left_out_says_so() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/library.rs::a_function_of_a_part_the_build_left_out_says_so";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let suite = suites.first().copied().unwrap_or(cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256);
    let features = build_features();
    let mut world = World::new(SEED);
    let key_built = has(features, cpb_build_feature::CPB_BUILD_FEATURE_KEY_IN_LIBRARY);
    let mut config = DeviceConfig::new(suite);
    if !key_built {
        // In such a build every key is held outside the library (api.md 2.7).
        config.device_key_location = cpb_key_location::CPB_KEY_EXTERNAL;
    }
    let device = world.add_device("device", config);
    let generated = world.prepare_device(device, Start { generate_key: Some(suite), ..Start::default() })?;
    let host_built = has(features, cpb_build_feature::CPB_BUILD_FEATURE_HOST);
    let (owner_key_made, _) = OwnerKeyPair::try_make(suite, &OWNER_KEY_RANDOM)?;
    let (made_from_seed, _) = OwnerKeyPair::from_seed(suite, &OWNER_KEY_RANDOM)?;
    let hosting = host_calls(&mut world, device, suite)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.7",
        expected: "a function of a part of the interface returns CPB_STATUS_NOT_BUILT exactly when cpb_build_features \
                   leaves that part out: every function of a host and every function of Section 8 on a core for \
                   hosting, and cpb_core_generate_device_key, cpb_make_owner_key_pair and cpb_make_owner_key_pair_from_seed for keys \
                   held in the library",
        strength: Strength::Required,
    };
    let observed = format!(
        "cpb_build_features {features:#x}; the functions of a host {}; making a device key {:?}, an owner key pair \
         {owner_key_made:?}, from a seed {made_from_seed:?}",
        described(&hosting),
        generated.status
    );
    let held = hosting.iter().all(|call| as_built(host_built, *call))
        && as_built(key_built, generated)
        && [owner_key_made, made_from_seed]
            .iter()
            .all(|status| (*status == cpb_status::CPB_STATUS_NOT_BUILT) != key_built);
    check(&world, claim, &observed, held)?;
    left_out_on_a_wiped_core_too(&mut world, TEST, device, (host_built, key_built))
}

/// Calls every function of the host part (api.md 2.7, 8) on `device`, whatever it is: in a build with
/// the part each may refuse for another reason, in one without it only for the part.
fn host_calls(world: &mut World, device: usize, suite: cpb_cipher_suite) -> Result<Vec<Call>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
    let digits = short_code_of(usize::try_from(lengths.short_code_digits).map_err(|error| error.to_string())?);
    let zeros = |length: u32| usize::try_from(length).map(|length| vec![0; length]);
    let no_key = zeros(lengths.owner_public_key).map_err(|error| error.to_string())?;
    let zero_hash = zeros(lengths.hash).map_err(|error| error.to_string())?;
    Ok(vec![
        world.suspend_member(device, &NO_DEVICE)?,
        world.cancel_suspension(device, &NO_DEVICE)?,
        world.certify_group_state(device)?,
        world.issue_bootstrapping_code(device, CODE_VALID_SECONDS, None)?.0,
        world.accept_bootstrapping_code(device, CODE_VALID_SECONDS, &NOT_A_CODE)?.0,
        world.revoke_bootstrapping_code(device, NO_CODE_ID)?,
        world.set_code_note(device, NO_CODE_ID, &NOT_A_CODE)?,
        world.enter_short_code(device, CODE_VALID_SECONDS, &digits)?.0,
        world.create_group(device, suite, &no_key, &no_key)?,
        world.take_group_copy(device, &NOT_A_COPY, NOT_A_COPY.len(), &no_key)?,
        world.admission_request(device, FIRST_PLACE)?.0,
        world.drop_admission_request(device, &zero_hash)?,
        world.draft_begin(device)?,
        world.draft_add_member(device, None, HOST_NAME)?.0,
        world.draft_remove_member(device, &NO_DEVICE)?,
        world.draft_find_member(device, &NO_DEVICE)?.0,
        world.draft_set_permissions(device, HOST_LINE, HOST_LINE, ONE_LINE, true)?,
        world.draft_set_session_lifetime(device, GROUP_SESSION_LIFETIME_SECONDS)?,
        world.draft_set_group_name(device, GROUP_NAME)?,
        world.draft_set_application_data_hash(device, &zero_hash)?,
        world.approve_draft(device, &no_key)?,
        world.shown_group_state(device, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_DRAFT)?.0,
        world.shown_line(device, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_DRAFT, HOST_LINE)?.0,
        world
            .shown_permissions(device, cpb_group_state_source::CPB_GROUP_STATE_SOURCE_DRAFT, (HOST_LINE, HOST_LINE))?
            .0,
        world.update_owner_key(device, &no_key, &no_key)?,
        world.sign_group_closure(device, &no_key)?,
    ])
}

/// The functions called and their statuses, for a result line.
fn described(calls: &[Call]) -> String {
    let each: Vec<String> = calls.iter().map(|call| format!("{} {:?}", call.function, call.status)).collect();
    each.join(", ")
}

/// The records only a host keeps (api.md 2.7, 5.2).
const HOST_RECORDS: [cpb_record_kind; 8] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
    cpb_record_kind::CPB_RECORD_RECOVERY_KEY_PROOF,
    cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
];
/// The one byte of a record given to a build that cannot keep it.
const ONE_BYTE_RECORD: [u8; 1] = [0];

/// Gives `device` the first part of each record only a host keeps; gives the statuses.
fn host_record_loads(world: &mut World, device: usize) -> Result<Vec<cpb_status>, Failure> {
    let holder = world.devices.get_mut(device).ok_or("no such device")?;
    let mut statuses = Vec::new();
    for kind in HOST_RECORDS {
        let name = RecordName { kind: kind.0, index: 0 };
        let length = u64::try_from(ONE_BYTE_RECORD.len()).map_err(|error| error.to_string())?;
        statuses.push(holder.load_record_part(name, length, 0, &ONE_BYTE_RECORD)?.status);
    }
    Ok(statuses)
}

/// In a build without the host part, `cpb_core_load_record` of a record only a host keeps returns
/// `CPB_STATUS_NOT_BUILT`. On a wiped core `cpb_core_load_record`, which is no function of the host
/// part, returns `CPB_STATUS_WRONG_STATE` for every record, those of a host too, in any build; a
/// function of a part the build left out still returns `CPB_STATUS_NOT_BUILT` (api.md 2.7, 3.4).
fn left_out_on_a_wiped_core_too(
    world: &mut World,
    test: &str,
    device: usize,
    (host_built, key_built): (bool, bool),
) -> Result<(), Failure> {
    let all_are = |statuses: &[cpb_status], wanted: cpb_status| statuses.iter().all(|status| *status == wanted);
    let loaded = if host_built { Vec::new() } else { host_record_loads(world, device)? };
    let (wiped, _) = world.wipe_device(device)?;
    // A wiped core has nothing to give: every poll of it is refused too (api.md 3.4).
    world.unpolled.push(Participant::Device(device));
    let loaded_wiped = host_record_loads(world, device)?;
    let suite = *world
        .devices
        .get(device)
        .and_then(|holder| holder.config.cipher_suites.first())
        .ok_or("the device has no suite")?;
    let hosting = if host_built { Vec::new() } else { host_calls(world, device, suite)? };
    let generated = if key_built {
        None
    } else {
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        Some(holder.generate_device_key(suite)?.status)
    };
    let claim = Claim {
        test,
        requirements: &[],
        section: "api.md 2.7, 3.4, 5.2",
        expected: "in a build without the host part, cpb_core_load_record of each record only a host keeps returns \
                   CPB_STATUS_NOT_BUILT; after cpb_core_wipe, cpb_core_load_record of each of them returns \
                   CPB_STATUS_WRONG_STATE in any build, and every function of a part the build left out still returns \
                   CPB_STATUS_NOT_BUILT",
        strength: Strength::Required,
    };
    let observed = format!(
        "host part built {host_built}, key in the library built {key_built}; host records {loaded:?}; \
         cpb_core_wipe {:?}; host records after it {loaded_wiped:?}; the functions of a host after it: {}; \
         cpb_core_generate_device_key after it {generated:?}",
        wiped.status,
        described(&hosting)
    );
    let held = all_are(&loaded, cpb_status::CPB_STATUS_NOT_BUILT)
        && all_are(&loaded_wiped, cpb_status::CPB_STATUS_WRONG_STATE)
        && hosting.iter().all(|call| call.status == cpb_status::CPB_STATUS_NOT_BUILT)
        && generated.is_none_or(|status| status == cpb_status::CPB_STATUS_NOT_BUILT);
    check(world, claim, &observed, held)
}

/// A buffer too small for the device key gives `CPB_STATUS_BUFFER_TOO_SMALL` and the length needed
/// (api.md 2.3), a status of `CPB_ERROR_CLASS_UNRECOVERABLE` (A.4); the function reads the core
/// through `const cpb_core *`, so the last error stays as it was. A refused call that can change the
/// core, `cpb_core_confirm_store` of a store request already confirmed, sets the last error, whose
/// record is described in release mode by the short message of its status, `cpb_status_text`, and
/// in debug mode by that message with the cause under it (api.md 9.1 to 9.3); a record whose
/// `diagnostics` is neither release nor debug is refused with `CPB_STATUS_INVALID_ARGUMENT`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_refused_call_is_described_as_the_mode_says() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/library.rs::a_refused_call_is_described_as_the_mode_says";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let suite = suites.first().copied().ok_or("no suite")?;
    let mut world = World::new(SEED);
    let device = new_device(&mut world, TEST, "device", suite)?;
    let key = world.device_key(device)?;
    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let (_, error_before) = core.last_error()?;
    let (too_small, needed) = core.device_key_into(NO_ROOM)?;
    let (_, error_after) = core.last_error()?;
    let mut held = too_small.status == cpb_status::CPB_STATUS_BUFFER_TOO_SMALL
        && needed == key.len()
        && status_class(cpb_status::CPB_STATUS_BUFFER_TOO_SMALL) == cpb_error_class::CPB_ERROR_CLASS_UNRECOVERABLE
        && error_before == error_after;
    let mut seen = vec![format!(
        "key into no room {:?} needing {needed} of {}; last error unchanged {}",
        too_small.status,
        key.len(),
        error_before == error_after
    )];
    let confirmed = world
        .history
        .iter()
        .rev()
        .find_map(|entry| match entry.happening {
            Happening::Stored { store_id, written: true } if entry.participant == Participant::Device(device) => {
                Some(store_id)
            }
            _ => None,
        })
        .ok_or("the new device made no store request that was confirmed")?;
    let refusal = cpb_status::CPB_STATUS_INVALID_ARGUMENT;
    let text = status_text(refusal);
    held &= !text.is_empty();
    let mut release_text = String::new();
    for mode in [cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE, cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG] {
        let core = world.devices.get_mut(device).ok_or("no such device")?;
        let set = core.set_diagnostics_mode(mode)?;
        let refused = core.confirm_store(confirmed, true, NO_PLATFORM_CODE)?;
        let (_, description) = core.describe_last_error()?;
        let description = description.ok_or("cpb_core_last_error gave no record")?;
        held &= set.is_ok()
            && refused.status == refusal
            && description.status == cpb_status::CPB_STATUS_OK
            && description.of == refusal;
        if mode == cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE {
            held &= description.text == text;
            release_text.clone_from(&description.text);
        } else {
            held &= description.text.starts_with(&text) && description.text.len() > release_text.len();
        }
        seen.push(format!(
            "{mode:?}: set {:?}, second confirmation of store {confirmed} {:?}, described {:?} {:?}",
            set.status, refused.status, description.status, description.text
        ));
    }
    for mode in [cpb_diagnostics_mode::CPB_DIAGNOSTICS_FOLLOW_BUILD, UNASSIGNED_DIAGNOSTICS_MODE] {
        let core = world.devices.get_mut(device).ok_or("no such device")?;
        let (_, description) = core.describe_last_error_as(Some(mode))?;
        let status = description.map(|description| description.status);
        held &= status == Some(cpb_status::CPB_STATUS_INVALID_ARGUMENT);
        seen.push(format!("a record with diagnostics {mode:?} described {status:?}"));
    }
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.3, 5.2, 9.1, 9.2, 9.3, A.4",
        expected: "cpb_core_get_device_key into no room gives CPB_STATUS_BUFFER_TOO_SMALL and the key length, a \
                   status of class CPB_ERROR_CLASS_UNRECOVERABLE, and leaves the last error as it was; \
                   cpb_core_confirm_store of a store request already confirmed returns CPB_STATUS_INVALID_ARGUMENT \
                   and becomes the last error, which cpb_describe_log_record describes as cpb_status_text in \
                   release mode and as that text with the cause under it in debug mode, and a record whose \
                   diagnostics is neither CPB_DIAGNOSTICS_RELEASE nor CPB_DIAGNOSTICS_DEBUG it refuses with \
                   CPB_STATUS_INVALID_ARGUMENT; cpb_core_set_diagnostics_mode returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    let observed = format!("text {text:?}; {}", seen.join("; "));
    check(&world, claim, &observed, held)
}

/// One seed repeats the run of a group (api.md 4.2, 11.3): with the same random bytes, records,
/// messages and times, the devices make the same calls, send the same bytes and store
/// the same records.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn one_seed_repeats_the_run_of_a_group() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/library.rs::one_seed_repeats_the_run_of_a_group";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let run = || -> Result<World, Failure> {
            let mut world = World::new(SEED);
            let group = group_with_members(&mut world, TEST, suite, 1)?;
            begin_member_sessions(&mut world, TEST, &group)?;
            Ok(world)
        };
        let (first, second) = (run()?, run()?);
        let records = |world: &World| -> Vec<_> {
            world
                .devices
                .iter()
                .flat_map(|device| device.store.records().map(|(name, kept)| (*name, kept.clone())))
                .collect()
        };
        let same_calls = first.describe() == second.describe();
        let sent = |world: &World| -> Vec<_> { world.seen.iter().map(|envelope| envelope.bytes.clone()).collect() };
        let same_messages = sent(&first) == sent(&second);
        let same_records = records(&first) == records(&second);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 4.2, 11.3",
            expected: "two runs of a group from one seed give the same calls and outputs, the same messages byte \
                       for byte and the same records",
            strength: Strength::Required,
        };
        let observed = format!(
            "{suite:?}: {} messages; the same calls {same_calls}, messages {same_messages}, records {same_records}",
            first.seen.len()
        );
        check(&second, claim, &observed, same_calls && same_messages && same_records)?;
    }
    Ok(())
}
