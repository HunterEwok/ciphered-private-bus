// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the library says about itself (api.md 2.3, 2.7): the version of the interface it was built
//! with, and the parts of the interface its build has; a function of a part left out returns
//! `CPB_STATUS_NOT_BUILT`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{GROUP_NAME, HOST_NAME, hosted_group, new_device};
use cpb_conformance::observe::{require_suites, supported_suites};
use cpb_conformance::{Claim, Failure, Strength, build_features, check, library_version, status_class, status_text};
use cpb_simulator::device::Call;
use cpb_simulator::storage::RecordName;
use cpb_simulator::world::Happening;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{
    CPB_API_VERSION, CPB_API_VERSION_MAJOR, CPB_API_VERSION_MAJOR_SHIFT, CPB_API_VERSION_MINOR,
    CPB_API_VERSION_MINOR_SHIFT, cpb_build_feature, cpb_cipher_suite, cpb_diagnostics_mode, cpb_error_class,
    cpb_record_kind, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4c49_4252_4152_5931;
/// A value of `cpb_diagnostics_mode` the header does not name, one above the last it names.
const UNASSIGNED_DIAGNOSTICS_MODE: cpb_diagnostics_mode =
    cpb_diagnostics_mode(cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG.0 + 1);
/// A buffer with no room at all.
const NO_ROOM: usize = 0;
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

/// The build states which parts of the interface it has (api.md 2.7): the tool, hosting a group and
/// device keys held in the library. A function of each part returns `CPB_STATUS_NOT_BUILT` exactly
/// when the build leaves the part out: starting a tool, binding a device to a group as its first
/// host, and making a device key in the library.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_function_of_a_part_the_build_left_out_says_so() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/library.rs::a_function_of_a_part_the_build_left_out_says_so";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let suite = suites.first().copied().unwrap_or(cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256);
    let features = build_features();
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(suite));
    let generated = world.prepare_device(device, Start { generate_key: Some(suite), ..Start::default() })?;
    let tool_built = has(features, cpb_build_feature::CPB_BUILD_FEATURE_TOOL);
    let host_built = has(features, cpb_build_feature::CPB_BUILD_FEATURE_HOST);
    let key_built = has(features, cpb_build_feature::CPB_BUILD_FEATURE_KEY_IN_LIBRARY);
    let tool = world.add_tool("tool", suite);
    let started = world.start_tool(tool)?;
    let bound = if started.is_ok() && key_built {
        let host = new_device(&mut world, TEST, "host", suite)?;
        let host_key = world.device_key(host)?;
        world.create_group(tool, &host_key, HOST_NAME)?;
        world.draft_set_group_name(tool, GROUP_NAME)?;
        world.approve_draft(tool)?;
        let binding = world.group_of_tool(tool)?;
        Some(world.bind_group(host, &binding)?)
    } else {
        None
    };
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.7",
        expected: "a function of a part of the interface returns CPB_STATUS_NOT_BUILT exactly when cpb_build_features \
                   leaves that part out: cpb_tool_init for the tool, cpb_core_bind_group for hosting, \
                   cpb_core_generate_device_key for keys held in the library",
        strength: Strength::Required,
    };
    let observed = format!(
        "cpb_build_features {features:#x}; starting the tool {:?}; binding the first host {}; making a device key \
         {:?}",
        started.status,
        bound.map_or_else(
            || "not tried: no tool or no key in the library".to_owned(),
            |call| format!("{:?}", call.status)
        ),
        generated.status
    );
    let held = as_built(tool_built, started)
        && bound.is_none_or(|call| as_built(host_built, call))
        && as_built(key_built, generated);
    check(&world, claim, &observed, held)?;
    left_out_on_a_wiped_core_too(&mut world, TEST, device, (host_built, key_built))
}

/// The records only a host keeps (api.md 2.7, 5.2).
const HOST_RECORDS: [cpb_record_kind; 6] = [
    cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
    cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE,
    cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
    cpb_record_kind::CPB_RECORD_OLDEST_KEPT_EPOCH,
    cpb_record_kind::CPB_RECORD_HOSTED_GROUP,
    cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST,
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
    let loaded_wiped = host_record_loads(world, device)?;
    let generated = if key_built {
        None
    } else {
        let holder = world.devices.get_mut(device).ok_or("no such device")?;
        let suite = holder.config.cipher_suites.first().copied().ok_or("the device has no suite")?;
        Some(holder.generate_device_key(suite)?.status)
    };
    let claim = Claim {
        test,
        requirements: &[],
        section: "api.md 2.7, 3.4, 5.2",
        expected: "in a build without the host part, cpb_core_load_record of each record only a host keeps returns \
                   CPB_STATUS_NOT_BUILT; after cpb_core_wipe, cpb_core_load_record of each of them returns \
                   CPB_STATUS_WRONG_STATE in any build, and a function of a part the build left out still returns \
                   CPB_STATUS_NOT_BUILT",
        strength: Strength::Required,
    };
    let observed = format!(
        "host part built {host_built}, key in the library built {key_built}; host records {loaded:?}; \
         cpb_core_wipe {:?}; host records after it {loaded_wiped:?}; cpb_core_generate_device_key after it \
         {generated:?}",
        wiped.status
    );
    let held = all_are(&loaded, cpb_status::CPB_STATUS_NOT_BUILT)
        && all_are(&loaded_wiped, cpb_status::CPB_STATUS_WRONG_STATE)
        && generated.is_none_or(|status| status == cpb_status::CPB_STATUS_NOT_BUILT);
    check(world, claim, &observed, held)
}

/// A buffer too small for the device key gives `CPB_STATUS_BUFFER_TOO_SMALL` and the length needed
/// (api.md 2.3), a status of `CPB_ERROR_CLASS_UNRECOVERABLE` (A.5); the function reads the core
/// through `const cpb_core *`, so the last error stays as it was. A refused call that can change the
/// core, `cpb_core_confirm_store` of a store request already confirmed, sets the last error, whose
/// record is described in release mode by the short message of its status, `cpb_status_text`, and
/// in debug mode by that message with the cause under it (api.md 9.1 to 9.3); a record whose
/// `diagnostics` is neither release nor debug is refused with `CPB_STATUS_INVALID_ARGUMENT`. The
/// tool takes the diagnostics mode too.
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
    let group = hosted_group(&mut world, TEST, suite)?;
    let tool_mode = world
        .tools
        .get_mut(group.tool)
        .ok_or("the group has no tool")?
        .set_diagnostics_mode(cpb_diagnostics_mode::CPB_DIAGNOSTICS_DEBUG)?;
    held &= tool_mode.is_ok();
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.3, 5.2, 9.1, 9.2, 9.3, A.5",
        expected: "cpb_core_get_device_key into no room gives CPB_STATUS_BUFFER_TOO_SMALL and the key length, a \
                   status of class CPB_ERROR_CLASS_UNRECOVERABLE, and leaves the last error as it was; \
                   cpb_core_confirm_store of a store request already confirmed returns CPB_STATUS_INVALID_ARGUMENT \
                   and becomes the last error, which cpb_describe_log_record describes as cpb_status_text in \
                   release mode and as that text with the cause under it in debug mode, and a record whose \
                   diagnostics is neither CPB_DIAGNOSTICS_RELEASE nor CPB_DIAGNOSTICS_DEBUG it refuses with \
                   CPB_STATUS_INVALID_ARGUMENT; cpb_core_set_diagnostics_mode and cpb_tool_set_diagnostics_mode return CPB_STATUS_OK",
        strength: Strength::Required,
    };
    let observed = format!("text {text:?}; {}; tool mode {:?}", seen.join("; "), tool_mode.status);
    check(&world, claim, &observed, held)
}
