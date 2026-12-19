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

use cpb_conformance::group::{GROUP_NAME, HOST_NAME, new_device};
use cpb_conformance::observe::{require_suites, supported_suites};
use cpb_conformance::{Claim, Failure, Strength, build_features, check, library_version};
use cpb_simulator::device::Call;
use cpb_simulator::{DeviceConfig, Start, World};
use cpb_sys::{
    CPB_API_VERSION, CPB_API_VERSION_MAJOR, CPB_API_VERSION_MAJOR_SHIFT, CPB_API_VERSION_MINOR,
    CPB_API_VERSION_MINOR_SHIFT, cpb_build_feature, cpb_cipher_suite, cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4c49_4252_4152_5931;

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
    check(&world, claim, &observed, held)
}
