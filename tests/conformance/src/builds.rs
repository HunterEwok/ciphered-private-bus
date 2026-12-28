// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group whose devices have different builds of the library, as those of a real group have: the host the whole
//! library, and the group members one that hosts no group, or one built for little flash. `CPB_MEMBER_LIBRARIES`
//! names the folders of the further libraries (`tools/build_core_library.sh` makes them), separated by colons.

use std::path::Path;
use std::sync::OnceLock;

use cpb_simulator::World;
use cpb_sys::{Library, cpb_build_feature, cpb_cipher_suite};

use crate::{Failure, supports};

/// The folders of the libraries that the devices of a group have besides the linked one.
pub const MEMBER_LIBRARIES: &str = "CPB_MEMBER_LIBRARIES";
const FILE_OF_A_LIBRARY: &str = "libcpb.so";

/// The further libraries, loaded at the first call.
///
/// # Errors
///
/// One of them cannot be loaded.
fn further_libraries() -> Result<&'static [Library], Failure> {
    static LOADED: OnceLock<Result<Vec<Library>, String>> = OnceLock::new();
    let load = || {
        let folders = std::env::var_os(MEMBER_LIBRARIES).unwrap_or_default();
        std::env::split_paths(&folders)
            .filter(|folder| folder != Path::new(""))
            // SAFETY: tools/build_core_library.sh makes the libraries of this version of the header.
            .map(|folder| unsafe { Library::load(&folder.join(FILE_OF_A_LIBRARY)) })
            .collect()
    };
    LOADED.get_or_init(load).as_deref().map_err(|error| Failure::from(format!("{MEMBER_LIBRARIES}: {error}")))
}

/// From now on the devices added to the world have the libraries in turns: the linked one first, then each further one
/// that supports the cipher suite.
///
/// # Errors
///
/// A further library cannot be loaded.
pub fn share_out(world: &mut World, suite: cpb_cipher_suite) -> Result<(), Failure> {
    let further = further_libraries()?.iter().copied().filter(|library| library.during(|| supports(suite).0));
    world.libraries = std::iter::once(Library::LINKED).chain(further).collect();
    Ok(())
}

/// Whether the build of the library of `device` can host a group (api.md 2.7).
#[must_use]
pub fn can_host(world: &World, device: usize) -> bool {
    let library = world.devices.get(device).and_then(|holder| holder.config.library).unwrap_or(Library::LINKED);
    library.has(cpb_build_feature::CPB_BUILD_FEATURE_HOST)
}
