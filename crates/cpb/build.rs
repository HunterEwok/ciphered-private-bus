// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Refuses a build with an unknown value of the cfg `cpb_mldsa_backend`, which the compiler does not
//! check: the library would hold the default implementation of ML-DSA, not the one asked for.
//!
//! Sets the cfg `cpb_small_code` in a build that is optimized for size: its functions take other
//! amounts of stack (`src/stack.rs`).

use std::env;

/// The value of the cfg `cpb_mldsa_backend`, as Cargo gives it to a build script; several values are
/// joined by commas.
const BACKEND_VARIABLE: &str = "CARGO_CFG_CPB_MLDSA_BACKEND";
/// The one value that chooses another implementation than the default (`crates/cpb/README.md`).
const MLDSA_NATIVE: &str = "mldsa_native";
/// The level of optimization, as Cargo gives it to a build script, and the levels that make the code small.
const LEVEL_VARIABLE: &str = "OPT_LEVEL";
const SMALL_CODE_LEVELS: [&str; 2] = ["s", "z"];

fn main() -> Result<(), String> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(cpb_small_code)");
    if env::var(LEVEL_VARIABLE).is_ok_and(|level| SMALL_CODE_LEVELS.contains(&level.as_str())) {
        println!("cargo::rustc-cfg=cpb_small_code");
    }
    match env::var_os(BACKEND_VARIABLE) {
        Some(backend) if backend != MLDSA_NATIVE => Err(format!(
            "unknown implementation of ML-DSA: cpb_mldsa_backend is {}; it is \"{MLDSA_NATIVE}\" or not set",
            backend.display()
        )),
        _ => Ok(()),
    }
}
