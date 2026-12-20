// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The build script of each crate whose tests call the library: the test programs find the
//! library in the folder `cpb-sys` linked it from, as `cpb-sys` reports it.

#![allow(clippy::print_stdout, reason = "a build script speaks to Cargo on its standard output")]

/// The variable Cargo sets from the `library_dir` that `cpb-sys` (`links = "cpb"`) reports.
const LIBRARY_DIRECTORY: &str = "DEP_CPB_LIBRARY_DIR";

fn main() {
    println!("cargo::rerun-if-env-changed={LIBRARY_DIRECTORY}");
    if let Ok(directory) = std::env::var(LIBRARY_DIRECTORY) {
        println!("cargo::rustc-link-arg=-Wl,-rpath,{directory}");
    }
}
