// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The build script of each crate of declarations. It links the library named by `CPB_LIBRARY_DIR`,
//! and checks that the Rust declarations lay out every structure as the C compiler does: it builds and
//! runs the layout.c of the crate, whose output is a list of compile-time assertions that its
//! src/lib.rs includes.

#![allow(clippy::print_stdout, reason = "a build script speaks to Cargo on its standard output")]

use std::env;
use std::path::PathBuf;
use std::process::Command;

const LIBRARY_DIRECTORY: &str = "CPB_LIBRARY_DIR";
const LIBRARY_NAME: &str = "cpb";
const C_COMPILER: &str = "CC";
const DEFAULT_C_COMPILER: &str = "cc";
/// Set by Cargo for a build script.
const TARGET_ARCHITECTURE: &str = "CARGO_CFG_TARGET_ARCH";

fn main() {
    println!("cargo::rerun-if-env-changed={LIBRARY_DIRECTORY}");
    println!("cargo::rerun-if-env-changed={C_COMPILER}");
    println!("cargo::rerun-if-changed=layout.c");
    println!("cargo::rerun-if-changed=../../include");
    if let Err(message) = run() {
        // A build script reports a failure by panicking; the message names the cause.
        panic!("{message}");
    }
}

fn run() -> Result<(), String> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").map_err(|error| error.to_string())?);
    let out = PathBuf::from(env::var("OUT_DIR").map_err(|error| error.to_string())?);
    let include = manifest.join("../../include");
    let probe = out.join("layout");
    let compiler = env::var(C_COMPILER).unwrap_or_else(|_| DEFAULT_C_COMPILER.to_owned());
    // The layout is that of the platform the tests are built for, which may have 32-bit addresses on this computer.
    let is_x86 = env::var(TARGET_ARCHITECTURE).is_ok_and(|architecture| architecture == "x86");
    let probe_build = Command::new(&compiler)
        .args(is_x86.then_some("-m32"))
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&include)
        .arg(manifest.join("layout.c"))
        .arg("-o")
        .arg(&probe)
        .status()
        .map_err(|error| format!("cannot run the C compiler {compiler}: {error}"))?;
    if !probe_build.success() {
        return Err(format!("{compiler} could not build layout.c: {probe_build}"));
    }
    let output = Command::new(&probe).output().map_err(|error| format!("cannot run {}: {error}", probe.display()))?;
    if !output.status.success() {
        return Err(format!("{} failed: {}", probe.display(), output.status));
    }
    std::fs::write(out.join("layout.rs"), &output.stdout).map_err(|error| error.to_string())?;

    let directory = env::var(LIBRARY_DIRECTORY).map_err(|_| {
        format!(
            "{LIBRARY_DIRECTORY} is not set: name the folder that holds lib{LIBRARY_NAME}.so \
             (tools/build_stub.sh or tools/build_core_library.sh make it)"
        )
    })?;
    println!("cargo::rustc-link-search=native={directory}");
    println!("cargo::rustc-link-lib=dylib={LIBRARY_NAME}");
    println!("cargo::rustc-link-arg=-Wl,-rpath,{directory}");
    // For the build scripts of the crates that use this one: each adds the same path to its own
    // programs, since a link argument does not pass to them (tests/rpath.rs).
    println!("cargo::metadata=library_dir={directory}");
    Ok(())
}
