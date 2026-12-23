// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Compiles mldsa-native in a build that chose it, `--cfg cpb_mldsa_backend="mldsa_native"`. Any
//! other build of the workspace needs no C compiler.
//!
//! The compiler, its flags and the archiver are those of the crate `cc`: the environment variables
//! `CC`, `CFLAGS` and `AR`, also with the name of the target after them, choose others.

use core::error::Error;
use std::env;
use std::path::Path;

/// The value of the cfg `cpb_mldsa_backend`, as Cargo gives it to a build script, and the value that
/// chooses this library.
const BACKEND_VARIABLE: &str = "CARGO_CFG_CPB_MLDSA_BACKEND";
const THIS_BACKEND: &str = "mldsa_native";
/// The operating system of the target, and its name where there is none.
const SYSTEM_VARIABLE: &str = "CARGO_CFG_TARGET_OS";
const NO_SYSTEM: &str = "none";
/// Set by `.github/scripts/measure_library.py`: the intermediate representation of Clang is written
/// beside each object file, as `--emit=llvm-ir,obj` does for a Rust crate.
const REPRESENTATION_VARIABLE: &str = "CPB_EMIT_LLVM_IR";

/// The one unit, and the sources it includes.
const UNIT: &str = "c/all_parameter_sets.c";
const SOURCES: &str = "mldsa-native/mldsa";
/// `string.h` for a target without an operating system.
const MEMORY_FUNCTIONS: &str = "c/include";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-env-changed={REPRESENTATION_VARIABLE}");
    for input in ["build.rs", "c", SOURCES] {
        println!("cargo::rerun-if-changed={input}");
    }
    if env::var(BACKEND_VARIABLE).as_deref() != Ok(THIS_BACKEND) {
        return Ok(());
    }
    let mut build = cc::Build::new();
    // The warnings are those of the authors of the library to answer; its files are not changed here.
    build.file(UNIT).include(SOURCES).std("c99").warnings(false);
    if env::var(SYSTEM_VARIABLE).as_deref() == Ok(NO_SYSTEM) {
        build.include(MEMORY_FUNCTIONS).flag_if_supported("-nostdlibinc");
    }
    if env::var_os(REPRESENTATION_VARIABLE).is_some() {
        write_representation(&build)?;
    }
    build.try_compile("cpb_mldsa_native")?;
    Ok(())
}

/// Writes the optimized representation of each object file of `build` beside it, with the same compiler and
/// flags.
fn write_representation(build: &cc::Build) -> Result<(), Box<dyn Error>> {
    let objects = build.try_compile_intermediates()?;
    let compiler = build.try_get_compiler()?;
    if !compiler.is_like_clang() {
        return Err(format!("{REPRESENTATION_VARIABLE} needs Clang, not {}", compiler.path().display()).into());
    }
    for object in objects {
        let representation = object.with_extension("ll");
        let status = compiler
            .to_command()
            .args(["-S", "-emit-llvm", "-o"])
            .arg(&representation)
            .arg(Path::new(UNIT))
            .status()?;
        if !status.success() {
            return Err(format!("the compiler wrote no {}: {status}", representation.display()).into());
        }
    }
    Ok(())
}
