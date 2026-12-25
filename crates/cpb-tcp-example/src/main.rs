// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! An example application of Ciphered Private Bus: a command-line program for macOS and Linux with
//! which the devices of a group exchange messages over TCP. It is not a part of the bus.
//!
//! `README.md` says how to use it and what in it is a choice of the example.

#[cfg(unix)]
mod arguments;
#[cfg(unix)]
mod commands;
#[cfg(unix)]
mod device;
#[cfg(unix)]
mod errors;
#[cfg(unix)]
mod exchanges;
#[cfg(unix)]
mod failure;
#[cfg(unix)]
mod files;
#[cfg(unix)]
mod frame;
#[cfg(unix)]
mod links;
#[cfg(unix)]
mod log_file;
#[cfg(unix)]
mod owner;
#[cfg(unix)]
mod random;
#[cfg(unix)]
mod screen;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod storage;
#[cfg(unix)]
mod system;
#[cfg(test)]
#[cfg(unix)]
mod unit_support;

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    let arguments::CommandLine { error_details, command } = arguments::read_command_line(std::env::args_os().skip(1));
    let mut errors = errors::Errors::new(errors::Details::of_build(cfg!(debug_assertions), error_details));
    let done = match command {
        Ok(command) => commands::run_command(command, errors),
        Err(phrase) => {
            errors.show(&failure::Failure::program(phrase, "the command line is not complete; help shows it"));
            false
        }
    };
    if done { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// Without the interface of Unix the program has no random source of the system and no way to write
/// the names of a directory to the disk, so it does nothing.
#[cfg(not(unix))]
fn main() -> ExitCode {
    use std::io::Write;

    let text = "cpb-tcp-example runs on macOS and Linux only.";
    // If the standard error output is closed, the exit code still tells that nothing was done.
    let _ = writeln!(std::io::stderr(), "{text}");
    ExitCode::FAILURE
}
