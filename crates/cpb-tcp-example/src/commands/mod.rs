// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the program.

mod init_host;
mod issue_code;
mod join;
mod run;

use std::path::Path;

use crate::arguments::Command;
use crate::device::Device;
use crate::errors::Errors;
use crate::failure::Failure;
use crate::session::{Addresses, open_device};

/// Runs `command`. Every error that ends it is shown; gives whether there was none.
pub(crate) fn run_command(command: Command, errors: Errors) -> bool {
    match command {
        Command::Help => crate::screen::say(crate::arguments::HELP.trim_end()).is_ok(),
        Command::InitHost { data, owner, name, group } => {
            with_device(&data, Some(&owner), true, errors, |device| init_host::init_host(device, &name, &group))
        }
        Command::IssueCode { data, owner, listen } => {
            let addresses = Addresses { listen: Some(listen), peers: Vec::new() };
            with_device(&data, Some(&owner), false, errors, |device| issue_code::issue_code(device, addresses))
        }
        Command::Join { data, name, peer } => {
            let addresses = Addresses { listen: None, peers: vec![peer] };
            with_device(&data, None, true, errors, |device| join::join(device, &name, addresses))
        }
        Command::Run { data, owner, listen, peers } => {
            with_device(&data, owner.as_deref(), false, errors, |device| run::run(device, Addresses { listen, peers }))
        }
    }
}

/// Opens the device, does `work` with it, and ends it in order whatever came of the work.
fn with_device(
    data: &Path,
    owner: Option<&Path>,
    create: bool,
    errors: Errors,
    work: impl FnOnce(&mut Device) -> Result<(), Failure>,
) -> bool {
    let (failure, mut errors) = match open_device(data, owner, create, errors) {
        Ok(mut device) => {
            let result = work(&mut device);
            (result.err(), device.finish())
        }
        Err((failure, errors)) => (Some(failure), errors),
    };
    if let Some(failure) = &failure {
        errors.show(failure);
    }
    failure.is_none()
}
