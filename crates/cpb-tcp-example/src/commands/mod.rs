// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The commands of the program.

mod init_host;
mod issue_code;
mod join;
mod run;

use std::path::Path;

use crate::arguments::Command;
use crate::device::{Device, OwnProtocols};
use crate::errors::Errors;
use crate::failure::Failure;
use crate::owner::OwnerPaths;
use crate::session::{Addresses, open_device};

/// Runs `command`. Every error that ends it is shown; gives whether there was none.
pub(crate) fn run_command(command: Command, mut errors: Errors) -> bool {
    let opened = |data, owner, create, own_protocols| Opened { data, owner, create, own_protocols };
    match command {
        Command::Help => {
            let printed = crate::screen::say(crate::arguments::HELP.trim_end());
            printed.map_err(|failure| errors.show(&failure)).is_ok()
        }
        Command::InitHost { data, owner, next_owner, name, group } => {
            let owner = OwnerPaths { owner: &owner, next_owner: Some(&next_owner) };
            opened(&data, Some(owner), true, OwnProtocols::None)
                .run(errors, |device| init_host::init_host(device, &name, &group))
        }
        Command::IssueCode { data, owner, listen } => {
            let addresses = Addresses { listen: Some(listen), peers: Vec::new() };
            let owner = OwnerPaths { owner: &owner, next_owner: None };
            opened(&data, Some(owner), false, OwnProtocols::None)
                .run(errors, |device| issue_code::issue_code(device, addresses))
        }
        Command::Join { data, name, peer } => {
            let addresses = Addresses { listen: None, peers: vec![peer] };
            opened(&data, None, true, OwnProtocols::None).run(errors, |device| join::join(device, &name, addresses))
        }
        Command::Run { data, owner, listen, peers } => {
            let owner = owner.as_deref().map(|owner| OwnerPaths { owner, next_owner: None });
            opened(&data, owner, false, OwnProtocols::Served)
                .run(errors, |device| run::run(device, Addresses { listen, peers }))
        }
    }
}

/// The device of a command and how it is opened.
#[derive(Clone, Copy, Debug)]
struct Opened<'a> {
    data: &'a Path,
    owner: Option<OwnerPaths<'a>>,
    /// Whether directories that are missing are made.
    create: bool,
    own_protocols: OwnProtocols,
}

impl Opened<'_> {
    /// Opens the device, does `work` with it, and ends it in order whatever came of the work.
    fn run(self, errors: Errors, work: impl FnOnce(&mut Device) -> Result<(), Failure>) -> bool {
        let (failure, mut errors) = match open_device(self.data, self.owner, self.create, self.own_protocols, errors) {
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
}
