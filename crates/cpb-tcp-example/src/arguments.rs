// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The command line of the program.

use std::path::PathBuf;

/// What the program prints for `help`.
pub(crate) const HELP: &str = "\
cpb-tcp-example: devices of one group exchange messages over TCP

  init-host --data DIRECTORY --owner DIRECTORY --name NAME [--group NAME]
      makes a group whose host is this device
  issue-code --data DIRECTORY --owner DIRECTORY --listen ADDRESS
      prints a code for one new device, waits for it and asks whether to add it
  join --data DIRECTORY --name NAME --peer ADDRESS
      joins the group with the code of the host, which it asks for
  run --data DIRECTORY [--listen ADDRESS] [--peer ADDRESS]...
      connects the devices and takes commands; type help there

  DIRECTORY of --data    the state of this device; one for each device
  DIRECTORY of --owner   the keys of the group owner; keep it apart from the devices
  ADDRESS                a name or an IP address, a colon and a port: 192.0.2.1:47700
  --error-details        show the cause under every error; a debug build does so always

The log is the file log.txt in the directory of --data.
";

/// What the person asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Print the help.
    Help,
    /// Make a group on this device.
    InitHost { data: PathBuf, owner: PathBuf, name: String, group: String },
    /// Add one device to the group.
    IssueCode { data: PathBuf, owner: PathBuf, listen: String },
    /// Join a group.
    Join { data: PathBuf, name: String, peer: String },
    /// Connect to the other devices.
    Run { data: PathBuf, owner: Option<PathBuf>, listen: Option<String>, peers: Vec<String> },
}

/// The name of a group that the person gives no name.
const DEFAULT_GROUP_NAME: &str = "Example group";

/// The options that are given on the command line.
#[derive(Debug, Default)]
struct Options {
    data: Option<String>,
    owner: Option<String>,
    name: Option<String>,
    group: Option<String>,
    listen: Option<String>,
    peers: Vec<String>,
}

impl Options {
    fn read(&mut self, option: &str, value: String) -> Result<(), String> {
        let place = match option {
            "--data" => &mut self.data,
            "--owner" => &mut self.owner,
            "--name" => &mut self.name,
            "--group" => &mut self.group,
            "--listen" => &mut self.listen,
            "--peer" => {
                self.peers.push(value);
                return Ok(());
            }
            _ => return Err(format!("There is no option {option}.")),
        };
        if place.replace(value).is_some() {
            return Err(format!("The option {option} stands twice."));
        }
        Ok(())
    }

    /// Refuses an option that the command does not take.
    fn nothing_left(self, command: &str) -> Result<(), String> {
        let single = [
            ("--data", self.data),
            ("--owner", self.owner),
            ("--name", self.name),
            ("--group", self.group),
            ("--listen", self.listen),
            ("--peer", self.peers.into_iter().next()),
        ];
        match single.into_iter().find(|(_, value)| value.is_some()) {
            Some((option, _)) => Err(format!("The command {command} does not take {option}.")),
            None => Ok(()),
        }
    }
}

fn needed(value: Option<String>, option: &str) -> Result<String, String> {
    value.filter(|value| !value.is_empty()).ok_or_else(|| format!("The option {option} is missing."))
}

/// Reads the arguments after the name of the program. An error is a phrase for the person.
pub(crate) fn read_arguments(arguments: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut arguments = arguments.into_iter();
    let Some(command) = arguments.next() else { return Ok(Command::Help) };
    let mut options = Options::default();
    while let Some(option) = arguments.next() {
        let value = arguments.next().ok_or_else(|| format!("The option {option} needs a value."))?;
        options.read(&option, value)?;
    }
    let mut data = || needed(options.data.take(), "--data").map(PathBuf::from);
    let read = match command.as_str() {
        "help" | "--help" | "-h" => Command::Help,
        "init-host" => Command::InitHost {
            data: data()?,
            owner: needed(options.owner.take(), "--owner")?.into(),
            name: needed(options.name.take(), "--name")?,
            group: options.group.take().unwrap_or_else(|| DEFAULT_GROUP_NAME.to_owned()),
        },
        "issue-code" => Command::IssueCode {
            data: data()?,
            owner: needed(options.owner.take(), "--owner")?.into(),
            listen: needed(options.listen.take(), "--listen")?,
        },
        "join" if options.peers.len() > 1 => return Err("The command join takes one --peer.".to_owned()),
        "join" => Command::Join {
            data: data()?,
            name: needed(options.name.take(), "--name")?,
            peer: needed(options.peers.pop(), "--peer")?,
        },
        "run" => {
            let data = data()?;
            if options.listen.is_none() && options.peers.is_empty() {
                return Err("The command run needs --listen or --peer.".to_owned());
            }
            Command::Run {
                data,
                owner: options.owner.take().map(PathBuf::from),
                listen: options.listen.take(),
                peers: core::mem::take(&mut options.peers),
            }
        }
        _ => return Err(format!("There is no command {command}.")),
    };
    options.nothing_left(&command)?;
    Ok(read)
}

#[cfg(test)]
#[path = "unit_arguments.rs"]
mod unit_arguments;
