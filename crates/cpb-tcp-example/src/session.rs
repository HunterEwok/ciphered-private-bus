// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The loop that every command with a network runs: wait for a message, a line or a time, give it
//! to the device, and tell the command what came of it.

use std::path::Path;

use cpb::device::log::KeyReference;
use cpb::device::names::{Role, StopReason};

use crate::device::{Device, News};
use crate::errors::Errors;
use crate::failure::Failure;
use crate::links::Incoming;
use crate::owner::Owner;
use crate::screen::{quoted, say, short_reference};
use crate::storage::Storage;

/// What a command hears.
#[derive(Debug)]
pub(crate) enum Heard {
    /// The logical device told something.
    News(News),
    /// The person typed a line.
    Line(String),
    /// Nothing more is typed.
    InputEnded,
}

/// The addresses of a command.
#[derive(Debug, Default)]
pub(crate) struct Addresses {
    pub(crate) listen: Option<String>,
    pub(crate) peers: Vec<String>,
}

/// Opens the device of a directory, with `create` a new one, and the directory of the group owner
/// if one is given. The log of the program is in that of the device from then on.
pub(crate) fn open_device(
    data: &Path,
    owner: Option<&Path>,
    create: bool,
    mut errors: Errors,
) -> Result<Device, (Failure, Errors)> {
    let prepared = Storage::open(data, create).and_then(|storage| {
        errors.open_log(storage.log_path())?;
        let owner = owner.map(|path| Owner::open(path, create)).transpose()?;
        Ok((storage, owner))
    });
    match prepared {
        Ok((storage, owner)) => Device::open(storage, owner, errors),
        Err(failure) => Err((failure, errors)),
    }
}

impl Device {
    /// Begins to read what the person types.
    pub(crate) fn read_lines(&self) -> Result<(), Failure> {
        self.links.read_lines().map_err(thread_failure)
    }

    /// Opens the addresses.
    pub(crate) fn connect(&mut self, addresses: Addresses) -> Result<(), Failure> {
        if let Some(address) = addresses.listen {
            let local = self.links.listen(&address).map_err(|error| {
                Failure::system(
                    format!("The address {address} cannot be opened."),
                    format!("listen at {address}"),
                    error,
                )
            })?;
            say(format!("Listening at {local}."))?;
        }
        for address in addresses.peers {
            say(format!("Connecting to {address}."))?;
            self.links.dial(address).map_err(thread_failure)?;
        }
        Ok(())
    }

    /// Does what the calls of the command left to do. If nothing came of it, waits for the next things,
    /// at the latest until `deadline` in the time of the logical device.
    pub(crate) fn hear(&mut self, deadline: Option<u64>) -> Result<Vec<Heard>, Failure> {
        let mut heard = self.work_and_hear()?;
        if !heard.is_empty() {
            return Ok(heard);
        }
        let own = self.call("The device could not go on.", |core, _| core.poll_deadline())?;
        let next = [own, deadline].into_iter().flatten().min().and_then(|time| self.moment(time));
        match self.links.next(next) {
            Some(Incoming::Connected { link, stream, peer }) => {
                self.errors.note(&format!("connection {}: opened with {peer}", link.0));
                self.last_not_reached.remove(&peer);
                say(format!("TCP connection with {peer} opened."))?;
                match self.links.add(link, stream, peer) {
                    Ok(closed) => {
                        if let Some(peer) = closed {
                            say(format!("TCP connection with {peer} closed: it was silent the longest of too many."))?;
                        }
                        self.greet(link);
                    }
                    Err(error) => self.errors.note(&format!("connection {}: not usable: {error}", link.0)),
                }
            }
            Some(Incoming::Message { link, bytes }) => {
                // What a connection that was closed here had sent before is of no use.
                if self.links.heard(link) {
                    self.receive(link, &bytes);
                }
            }
            Some(Incoming::Closed { link, error }) => {
                if let Some(peer) = self.links.remove(link) {
                    say(format!("TCP connection with {peer} closed."))?;
                }
                let how = error.map_or_else(|| "by the other side".to_owned(), |error| error.to_string());
                self.errors.note(&format!("connection {}: closed: {how}", link.0));
            }
            Some(Incoming::NotReached { address, error }) => self.tell_not_reached(&address, error),
            Some(Incoming::NotAccepted(error)) => {
                let phrase = "A connection from outside could not be opened.";
                self.errors.show(&Failure::system(phrase, "accept a connection", error));
            }
            Some(Incoming::Line(line)) => heard.push(Heard::Line(line)),
            Some(Incoming::InputEnded(error)) => {
                if let Some(error) = error {
                    let phrase = "The program can no longer read what is typed.";
                    self.errors.show(&Failure::system(phrase, "read the standard input", error));
                }
                heard.push(Heard::InputEnded);
            }
            None => {}
        }
        // The time may have come while other things kept coming.
        if own.is_some_and(|time| time <= self.now()) {
            self.call("The device could not go on after a wait.", cpb::device::Core::handle_timeout)?;
        }
        heard.extend(self.work_and_hear()?);
        Ok(heard)
    }

    fn work_and_hear(&mut self) -> Result<Vec<Heard>, Failure> {
        let tell = |news| match news {
            News::Stopped(reason) => Err(stopped(reason)),
            news => Ok(Heard::News(news)),
        };
        self.work()?.into_iter().map(tell).collect()
    }

    /// Tells that an address does not answer, once until the reason changes.
    fn tell_not_reached(&mut self, address: &str, error: std::io::Error) {
        let failure = Failure::system(
            format!("{address} does not answer yet. The program goes on trying."),
            format!("connect to {address}"),
            error,
        );
        let cause = failure.cause.to_string();
        if self.last_not_reached.insert(address.to_owned(), cause.clone()).as_ref() == Some(&cause) {
            self.errors.note(&cause);
        } else {
            self.errors.show(&failure);
        }
    }

    /// How a device is called on the screen: by the name that the group owner approved.
    pub(crate) fn name_of(&self, device: &KeyReference) -> String {
        let name = self.core.peer_display_name(device);
        if name.is_empty() { format!("device {}", short_reference(device)) } else { quoted(name) }
    }

    /// Begins a session of a device that is in a group. The logical device takes its records of the
    /// group, and with them its role, only when the first session begins.
    pub(crate) fn begin_session(&mut self) -> Result<Role, Failure> {
        if !self.holds_group {
            return Err(Failure::program(
                "This device is not in a group yet. Please begin with init-host or join.",
                "the directory holds no record of a group",
            ));
        }
        let begun = self.call("The session could not begin.", cpb::device::Core::start_session);
        // No connection is open yet, so there is no news of another device.
        self.work()?;
        let state = self.core.state();
        if state.stop_reason != StopReason::None {
            return Err(stopped(state.stop_reason));
        }
        begun?;
        Ok(state.role)
    }
}

fn thread_failure(error: std::io::Error) -> Failure {
    Failure::system("The program could not start all its parts.", "start a thread", error)
}

/// Why a device goes on no more.
pub(crate) fn stopped(reason: StopReason) -> Failure {
    let phrase = match reason {
        StopReason::Removed => "The group owner removed this device from the group.",
        StopReason::OwnKeyCopied => "Another device uses the key of this one. This device stops for good.",
        StopReason::GroupClosed => "The group is closed.",
        // The exhausted boot count, and any reason a later version of the library gives.
        _ => "This device can go on no more.",
    };
    Failure::program(phrase, format!("the logical device stopped: {}", reason.name()))
}
