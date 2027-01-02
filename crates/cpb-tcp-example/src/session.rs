// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The loop that every command with a network runs: wait for a message, a line or a time, give it
//! to the device, and tell the command what came of it.

use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::time::Instant;

use cpb::device::log::KeyReference;
use cpb::device::names::{Role, StopReason};

use crate::device::{Device, News, OwnProtocols};
use crate::errors::{Errors, Frequent};
use crate::failure::Failure;
use crate::links::{Ended, Incoming, LinkId};
use crate::owner::{Owner, OwnerPaths};
use crate::screen::{quoted, say, short_reference};
use crate::storage::Storage;

/// What a command hears.
#[derive(Debug)]
pub(crate) enum Heard {
    /// The logical device told something.
    News(News),
    /// The person typed a line, at the time `at`.
    Line { at: Instant, text: String },
    /// Nothing more is typed.
    InputEnded,
}

/// The addresses of a command.
#[derive(Debug, Default)]
pub(crate) struct Addresses {
    pub(crate) listen: Option<String>,
    pub(crate) peers: Vec<String>,
}

/// Opens the device of a directory, with `create` a new one, and the directories of the group owner
/// if they are given. The log of the program is in that of the device from then on.
pub(crate) fn open_device(
    data: &Path,
    owner: Option<OwnerPaths<'_>>,
    create: bool,
    own_protocols: OwnProtocols,
    mut errors: Errors,
) -> Result<Device, (Failure, Errors)> {
    let prepared = Storage::open(data, create).and_then(|storage| {
        errors.open_log(storage.log_path())?;
        let owner = owner.map(|paths| Owner::open(paths, create)).transpose()?;
        Ok((storage, owner))
    });
    match prepared {
        Ok((storage, owner)) => Device::open(storage, owner, own_protocols, errors),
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
            Some(Incoming::Connected { link, stream, peer }) => self.take_connection(link, stream, &peer)?,
            Some(Incoming::Message { link, bytes }) => {
                // What a connection that was closed here had sent before is of no use.
                if self.links.is_open(link) {
                    self.receive(link, &bytes);
                }
            }
            Some(Incoming::Closed { link, error }) => self.end_connection(link, error)?,
            Some(Incoming::TurnedAway { peer }) => {
                self.errors.note_frequent(Frequent::Connection, &format!("connection with {peer} closed at once"));
            }
            Some(Incoming::NotReached { address, error }) => self.tell_not_reached(&address, error),
            Some(Incoming::NotAccepted(error)) => {
                let phrase = "A connection from outside could not be opened.";
                self.errors.show(&Failure::system(phrase, "accept a connection", error));
            }
            Some(Incoming::Line { at, text }) => heard.push(Heard::Line { at, text }),
            Some(Incoming::InputEnded(error)) => {
                if let Some(error) = error {
                    let phrase = "The program can no longer read what is typed.";
                    self.errors.show(&Failure::system(phrase, "read the standard input", error));
                }
                heard.push(Heard::InputEnded);
            }
            Some(Incoming::Typed) | None => {}
        }
        // The time may have come while other things kept coming.
        if own.is_some_and(|time| time <= self.now()) {
            self.call("The device could not go on after a wait.", cpb::device::Core::handle_timeout)?;
        }
        heard.extend(self.work_and_hear()?);
        Ok(heard)
    }

    /// Begins to use a new connection.
    fn take_connection(&mut self, link: LinkId, stream: TcpStream, peer: &str) -> Result<(), Failure> {
        self.last_not_reached.remove(peer);
        let closed = match self.links.add(link, stream, peer.to_owned()) {
            Ok(closed) => closed,
            Err(error) => {
                let entry = format!("connection {} with {peer}: not usable: {error}", link.0);
                if self.errors.note_frequent(Frequent::Connection, &entry) {
                    say(format!("TCP connection with {peer} closed: there is no place for it."))?;
                }
                return Ok(());
            }
        };
        if self.errors.note_frequent(Frequent::Connection, &format!("connection {}: opened with {peer}", link.0)) {
            say(format!("TCP connection with {peer} opened."))?;
            if let Some(Ended { peer, .. }) = closed {
                say(format!("TCP connection with {peer} closed: it was silent the longest of too many."))?;
            }
        }
        self.greet(link);
        Ok(())
    }

    /// Forgets a connection that ended.
    fn end_connection(&mut self, link: LinkId, error: Option<io::Error>) -> Result<(), Failure> {
        let ended = self.links.remove(link);
        let write_error = ended.as_ref().and_then(|ended| ended.write_error.as_ref());
        let how = match (write_error, error) {
            // This one came first and ended the reading too.
            (Some(write_error), _) => format!("closed, because a message could not be written: {write_error}"),
            (None, Some(error)) => format!("closed: {error}"),
            (None, None) => "closed by the other side".to_owned(),
        };
        let shown = self.errors.note_frequent(Frequent::Connection, &format!("connection {}: {how}", link.0));
        match ended {
            Some(ended) if shown => say(format!("TCP connection with {} closed.", ended.peer)),
            _ => Ok(()),
        }
    }

    pub(crate) fn work_and_hear(&mut self) -> Result<Vec<Heard>, Failure> {
        let tell = |news| match news {
            News::Stopped(reason) => Err(stopped(reason)),
            news => Ok(Heard::News(news)),
        };
        self.work()?.into_iter().map(tell).collect()
    }

    /// Tells that an address does not answer, once until the reason changes. It is no error: the other
    /// device may simply not listen yet.
    fn tell_not_reached(&mut self, address: &str, error: io::Error) {
        let failure = Failure::system(
            format!("{address} does not answer yet. The program goes on trying."),
            format!("connect to {address}"),
            error,
        );
        let cause = failure.cause.to_string();
        if self.last_not_reached.insert(address.to_owned(), cause.clone()).as_ref() == Some(&cause) {
            self.errors.note(&cause);
        } else {
            self.errors.tell_wait(&failure);
        }
    }

    /// How a device is called on the screen: by the name that the group owner approved.
    pub(crate) fn name_of(&self, device: &KeyReference) -> String {
        let name = self.core.peer_display_name(device);
        if name.is_empty() { format!("device {}", short_reference(device)) } else { quoted(name) }
    }

    /// Tells the person of a change that a decision of the group owner or of the host brought, or that
    /// makes a device untrusted. Every command does, whatever else it is for.
    pub(crate) fn tell_change(&self, news: &News) -> Result<(), Failure> {
        let own = self.core.state().device;
        change_phrase(news, &own, |device| self.name_of(device)).map_or(Ok(()), say)
    }

    /// Begins a session of a device that is in a group. The logical device takes its records of the
    /// group, and with them its role, only when the first session begins.
    pub(crate) fn begin_session(&mut self) -> Result<Role, Failure> {
        let role = match self.start()? {
            Role::HostWithoutGroupState => self.finish_approval()?,
            role => role,
        };
        if role == Role::HostWithoutGroupState {
            let phrase = "The group is not made whole. Please start init-host again with the same directories.";
            return Err(Failure::program(phrase, "the host holds no group state, and no approved one"));
        }
        Ok(role)
    }

    /// Begins the first session, unless the device is a host without a group state, which has none
    /// (`api.md` 8.2). Gives the role.
    pub(crate) fn start(&mut self) -> Result<Role, Failure> {
        if !self.holds_group {
            return Err(Failure::program(
                "This device is not in a group yet. Please begin with init-host or join.",
                "the directory holds no record of a group",
            ));
        }
        let begun = self.call("The session could not begin.", cpb::device::Core::start_session);
        if self.core.state().role == Role::HostWithoutGroupState {
            return Ok(Role::HostWithoutGroupState);
        }
        // No connection is open yet, so there is no news of another device.
        self.work()?;
        let state = self.core.state();
        if state.stop_reason != StopReason::None {
            return Err(stopped(state.stop_reason));
        }
        begun?;
        Ok(state.role)
    }

    /// Finishes what the group owner approved on a host without a group state before the program was
    /// stopped, if there is something: such a host is told the time first (`api.md` 8.3). Gives the role.
    pub(crate) fn finish_approval(&mut self) -> Result<Role, Failure> {
        self.call("The change of the group could not be finished.", cpb::device::Core::handle_timeout)?;
        self.work()?;
        Ok(self.core.state().role)
    }
}

/// What the person reads about a change, `own` being this device; none for other news.
fn change_phrase(news: &News, own: &KeyReference, name: impl Fn(&KeyReference) -> String) -> Option<String> {
    let phrase = match news {
        News::KeyCopied(device) => {
            format!("Another device uses the key of {} too. This device trusts it no more.", name(device))
        }
        News::UpdateUnavailable => "This device missed changes of the group owner that the host no longer keeps. It \
                                    goes on with what it knows. To get the changes, join again as a new device, in \
                                    an empty directory."
            .to_owned(),
        News::HostLost => "Another device is the host of the group now, and this one is not.".to_owned(),
        News::GroupClosed => CLOSED_ON_HOST.to_owned(),
        News::SuspensionChanged { device, suspended: true } if device == own => {
            "The host suspended this device, which can send nothing now.".to_owned()
        }
        News::SuspensionChanged { device, suspended: false } if device == own => {
            "This device is no longer suspended.".to_owned()
        }
        News::SuspensionChanged { device, suspended: true } => {
            format!("The host suspended {}, which can send nothing now.", name(device))
        }
        News::SuspensionChanged { device, suspended: false } => format!("{} is no longer suspended.", name(device)),
        News::KeyRevocationChanged { device, revoked: true } => {
            format!("The host revoked the key of {}. Nothing is sent to it or taken from it now.", name(device))
        }
        News::KeyRevocationChanged { device, revoked: false } => {
            format!("The key of {} is no longer revoked.", name(device))
        }
        _ => return None,
    };
    Some(phrase)
}

/// What the person reads on the host of a closed group.
pub(crate) const CLOSED_ON_HOST: &str =
    "The group owner closed the group. This host only tells it to the other devices.";

fn thread_failure(error: io::Error) -> Failure {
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

#[cfg(test)]
#[path = "unit_session.rs"]
mod unit_session;
