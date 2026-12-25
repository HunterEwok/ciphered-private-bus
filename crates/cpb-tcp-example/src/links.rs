// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The TCP connections, and the lines a person types: each is read in a thread of its own, and all
//! that comes goes through one channel to the loop that owns the device.
//!
//! TCP is only a carrier here. Whoever connects is answered as the bus answers a stranger; which
//! device speaks is found out by the bus alone.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;

use cpb::device::log::KeyReference;

use crate::frame::{read_message, write_message};

/// The most connections held at once, one more than a device of the group needs: every other device
/// has one, and the last place is for whoever comes. One more takes the place of the one that was
/// silent the longest and over which no device of the group sends.
const MOST_CONNECTIONS: usize = 8;
/// The most connections from outside that have a thread. The second half is for those that wait for a
/// place among [`MOST_CONNECTIONS`]; whatever comes beyond is closed at once, so that connections take
/// neither the threads nor the open files that the program needs for itself.
const MOST_ACCEPTED: usize = 2 * MOST_CONNECTIONS;
/// The most messages that wait to be written to one connection; one more is dropped, as a network
/// may drop it, and the bus and its applications go on.
const MOST_WAITING_MESSAGES: usize = 256;
/// The most things that wait for the loop of the device; who brings one more waits.
const MOST_WAITING_THINGS: usize = 64;
/// The most lines that wait for the loop of the device.
const MOST_WAITING_LINES: usize = 1024;
/// How long a connection may take no byte before it counts as broken.
const LONGEST_WRITE: Duration = Duration::from_secs(10);
/// How long an address may take to answer.
const LONGEST_DIAL: Duration = Duration::from_secs(10);
/// How long the program waits before it dials again, the first time; each time doubles it.
const FIRST_REDIAL: Duration = Duration::from_millis(500);
/// The longest wait before it dials again.
const LONGEST_REDIAL: Duration = Duration::from_secs(8);
/// How long it waits after a connection that could not be taken.
const ACCEPT_PAUSE: Duration = Duration::from_millis(500);
/// How long all connections together may take, at the end of the program, for what waits to be written.
const LONGEST_FINISH: Duration = Duration::from_secs(5);
/// How often it looks then whether they are done.
const FINISH_PAUSE: Duration = Duration::from_millis(5);

/// Names a connection for as long as the program runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LinkId(pub(crate) u64);

/// What comes to the loop of the device.
#[derive(Debug)]
pub(crate) enum Incoming {
    /// A connection began; `stream` is for writing.
    Connected { link: LinkId, stream: TcpStream, peer: String },
    /// A message came.
    Message { link: LinkId, bytes: Vec<u8> },
    /// A connection ended, with an error if the other side did not close it in order.
    Closed { link: LinkId, error: Option<io::Error> },
    /// An address did not answer; it is dialed again.
    NotReached { address: String, error: io::Error },
    /// A connection from outside could not be taken.
    NotAccepted(io::Error),
    /// A connection from outside was closed at once, because too many were open.
    TurnedAway { peer: String },
    /// The person typed a line, which was read at the time `at`.
    Line { at: Instant, text: String },
    /// Nothing more is typed.
    InputEnded(Option<io::Error>),
    /// Something typed waits in the channel of the lines.
    Typed,
}

/// The thread that writes to a connection.
#[derive(Debug)]
struct Writer {
    /// The messages for it.
    messages: SyncSender<Arc<[u8]>>,
    thread: JoinHandle<()>,
    /// The error that ended it.
    error: Arc<OnceLock<io::Error>>,
}

/// One connection, as the loop of the device writes to it.
#[derive(Debug)]
struct Link {
    writer: Writer,
    stream: TcpStream,
    /// Its address, as the program shows it.
    peer: String,
    /// When it brought the last message that the logical device took, or began.
    last_heard: Instant,
    /// The device whose last packet came over it: only that device can make its packets, and nobody can
    /// repeat one, while anybody can repeat the announcement of a session.
    device: Option<KeyReference>,
}

/// A connection that is held no more.
#[derive(Debug)]
pub(crate) struct Ended {
    /// Its address.
    pub(crate) peer: String,
    /// The error that ended the writing, if one did.
    pub(crate) write_error: Option<String>,
}

impl Ended {
    fn of(link: Link) -> Self {
        Self { peer: link.peer, write_error: link.writer.error.get().map(ToString::to_string) }
    }
}

/// Every connection of the program.
#[derive(Debug)]
pub(crate) struct Links {
    sender: SyncSender<Incoming>,
    receiver: Receiver<Incoming>,
    /// What is typed goes through a channel of its own, so that the thread that reads it never waits
    /// behind the messages: the time of a line is the time when it was typed.
    line_sender: SyncSender<Incoming>,
    lines: Receiver<Incoming>,
    /// Whether the last thing given was typed: then a message comes first.
    typed_last: bool,
    last_link: Arc<AtomicU64>,
    open: BTreeMap<LinkId, Link>,
}

impl Links {
    pub(crate) fn new() -> Self {
        let (sender, receiver) = sync_channel(MOST_WAITING_THINGS);
        let (line_sender, lines) = sync_channel(MOST_WAITING_LINES);
        let open = BTreeMap::new();
        Self { sender, receiver, line_sender, lines, typed_last: false, last_link: Arc::default(), open }
    }

    /// Takes connections at `address` from now on. Gives the address with its port, which the system
    /// chooses for port 0.
    pub(crate) fn listen(&self, address: &str) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(address)?;
        let local = listener.local_addr()?;
        let (sender, last_link) = (self.sender.clone(), Arc::clone(&self.last_link));
        start_thread("accept", move || accept_all(&listener, &sender, &last_link))?;
        Ok(local)
    }

    /// Keeps a connection to `address` from now on, and dials it again whenever there is none.
    pub(crate) fn dial(&self, address: String) -> io::Result<()> {
        let (sender, last_link) = (self.sender.clone(), Arc::clone(&self.last_link));
        start_thread("dial", move || dial_always(&address, &sender, &last_link))?;
        Ok(())
    }

    /// Reads the lines that the person types.
    pub(crate) fn read_lines(&self) -> io::Result<()> {
        let (lines, sender) = (self.line_sender.clone(), self.sender.clone());
        let give = move |thing| {
            let given = lines.send(thing).is_ok();
            // If there is no room, the loop has things to do and looks for lines after each.
            let _ = sender.try_send(Incoming::Typed);
            given
        };
        start_thread("input", move || {
            for line in io::stdin().lock().lines() {
                let (thing, last) = match line {
                    Ok(text) => (Incoming::Line { at: Instant::now(), text }, false),
                    Err(error) => (Incoming::InputEnded(Some(error)), true),
                };
                if !give(thing) || last {
                    return;
                }
            }
            // The loop of the device may have ended first.
            let _ = give(Incoming::InputEnded(None));
        })?;
        Ok(())
    }

    /// Waits for the next thing, until `deadline` if there is one; `None` once it has come. What is
    /// typed and what comes over the connections take turns, so that neither keeps the other out.
    pub(crate) fn next(&mut self, deadline: Option<Instant>) -> Option<Incoming> {
        if self.typed_last {
            self.typed_last = false;
            while let Ok(thing) = self.receiver.try_recv() {
                if !matches!(thing, Incoming::Typed) {
                    return Some(thing);
                }
            }
        }
        loop {
            if let Ok(typed) = self.lines.try_recv() {
                self.typed_last = true;
                return Some(typed);
            }
            // This object holds a sender itself, so the channel does not end.
            let thing = match deadline {
                Some(deadline) => {
                    self.receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?
                }
                None => self.receiver.recv().ok()?,
            };
            if !matches!(thing, Incoming::Typed) {
                return Some(thing);
            }
        }
    }

    /// Begins to write to a new connection. Gives the one that was closed for it, if there were too
    /// many.
    ///
    /// # Errors
    ///
    /// Also if every connection is that of a device of the group. The new connection is closed then,
    /// and every other one stays.
    pub(crate) fn add(&mut self, link: LinkId, stream: TcpStream, peer: String) -> io::Result<Option<Ended>> {
        let writer = self.place_for_one_more().and_then(|place| Ok((place, start_writing(&stream)?)));
        match writer {
            Ok((place, writer)) => {
                let closed = place.and_then(|silent| self.close(silent));
                self.open.insert(link, Link { writer, stream, peer, last_heard: Instant::now(), device: None });
                Ok(closed)
            }
            Err(error) => {
                // Nobody can answer on it, so its reading thread is to end too.
                let _ = stream.shutdown(Shutdown::Both);
                Err(error)
            }
        }
    }

    /// The connection to close for a new one, if there are too many.
    fn place_for_one_more(&self) -> io::Result<Option<LinkId>> {
        if self.open.len() < MOST_CONNECTIONS {
            return Ok(None);
        }
        let strangers = self.open.iter().filter(|(_, open)| open.device.is_none());
        let silent = strangers.min_by_key(|(_, open)| open.last_heard).map(|(link, _)| *link);
        silent.map(Some).ok_or_else(|| {
            io::Error::new(io::ErrorKind::ResourceBusy, "every connection is that of a device of the group")
        })
    }

    /// Puts a line into the channel of what is typed, as if it had been read at the time `at`.
    #[cfg(test)]
    pub(crate) fn type_line(&self, at: Instant, text: &str) {
        self.line_sender.send(Incoming::Line { at, text: text.to_owned() }).unwrap();
    }

    /// Whether `link` is open.
    pub(crate) fn is_open(&self, link: LinkId) -> bool {
        self.open.contains_key(&link)
    }

    /// The logical device took a message that came over `link`, and if it was a packet of `device`, the
    /// connection is that of the device from now on.
    pub(crate) fn heard(&mut self, link: LinkId, device: Option<KeyReference>) {
        if device.is_some() {
            for (_, other) in self.open.iter_mut().filter(|(_, other)| other.device == device) {
                other.device = None;
            }
        }
        if let Some(open) = self.open.get_mut(&link) {
            open.last_heard = Instant::now();
            open.device = device.or(open.device);
        }
    }

    /// The connection over which the last packet of `device` came, if it is open.
    pub(crate) fn link_of_device(&self, device: &KeyReference) -> Option<LinkId> {
        self.open.iter().find(|(_, open)| open.device.as_ref() == Some(device)).map(|(link, _)| *link)
    }

    /// Whether `link` is open and brought nothing that the logical device took since `time`.
    pub(crate) fn is_silent_since(&self, link: LinkId, time: Instant) -> bool {
        self.open.get(&link).is_some_and(|open| open.last_heard < time)
    }

    /// Forgets a connection that ended, if it was not closed here before.
    pub(crate) fn remove(&mut self, link: LinkId) -> Option<Ended> {
        self.open.remove(&link).map(Ended::of)
    }

    /// Gives `message` to one connection; `false` if it is closed or takes no more now.
    pub(crate) fn send(&self, link: LinkId, message: &Arc<[u8]>) -> bool {
        self.open.get(&link).is_some_and(|open| Self::give(open, message))
    }

    /// Gives `message` to every connection; `false` if none took it.
    pub(crate) fn send_to_all(&self, message: &Arc<[u8]>) -> bool {
        self.open.values().filter(|open| Self::give(open, message)).count() > 0
    }

    fn give(open: &Link, message: &Arc<[u8]>) -> bool {
        match open.writer.messages.try_send(Arc::clone(message)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    /// Closes a connection. One to an address of the command line is dialed again.
    pub(crate) fn close(&mut self, link: LinkId) -> Option<Ended> {
        let closed = self.open.remove(&link)?;
        // A connection that has ended already needs no closing.
        let _ = closed.stream.shutdown(Shutdown::Both);
        Some(Ended::of(closed))
    }

    /// Writes what waits and closes every connection. One that takes no bytes is closed all the same
    /// after [`LONGEST_FINISH`], in which all of them are written to at the same time.
    pub(crate) fn finish(&mut self) {
        let end = Instant::now().checked_add(LONGEST_FINISH);
        let writers: Vec<_> = core::mem::take(&mut self.open)
            .into_values()
            .map(|Link { writer: Writer { thread, .. }, stream, .. }| (thread, stream))
            .collect();
        let all_done = || writers.iter().all(|(thread, _)| thread.is_finished());
        while !all_done() && end.is_some_and(|end| Instant::now() < end) {
            thread::sleep(FINISH_PAUSE);
        }
        for (thread, stream) in writers {
            if !thread.is_finished() {
                // The thread ends with the connection.
                let _ = stream.shutdown(Shutdown::Both);
            }
            let _ = thread.join();
        }
    }
}

fn start_writing(stream: &TcpStream) -> io::Result<Writer> {
    stream.set_write_timeout(Some(LONGEST_WRITE))?;
    let mut connection = stream.try_clone()?;
    let (messages, waiting) = sync_channel::<Arc<[u8]>>(MOST_WAITING_MESSAGES);
    let error = Arc::new(OnceLock::new());
    let told = Arc::clone(&error);
    let thread = start_thread("write", move || {
        let written = waiting.iter().try_for_each(|message| write_message(&mut connection, &message));
        let how = if written.is_ok() { Shutdown::Write } else { Shutdown::Both };
        if let Err(error) = written {
            // Nothing was told before: this thread ends once.
            let _ = told.set(error);
        }
        // Whatever ends the writing, the reading thread sees the end of the connection and tells it.
        let _ = connection.shutdown(how);
    })?;
    Ok(Writer { messages, thread, error })
}

fn start_thread(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name.to_owned()).spawn(work)
}

/// One of the [`MOST_ACCEPTED`] places, free again when it is dropped.
#[derive(Debug)]
struct Place(Arc<AtomicUsize>);

impl Place {
    /// Takes a place; `None` if there is none. Only one thread takes places.
    fn take(taken: &Arc<AtomicUsize>) -> Option<Self> {
        let place = Self(Arc::clone(taken));
        // If there is none, the drop of `place` gives back what it counted.
        (taken.fetch_add(1, Ordering::AcqRel) < MOST_ACCEPTED).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A connection with a second handle for writing.
#[derive(Debug)]
struct Prepared {
    reading: TcpStream,
    writing: TcpStream,
}

fn prepare(stream: TcpStream) -> io::Result<Prepared> {
    stream.set_nodelay(true)?;
    Ok(Prepared { writing: stream.try_clone()?, reading: stream })
}

/// Reads one connection to its end. Gives `false` once the loop of the device has ended.
fn read_all(prepared: Prepared, peer: String, sender: &SyncSender<Incoming>, last_link: &AtomicU64) -> bool {
    let link = LinkId(last_link.fetch_add(1, Ordering::Relaxed));
    if sender.send(Incoming::Connected { link, stream: prepared.writing, peer }).is_err() {
        return false;
    }
    let mut reader = BufReader::new(prepared.reading);
    let error = loop {
        match read_message(&mut reader) {
            Ok(Some(bytes)) => {
                if sender.send(Incoming::Message { link, bytes }).is_err() {
                    return false;
                }
            }
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    // The writing thread notices the end too; a connection that is closed already needs no closing.
    let _ = reader.get_ref().shutdown(Shutdown::Both);
    sender.send(Incoming::Closed { link, error }).is_ok()
}

fn accept_all(listener: &TcpListener, sender: &SyncSender<Incoming>, last_link: &Arc<AtomicU64>) {
    let places = Arc::new(AtomicUsize::new(0));
    loop {
        let taken = listener.accept().and_then(|(stream, peer)| {
            let peer = peer.to_string();
            let Some(place) = Place::take(&places) else {
                // The connection ends here. If there is no room to tell it, there is more to do.
                let _ = sender.try_send(Incoming::TurnedAway { peer });
                return Ok(());
            };
            let prepared = prepare(stream)?;
            let (sender, last_link) = (sender.clone(), Arc::clone(last_link));
            start_thread("read", move || {
                read_all(prepared, peer, &sender, &last_link);
                drop(place);
            })?;
            Ok(())
        });
        if let Err(error) = taken {
            if sender.send(Incoming::NotAccepted(error)).is_err() {
                return;
            }
            thread::sleep(ACCEPT_PAUSE);
        }
    }
}

fn dial_always(address: &str, sender: &SyncSender<Incoming>, last_link: &AtomicU64) {
    let mut wait = FIRST_REDIAL;
    loop {
        let goes_on = match dial_once(address).and_then(prepare) {
            Ok(prepared) => {
                wait = FIRST_REDIAL;
                read_all(prepared, address.to_owned(), sender, last_link)
            }
            Err(error) => sender.send(Incoming::NotReached { address: address.to_owned(), error }).is_ok(),
        };
        if !goes_on {
            return;
        }
        thread::sleep(wait);
        wait = wait.saturating_mul(2).min(LONGEST_REDIAL);
    }
}

/// Tries each address that the name `address` stands for.
fn dial_once(address: &str) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "the name stands for no address");
    for candidate in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&candidate, LONGEST_DIAL) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

#[cfg(test)]
#[path = "unit_links.rs"]
mod unit_links;
