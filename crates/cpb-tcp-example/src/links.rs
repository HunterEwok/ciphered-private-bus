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
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use crate::frame::{read_message, write_message};

/// The most connections held at once; one more takes the place of the one silent the longest.
const MOST_CONNECTIONS: usize = 8;
/// The most messages that wait to be written to one connection; one more is dropped, as a network
/// may drop it, and the bus and its applications go on.
const MOST_WAITING_MESSAGES: usize = 256;
/// The most things that wait for the loop of the device; who brings one more waits.
const MOST_WAITING_THINGS: usize = 64;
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
    /// The person typed a line.
    Line(String),
    /// Nothing more is typed.
    InputEnded(Option<io::Error>),
}

/// Where the messages for a connection go, and the thread that writes them.
type Writer = (SyncSender<Arc<[u8]>>, JoinHandle<()>);

/// One connection, as the loop of the device writes to it.
#[derive(Debug)]
struct Link {
    /// The messages for its writing thread.
    messages: SyncSender<Arc<[u8]>>,
    writer: JoinHandle<()>,
    stream: TcpStream,
    /// Its address, as the program shows it.
    peer: String,
    last_heard: Instant,
}

/// Every connection of the program.
#[derive(Debug)]
pub(crate) struct Links {
    sender: SyncSender<Incoming>,
    receiver: Receiver<Incoming>,
    last_link: Arc<AtomicU64>,
    open: BTreeMap<LinkId, Link>,
}

impl Links {
    pub(crate) fn new() -> Self {
        let (sender, receiver) = sync_channel(MOST_WAITING_THINGS);
        Self { sender, receiver, last_link: Arc::default(), open: BTreeMap::new() }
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
        let sender = self.sender.clone();
        start_thread("input", move || {
            for line in io::stdin().lock().lines() {
                let (thing, last) = match line {
                    Ok(line) => (Incoming::Line(line), false),
                    Err(error) => (Incoming::InputEnded(Some(error)), true),
                };
                if sender.send(thing).is_err() || last {
                    return;
                }
            }
            // The loop of the device may have ended first.
            let _ = sender.send(Incoming::InputEnded(None));
        })?;
        Ok(())
    }

    /// Waits for the next thing, until `deadline` if there is one; `None` once it has come.
    pub(crate) fn next(&self, deadline: Option<Instant>) -> Option<Incoming> {
        let Some(deadline) = deadline else {
            // This object holds a sender itself, so the channel does not end.
            return self.receiver.recv().ok();
        };
        self.receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()
    }

    /// Begins to write to a new connection. Gives the address of the one that was closed for it, if
    /// there were too many.
    pub(crate) fn add(&mut self, link: LinkId, stream: TcpStream, peer: String) -> io::Result<Option<String>> {
        let too_many = self.open.len() >= MOST_CONNECTIONS;
        let closed = if too_many { self.close_most_silent() } else { None };
        match Self::start_writing(&stream) {
            Ok((messages, writer)) => {
                self.open.insert(link, Link { messages, writer, stream, peer, last_heard: Instant::now() });
                Ok(closed)
            }
            Err(error) => {
                // Nobody can answer on it, so its reading thread is to end too.
                let _ = stream.shutdown(Shutdown::Both);
                Err(error)
            }
        }
    }

    fn start_writing(stream: &TcpStream) -> io::Result<Writer> {
        stream.set_write_timeout(Some(LONGEST_WRITE))?;
        let mut connection = stream.try_clone()?;
        let (messages, waiting) = sync_channel::<Arc<[u8]>>(MOST_WAITING_MESSAGES);
        let writer = start_thread("write", move || {
            let written = waiting.iter().try_for_each(|message| write_message(&mut connection, &message));
            // Whatever ends the writing, the reading thread sees the end of the connection and tells it.
            let _ = connection.shutdown(if written.is_ok() { Shutdown::Write } else { Shutdown::Both });
        })?;
        Ok((messages, writer))
    }

    /// Something came from `link`; `false` if it is closed.
    pub(crate) fn heard(&mut self, link: LinkId) -> bool {
        self.open.get_mut(&link).map(|open| open.last_heard = Instant::now()).is_some()
    }

    /// Forgets a connection that ended. Gives its address, if it was not closed here before.
    pub(crate) fn remove(&mut self, link: LinkId) -> Option<String> {
        self.open.remove(&link).map(|closed| closed.peer)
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
        match open.messages.try_send(Arc::clone(message)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }

    fn close_most_silent(&mut self) -> Option<String> {
        let silent = self.open.iter().min_by_key(|(_, open)| open.last_heard).map(|(link, _)| *link);
        silent.and_then(|link| self.close(link))
    }

    /// Closes a connection. Gives its address. One to an address of the command line is dialed again.
    pub(crate) fn close(&mut self, link: LinkId) -> Option<String> {
        let closed = self.open.remove(&link)?;
        // A connection that has ended already needs no closing.
        let _ = closed.stream.shutdown(Shutdown::Both);
        Some(closed.peer)
    }

    /// Writes what waits and closes every connection.
    pub(crate) fn finish(&mut self) {
        for (_, Link { messages, writer, .. }) in core::mem::take(&mut self.open) {
            drop(messages);
            // The thread ends by itself: a connection that takes no byte is given up in time.
            let _ = writer.join();
        }
    }
}

fn start_thread(name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name.to_owned()).spawn(work)
}

/// Reads one connection to its end. Gives `false` once the loop of the device has ended.
fn read_all(stream: TcpStream, peer: String, sender: &SyncSender<Incoming>, last_link: &AtomicU64) -> bool {
    let link = LinkId(last_link.fetch_add(1, Ordering::Relaxed));
    let prepared = stream.set_nodelay(true).and_then(|()| stream.try_clone());
    let writing = match prepared {
        Ok(writing) => writing,
        Err(error) => return sender.send(Incoming::NotAccepted(error)).is_ok(),
    };
    if sender.send(Incoming::Connected { link, stream: writing, peer }).is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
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
    loop {
        let taken = listener.accept().and_then(|(stream, peer)| {
            let (sender, last_link) = (sender.clone(), Arc::clone(last_link));
            start_thread("read", move || {
                read_all(stream, peer.to_string(), &sender, &last_link);
            })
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
        let goes_on = match dial_once(address) {
            Ok(stream) => {
                wait = FIRST_REDIAL;
                read_all(stream, address.to_owned(), sender, last_link)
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
