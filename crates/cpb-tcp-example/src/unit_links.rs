// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use std::io::Read;

use super::*;

/// How long a test waits for something that comes in far less time.
const PATIENCE: Duration = Duration::from_secs(20);
/// The longest message, of which a few fill what TCP holds for a reader that does not read.
const LONG: usize = 64 * 1024;

fn wait(links: &mut Links) -> Incoming {
    links.next(Instant::now().checked_add(PATIENCE)).expect("something comes")
}

/// Links that listen, with their address.
fn listening() -> (Links, SocketAddr) {
    let links = Links::new();
    let address = links.listen("127.0.0.1:0").unwrap();
    (links, address)
}

/// Takes the next connection from outside. Gives what `add` says and the number of the connection.
fn take(links: &mut Links) -> (LinkId, io::Result<Option<Ended>>) {
    loop {
        if let Incoming::Connected { link, stream, peer } = wait(links) {
            return (link, links.add(link, stream, peer));
        }
    }
}

fn device(number: u8) -> KeyReference {
    KeyReference::new(&[number; 32]).unwrap()
}

/// As many connections as are held, each that of a device but for the last `strangers`.
fn full(links: &mut Links, address: SocketAddr, strangers: usize) -> (Vec<TcpStream>, Vec<LinkId>) {
    let mut streams = Vec::new();
    let mut held = Vec::new();
    let devices = MOST_CONNECTIONS.checked_sub(strangers).unwrap();
    for number in 0..MOST_CONNECTIONS {
        streams.push(TcpStream::connect(address).unwrap());
        let (link, added) = take(links);
        assert!(added.unwrap().is_none());
        links.heard(link, (number < devices).then(|| device(u8::try_from(number).unwrap())));
        held.push(link);
    }
    (streams, held)
}

#[test]
fn a_stranger_takes_the_place_of_a_stranger_and_of_no_device() {
    const STRANGERS: usize = 2;
    let (mut links, address) = listening();
    let (_streams, held) = full(&mut links, address, STRANGERS);
    let (devices, strangers) = held.split_at(MOST_CONNECTIONS - STRANGERS);
    // The first stranger is heard later than the second one, and every device was silent longer than both.
    links.heard(strangers[0], None);
    let _more = TcpStream::connect(address).unwrap();
    let (new, added) = take(&mut links);
    assert!(added.unwrap().is_some());
    assert!(links.is_open(new) && links.is_open(strangers[0]) && !links.is_open(strangers[1]));
    assert!(devices.iter().all(|link| links.is_open(*link)));
}

#[test]
fn a_connection_that_finds_no_place_is_closed_and_every_other_one_stays() {
    let (mut links, address) = listening();
    let (_streams, held) = full(&mut links, address, 0);
    let mut more = TcpStream::connect(address).unwrap();
    let (new, added) = take(&mut links);
    assert_eq!(added.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    assert!(!links.is_open(new) && held.iter().all(|link| links.is_open(*link)));
    assert_eq!(more.read(&mut [0]).unwrap(), 0);
}

#[test]
fn a_device_that_comes_back_leaves_its_earlier_connection_to_strangers() {
    let (mut links, address) = listening();
    let (_streams, held) = full(&mut links, address, 1);
    links.heard(held[MOST_CONNECTIONS - 1], Some(device(0)));
    assert_eq!(links.link_of_device(&device(0)), held.last().copied());
    let _more = TcpStream::connect(address).unwrap();
    assert!(take(&mut links).1.unwrap().is_some());
    assert!(!links.is_open(held[0]));
}

#[test]
fn connections_beyond_the_limit_get_no_thread() {
    const BEYOND: usize = 5;
    let (mut links, address) = listening();
    let streams: Vec<_> = (0..MOST_ACCEPTED + BEYOND).map(|_| TcpStream::connect(address).unwrap()).collect();
    let (mut connected, mut turned_away) = (0, 0);
    while connected + turned_away < streams.len() {
        match wait(&mut links) {
            Incoming::Connected { .. } => connected += 1,
            Incoming::TurnedAway { .. } => turned_away += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((connected, turned_away), (MOST_ACCEPTED, BEYOND));
    // The places are free again once the connections have ended.
    drop(streams);
    for _ in 0..MOST_ACCEPTED {
        assert!(matches!(wait(&mut links), Incoming::Closed { .. }));
    }
    let end = Instant::now().checked_add(PATIENCE).unwrap();
    loop {
        // The thread of a connection gives its place back just after it told the end.
        let _stream = TcpStream::connect(address).unwrap();
        if matches!(wait(&mut links), Incoming::Connected { .. }) {
            return;
        }
        assert!(Instant::now() < end);
    }
}

#[test]
fn connections_that_take_no_bytes_end_together_in_time() {
    const SLOW: usize = 3;
    const MARGIN: Duration = Duration::from_secs(3);
    let (mut links, address) = listening();
    let streams: Vec<_> = (0..SLOW).map(|_| TcpStream::connect(address).unwrap()).collect();
    let message: Arc<[u8]> = vec![0; LONG].into();
    for _ in 0..SLOW {
        let (link, added) = take(&mut links);
        added.unwrap();
        while links.send(link, &message) {}
    }
    let begun = Instant::now();
    links.finish();
    assert!(begun.elapsed() < LONGEST_FINISH + MARGIN, "{:?}", begun.elapsed());
    drop(streams);
}

#[test]
fn what_waits_is_written_before_the_end() {
    let (mut links, address) = listening();
    let mut stream = TcpStream::connect(address).unwrap();
    let (link, added) = take(&mut links);
    added.unwrap();
    let message: Arc<[u8]> = b"the last message".as_slice().into();
    assert!(links.send(link, &message));
    links.finish();
    assert_eq!(read_message(&mut stream).unwrap().unwrap(), *message);
    assert!(read_message(&mut stream).unwrap().is_none());
}

#[test]
fn the_error_that_ended_the_writing_is_told() {
    let (mut links, address) = listening();
    let stream = TcpStream::connect(address).unwrap();
    let (link, added) = take(&mut links);
    added.unwrap();
    // The other side goes away with bytes that it did not read, so that writing fails.
    let message: Arc<[u8]> = vec![0; LONG].into();
    while links.send(link, &message) {}
    drop(stream);
    assert!(matches!(wait(&mut links), Incoming::Closed { .. }));
    let end = Instant::now().checked_add(PATIENCE).unwrap();
    while links.open[&link].writer.error.get().is_none() {
        assert!(Instant::now() < end);
        thread::sleep(FINISH_PAUSE);
    }
    assert!(links.remove(link).unwrap().write_error.is_some());
    assert!(links.remove(link).is_none());
}

#[test]
fn an_address_that_does_not_answer_is_named() {
    // The port is free again when the listener is gone.
    let address = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let mut links = Links::new();
    links.dial(address.clone()).unwrap();
    let Incoming::NotReached { address: told, error } = wait(&mut links) else { panic!("it is not reached") };
    assert_eq!((told, error.kind()), (address, io::ErrorKind::ConnectionRefused));
}

#[test]
fn what_is_typed_and_what_comes_take_turns() {
    let mut links = Links::new();
    for line in ["one", "two"] {
        links.type_line(Instant::now(), line);
        links.sender.send(Incoming::Typed).unwrap();
        links.sender.send(Incoming::Message { link: LinkId(0), bytes: Vec::new() }).unwrap();
    }
    let order: Vec<_> = (0..4).map(|_| matches!(wait(&mut links), Incoming::Line { .. })).collect();
    assert_eq!(order.iter().filter(|line| **line).count(), 2);
    assert_ne!(order, [true, true, false, false]);
    assert!(links.next(Some(Instant::now())).is_none());
}

#[test]
fn a_connection_is_silent_until_the_device_takes_something_from_it() {
    let (mut links, address) = listening();
    let _stream = TcpStream::connect(address).unwrap();
    let (link, added) = take(&mut links);
    added.unwrap();
    let asked = Instant::now();
    assert!(links.is_silent_since(link, asked));
    links.heard(link, None);
    assert!(!links.is_silent_since(link, asked));
}
