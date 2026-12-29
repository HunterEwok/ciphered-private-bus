// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use std::net::{TcpListener, TcpStream};

use super::*;
use crate::storage::RecordName;
use crate::unit_support::HostPlace;

fn device(number: u8) -> KeyReference {
    KeyReference::new(&[number; 32]).unwrap()
}

fn transfer(number: u32) -> TransferId {
    TransferId { device: device(2), direction: Direction::Incoming, transfer_number: Number::new(number).unwrap() }
}

fn opened(number: u32, application_protocol: u16) -> Event {
    Event::TransferOpened { transfer: transfer(number), max_transfer_length: 1, receive_limit: 1, application_protocol }
}

fn packet(number: u32, packet_number: Number, end_of_transfer: bool) -> Event {
    let payload = cpb::device::events::PayloadPlace::new(0, 0);
    Event::PacketAccepted { transfer: transfer(number), packet_number, end_of_transfer, payload }
}

#[test]
fn only_a_whole_transfer_of_the_text_protocol_is_shown_as_a_text() {
    const TEXT_BYTES: &[u8] = b"a text";
    let place = HostPlace::new("texts");
    let mut host = place.open();
    let mut news = |event: Event| host.news_of(&event, TEXT_BYTES.to_vec());
    let text = Some(News::Text { from: device(2), bytes: TEXT_BYTES.to_vec() });
    // Another protocol, a packet without the mark of the end, one that is not the first, and a transfer
    // that nothing announced.
    assert_eq!(news(opened(1, NOTE)), None);
    assert_eq!(news(packet(1, FIRST_PACKET, true)), None);
    assert_eq!(news(opened(2, TEXT)), None);
    assert_eq!(news(packet(2, FIRST_PACKET, false)), None);
    assert_eq!(news(packet(2, FIRST_PACKET.next().unwrap(), true)), None);
    assert_eq!(news(packet(3, FIRST_PACKET, true)), None);
    assert_eq!(news(opened(4, TEXT)), None);
    assert_eq!(news(packet(4, FIRST_PACKET, true)), text);
    assert_eq!(news(packet(4, FIRST_PACKET, true)), None);
    let ended =
        Event::TransferEnded { transfer: transfer(5), reason: cpb::device::transfers::EndReason::PeerRestarted };
    assert_eq!(news(opened(5, TEXT)), None);
    assert_eq!(news(ended), None);
    assert_eq!(news(packet(5, FIRST_PACKET, true)), None);
}

#[test]
fn texts_that_never_come_whole_take_a_limited_room() {
    let place = HostPlace::new("begun-texts");
    let mut host = place.open();
    for number in 1..=u32::try_from(2 * MOST_BEGUN_TEXTS).unwrap() {
        host.news_of(&opened(number, TEXT), Vec::new());
    }
    assert_eq!(host.begun_texts.len(), MOST_BEGUN_TEXTS);
}

#[test]
fn the_announcement_of_a_new_device_is_not_kept_once_the_host_knows_it() {
    let place = HostPlace::new("announcement");
    let mut host = place.open();
    let bootstrapped = Event::Bootstrapped { device: device(2), code_number: device(3) };
    for (kind, kept) in [(MessageKind::NewDeviceAnnouncement, false), (MessageKind::SessionAnnouncement, true)] {
        host.announcement = Some(message(kind));
        assert_eq!(host.news_of(&bootstrapped, Vec::new()), Some(News::Bootstrapped));
        assert_eq!(host.announcement.is_some(), kept, "{kind:?}");
    }
}

/// The header of a message of `kind` without a body, by which the program tells the messages apart.
fn message(kind: MessageKind) -> Arc<[u8]> {
    let message: Vec<u8> = vec![1, 0, kind.value(), 0, 0, 0, 0];
    message.into()
}

#[test]
fn a_record_that_only_a_later_version_can_have_written_is_named_so() {
    /// A kind of record that this version of the logical device does not have.
    const LATER_KIND: u32 = 4_000_000_000;
    let place = HostPlace::new("later-record");
    place.open().finish();
    let storage = Storage::open(&place.data(), false).unwrap();
    storage.write(RecordName { kind: LATER_KIND, index: 0 }, b"later").unwrap().erase().unwrap();
    let opened = Device::open(storage, None, OwnProtocols::None, Errors::new(Details::Shown));
    let (failure, _) = opened.err().unwrap();
    assert!(matches!(failure.cause, Cause::LogicalDevice { status: Status::RecordTooNew, .. }), "{failure:?}");
    assert!(failure.phrase.contains("A later version of this program"), "{}", failure.phrase);
}

/// A connection of `host` with its other end.
fn connection(host: &mut Device, listener: &TcpListener, link: u64) -> (LinkId, TcpStream) {
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (other, _) = listener.accept().unwrap();
    host.links.add(LinkId(link), stream, "peer".to_owned()).unwrap();
    (LinkId(link), other)
}

/// Whether a message waits at the other end of a connection.
fn has_message(stream: &mut TcpStream) -> bool {
    const PATIENCE: Duration = Duration::from_millis(300);
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    crate::frame::read_message(stream).is_ok_and(|message| message.is_some())
}

#[test]
fn a_message_for_one_device_goes_to_its_own_connection_and_to_no_stranger() {
    let place = HostPlace::new("one-device");
    let mut host = place.open();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (own, mut own_end) = connection(&mut host, &listener, 1);
    let (repeater, mut repeater_end) = connection(&mut host, &listener, 2);
    let (_, mut stranger_end) = connection(&mut host, &listener, 3);
    let lamp = device(2);
    host.links.heard(own, Some(lamp));
    let message: Arc<[u8]> = b"for the lamp".as_slice().into();
    // A stranger repeated the announcement of the device, so its connection counts as the last one.
    assert!(host.send_to(&lamp, Some(repeater), &message));
    assert!(has_message(&mut own_end) && has_message(&mut repeater_end) && !has_message(&mut stranger_end));
    host.links.close(own);
    host.links.close(repeater);
    assert!(!host.send_to(&lamp, Some(repeater), &message));
    assert!(!has_message(&mut stranger_end));
}

#[test]
fn a_connection_over_which_the_device_was_heard_is_not_closed() {
    let place = HostPlace::new("heard");
    let mut host = place.open();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (link, _end) = connection(&mut host, &listener, 1);
    let lamp = device(2);
    std::thread::sleep(Duration::from_millis(5));
    let asked = host.now();
    host.links.heard(link, Some(lamp));
    host.close_silent_connections_of(&lamp, asked).unwrap();
    assert!(host.links.is_open(link));
    std::thread::sleep(Duration::from_millis(5));
    let asked = host.now();
    host.close_silent_connections_of(&lamp, asked).unwrap();
    assert!(!host.links.is_open(link));
}

#[test]
fn the_keys_are_erased_before_the_connections_are_closed() {
    let place = HostPlace::new("end");
    let mut host = place.open();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // The other end reads nothing, so that the connection takes its time.
    let (link, end) = connection(&mut host, &listener, 1);
    let message: Arc<[u8]> = vec![0; LONGEST_MESSAGE].into();
    while host.links.send(link, &message) {}
    let ended = std::thread::spawn(move || host.finish());
    // The log is written while the connection still waits.
    let deadline = Instant::now() + Duration::from_secs(4);
    while !place.log().contains(KEYS_ERASED) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!place.log().contains(CONNECTIONS_CLOSED));
    drop(end);
    ended.join().unwrap();
    assert!(place.log().contains(CONNECTIONS_CLOSED));
}

#[test]
fn a_system_that_the_protocol_does_not_take_is_left_out_and_logged() {
    let place = HostPlace::new("system");
    let mut host = place.open();
    assert!(!place.log().contains("not stated"), "{}", place.log());
    state_kind(&mut host.protocols, OperatingSystem::new("Not Permitted", "1"), &mut host.errors);
    let log = place.log();
    assert!(log.contains("InvalidArgument") && log.contains("Not Permitted"), "{log}");
    assert!(!log.contains("the kind of device is not stated"), "{log}");
}
