// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What went over the bus, as the cores of the receivers reported it: the transfers of the history,
//! put together by packet number, and the rules every message of the library follows whatever the
//! test is about.

use std::collections::{BTreeMap, BTreeSet};

use cpb_simulator::interface::EventDetail;
use cpb_simulator::world::{Entry, Happening};
use cpb_simulator::{Participant, World};
use cpb_sys::cpb_event_kind;

use crate::membership::{MEMBERSHIP_REQUEST, MembershipBody};
use crate::membership_scenes::short_code_digits;
use crate::messages::{
    DEVICE_DESCRIPTION, Description, ECHO, EXCHANGE_HEADER_LENGTH, ExchangeId, MAX_DIAGNOSTIC_LENGTH,
    MAX_PAYLOAD_LENGTH, Message, Reader, TRANSFER_NAME_LENGTH, TRANSFER_RECEIPT,
};
use crate::object_calls::hash_length;
use crate::objects::{Asked as AskedObject, OBJECT_NOT_AVAILABLE, OBJECT_TRANSFER, packets_of_range};

/// A transfer as its receiver took it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// The position of the receiver in the world.
    pub receiver: usize,
    /// The key reference of the sender.
    pub sender: Vec<u8>,
    /// The application protocol.
    pub protocol: u16,
    /// `max_transfer_length` of its setup packet.
    pub max_transfer_length: u32,
    /// Its transfer number.
    pub transfer_number: u32,
    /// The payloads of its data packets, by packet number.
    pub packets: BTreeMap<u32, Vec<u8>>,
    /// The number of the packet with the end-of-transfer flag.
    pub last: Option<u32>,
    /// Where in the history it was opened.
    pub opened_at: usize,
}

impl Taken {
    /// Whether every packet from 1 to the last arrived.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.last.is_some_and(|last| (1..=last).all(|number| self.packets.contains_key(&number)))
    }

    /// The payloads one after another.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.packets.values().flatten().copied().collect()
    }

    /// The message it carries, if it is whole and one of the form.
    #[must_use]
    pub fn message(&self) -> Option<Message> {
        if self.is_whole() { Message::read(&self.bytes()).ok() } else { None }
    }
}

/// The incoming transfers of the devices at `receivers` in the history from `mark` on, in the order
/// their setup packets were taken.
#[must_use]
pub fn transfers_since(world: &World, receivers: &[usize], mark: usize) -> Vec<Taken> {
    let mut taken: Vec<Taken> = Vec::new();
    let mut open: BTreeMap<(usize, Vec<u8>, u32), usize> = BTreeMap::new();
    for (position, entry) in world.history.iter().enumerate().skip(mark) {
        let Entry { participant: Participant::Device(receiver), happening: Happening::Event(event), .. } = entry else {
            continue;
        };
        let EventDetail::Transfer { peer, transfer_number, numbers, payload, .. } = &event.detail else {
            continue;
        };
        if !receivers.contains(receiver) {
            continue;
        }
        let name = (*receiver, peer.clone(), *transfer_number);
        let narrow = |index: usize| numbers.get(index).and_then(|number| u32::try_from(*number).ok()).unwrap_or(0);
        if event.kind == cpb_event_kind::CPB_EVENT_TRANSFER_OPENED {
            /// Where the application protocol stands among the numbers of an opened transfer.
            const PROTOCOL: usize = 2;
            open.insert(name, taken.len());
            taken.push(Taken {
                receiver: *receiver,
                sender: peer.clone(),
                protocol: u16::try_from(narrow(PROTOCOL)).unwrap_or_default(),
                max_transfer_length: narrow(0),
                transfer_number: *transfer_number,
                opened_at: position,
                ..Taken::default()
            });
        } else if event.kind == cpb_event_kind::CPB_EVENT_PACKET_ACCEPTED {
            let Some(transfer) = open.get(&name).and_then(|index| taken.get_mut(*index)) else {
                continue;
            };
            transfer.packets.insert(narrow(0), payload.clone());
            if narrow(1) != 0 {
                transfer.last = Some(narrow(0));
            }
        }
    }
    taken
}

/// The rules of a description that a device sends (application-protocols.md 2.3, 5.1).
fn description_error(body: &[u8]) -> Option<String> {
    let description = match Description::read(body) {
        Ok(description) => description,
        Err(error) => return Some(error),
    };
    (description.write() != body).then(|| "bytes after the fields the document defines (2.3)".to_owned())
}

/// Bytes of an application protocol number.
const NUMBER_LENGTH: usize = 2;

/// The rules of the bodies of Echo, Device Description and Transfer Receipt that a device sends.
fn body_error(protocol: u16, message: &Message) -> Option<String> {
    let one_response_packet = |max_response_length: u32| {
        (max_response_length != 1).then(|| format!("max_response_length {max_response_length} and not 1"))
    };
    match (protocol, message) {
        (ECHO | TRANSFER_RECEIPT, Message::Notification { .. }) => {
            Some("a notification in a protocol that has none (4, 6.2)".to_owned())
        }
        (ECHO, Message::Request(request)) => one_response_packet(request.max_response_length),
        (DEVICE_DESCRIPTION, Message::Request(request)) => {
            let mut reader = Reader::new(&request.body);
            match reader.short_string() {
                Ok(asked) if reader.is_empty() && asked.len() % NUMBER_LENGTH == 0 => None,
                other => Some(format!("a body that is not a list of numbers: {other:?}")),
            }
        }
        (DEVICE_DESCRIPTION, Message::Response { body, .. } | Message::Notification { body, .. }) => {
            description_error(body)
        }
        (TRANSFER_RECEIPT, Message::Request(request)) if request.body.len() == TRANSFER_NAME_LENGTH => {
            one_response_packet(request.max_response_length)
        }
        (TRANSFER_RECEIPT, Message::Response { body, .. }) if matches!(body.as_slice(), [1..=3]) => None,
        (OBJECT_TRANSFER, message) => object_error(message),
        (MEMBERSHIP_REQUEST, message) => membership_error(message),
        (TRANSFER_RECEIPT, Message::Request(_) | Message::Response { .. }) => {
            Some("a body of another length or value than Section 6.1 defines".to_owned())
        }
        _ => None,
    }
}

/// The rules of the bodies of Membership Request that a device sends (membership-request.md 3, 3.5).
fn membership_error(message: &Message) -> Option<String> {
    let request = match message {
        Message::Request(request) => request,
        Message::Notification { .. } => {
            return Some("a notification of Membership Request (membership-request.md 3.5)".to_owned());
        }
        Message::Error { .. } | Message::Response { .. } => return None,
    };
    let asked = match short_code_digits().map(|digits| MembershipBody::read(&request.body, digits)) {
        Ok(Ok(asked)) => asked,
        other => return Some(format!("a body that is no membership request: {other:?}")),
    };
    (asked.write() != request.body)
        .then(|| "bytes after the fields the document defines (membership-request.md 3)".to_owned())
}

/// The rules of the bodies of Object Transfer that a device sends (object-transfer.md 3, 4, 5.1, 7.2).
fn object_error(message: &Message) -> Option<String> {
    let request = match message {
        Message::Request(request) => request,
        Message::Error { code: OBJECT_NOT_AVAILABLE, diagnostic, .. } if !diagnostic.is_empty() => {
            return Some("object_not_available with a diagnostic (object-transfer.md 4)".to_owned());
        }
        Message::Notification { .. } => {
            return Some("a notification of Object Transfer (object-transfer.md 3.4)".to_owned());
        }
        Message::Error { .. } | Message::Response { .. } => return None,
    };
    let asked = match hash_length().map(|length| AskedObject::read(&request.body, length)) {
        Ok(Ok(asked)) => asked,
        other => return Some(format!("a body that is no request of Object Transfer: {other:?}")),
    };
    if asked.write() != request.body {
        return Some("bytes after the fields the document defines (object-transfer.md 3)".to_owned());
    }
    let packets = match asked {
        AskedObject::Read { length, .. } => packets_of_range(length),
        AskedObject::Offer { .. } | AskedObject::Ended { .. } => 1,
    };
    (request.max_response_length != packets)
        .then(|| format!("max_response_length {} and not {packets}", request.max_response_length))
}

/// What one transfer of the library breaks by itself.
fn shape_error(transfer: &Taken) -> Option<String> {
    let last = transfer.last.unwrap_or(u32::MAX);
    if let Some((number, payload)) =
        transfer.packets.iter().find(|(number, payload)| **number < last && payload.len() != MAX_PAYLOAD_LENGTH)
    {
        return Some(format!("packet {number}, not the last, has {} bytes (3.2)", payload.len()));
    }
    if transfer.packets.get(&1).is_some_and(|payload| payload.len() < EXCHANGE_HEADER_LENGTH) {
        return Some("packet 1 is shorter than exchange_header_length (3.2)".to_owned());
    }
    if !transfer.is_whole() {
        return None;
    }
    let message = match Message::read(&transfer.bytes()) {
        Ok(message) => message,
        Err(error) => return Some(error),
    };
    if let Message::Error { code, diagnostic, .. } = &message {
        let text = diagnostic.len() <= MAX_DIAGNOSTIC_LENGTH && std::str::from_utf8(diagnostic).is_ok();
        if *code == 0 || last != 1 || !text {
            let length = diagnostic.len();
            return Some(format!("an error with the code {code} and {length} bytes of diagnostic (3.6, 3.9)"));
        }
    }
    body_error(transfer.protocol, &message)
}

/// What one device sent: its receiver, the protocol and the bytes of a message, by its identifier.
type Made = BTreeMap<(Vec<u8>, ExchangeId), (usize, u16, Vec<u8>)>;

/// Every copy of a request a device took from another, by the responder, the requester, the protocol and
/// the exchange, with the greatest `max_response_length` and the copies without a whole answer.
type Asked = BTreeMap<(usize, Vec<u8>, u16, ExchangeId), (u32, usize)>;

/// The messages of the history as the rules between messages see them.
#[derive(Debug, Default)]
struct Exchanges {
    /// The requests and notifications of every device.
    made: Made,
    /// The copies of requests, whole or not.
    asked: Asked,
}

impl Exchanges {
    /// Looks at one transfer; gives what it breaks together with those before it. `judged` says
    /// whether the library sent it, and `sender` is the place of its sender.
    fn look(&mut self, transfer: &Taken, sender: Option<(usize, &[u8])>, judged: bool) -> Option<String> {
        let start = transfer.packets.get(&1)?;
        let message = Message::read(start).ok()?;
        let id = message.exchange();
        if let Message::Request(request) = &message {
            let asked = (transfer.receiver, transfer.sender.clone(), transfer.protocol, id);
            let (longest, copies) = self.asked.entry(asked).or_default();
            *longest = (*longest).max(request.max_response_length);
            *copies = copies.saturating_add(1);
        }
        if !judged {
            return None;
        }
        match message {
            Message::Request(_) | Message::Notification { .. } => {
                if !transfer.is_whole() {
                    return None;
                }
                let made = (transfer.receiver, transfer.protocol, transfer.bytes());
                let first = self.made.entry((transfer.sender.clone(), id)).or_insert_with(|| made.clone());
                (*first != made).then(|| format!("two different messages with the identifier {id} (3.3, 3.5)"))
            }
            Message::Response { .. } | Message::Error { .. } => {
                let (sender, receiver) = sender?;
                let asked = (sender, receiver.to_vec(), transfer.protocol, id);
                match self.asked.get_mut(&asked) {
                    None => Some(format!("an answer with the identifier {id} without a request of it (3.5, 9.3)")),
                    Some((longest, _)) if transfer.max_transfer_length > *longest => Some(format!(
                        "an answer of {} packets to a request that takes {longest} (3.6)",
                        transfer.max_transfer_length
                    )),
                    Some((_, 0)) if transfer.is_whole() => {
                        Some(format!("more answers with the identifier {id} than copies of it (3.6)"))
                    }
                    Some((_, copies)) => {
                        *copies = copies.saturating_sub(usize::from(transfer.is_whole()));
                        None
                    }
                }
            }
        }
    }
}

/// What the messages of the library in the history from `mark` on break. `devices` gives the position
/// and the key reference of every device, and whether the library speaks for it there;
/// `forms` gives the protocols that use the form.
#[must_use]
pub fn broken_rules(
    world: &World,
    mark: usize,
    devices: &[(usize, Vec<u8>, bool)],
    forms: &BTreeSet<u16>,
) -> Vec<String> {
    let positions: Vec<usize> = devices.iter().map(|(position, ..)| *position).collect();
    let mut exchanges = Exchanges::default();
    let mut broken = Vec::new();
    for transfer in transfers_since(world, &positions, mark) {
        if !forms.contains(&transfer.protocol) {
            continue;
        }
        let sender = devices.iter().find(|(_, reference, _)| *reference == transfer.sender);
        let receiver = devices.iter().find(|(position, ..)| *position == transfer.receiver);
        let judged = sender.is_some_and(|(_, _, library)| *library);
        let places = sender.zip(receiver).map(|(sender, receiver)| (sender.0, receiver.1.as_slice()));
        let shape = if judged { shape_error(&transfer) } else { None };
        for error in shape.into_iter().chain(exchanges.look(&transfer, places, judged)) {
            broken.push(format!(
                "device {:?} to device {}, protocol {:#06x}, transfer {}: {error}",
                sender.map(|(position, ..)| *position),
                transfer.receiver,
                transfer.protocol,
                transfer.transfer_number
            ));
        }
    }
    broken
}
