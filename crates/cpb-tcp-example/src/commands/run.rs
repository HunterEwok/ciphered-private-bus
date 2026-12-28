// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `run`: a session with the other devices, in which the person sends commands and reads answers.

use std::collections::{BTreeMap, BTreeSet};

use cpb::codec::MAX_PAYLOAD_LENGTH;
use cpb::device::log::KeyReference;
use cpb::device::names::Role;
use cpb_application_protocols::{
    DEVICE_DESCRIPTION, DeviceDescription, DeviceKind, ECHO, ErrorCode, ExchangeId, Execution, Outcome, ProtocolEvent,
    RequestHandle, TRANSFER_RECEIPT, TransferName, TransferReceipt,
};

use crate::device::{Device, FIRST_PACKET, LONGEST_TEXT_IN_PACKETS, NOTE, News, TEXT};
use crate::exchanges::{Exchanges, GivenUp, Question, Waiting};
use crate::failure::Failure;
use crate::screen::{quoted, say, short_reference};
use crate::session::{Addresses, CLOSED_ON_HOST, Heard};
use crate::system::appearance_name;

/// What `help` prints within the session.
const HELP: &str = "\
echo            ask the other device to send some bytes back
describe        ask it what it is
request TEXT    ask it to show a note; it answers with the number of notes it has shown
send TEXT       send it a text without an answer
receipt         ask whether the last text arrived
peers           list the devices that are connected
members         list all devices of the group; only the host knows them
use NUMBER      choose the device for the commands above, as numbered by peers
quit            end the session";

/// The bytes that echo carries.
const ECHO_DATA: &[u8] = b"cpb-tcp-example";
/// The most data packets of a description that this program takes in a response.
const LONGEST_DESCRIPTION: u32 = 2;
/// The most data packets of the answer to a note.
const LONGEST_NOTE_ANSWER: u32 = 1;

/// What the person reads if a text stays here.
const NOT_SENT: &str = "The text could not be sent.";

/// What the session knows beside the device.
#[derive(Debug, Default)]
struct Session {
    exchanges: Exchanges,
    /// The device that the person chose.
    chosen: Option<KeyReference>,
    /// The last text sent to each device, with its transfer.
    last_text: BTreeMap<Vec<u8>, (TransferName, String)>,
    /// Connected devices whose name in the group is not known yet, so that nobody was told of them.
    nameless: BTreeSet<Vec<u8>>,
    /// Notes shown since the program started.
    notes: u32,
}

/// Whether the session goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    GoOn,
    Quit,
}

/// What a response tells, copied out of the memory of the protocols.
#[derive(Debug)]
enum Told {
    Ended { device: KeyReference, lines: Result<Vec<String>, Failure> },
    Note { request: RequestHandle, device: KeyReference, text: Vec<u8> },
}

/// Connects the devices and does what the person types.
pub(super) fn run(device: &mut Device, addresses: Addresses) -> Result<(), Failure> {
    match device.begin_session()? {
        Role::Host | Role::Member => {}
        Role::HostAfterClosure => say(CLOSED_ON_HOST)?,
        role => {
            let phrase = "The group owner has not added this device yet. Please go on with join.";
            return Err(Failure::program(phrase, format!("the role of the device is {role:?}")));
        }
    }
    device.read_lines()?;
    device.connect(addresses)?;
    say("Type help for the commands.")?;
    let mut session = Session::default();
    loop {
        for heard in device.hear(session.exchanges.deadline())? {
            let after = match heard {
                Heard::Line { text, .. } => match session.command(device, text.trim()) {
                    Ok(after) => after,
                    Err(failure) => {
                        device.errors.show(&failure);
                        After::GoOn
                    }
                },
                Heard::News(news) => {
                    session.tell_news(device, &news)?;
                    After::GoOn
                }
                // A program without a terminal goes on answering the other devices.
                Heard::InputEnded => After::GoOn,
            };
            if after == After::Quit {
                return Ok(());
            }
        }
        let now = device.now();
        for given_up in session.exchanges.repeat(now, device)? {
            let name = device.name_of(&given_up.waiting.device);
            device.errors.show(&unknown_outcome(&name, &given_up));
            // A device that this one may not ask any more did not fail to answer.
            if given_up.refusal.is_none() {
                device.close_silent_connections_of(&given_up.waiting.device, given_up.waiting.asked)?;
            }
        }
        session.take_told(device)?;
    }
}

impl Session {
    fn command(&mut self, device: &mut Device, line: &str) -> Result<After, Failure> {
        let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim();
        let now = device.now();
        match word {
            "" => {}
            "help" => say(HELP)?,
            "quit" => return Ok(After::Quit),
            "peers" => self.list_peers(device)?,
            "members" => list_members(device)?,
            "use" => self.choose(device, rest)?,
            "echo" => {
                let to = self.receiver(device)?;
                let sent = device.protocols.send_echo(&mut device.core, now, &to, ECHO_DATA);
                self.wait(now, to, Question::Echo, sent)?;
            }
            "describe" => {
                let to = self.receiver(device)?;
                let sent = device.protocols.request_description(&mut device.core, now, &to, LONGEST_DESCRIPTION, &[]);
                self.wait(now, to, Question::Description, sent)?;
            }
            "request" => {
                let to = self.receiver(device)?;
                needs_text(rest)?;
                let body = rest.as_bytes();
                let sent = device.protocols.send_request(&mut device.core, now, &to, NOTE, LONGEST_NOTE_ANSWER, body);
                self.wait(now, to, Question::Note, sent)?;
            }
            "send" => self.send_text(device, now, rest)?,
            "receipt" => {
                let to = self.receiver(device)?;
                let (transfer, text) = self.last_text.get(to.as_bytes()).cloned().ok_or_else(|| {
                    Failure::program("No text was sent to this device yet.", "no transfer to ask about in this session")
                })?;
                let sent = device.protocols.request_receipt(&mut device.core, now, &to, transfer);
                self.wait(now, to, Question::Receipt { transfer, text }, sent)?;
            }
            _ => {
                let cause = format!("the first word is {}", quoted(word.as_bytes()));
                return Err(Failure::program("There is no such command. Type help for the list.", cause));
            }
        }
        Ok(After::GoOn)
    }

    fn wait(
        &mut self,
        now: u64,
        to: KeyReference,
        question: Question,
        sent: Result<ExchangeId, cpb_application_protocols::Refusal>,
    ) -> Result<(), Failure> {
        self.exchanges.add(now, sent.map_err(Failure::refused)?, to, question);
        Ok(())
    }

    fn send_text(&mut self, device: &mut Device, now: u64, text: &str) -> Result<(), Failure> {
        let to = self.receiver(device)?;
        needs_text(text)?;
        if text.len() > MAX_PAYLOAD_LENGTH {
            let cause = format!("{} bytes, and one data packet carries {MAX_PAYLOAD_LENGTH}", text.len());
            return Err(Failure::program("This text is too long.", cause));
        }
        let opened = device.protocols.open_transfer(&mut device.core, now, &to, LONGEST_TEXT_IN_PACKETS, TEXT);
        let transfer = opened.map_err(Failure::refused)?;
        let number = transfer.transfer_number;
        let sent = device.call(NOT_SENT, |core, now| {
            core.send_data(now, to.as_bytes(), number, FIRST_PACKET, true, text.as_bytes())
        });
        if let Err(failure) = sent {
            // The transfer would keep its place; the error of the packet is the one to tell.
            let _ = device.call(NOT_SENT, |core, now| core.cancel_transfer(now, to.as_bytes(), number));
            return Err(failure);
        }
        self.last_text.insert(to.as_bytes().to_vec(), (transfer, text.to_owned()));
        say("The text is on its way. Type receipt to ask whether it arrived.")
    }

    /// The device that a command is for: the one chosen, or the only one connected.
    fn receiver(&self, device: &Device) -> Result<KeyReference, Failure> {
        if let Some(chosen) = self.chosen {
            return Ok(chosen);
        }
        match connected(device).as_slice() {
            [] => Err(Failure::program(
                "No other device is connected yet.",
                "the logical device holds no session of another",
            )),
            [only] => Ok(*only),
            several => {
                let cause = format!("{} devices are connected and none is chosen", several.len());
                Err(Failure::program("Several devices are connected. Type peers, then use NUMBER.", cause))
            }
        }
    }

    fn list_peers(&self, device: &Device) -> Result<(), Failure> {
        let peers = connected(device);
        if peers.is_empty() {
            return say("No other device is connected yet.");
        }
        for (number, peer) in (1_u32..).zip(&peers) {
            let mark = if self.chosen.as_ref() == Some(peer) { ", chosen" } else { "" };
            say(format!("{number}. {}, key {}...{mark}", device.name_of(peer), short_reference(peer)))?;
        }
        Ok(())
    }

    fn choose(&mut self, device: &Device, number: &str) -> Result<(), Failure> {
        let chosen = number.parse::<usize>().ok().and_then(|number| number.checked_sub(1));
        let peer = chosen.and_then(|place| connected(device).get(place).copied()).ok_or_else(|| {
            let cause = format!("{} is no number of the list", quoted(number.as_bytes()));
            Failure::program("Please give a number that peers shows.", cause)
        })?;
        self.chosen = Some(peer);
        say(format!("The commands go to {}.", device.name_of(&peer)))
    }

    fn tell_news(&mut self, device: &Device, news: &News) -> Result<(), Failure> {
        match news {
            News::PeerConnected(peer) if device.core.peer_display_name(peer).is_empty() => {
                self.nameless.insert(peer.as_bytes().to_vec());
                Ok(())
            }
            News::PeerNamed(peer) if !self.nameless.remove(peer.as_bytes()) => Ok(()),
            News::PeerConnected(peer) | News::PeerNamed(peer) => {
                say(format!("Connected on the bus: {}.", device.name_of(peer)))
            }
            News::Text { from, bytes } => say(format!("{} sent a text: {}", device.name_of(from), quoted(bytes))),
            News::GroupStateAccepted => say("The group changed."),
            News::GroupNamed => say("The names of the group came."),
            _ => Ok(()),
        }
    }

    /// Takes what the protocols tell: the outcomes, and the notes of the other devices.
    fn take_told(&mut self, device: &mut Device) -> Result<(), Failure> {
        loop {
            let Some(event) = device.protocols.poll_event() else { return Ok(()) };
            let Some(told) = told_by(&event, &mut self.exchanges) else { continue };
            match told {
                Told::Ended { device: peer, lines } => match lines {
                    Ok(lines) => say(format!("{}: {}", device.name_of(&peer), lines.join("\n  ")))?,
                    Err(failure) => device.errors.show(&failure),
                },
                Told::Note { request, device: peer, text } => {
                    self.notes = self.notes.saturating_add(1);
                    say(format!("Note {} of {}: {}", self.notes, device.name_of(&peer), quoted(&text)))?;
                    let (now, answer) = (device.now(), self.notes.to_be_bytes());
                    let answered = device.protocols.send_response(&mut device.core, now, request, &answer);
                    if let Err(refusal) = answered {
                        device.errors.show(&Failure::refused(refusal));
                    }
                }
            }
        }
    }
}

/// Lists the devices of the group state that this device hosts.
fn list_members(device: &Device) -> Result<(), Failure> {
    let state = device.group_state()?;
    say(format!("The group {} has {} devices:", quoted(state.group_name), state.line_count))?;
    for line in device.group_lines()? {
        let host = if line.is_host { ", the host" } else { "" };
        say(format!("{}, key {}...{host}", quoted(line.display_name), short_reference(&line.device)))?;
    }
    Ok(())
}

fn needs_text(text: &str) -> Result<(), Failure> {
    if text.is_empty() {
        return Err(Failure::program("Please write a text after the command.", "the text is empty"));
    }
    Ok(())
}

/// The devices whose sessions this one holds, in the order of their keys.
fn connected(device: &Device) -> Vec<KeyReference> {
    let peers = 0..device.core.peer_count();
    let mut references: Vec<_> =
        peers.filter_map(|place| device.core.peer(place).ok()).map(|peer| peer.device).collect();
    references.sort_by(|one, other| one.as_bytes().cmp(other.as_bytes()));
    references
}

fn told_by(event: &ProtocolEvent<'_>, exchanges: &mut Exchanges) -> Option<Told> {
    match *event {
        ProtocolEvent::ExchangeEnded { exchange, protocol, outcome, .. } => {
            let Waiting { device, question, .. } = exchanges.take(exchange)?;
            Some(Told::Ended { device, lines: lines_of(protocol, &question, &outcome) })
        }
        ProtocolEvent::Request { request, device, body, .. } => {
            Some(Told::Note { request, device, text: body.to_vec() })
        }
        // This program defines no protocol with notifications.
        ProtocolEvent::Notification { .. } | ProtocolEvent::Description { .. } => None,
    }
}

/// What the person reads about the outcome of an exchange.
fn lines_of(protocol: u16, question: &Question, outcome: &Outcome<'_>) -> Result<Vec<String>, Failure> {
    let line = match outcome {
        Outcome::Echo { round_trip_time: Some(time) } => format!("the bytes came back after {time} ms"),
        Outcome::Echo { round_trip_time: None } => "the bytes came back; it was asked more than once".to_owned(),
        Outcome::Description(description) => return Ok(description_lines(description)),
        Outcome::Receipt(receipt) => match receipt {
            TransferReceipt::Complete => format!("{} arrived whole", text_asked_about(question)),
            TransferReceipt::Incomplete => format!("{} has not arrived whole yet", text_asked_about(question)),
            TransferReceipt::Unknown => {
                format!("it knows nothing of {}, which may have arrived or not", text_asked_about(question))
            }
        },
        Outcome::Response(body) => match (protocol, <[u8; size_of::<u32>()]>::try_from(*body)) {
            (NOTE, Ok(number)) => format!("the note is shown; it is number {} there", u32::from_be_bytes(number)),
            _ => return Err(not_understood(protocol, &format!("a response of {} bytes", body.len()))),
        },
        Outcome::Error { code, execution, diagnostic } => return Err(answered_error(*code, *execution, diagnostic)),
        Outcome::NotUnderstood => return Err(not_understood(protocol, "it breaks the form of the protocol")),
    };
    Ok(vec![line])
}

fn description_lines(description: &DeviceDescription<'_>) -> Vec<String> {
    let texts = description.texts;
    // The device chose these words itself, and nothing may be decided by them.
    let mut lines = vec!["the device says of itself:".to_owned()];
    for (what, text) in
        [("manufacturer", texts.manufacturer), ("model", texts.model), ("software version", texts.software_version)]
    {
        if !text.is_empty() {
            lines.push(format!("{what} {}", quoted(text.as_bytes())));
        }
    }
    lines.extend(kind_lines(&description.kind));
    for entry in description.protocols() {
        let name = match entry.number {
            ECHO => "Echo".to_owned(),
            DEVICE_DESCRIPTION => "Device Description".to_owned(),
            TRANSFER_RECEIPT => "Transfer Receipt".to_owned(),
            _ => quoted(entry.private_name.as_bytes()),
        };
        lines.push(format!("protocol 0x{:04x}, {name}", entry.number));
    }
    lines
}

/// What a device states of its kind and its operating system; nothing for what it leaves out or states
/// with a value that this program does not know.
fn kind_lines(kind: &DeviceKind<'_>) -> Vec<String> {
    let appearance = kind.appearance.and_then(appearance_name).map(|name| format!("kind of device {name}"));
    let system = [("operating system", kind.os_name), ("operating system version", kind.os_version)]
        .into_iter()
        .filter(|(_, text)| !text.is_empty())
        .map(|(what, text)| format!("{what} {}", quoted(text.as_bytes())));
    appearance.into_iter().chain(system).collect()
}

fn not_understood(protocol: u16, what: &str) -> Failure {
    let cause = format!("protocol 0x{protocol:04x}: {what}; the request may have been executed");
    Failure::program("The other device gave an answer that this program does not understand.", cause)
}

fn answered_error(code: ErrorCode, execution: Execution, diagnostic: &str) -> Failure {
    let cause = format!(
        "the other device answered with error {code}, execution {execution:?}: {}",
        quoted(diagnostic.as_bytes())
    );
    let phrase = match execution {
        Execution::NotExecuted => "The other device did not do this.",
        Execution::Executed => "The other device did this, but its answer is lost.",
        Execution::PossiblyExecuted => "The other device may have done this or not.",
    };
    Failure::program(phrase, cause)
}

/// The text that a question was about, which need not be the last one that was sent.
fn text_asked_about(question: &Question) -> String {
    match question {
        Question::Receipt { text, .. } => format!("the text {}", quoted(text.as_bytes())),
        _ => "the text".to_owned(),
    }
}

/// The error for an exchange without a response with the device `name`.
fn unknown_outcome(name: &str, given_up: &GivenUp) -> Failure {
    let GivenUp { waiting, unknown, refusal } = given_up;
    let earlier = match &waiting.question {
        Question::Note => " It may have shown the note or not.".to_owned(),
        Question::Receipt { .. } => {
            format!(" {} may have arrived or not.", capitalized(&text_asked_about(&waiting.question)))
        }
        Question::Echo | Question::Description => String::new(),
    };
    let last = unknown.cause.map(|cause| format!("; {cause}")).unwrap_or_default();
    let cause = format!("no response after {} copies of the request{last}", unknown.copies);
    match refusal {
        None => Failure::program(format!("{name} did not answer.{earlier}"), cause),
        // It was this device that did not ask again.
        Some(refusal) => {
            let refused = Failure::refused(*refusal);
            Failure::program(format!("{}{earlier}", refused.phrase), format!("{}; {cause}", refused.cause))
        }
    }
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map(|first| first.to_uppercase().chain(characters).collect()).unwrap_or_default()
}

#[cfg(test)]
#[path = "unit_run.rs"]
mod unit_run;
