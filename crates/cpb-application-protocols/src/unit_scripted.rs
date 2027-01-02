// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A logical device that does what a test says: it gives any event and refuses with any status, also
//! where a real core is hard to bring there.

use core::cell::Cell;
use std::collections::{BTreeMap, VecDeque};

use cpb::codec::{CipherSuite, MAX_PAYLOAD_LENGTH};
use cpb::device::events::{Event, PayloadPlace};
use cpb::device::log::KeyReference;
use cpb::device::peers::{PeerLink, PeerMarks};
use cpb::device::transfers::{Direction, EndReason, TransferId};
use cpb::status::Status;

use crate::membership_request::issued_code_length;
use crate::unit_support::*;
use crate::*;

/// The boot count of the scripted device once its session has started.
pub(crate) const BOOT: u32 = 3;
/// The boot count of the other devices.
pub(crate) const PEER_BOOT: u32 = 7;
pub(crate) const NOW: u64 = 50;

pub(crate) fn device(number: u8) -> KeyReference {
    KeyReference::new(&[number; 32]).unwrap()
}

/// What the protocols did to the logical device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    Open { receiver: KeyReference, number: u32, length: u32, protocol: u16 },
    Data { number: u32, packet: u32, last: bool, payload: Vec<u8> },
    Cancel { number: u32 },
    Limit { protocol: u16, length: u32 },
    Forget { sender: KeyReference, threshold: u32 },
}

/// What a scripted device holds as the host of its group.
#[derive(Debug, Default)]
pub(crate) struct HostSide {
    /// The open codes: their number on the host, and what they are.
    pub(crate) codes: Vec<(u32, Vec<u8>)>,
    pub(crate) last_code: u32,
    /// The notes of the codes by their number.
    pub(crate) notes: BTreeMap<u32, Vec<u8>>,
    /// Why it keeps no note now.
    pub(crate) note_refusal: Option<Status>,
    pub(crate) max_codes: usize,
    pub(crate) waiting: Vec<WaitingDevice>,
    pub(crate) max_waiting: u32,
    pub(crate) members: Vec<KeyReference>,
    pub(crate) suspended: Vec<KeyReference>,
    /// Why it refuses everything of a host now.
    pub(crate) fault: Option<Status>,
    /// Why it opens no code now.
    pub(crate) code_refusal: Option<CodeNotOpened>,
    /// The seconds the last code was opened for.
    pub(crate) seconds: u32,
}

impl HostSide {
    /// The new device `device` waits for the decision, with the note of the code that it came with.
    pub(crate) fn come(&mut self, device: KeyReference, code_id: u32) {
        let note = self.notes.get(&code_id).and_then(|note| CodeNote::read(note));
        self.waiting.push(WaitingDevice { device, note });
    }

    fn open(&mut self, seconds: u32, code: &[u8]) -> Result<u32, CodeNotOpened> {
        self.seconds = seconds;
        if let Some(reason) = self.code_refusal.or(self.fault.map(CodeNotOpened::Other)) {
            return Err(reason);
        }
        if self.codes.iter().any(|(_, open)| open == code) {
            return Err(CodeNotOpened::OpenAlready);
        }
        if self.codes.len() >= self.max_codes {
            return Err(CodeNotOpened::NoRoom);
        }
        self.last_code = self.last_code.checked_add(1).unwrap();
        self.codes.push((self.last_code, code.to_vec()));
        Ok(self.last_code)
    }
}

/// A `BootstrappingCode` of the scripted host, as far as its receiver reads it.
pub(crate) fn issued_code(secret: u8, length: usize) -> Vec<u8> {
    const HEADER: usize = 7;
    let mut code = vec![1, 0, 0x0B];
    code.extend(u32::try_from(length.checked_sub(HEADER).unwrap()).unwrap().to_be_bytes());
    code.resize(length, secret);
    code
}

/// The byte that the secret of the first code of the scripted host is full of.
pub(crate) const FIRST_SECRET: u8 = 0xC1;
/// Bytes of such a code in the cipher suite 0x0001.
pub(crate) const ISSUED_CODE_LENGTH: usize = 172;

impl HostDevice for Scripted {
    fn issue_code(&mut self, _: u64, seconds: u32, out: &mut [u8]) -> Result<(usize, u32), CodeNotOpened> {
        let secret = FIRST_SECRET.checked_add(u8::try_from(self.host.last_code).unwrap()).unwrap();
        let code = issued_code(secret, issued_code_length(self.group.cipher_suite.unwrap()));
        let code_id = self.host.open(seconds, &code)?;
        out[..code.len()].copy_from_slice(&code);
        Ok((code.len(), code_id))
    }

    fn accept_code(&mut self, _: u64, seconds: u32, code: &[u8]) -> Result<u32, CodeNotOpened> {
        self.host.open(seconds, code)
    }

    fn enter_short_code(&mut self, _: u64, seconds: u32, digits: &[u8]) -> Result<u32, CodeNotOpened> {
        self.host.open(seconds, digits)
    }

    fn set_code_note(&mut self, code_id: u32, note: &[u8]) -> Result<(), Status> {
        self.host.note_refusal.map_or(Ok(()), Err)?;
        let is_open = self.host.codes.iter().any(|(open, _)| *open == code_id);
        is_open.then(|| self.host.notes.insert(code_id, note.to_vec())).map(|_| ()).ok_or(Status::InvalidArgument)
    }

    fn revoke_code(&mut self, _: u64, code_id: u32) -> Result<(), Status> {
        let place = self.host.codes.iter().position(|(open, _)| *open == code_id).ok_or(Status::InvalidArgument)?;
        self.host.codes.remove(place);
        Ok(())
    }

    fn waiting_device(&self, position: u32) -> Result<Option<WaitingDevice>, Status> {
        let found = self.host.waiting.get(usize::try_from(position).unwrap());
        self.host.fault.map_or(Ok(found.copied()), Err)
    }

    fn max_waiting_devices(&self) -> u32 {
        self.host.max_waiting
    }

    fn group_member(&self, position: u16) -> Result<Option<KeyReference>, Status> {
        let found = self.host.members.get(usize::from(position));
        self.host.fault.map_or(Ok(found.copied()), Err)
    }

    fn suspend_member(&mut self, _: u64, member: &KeyReference) -> Result<(), Status> {
        self.host.fault.map_or(Ok(()), Err)?;
        self.host.suspended.push(*member);
        Ok(())
    }

    fn cancel_suspension(&mut self, _: u64, member: &KeyReference) -> Result<(), Status> {
        self.host.fault.map_or(Ok(()), Err)?;
        self.host.suspended.retain(|suspended| suspended != member);
        Ok(())
    }
}

pub(crate) struct Scripted {
    pub(crate) state: DeviceState,
    pub(crate) group: GroupData,
    pub(crate) peers: Vec<(KeyReference, PeerDevice)>,
    pub(crate) calls: Vec<Call>,
    /// The next results of `send_data`; `Ok` once there are none.
    pub(crate) data_results: VecDeque<Status>,
    /// The next results of `open_transfer`; `Ok` once there are none.
    pub(crate) open_results: VecDeque<Status>,
    /// The next results of `set_receive_limit`; `Ok` once there are none.
    pub(crate) limit_results: VecDeque<Status>,
    /// What it holds as the host.
    pub(crate) host: HostSide,
    payload: Vec<u8>,
    /// The payload is lent until the next call of any other function (`api.md` 2.6).
    lent: Cell<bool>,
    last_number: u32,
}

impl Scripted {
    fn new(peers: u8) -> Self {
        let peer = PeerDevice {
            ready: true,
            boot_count: PEER_BOOT,
            link: PeerLink { is_host: false, may_send_to: true, may_receive_from: true },
            marks: PeerMarks::default(),
        };
        Self {
            state: DeviceState { boot_count: BOOT - 1, epoch: 1, group_state_number: 12, ..DeviceState::default() },
            group: GroupData {
                cipher_suite: Some(CipherSuite::P256ChaCha20Poly1305Sha256),
                is_host: false,
                application_data_hash: ObjectHash::new(&[0; 32]).unwrap(),
            },
            peers: (1..=peers).map(|number| (device(number), peer)).collect(),
            calls: Vec::new(),
            data_results: VecDeque::new(),
            open_results: VecDeque::new(),
            limit_results: VecDeque::new(),
            host: HostSide::default(),
            payload: Vec::new(),
            lent: Cell::new(false),
            last_number: 0,
        }
    }

    /// Lends `payload` with the next event.
    pub(crate) fn lend(&mut self, payload: &[u8]) {
        self.payload = payload.to_vec();
        self.lent.set(true);
    }
}

impl LogicalDevice for Scripted {
    fn state(&self) -> DeviceState {
        self.lent.set(false);
        self.state
    }

    fn group(&self) -> GroupData {
        self.lent.set(false);
        self.group
    }

    fn peer(&self, device: &KeyReference) -> Option<PeerDevice> {
        self.lent.set(false);
        self.peers.iter().find(|(reference, _)| reference == device).map(|(_, peer)| *peer)
    }

    fn event_bytes(&self, _: PayloadPlace) -> &[u8] {
        assert!(self.lent.get(), "the payload is read after another call");
        &self.payload
    }

    fn max_open_transfers(&self) -> u32 {
        4
    }

    fn receive_window(&self) -> u32 {
        64
    }

    fn open_transfer(&mut self, _: u64, receiver: &KeyReference, length: u32, protocol: u16) -> Result<u32, Status> {
        self.lent.set(false);
        if let Some(status) = self.open_results.pop_front() {
            return Err(status);
        }
        self.last_number = self.last_number.checked_add(1).unwrap();
        self.calls.push(Call::Open { receiver: *receiver, number: self.last_number, length, protocol });
        Ok(self.last_number)
    }

    fn send_data(
        &mut self,
        _: u64,
        _: &KeyReference,
        number: u32,
        packet: u32,
        last: bool,
        payload: &[u8],
    ) -> Result<(), Status> {
        self.lent.set(false);
        if let Some(status) = self.data_results.pop_front() {
            return Err(status);
        }
        self.calls.push(Call::Data { number, packet, last, payload: payload.to_vec() });
        Ok(())
    }

    fn cancel_transfer(&mut self, _: u64, _: &KeyReference, number: u32) -> Result<(), Status> {
        self.lent.set(false);
        self.calls.push(Call::Cancel { number });
        Ok(())
    }

    fn set_receive_limit(&mut self, protocol: u16, length: u32) -> Result<(), Status> {
        self.lent.set(false);
        if let Some(status) = self.limit_results.pop_front() {
            return Err(status);
        }
        self.calls.push(Call::Limit { protocol, length });
        Ok(())
    }

    fn forget_transfers(&mut self, sender: &KeyReference, threshold: u32) -> Result<(), Status> {
        self.lent.set(false);
        self.calls.push(Call::Forget { sender: *sender, threshold });
        Ok(())
    }
}

/// The protocols over a scripted device.
pub(crate) struct Bench {
    pub(crate) device: Scripted,
    pub(crate) protocols: ApplicationProtocols<'static>,
}

pub(crate) const FIRST: u8 = 1;
pub(crate) const SECOND: u8 = 2;
pub(crate) const THIRD: u8 = 3;

impl Bench {
    /// With the session started and three other devices.
    pub(crate) fn new(limits: Limits) -> Self {
        let mut device = Scripted::new(THIRD);
        let mut protocols = protocols_with(limits, &device);
        for definition in definitions() {
            protocols.define_protocol(&mut device, definition).unwrap();
        }
        device.state.boot_count = BOOT;
        device.calls.clear();
        Self { device, protocols }
    }

    pub(crate) fn event(&mut self, event: Event) -> Handled {
        let version = self.device.state.state_version.checked_add(1).unwrap();
        self.device.state.state_version = version;
        self.protocols.handle_event(&mut self.device, NOW, &event, version)
    }

    pub(crate) fn open(&mut self, sender: u8, number: u32, length: u32, protocol: u16) -> Handled {
        let receive_limit = 8;
        self.event(Event::TransferOpened {
            transfer: incoming(sender, number),
            max_transfer_length: length,
            receive_limit,
            application_protocol: protocol,
        })
    }

    pub(crate) fn packet(&mut self, sender: u8, number: u32, packet: u32, last: bool, payload: &[u8]) -> Handled {
        self.device.lend(payload);
        self.event(Event::PacketAccepted {
            transfer: incoming(sender, number),
            packet_number: number_of(packet),
            end_of_transfer: last,
            payload: PayloadPlace::default(),
        })
    }

    pub(crate) fn ended(&mut self, transfer: TransferId, reason: EndReason) -> Handled {
        self.event(Event::TransferEnded { transfer, reason })
    }

    /// Gives a whole message of one packet in a transfer of its own.
    pub(crate) fn message(&mut self, sender: u8, number: u32, protocol: u16, message: &[u8]) {
        assert_eq!(self.open(sender, number, 1, protocol), Handled::Taken);
        assert_eq!(self.packet(sender, number, 1, true, message), Handled::Taken);
    }

    pub(crate) fn seen(&mut self) -> Vec<Seen> {
        seen(&mut self.protocols)
    }

    pub(crate) fn causes(&mut self) -> Vec<LogCause> {
        causes(&mut self.protocols)
    }

    /// The messages sent since the last call, each in the one data packet of its transfer.
    pub(crate) fn sent(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.device.calls)
            .into_iter()
            .filter_map(|call| match call {
                Call::Data { payload, .. } => Some(payload),
                _ => None,
            })
            .collect()
    }

    /// What the logical device was told to forget since the last call.
    pub(crate) fn forgets(&mut self) -> Vec<Call> {
        let calls = core::mem::take(&mut self.device.calls);
        calls.into_iter().filter(|call| matches!(call, Call::Forget { .. })).collect()
    }

    pub(crate) fn peer(&mut self, number: u8) -> &mut PeerDevice {
        let peer = self.device.peers.iter_mut().find(|(reference, _)| *reference == device(number));
        &mut peer.unwrap().1
    }
}

pub(crate) fn incoming(sender: u8, transfer_number: u32) -> TransferId {
    TransferId { device: device(sender), direction: Direction::Incoming, transfer_number: number_of(transfer_number) }
}

pub(crate) fn outgoing(receiver: u8, transfer_number: u32) -> TransferId {
    TransferId { direction: Direction::Outgoing, ..incoming(receiver, transfer_number) }
}

pub(crate) fn exchange_of_peer(exchange_number: u32) -> ExchangeId {
    ExchangeId { boot_count: PEER_BOOT, exchange_number }
}

/// The bytes of a request to the scripted device.
pub(crate) fn request(
    exchange_number: u32,
    responder_boot_count: u32,
    max_response_length: u32,
    body: &[u8],
) -> Vec<u8> {
    let header = message::RequestHeader {
        exchange: exchange_of_peer(exchange_number),
        responder_boot_count,
        max_response_length,
    };
    written(|buffer| message::write_request(buffer, &header, [body, &[]]))
}

pub(crate) fn error(exchange_number: u32, code: ErrorCode, cause: Option<LogCause>) -> Vec<u8> {
    let exchange = exchange_of_peer(exchange_number);
    written(|buffer| message::write_error(buffer, exchange, code, cause.map_or("", LogCause::text)))
}

pub(crate) fn notification(exchange_number: u32, body: &[u8]) -> Vec<u8> {
    written(|buffer| message::write_notification(buffer, exchange_of_peer(exchange_number), body))
}

pub(crate) fn written(write: impl FnOnce(&mut [u8]) -> Option<usize>) -> Vec<u8> {
    let mut buffer = [0; 3 * MAX_PAYLOAD_LENGTH];
    let length = write(&mut buffer).unwrap();
    buffer[..length].to_vec()
}
