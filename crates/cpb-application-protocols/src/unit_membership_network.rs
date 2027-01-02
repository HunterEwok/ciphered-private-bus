// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Membership Request between real devices: a group member brings a new device to the host in each way, and
//! leaves the group.

use cpb::codec::CipherSuite;
use cpb::device::log::KeyReference;
use cpb::device::names::RecordKind;

use crate::hash::code_number;
use crate::membership_request::issued_code_length;
use crate::unit_membership_request::{NO_SHORT_CODES, UNUSUAL_SHORT_CODES};
use crate::unit_support::*;
use crate::*;

const SETTINGS: MembershipSettings = MembershipSettings { code_seconds: 600, suspend_leaving_members: true };
const NAME: &[u8] = b"Door";
/// Iterations with which the new device derives the registration of its short code; real ones are more.
const ITERATIONS: u32 = 1000;

/// The devices, of which the first is the host and the phone may bring new ones.
struct Group {
    network: Network,
    host: MembershipHost<'static>,
}

impl Group {
    fn new() -> Self {
        let mut network = Network::new();
        define_membership_request(&mut network, PHONE, 1);
        let host = started_host(&mut network);
        Self { network, host }
    }

    /// The power of the host failed right after its core stored the new device, and the host starts again with the
    /// records written before.
    fn lose_power_after_the_admission_request(&mut self) {
        self.network.restart_after_record(HOST, RecordKind::AdmissionRequest);
        self.host = started_host(&mut self.network);
        self.run();
    }

    /// Carries every message, and lets the host take what came of them.
    fn run(&mut self) {
        loop {
            self.network.run();
            let now = self.network.now;
            let events = core::mem::take(&mut self.network.devices[HOST].for_application);
            let seen = self.network.devices[HOST].seen();
            let is_done = events.is_empty() && seen.is_empty();
            let (core, protocols, _) = self.network.at(HOST);
            for event in &events {
                self.host.handle_event(protocols, core, now, event);
            }
            for request in seen {
                let Seen::Request { request, .. } = request else { panic!("a request expected") };
                self.host.take_request(protocols, core, now, request).unwrap();
            }
            let mut record = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
            while let Some((member, _)) = self.host.poll_record(&mut record) {
                self.host.record_stored(protocols, core, now, &member, true).unwrap();
            }
            if is_done {
                return;
            }
        }
    }

    /// The phone sends a request, and the host answers it.
    fn ask(
        &mut self,
        send: impl FnOnce(
            &mut ApplicationProtocols<'static>,
            &mut cpb::device::Core<'static>,
            u64,
            &KeyReference,
        ) -> Result<ExchangeId, Refusal>,
    ) -> (ExchangeId, Vec<u8>) {
        let host = self.network.reference(HOST);
        let (core, protocols, now) = self.network.at(PHONE);
        let exchange = send(protocols, core, now, &host).unwrap();
        self.run();
        match self.network.devices[PHONE].seen().as_slice() {
            [Seen::Response { exchange: answered, body }] if *answered == exchange => (exchange, body.clone()),
            other => panic!("a response expected: {other:?}"),
        }
    }

    fn state(&mut self, code: ExchangeId) -> CodeState {
        let (_, body) = self.ask(|protocols, core, now, host| protocols.request_code_state(core, now, host, code));
        CodeState::read(&body).unwrap()
    }

    /// The new device that waits for the decision of the group owner: its key reference, its code number, and the
    /// note kept with its code.
    fn waiting(&self) -> (KeyReference, KeyReference, Option<CodeNote>) {
        let request = self.network.devices[HOST].core.admission_request(0).unwrap();
        (request.device, KeyReference::new(request.code_number).unwrap(), CodeNote::read(request.code_note))
    }

    /// The new device came with the code of `exchange`, and a loss of power changes nothing in that; the group owner
    /// then refuses it.
    fn came_with(&mut self, device: usize, exchange: ExchangeId, means: CodeMeans) {
        self.waits_with_the_code_of(device, exchange, means);
        self.lose_power_after_the_admission_request();
        let number = self.waits_with_the_code_of(device, exchange, means);
        self.network.devices[HOST].core.drop_admission_request(number.as_bytes()).unwrap();
        assert_eq!(self.state(exchange), CodeState::Refused);
    }

    /// Gives the number of the code.
    fn waits_with_the_code_of(&mut self, device: usize, exchange: ExchangeId, means: CodeMeans) -> KeyReference {
        let (waiting, number, note) = self.waiting();
        assert_eq!(waiting, self.network.reference(device));
        let member = self.network.reference(PHONE);
        assert_eq!(note, Some(CodeNote { origin: CodeOrigin { member, means }, exchange }));
        assert_eq!(self.state(exchange), CodeState::AwaitingDecision);
        number
    }
}

fn define_membership_request(network: &mut Network, device: usize, longest_response: u32) {
    let (core, protocols, _) = network.at(device);
    protocols.define_protocol(core, ProtocolDefinition::membership_request(longest_response)).unwrap();
}

/// The host of Membership Request of a device that has just started, which lets the phone bring new devices.
fn started_host(network: &mut Network) -> MembershipHost<'static> {
    define_membership_request(network, HOST, 0);
    let mut host = MembershipHost::new(SETTINGS, entries(1)).unwrap();
    host.allow(&network.reference(PHONE), true, true).unwrap();
    host
}

fn is_empty(body: &[u8]) {
    assert_eq!(body, [0; 0]);
}

#[test]
fn a_code_of_the_new_device_brings_it() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let mut code = vec![0; group.network.devices[door].core.device_code_length().unwrap()];
    group.network.devices[door].core.issue_device_bootstrapping_code(&mut code).unwrap();
    let (exchange, body) = group.ask(|protocols, core, now, host| protocols.send_device_code(core, now, host, &code));
    is_empty(&body);
    assert_eq!(group.state(exchange), CodeState::Open);
    let now = group.network.now;
    group.network.devices[door].core.start_bootstrapping(now, &code, NAME).unwrap();
    group.run();
    // The number by which the host knows the open code of a group member is the one that the core has for it.
    let secret = &code[7..39];
    assert_eq!(Some(group.waiting().1), code_number(CipherSuite::P256ChaCha20Poly1305Sha256, secret));
    group.came_with(door, exchange, CodeMeans::Conveyed);
}

#[test]
fn a_code_of_the_host_brings_the_new_device() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let (exchange, code) = group.ask(ApplicationProtocols::request_code);
    let now = group.network.now;
    group.network.devices[door].core.start_bootstrapping(now, &code, NAME).unwrap();
    group.run();
    group.came_with(door, exchange, CodeMeans::Obtained);
}

#[test]
fn a_short_code_brings_the_new_device() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let core = &mut group.network.devices[door].core;
    let mut digits = vec![0; core.short_code_length().unwrap()];
    core.issue_short_code(ITERATIONS, &mut digits).unwrap();
    group.network.run();
    let now = group.network.now;
    let seconds = SETTINGS.code_seconds;
    let (exchange, body) = group.ask(|protocols, core, now, host| protocols.send_short_code(core, now, host, &digits));
    is_empty(&body);
    group.network.devices[door].core.open_short_code_window(now, seconds, NAME).unwrap();
    group.run();
    group.came_with(door, exchange, CodeMeans::Conveyed);
}

#[test]
fn the_core_says_why_it_opens_no_code() {
    let mut group = Group::new();
    let door = group.network.add_new_device();
    let mut device_code = vec![0; group.network.devices[door].core.device_code_length().unwrap()];
    group.network.devices[door].core.issue_device_bootstrapping_code(&mut device_code).unwrap();
    let (core, _, now) = group.network.at(HOST);
    let suite = LogicalDevice::group(core).cipher_suite.unwrap();
    assert_eq!(core.issued_code_length(false), Some(issued_code_length(suite)));
    let seconds = SETTINGS.code_seconds;
    let opened = HostDevice::accept_code(core, now, seconds, &device_code).unwrap();
    assert_eq!(HostDevice::accept_code(core, now, seconds, &device_code), Err(CodeNotOpened::OpenAlready));
    // There is room for one code in this group.
    assert_eq!(HostDevice::enter_short_code(core, now, seconds, b"31415926"), Err(CodeNotOpened::NoRoom));
    HostDevice::revoke_code(core, now, opened).unwrap();
    HostDevice::enter_short_code(core, now, seconds, b"31415926").unwrap();
    assert_eq!(HostDevice::enter_short_code(core, now, seconds, b"31415926"), Err(CodeNotOpened::OpenAlready));
    assert_eq!(HostDevice::enter_short_code(core, now, seconds, b"314159"), Err(CodeNotOpened::Malformed));
    assert_eq!(
        HostDevice::accept_code(core, now, seconds, &[&device_code[..], &[0]].concat()),
        Err(CodeNotOpened::Malformed)
    );
}

#[test]
fn the_phone_sends_the_short_codes_that_the_core_of_the_host_takes() {
    const DIGITS: usize = 8;
    let mut group = Group::new();
    let host = group.network.reference(HOST);
    let repeated = b"158".map(|digit| [digit; DIGITS]);
    let refused = NO_SHORT_CODES.into_iter().chain(repeated.iter().map(<[u8; DIGITS]>::as_slice));
    let cases = refused.map(|digits| (digits, false)).chain(UNUSUAL_SHORT_CODES.map(|digits| (digits, true)));
    for (digits, is_code) in cases {
        let number = digits.escape_ascii();
        let (core, _, now) = group.network.at(HOST);
        let opened = HostDevice::enter_short_code(core, now, SETTINGS.code_seconds, digits);
        assert_eq!(opened.err(), (!is_code).then_some(CodeNotOpened::Malformed), "{number}");
        if let Ok(code_id) = opened {
            HostDevice::revoke_code(core, now, code_id).unwrap();
        }
        let (core, protocols, now) = group.network.at(PHONE);
        let sent = protocols.send_short_code(core, now, &host, digits);
        assert_eq!(sent.err(), (!is_code).then_some(Refusal::InvalidArgument), "{number}");
        if let Ok(exchange) = sent {
            protocols.stop_waiting(core, now, exchange).unwrap();
        }
    }
}

#[test]
fn a_device_that_leaves_is_suspended_and_can_stay() {
    let mut group = Group::new();
    let (_, body) = group.ask(ApplicationProtocols::send_leave);
    is_empty(&body);
    let member = group.network.reference(PHONE);
    assert_eq!(group.host.poll_notice(), Some(MembershipNotice::Leaving { member }));
    assert!(LogicalDevice::peer(&group.network.devices[HOST].core, &member).unwrap().marks.suspended);
    assert!(group.network.devices[PHONE].core.state().suspended);
    let (core, protocols, now) = group.network.at(HOST);
    group.host.keep_member(protocols, core, now, &member).unwrap();
    group.run();
    assert!(!group.network.devices[PHONE].core.state().suspended);
}
