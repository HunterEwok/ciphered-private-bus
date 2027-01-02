// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The host of Membership Request (`membership-request.md` 3 to 5, Appendix B) over a scripted device: who
//! may ask, one undecided code, the order of records and answers, restarts, and leaving the group.

use core::slice;
use std::collections::{BTreeMap, BTreeSet};

use cpb::codec::CipherSuite;
use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::events::{Event, PayloadPlace};
use cpb::device::log::{KeyReference, MAX_HASH_LENGTH};
use cpb::device::names::{Role, Rule};
use cpb::status::Status;

use crate::hash::{Hash, code_number};
use crate::membership_record::{MembershipRecord, RecordedCode};
use crate::unit_membership_request::*;
use crate::unit_scripted::*;
use crate::unit_support::*;
use crate::*;

/// The exchanges of the requests that the examples do not have.
const ISSUE_EXCHANGE: u32 = 70;
const LATER_EXCHANGE: u32 = 71;
const LAST_EXCHANGE: u32 = 72;
const CODE_SECONDS: u32 = 600;
const MAX_CODES: usize = 3;
const MAX_WAITING: u32 = 2;
const ISSUE: &[u8] = &[2];
const LEAVE: &[u8] = &[4];
/// The secret of the code of the example begins behind seven bytes of a header.
const SECRET: core::ops::Range<usize> = 7..39;
const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;

/// A new device that no group state of a test names at first.
pub(crate) fn newcomer() -> KeyReference {
    KeyReference::new(&hex(DEVICE_CODE)[SECRET.end..]).unwrap()
}

fn example_number() -> KeyReference {
    code_number(SUITE, &hex(DEVICE_CODE)[SECRET]).unwrap()
}

/// A body that conveys a code of the new device `new_device` with this secret.
pub(crate) fn convey(secret: u8, new_device: KeyReference) -> Vec<u8> {
    let mut code = hex(DEVICE_CODE);
    code[SECRET].fill(secret);
    code[SECRET.end..].copy_from_slice(new_device.as_bytes());
    [&[1, 1], code.as_slice()].concat()
}

/// A body that conveys a short code.
pub(crate) fn short(digits: &[u8]) -> Vec<u8> {
    [&[1, 2], digits].concat()
}

const SETTINGS: MembershipSettings = MembershipSettings { code_seconds: CODE_SECONDS, suspend_leaving_members: true };

impl MembershipHost<'_> {
    /// The open codes of all group members.
    pub(crate) fn open_codes(&self) -> BTreeSet<u32> {
        self.members.iter().flatten().filter_map(HostedMember::open_code).collect()
    }
}

/// The host over a scripted device, and the nonvolatile memory of its application.
pub(crate) struct HostBench {
    pub(crate) bench: Bench,
    pub(crate) host: MembershipHost<'static>,
    stored: BTreeMap<Vec<u8>, Vec<u8>>,
    transfer: u32,
}

impl HostBench {
    /// Every group member may bring new devices in every way.
    pub(crate) fn new() -> Self {
        let mut host = Self::with(SETTINGS, usize::from(THIRD), 1);
        for member in [FIRST, SECOND, THIRD] {
            host.host.allow(&device(member), true, true).unwrap();
        }
        host
    }

    fn with(settings: MembershipSettings, members: usize, longest_message: u32) -> Self {
        let limits = Limits { longest_message_sent: longest_message, max_outgoing_messages: 6, ..limits() };
        let mut bench = Bench::new(limits);
        bench.protocols.define_protocol(&mut bench.device, ProtocolDefinition::membership_request(0)).unwrap();
        bench.device.group.is_host = true;
        bench.device.host = HostSide {
            max_codes: MAX_CODES,
            max_waiting: MAX_WAITING,
            members: vec![device(FIRST), device(SECOND), device(THIRD)],
            ..HostSide::default()
        };
        bench.device.calls.clear();
        let host = MembershipHost::new(settings, entries(members)).unwrap();
        Self { bench, host, stored: BTreeMap::new(), transfer: 0 }
    }

    /// The same device after a restart, with what it has stored.
    fn restarted(self) -> Self {
        let Self { bench, stored, .. } = self;
        let mut next = Self::with(SETTINGS, usize::from(THIRD), 1);
        next.bench.device.host.waiting = bench.device.host.waiting.clone();
        next.bench.device.host.members = bench.device.host.members.clone();
        for (member, record) in &stored {
            next.host.load_record(&KeyReference::new(member).unwrap(), record).unwrap();
        }
        next.stored = stored;
        next.event(Event::SessionStarted);
        next
    }

    pub(crate) fn event(&mut self, event: Event) {
        let Bench { device, protocols } = &mut self.bench;
        self.host.handle_event(protocols, device, NOW, &event);
    }

    /// Gives a message to the host, which executes the request in it, if there is one for it.
    pub(crate) fn give(&mut self, sender: u8, message: &[u8]) {
        self.transfer = self.transfer.checked_add(1).unwrap();
        self.bench.message(sender, self.transfer, MEMBERSHIP_REQUEST, message);
        for seen in self.bench.seen() {
            let Seen::Request { request, .. } = seen else { panic!("a request expected") };
            let Bench { device, protocols } = &mut self.bench;
            self.host.take_request(protocols, device, NOW, request).unwrap();
            assert_eq!(self.host.take_request(protocols, device, NOW, RequestHandle(u64::MAX)), Err(Refusal::NotHeld));
        }
    }

    fn ask(&mut self, sender: u8, exchange: u32, body: &[u8]) {
        self.give(sender, &request(exchange, BOOT, 1, body));
    }

    /// Takes the next record, and says whether it was stored.
    pub(crate) fn store(&mut self, stored: bool) -> Option<(KeyReference, Vec<u8>)> {
        let mut record = [UNWRITTEN; MAX_MEMBERSHIP_RECORD_LENGTH];
        let (member, length) = self.host.poll_record(&mut record)?;
        let record = record[..length].to_vec();
        if stored && record.is_empty() {
            self.stored.remove(member.as_bytes());
        } else if stored {
            self.stored.insert(member.as_bytes().to_vec(), record.clone());
        }
        let Bench { device, protocols } = &mut self.bench;
        self.host.record_stored(protocols, device, NOW, &member, stored).unwrap();
        Some((member, record))
    }

    fn store_all(&mut self) {
        while self.store(true).is_some() {}
    }

    /// What the host sent since the last call.
    pub(crate) fn sent(&mut self) -> Vec<Vec<u8>> {
        self.bench.protocols.advance(&mut self.bench.device, NOW);
        self.bench.sent()
    }

    /// The answers to a request whose record is stored, or that needs none.
    fn answer(&mut self, sender: u8, exchange: u32, body: &[u8]) -> Vec<Vec<u8>> {
        self.ask(sender, exchange, body);
        self.store_all();
        self.sent()
    }

    fn state(&mut self, sender: u8, code: u32) -> CodeState {
        const STATE: u8 = 3;
        let exchange = exchange_of_peer(code);
        let body = [&[STATE], &exchange.boot_count.to_be_bytes()[..], &exchange.exchange_number.to_be_bytes()];
        self.ask(sender, STATE_EXCHANGE, &body.concat());
        match self.sent().as_slice() {
            [response] => CodeState::read(&response[EXCHANGE_HEADER_LENGTH..]).unwrap(),
            other => panic!("one response expected: {other:?}"),
        }
    }

    /// The code that was opened last closes; a new device that came with it waits for the decision.
    pub(crate) fn close(&mut self, reason: CodeCloseReason, number: KeyReference) {
        let (code_id, _) = self.bench.device.host.codes.pop().unwrap();
        let used = reason == CodeCloseReason::Used;
        if used {
            self.bench.device.host.waiting.push(WaitingDevice { device: newcomer(), code_number: number });
        }
        let device = if used { newcomer() } else { KeyReference::NONE };
        self.event(Event::BootstrappingCodeClosed { device, code_number: number, code_id, reason });
    }

    /// The host takes a group state with these group members.
    pub(crate) fn take_group_state(&mut self, members: &[KeyReference]) {
        let host = &mut self.bench.device.host;
        host.members = members.to_vec();
        host.waiting.retain(|waiting| !members.contains(&waiting.device));
        host.suspended.clear();
        self.event(Event::GroupStateAccepted {
            epoch: 1,
            group_state_number: number_of(13),
            role: Role::Host,
            own_name: PayloadPlace::default(),
            group_name: PayloadPlace::default(),
            application_data_hash: PayloadPlace::default(),
        });
    }

    fn open_codes(&self) -> usize {
        self.bench.device.host.codes.len()
    }

    pub(crate) fn notices(&mut self) -> Vec<MembershipNotice> {
        core::iter::from_fn(|| self.host.poll_notice()).collect()
    }
}

/// The empty response.
fn empty(exchange: u32) -> Vec<u8> {
    written(|place| message::write_response(place, exchange_of_peer(exchange), &[]))
}

pub(crate) fn members() -> [KeyReference; 3] {
    [device(FIRST), device(SECOND), device(THIRD)]
}

const CONVEYED: CodeMeans = CodeMeans::Conveyed;

fn conveyed_by(member: u8) -> CodeOrigin {
    CodeOrigin { member: device(member), means: CONVEYED }
}

// -------------------------------------------------------------------------------------------
// The examples.

#[test]
fn the_requests_of_the_examples_are_answered_as_there() {
    let mut host = HostBench::new();
    host.give(FIRST, &convey_request());
    assert_eq!(host.bench.device.host.seconds, CODE_SECONDS);
    // The origin is in nonvolatile memory before anybody can hold the code to be open.
    assert_eq!(host.sent(), Vec::<Vec<u8>>::new());
    host.store_all();
    assert_eq!(host.sent(), [hex(CONVEY_RESPONSE)]);
    host.close(CodeCloseReason::Used, example_number());
    host.store_all();
    host.bench.protocols.set_diagnostics_mode(DiagnosticsMode::Release);
    host.give(FIRST, &hex(SHORT_REQUEST));
    assert_eq!(host.sent(), [hex(SHORT_ERROR)]);
    host.give(FIRST, &hex(STATE_REQUEST));
    assert_eq!(host.sent(), [hex(STATE_RESPONSE)]);
    host.give(FIRST, &hex(LEAVE_REQUEST));
    assert_eq!(host.sent(), Vec::<Vec<u8>>::new());
    host.store_all();
    assert_eq!(host.sent(), [hex(LEAVE_RESPONSE)]);
}

#[test]
fn an_issued_code_is_sent_once_its_record_is_stored() {
    let mut host = HostBench::new();
    host.ask(FIRST, ISSUE_EXCHANGE, ISSUE);
    assert_eq!(host.sent(), Vec::<Vec<u8>>::new());
    host.store_all();
    let code = issued_code(FIRST_SECRET, ISSUED_CODE_LENGTH);
    let response = written(|place| message::write_response(place, exchange_of_peer(ISSUE_EXCHANGE), &code));
    assert_eq!(host.sent(), slice::from_ref(&response));
    // Another copy brings the same code.
    host.ask(FIRST, ISSUE_EXCHANGE, ISSUE);
    assert_eq!(host.sent(), [response]);
    assert_eq!(host.open_codes(), 1);
    let number = code_number(SUITE, &code[SECRET]).unwrap();
    assert_eq!(host.host.origin_of(&number), Some(CodeOrigin { member: device(FIRST), means: CodeMeans::Obtained }));
}

// -------------------------------------------------------------------------------------------
// Who may ask (4.1), and how long the code may be.

#[test]
fn a_code_is_taken_only_from_a_group_member_that_may() {
    let mut host = HostBench::with(SETTINGS, 1, 1);
    let not_allowed = |exchange| error(exchange, ErrorCode::NOT_ALLOWED, Some(LogCause::MembershipNotAllowed));
    let attempts = [
        (CONVEY_EXCHANGE, convey(READ, newcomer())),
        (SHORT_EXCHANGE, short(SHORT_CODE)),
        (ISSUE_EXCHANGE, ISSUE.to_vec()),
    ];
    for (may_convey, may_obtain) in [(false, false), (true, false), (false, true), (false, false)] {
        host.host.allow(&device(FIRST), may_convey, may_obtain).unwrap();
        host.bench.protocols.wipe();
        host.bench.device.state.boot_count = host.bench.device.state.boot_count.checked_add(1).unwrap();
        for (exchange, body) in &attempts {
            let boot = host.bench.device.state.boot_count;
            host.give(FIRST, &request(*exchange, boot, 1, body));
            host.store_all();
            let allowed = if body == ISSUE { may_obtain } else { may_convey };
            assert_eq!(host.sent() == [not_allowed(*exchange)], !allowed, "{may_convey} {may_obtain} {body:?}");
        }
    }
    // The two other requests need no permission.
    assert_eq!(host.state(SECOND, CONVEY_EXCHANGE), CodeState::Unknown);
}

#[test]
fn a_code_longer_than_the_answer_can_be_is_not_issued() {
    const SUITE_OF_LONG_CODES: CipherSuite = CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256;
    /// Bytes of a code in this cipher suite.
    const LONG_CODE: usize = 2699;
    /// Its data packets.
    const PACKETS: u32 = 3;
    for (longest_response, longest_message, code, cause) in [
        (PACKETS - 1, PACKETS, ErrorCode::RESPONSE_TOO_LONG, LogCause::ResponseTooLong),
        (PACKETS, PACKETS - 1, ErrorCode::EXECUTION_FAILED, LogCause::NoRoomForAnswer),
    ] {
        let mut host = HostBench::with(SETTINGS, 1, longest_message);
        host.host.allow(&device(FIRST), true, true).unwrap();
        host.bench.device.group.cipher_suite = Some(SUITE_OF_LONG_CODES);
        host.give(FIRST, &request(ISSUE_EXCHANGE, BOOT, longest_response, ISSUE));
        assert_eq!(host.sent(), [error(ISSUE_EXCHANGE, code, Some(cause))]);
        assert_eq!(host.open_codes(), 0);
    }
    if Hash::of_suite(SUITE_OF_LONG_CODES).is_none() {
        return;
    }
    let mut host = HostBench::with(SETTINGS, 1, PACKETS);
    host.host.allow(&device(FIRST), true, true).unwrap();
    host.bench.device.group.cipher_suite = Some(SUITE_OF_LONG_CODES);
    host.give(FIRST, &request(ISSUE_EXCHANGE, BOOT, PACKETS, ISSUE));
    host.store_all();
    assert_eq!(host.sent().concat().len(), EXCHANGE_HEADER_LENGTH + LONG_CODE);
}

// -------------------------------------------------------------------------------------------
// One undecided code (4.2).

#[test]
fn a_new_code_takes_the_place_of_an_open_one() {
    let bodies = [convey(READ, newcomer()), short(SHORT_CODE), ISSUE.to_vec()];
    for first in &bodies {
        for second in &bodies {
            let mut host = HostBench::new();
            host.answer(FIRST, CONVEY_EXCHANGE, first);
            assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Open);
            let answer = host.answer(FIRST, LATER_EXCHANGE, second);
            assert_eq!(answer[0][..EXCHANGE_HEADER_LENGTH], empty(LATER_EXCHANGE), "{first:?} {second:?}");
            assert_eq!(host.open_codes(), 1);
            assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Revoked);
            assert_eq!(host.state(FIRST, LATER_EXCHANGE), CodeState::Open);
            // A requester learns only of its own codes (3.3).
            assert_eq!(host.state(SECOND, LATER_EXCHANGE), CodeState::Unknown);
        }
    }
}

#[test]
fn an_earlier_code_gives_its_room_to_the_later_one() {
    let mut host = HostBench::new();
    host.bench.device.host.max_codes = 1;
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    assert_eq!(host.answer(FIRST, LATER_EXCHANGE, &convey(WRITE, newcomer())), [empty(LATER_EXCHANGE)]);
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Revoked);
    // The code of another group member does not.
    let refused = error(SHORT_EXCHANGE, ErrorCode::BUSY, Some(LogCause::NoRoomForCode));
    assert_eq!(host.answer(SECOND, SHORT_EXCHANGE, &short(SHORT_CODE)), [refused]);
    assert_eq!(host.state(FIRST, LATER_EXCHANGE), CodeState::Open);
}

#[test]
fn a_code_that_is_open_from_elsewhere_stays() {
    for body in [convey(READ, newcomer()), short(SHORT_CODE)] {
        let mut host = HostBench::new();
        host.answer(FIRST, CONVEY_EXCHANGE, &body);
        // The second group member has another code open, which stays too.
        host.answer(SECOND, CONVEY_EXCHANGE, &convey(WRITE, newcomer()));
        let refused = error(LATER_EXCHANGE, ErrorCode::BUSY, Some(LogCause::CodeOpenAlready));
        assert_eq!(host.answer(SECOND, LATER_EXCHANGE, &body), [refused]);
        assert_eq!(host.state(SECOND, CONVEY_EXCHANGE), CodeState::Open);
        assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Open);
    }
}

#[test]
fn an_undecided_code_and_a_full_host_are_busy() {
    let mut host = HostBench::new();
    let busy = |exchange, cause| [error(exchange, ErrorCode::BUSY, Some(cause))];
    // While the record of the first code is being stored.
    host.ask(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    host.ask(FIRST, SHORT_EXCHANGE, &short(SHORT_CODE));
    assert_eq!(host.sent(), busy(SHORT_EXCHANGE, LogCause::CodeUndecided));
    host.store_all();
    host.close(CodeCloseReason::Used, code_number(SUITE, &[READ; 32]).unwrap());
    host.sent();
    assert_eq!(host.answer(FIRST, ISSUE_EXCHANGE, ISSUE), busy(ISSUE_EXCHANGE, LogCause::CodeUndecided));
    // Another group member has one more code decided, and then there is no room.
    host.answer(SECOND, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.close(CodeCloseReason::Used, device(READ));
    assert_eq!(host.answer(THIRD, ISSUE_EXCHANGE, ISSUE), busy(ISSUE_EXCHANGE, LogCause::NoRoomForCode));
    // Once the group owner has refused the new device, the group member can bring another.
    host.bench.device.host.waiting.clear();
    assert_eq!(host.answer(FIRST, LATER_EXCHANGE, &short(SHORT_CODE)), [empty(LATER_EXCHANGE)]);
    assert_eq!(host.bench.causes(), [LogCause::CodeUndecided, LogCause::CodeUndecided, LogCause::NoRoomForCode]);
}

#[test]
fn a_number_that_is_no_short_code_is_malformed_before_all_else() {
    for digits in NO_SHORT_CODES {
        let malformed = |exchange| [error(exchange, ErrorCode::MALFORMED_REQUEST, Some(LogCause::MalformedBody))];
        let mut host = HostBench::new();
        // To a group member that may not convey codes.
        host.host.allow(&device(FIRST), false, true).unwrap();
        assert_eq!(host.answer(FIRST, LATER_EXCHANGE, &short(digits)), malformed(LATER_EXCHANGE));
        // To one whose earlier code is open, which stays, and then to one whose code awaits the decision.
        host.answer(SECOND, CONVEY_EXCHANGE, &convey(READ, newcomer()));
        assert_eq!(host.answer(SECOND, SHORT_EXCHANGE, &short(digits)), malformed(SHORT_EXCHANGE));
        assert_eq!(host.state(SECOND, CONVEY_EXCHANGE), CodeState::Open);
        host.close(CodeCloseReason::Used, code_number(SUITE, &[READ; 32]).unwrap());
        assert_eq!(host.answer(SECOND, LATER_EXCHANGE, &short(digits)), malformed(LATER_EXCHANGE));
    }
}

#[test]
fn a_code_that_has_just_ended_is_not_replaced() {
    // The logical device has closed it, and the event that tells how is still to come.
    for max_codes in [1, MAX_CODES] {
        let mut host = HostBench::new();
        host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
        let number = code_number(SUITE, &[READ; 32]).unwrap();
        host.bench.device.host.codes[0].0 = u32::MAX;
        host.bench.device.host.max_codes = max_codes;
        let refused = error(LATER_EXCHANGE, ErrorCode::BUSY, Some(LogCause::CodeUndecided));
        assert_eq!(host.answer(FIRST, LATER_EXCHANGE, &short(SHORT_CODE)), [refused]);
        assert_eq!(host.open_codes(), 1);
        let reason = CodeCloseReason::Used;
        host.bench.device.host.waiting = vec![WaitingDevice { device: newcomer(), code_number: number }];
        host.event(Event::BootstrappingCodeClosed { device: newcomer(), code_number: number, code_id: 1, reason });
        assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
        assert_eq!(host.host.origin_of(&number), Some(conveyed_by(FIRST)));
    }
}

#[test]
fn what_the_logical_device_refuses_is_told() {
    let cases = [
        (CodeNotOpened::Malformed, ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody, Status::InvalidArgument),
        (CodeNotOpened::NotInSuite, ErrorCode::NOT_SUPPORTED, LogCause::OperationNotSupported, Status::NotInSuite),
        (
            CodeNotOpened::Other(Status::GroupClosed),
            ErrorCode::EXECUTION_FAILED,
            LogCause::CodeNotOpened,
            Status::GroupClosed,
        ),
    ];
    for (reason, code, cause, status) in cases {
        for (exchange, body) in [(CONVEY_EXCHANGE, short(SHORT_CODE)), (ISSUE_EXCHANGE, ISSUE.to_vec())] {
            let mut host = HostBench::new();
            host.bench.device.host.code_refusal = Some(reason);
            assert_eq!(host.answer(FIRST, exchange, &body), [error(exchange, code, Some(cause))]);
            let record = host.bench.protocols.poll_log().unwrap();
            assert_eq!((record.cause, record.code, record.status), (cause, Some(code), Some(status)));
            assert_eq!(host.state(FIRST, exchange), CodeState::Unknown);
        }
    }
}

#[test]
fn the_refusals_of_the_core_are_told_apart() {
    for (status, rule, expected) in [
        (Status::InvalidArgument, Rule::None, CodeNotOpened::OpenAlready),
        (Status::InvalidArgument, Rule::Once, CodeNotOpened::OpenAlready),
        (Status::InvalidArgument, Rule::BootstrappingCode, CodeNotOpened::Malformed),
        (Status::InvalidArgument, Rule::MajorVersion, CodeNotOpened::Malformed),
        (Status::Capacity, Rule::None, CodeNotOpened::NoRoom),
        (Status::NotInSuite, Rule::None, CodeNotOpened::NotInSuite),
        (Status::NotHost, Rule::None, CodeNotOpened::Other(Status::NotHost)),
    ] {
        assert_eq!(CodeNotOpened::of_core(status, rule), expected);
        assert_eq!(expected.status(), status);
    }
}

// -------------------------------------------------------------------------------------------
// What becomes of a code (3.3).

#[test]
fn a_code_that_closes_has_the_state_of_its_reason() {
    for (reason, state) in [
        (CodeCloseReason::TimePassed, CodeState::Expired),
        (CodeCloseReason::FailedChecks, CodeState::ChecksFailed),
        (CodeCloseReason::Revoked, CodeState::Revoked),
        (CodeCloseReason::OwnerKeyUpdated, CodeState::Revoked),
    ] {
        let mut host = HostBench::new();
        host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
        assert_eq!(host.stored.len(), 1);
        host.close(reason, KeyReference::NONE);
        assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), state);
        // Nothing of it has to outlast a restart any more.
        host.store_all();
        assert!(host.stored.is_empty());
    }
}

#[test]
fn the_group_owner_decides() {
    for (body, number) in
        [(convey(READ, newcomer()), code_number(SUITE, &[READ; 32]).unwrap()), (short(SHORT_CODE), device(WRITE))]
    {
        for admitted in [true, false] {
            let mut host = HostBench::new();
            host.answer(FIRST, CONVEY_EXCHANGE, &body);
            host.close(CodeCloseReason::Used, number);
            host.store_all();
            assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
            assert_eq!(host.host.origin_of(&number), Some(conveyed_by(FIRST)));
            if admitted {
                // A group state without the new device decides nothing while the admission request is held.
                host.take_group_state(&members());
                assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
                host.take_group_state(&[members().as_slice(), &[newcomer()]].concat());
            } else {
                // No event tells of it.
                host.bench.device.host.waiting.clear();
            }
            let state = if admitted { CodeState::Admitted } else { CodeState::Refused };
            assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), state);
            assert_eq!(host.host.origin_of(&number), None);
            host.store_all();
            assert!(host.stored.is_empty());
        }
    }
}

#[test]
fn a_device_admitted_without_an_event_is_found_in_the_group_state() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    host.close(CodeCloseReason::Used, code_number(SUITE, &[READ; 32]).unwrap());
    host.bench.device.host.waiting.clear();
    host.bench.device.host.members.push(newcomer());
    // While the logical device cannot tell, the state stays as it was.
    host.bench.device.host.fault = Some(Status::WrongState);
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
    host.bench.device.host.fault = None;
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Admitted);
}

// -------------------------------------------------------------------------------------------
// Restarts (3.3, 4.3, Appendix B).

#[test]
fn the_origin_of_a_waiting_device_outlasts_a_restart() {
    for (body, number) in
        [(convey(READ, newcomer()), code_number(SUITE, &[READ; 32]).unwrap()), (short(SHORT_CODE), device(WRITE))]
    {
        let mut host = HostBench::new();
        host.answer(FIRST, CONVEY_EXCHANGE, &body);
        host.close(CodeCloseReason::Used, number);
        host.store_all();
        let mut host = host.restarted();
        assert_eq!(host.host.origin_of(&number), Some(conveyed_by(FIRST)));
        assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
        host.take_group_state(&[members().as_slice(), &[newcomer()]].concat());
        assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Admitted);
    }
}

/// The two limits disagree only by a mistake of the application, whose C interface states them twice.
#[test]
fn a_waiting_device_is_found_beyond_the_most_that_can_wait() {
    let mut host = HostBench::new();
    let number = code_number(SUITE, &[READ; 32]).unwrap();
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    host.close(CodeCloseReason::Used, number);
    host.bench.device.host.max_waiting = 0;
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::AwaitingDecision);
    assert_eq!(host.host.origin_of(&number), Some(conveyed_by(FIRST)));
}

#[test]
fn a_power_failure_right_after_the_bootstrapping_loses_only_the_origin_of_a_short_code() {
    for (body, number, origin) in [
        (convey(READ, newcomer()), code_number(SUITE, &[READ; 32]).unwrap(), Some(conveyed_by(FIRST))),
        (short(SHORT_CODE), device(WRITE), None),
    ] {
        let mut host = HostBench::new();
        host.answer(FIRST, CONVEY_EXCHANGE, &body);
        // The logical device has stored the new device; the record of the group member was not written.
        host.close(CodeCloseReason::Used, number);
        let host = host.restarted();
        assert_eq!(host.host.origin_of(&number), origin);
    }
}

#[test]
fn a_code_that_was_open_at_a_restart_is_unknown() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    let mut host = host.restarted();
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Unknown);
    host.store_all();
    assert!(host.stored.is_empty());
}

#[test]
fn a_decision_made_before_the_restart_is_found() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    host.bench.device.host.members.push(newcomer());
    let mut host = host.restarted();
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Admitted);
}

#[test]
fn a_record_of_another_form_is_not_taken() {
    let code = RecordedCode {
        exchange: exchange_of_peer(CONVEY_EXCHANGE),
        means: CodeMeans::Obtained,
        number: example_number(),
        new_device: None,
    };
    let leaving = MembershipRecord { leaving: true, suspended_for_leaving: true, code: None };
    let all = [
        leaving,
        MembershipRecord { suspended_for_leaving: false, ..leaving },
        MembershipRecord { code: Some(code), ..MembershipRecord::default() },
        MembershipRecord {
            code: Some(RecordedCode { new_device: Some(newcomer()), means: CONVEYED, ..code }),
            ..leaving
        },
    ];
    for record in all {
        let mut place = [UNWRITTEN; MAX_MEMBERSHIP_RECORD_LENGTH];
        let length = record.write(&mut place);
        assert_eq!(MembershipRecord::read(&place[..length]), Some(record));
        for shorter in 0..length {
            assert_eq!(MembershipRecord::read(&place[..shorter]), None);
        }
        assert_eq!(MembershipRecord::read(&[&place[..length], &[0]].concat()), None);
        for (byte, other) in [(0, 2), (1, 0x10)] {
            let mut changed = place;
            changed[byte] |= other;
            assert_eq!(MembershipRecord::read(&changed[..length]), None);
        }
    }
    let longest = KeyReference::new(&[READ; MAX_HASH_LENGTH]).unwrap();
    let record =
        MembershipRecord { code: Some(RecordedCode { number: longest, new_device: Some(longest), ..code }), ..leaving };
    assert_eq!(record.write(&mut [0; MAX_MEMBERSHIP_RECORD_LENGTH]), MAX_MEMBERSHIP_RECORD_LENGTH);
    assert_eq!(MembershipRecord::default().write(&mut [0; MAX_MEMBERSHIP_RECORD_LENGTH]), 0);

    let mut host = HostBench::with(SETTINGS, 1, 1);
    let mut place = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
    let length = leaving.write(&mut place);
    assert_eq!(host.host.load_record(&device(FIRST), &[]), Err(Refusal::InvalidArgument));
    assert_eq!(host.host.load_record(&device(FIRST), &place[..length]), Ok(()));
    assert_eq!(host.host.load_record(&device(FIRST), &place[..length]), Err(Refusal::InvalidArgument));
    assert_eq!(host.host.load_record(&device(SECOND), &place[..length]), Err(Refusal::NoRoom));
}

// -------------------------------------------------------------------------------------------
// A record that is not stored.

#[test]
fn a_request_whose_record_is_not_stored_has_no_effect() {
    for (body, exchange) in [
        (convey(READ, newcomer()), CONVEY_EXCHANGE),
        (ISSUE.to_vec(), ISSUE_EXCHANGE),
        (LEAVE.to_vec(), LEAVE_EXCHANGE),
    ] {
        let mut host = HostBench::new();
        host.ask(FIRST, exchange, &body);
        assert!(host.store(false).is_some());
        let failed = error(exchange, ErrorCode::EXECUTION_FAILED, Some(LogCause::RecordNotStored));
        assert_eq!(host.sent(), [failed]);
        assert_eq!(host.open_codes(), 0);
        assert_eq!(host.notices(), []);
        // The record may lie in the memory all the same: it is deleted.
        assert_eq!(host.store(true), Some((device(FIRST), vec![])));
        assert_eq!(host.store(true), None);
        // No byte of a code stays behind in the place of the answer.
        let secret = [FIRST_SECRET; 32];
        let places = &host.bench.protocols.tables.outgoing_messages;
        assert!(!places.windows(secret.len()).any(|bytes| bytes == secret));
    }
}

#[test]
fn a_record_that_no_request_waits_for_is_given_again_with_the_next_event() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.close(CodeCloseReason::Used, device(WRITE));
    let (_, record) = host.store(false).unwrap();
    assert_eq!(host.bench.causes(), [LogCause::RecordNotStored]);
    assert_eq!(host.store(true), None);
    host.event(Event::Ready);
    assert_eq!(host.store(true), Some((device(FIRST), record)));
    assert_eq!(host.store(true), None);
}

#[test]
fn a_change_while_a_record_is_being_stored_is_stored_after_it() {
    let mut host = HostBench::new();
    host.ask(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    let mut record = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
    let (member, _) = host.host.poll_record(&mut record).unwrap();
    assert_eq!(host.host.poll_record(&mut record), None);
    // The device asks to leave meanwhile: the answer waits for the record that has it.
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    let Bench { device: core, protocols } = &mut host.bench;
    host.host.record_stored(protocols, core, NOW, &member, true).unwrap();
    assert_eq!(host.sent(), [empty(CONVEY_EXCHANGE)]);
    host.store_all();
    assert_eq!(host.sent(), [empty(LEAVE_EXCHANGE)]);
    let Bench { device: core, protocols } = &mut host.bench;
    for other in [member, newcomer()] {
        let refused = host.host.record_stored(protocols, core, NOW, &other, true);
        assert_eq!(refused, Err(Refusal::InvalidArgument));
    }
}

#[test]
fn a_code_waits_for_a_record_of_its_own() {
    let mut host = HostBench::new();
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    let mut record = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
    let (member, _) = host.host.poll_record(&mut record).unwrap();
    // The record that is being stored does not have this code.
    host.ask(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    let Bench { device: core, protocols } = &mut host.bench;
    host.host.record_stored(protocols, core, NOW, &member, true).unwrap();
    assert_eq!(host.sent(), [empty(LEAVE_EXCHANGE)]);
    host.store_all();
    assert_eq!(host.sent(), [empty(CONVEY_EXCHANGE)]);
}

// -------------------------------------------------------------------------------------------
// Leaving the group (5.2).

#[test]
fn a_leaving_device_is_recorded_suspended_and_shown() {
    for suspends in [true, false] {
        let settings = MembershipSettings { suspend_leaving_members: suspends, ..SETTINGS };
        let mut host = HostBench::with(settings, 1, 1);
        // It needs no permission.
        host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
        assert_eq!((host.notices(), host.bench.device.host.suspended.len()), (vec![], 0));
        host.store_all();
        assert_eq!(host.sent(), [empty(LEAVE_EXCHANGE)]);
        let suspended = if suspends { vec![device(FIRST)] } else { vec![] };
        assert_eq!(host.bench.device.host.suspended, suspended);
        assert_eq!(host.notices(), [MembershipNotice::Leaving { member: device(FIRST) }]);
        // A second request changes nothing.
        host.ask(FIRST, LATER_EXCHANGE, LEAVE);
        assert_eq!(host.sent(), [empty(LATER_EXCHANGE)]);
        assert_eq!((host.store(true), host.notices()), (None, vec![]));
        // A new group state begins without suspensions.
        host.take_group_state(&members());
        assert_eq!(host.bench.device.host.suspended, suspended);
        // One without the device ends it.
        host.take_group_state(&[device(SECOND)]);
        assert!(host.bench.device.host.suspended.is_empty());
        host.store_all();
        assert!(host.stored.is_empty());
    }
}

#[test]
fn copies_of_a_request_to_leave_get_one_answer_when_it_is_recorded() {
    let mut host = HostBench::new();
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    let mut record = [0; MAX_MEMBERSHIP_RECORD_LENGTH];
    let (member, _) = host.host.poll_record(&mut record).unwrap();
    for _ in 0..4 {
        host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    }
    let Bench { device: core, protocols } = &mut host.bench;
    host.host.record_stored(protocols, core, NOW, &member, true).unwrap();
    assert_eq!(host.sent(), [empty(LEAVE_EXCHANGE)]);
    assert_eq!(host.bench.causes(), []);
}

#[test]
fn a_leaving_device_is_remembered_after_a_restart() {
    let mut host = HostBench::new();
    host.answer(FIRST, LEAVE_EXCHANGE, LEAVE);
    let mut host = host.restarted();
    assert_eq!(host.notices(), [MembershipNotice::Leaving { member: device(FIRST) }]);
    assert_eq!(host.bench.device.host.suspended, [device(FIRST)]);
    // A copy that arrives after the restart is answered like the first (3.4).
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    assert_eq!(host.sent(), [empty(LEAVE_EXCHANGE)]);
    // Its session shows that it has kept its key.
    host.event(Event::PeerSessionStarted { device: device(FIRST) });
    host.event(Event::PeerSessionStarted { device: device(SECOND) });
    assert_eq!(host.notices(), [MembershipNotice::StillHere { member: device(FIRST) }]);
    assert_eq!(host.bench.device.host.suspended, [device(FIRST)]);
}

#[test]
fn a_device_that_is_suspended_already_is_not_suspended_again() {
    let mut host = HostBench::new();
    host.bench.peer(FIRST).marks.suspended = true;
    host.answer(FIRST, LEAVE_EXCHANGE, LEAVE);
    assert!(host.bench.device.host.suspended.is_empty());
}

#[test]
fn a_refused_suspension_is_logged_once_and_tried_again() {
    let mut host = HostBench::new();
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    host.bench.device.host.fault = Some(Status::WrongState);
    host.store_all();
    host.event(Event::Ready);
    let record = host.bench.protocols.poll_log().unwrap();
    assert_eq!((record.cause, record.status), (LogCause::SuspensionNotChanged, Some(Status::WrongState)));
    assert_eq!((record.device, record.protocol), (device(FIRST), MEMBERSHIP_REQUEST));
    assert_eq!(host.bench.protocols.poll_log(), None);
    host.bench.device.host.fault = None;
    host.event(Event::Ready);
    assert_eq!(host.bench.device.host.suspended, [device(FIRST)]);
}

#[test]
fn a_device_that_stays_is_released() {
    let mut host = HostBench::new();
    let keep = |host: &mut HostBench| {
        let Bench { device: core, protocols } = &mut host.bench;
        host.host.keep_member(protocols, core, NOW, &device(FIRST))
    };
    assert_eq!(keep(&mut host), Err(Refusal::NotHeld));
    host.ask(FIRST, LEAVE_EXCHANGE, LEAVE);
    assert_eq!(keep(&mut host), Err(Refusal::NotHeld));
    host.store_all();
    host.bench.device.host.fault = Some(Status::WrongState);
    assert_eq!(keep(&mut host), Err(Refusal::LogicalDevice(Status::WrongState)));
    host.bench.device.host.fault = None;
    assert_eq!(keep(&mut host), Ok(()));
    assert!(host.bench.device.host.suspended.is_empty());
    assert_eq!(host.notices(), []);
    host.store_all();
    assert!(host.stored.is_empty());
    host.event(Event::PeerSessionStarted { device: device(FIRST) });
    host.take_group_state(&members());
    assert_eq!((host.notices(), host.bench.device.host.suspended.len()), (vec![], 0));
}

// -------------------------------------------------------------------------------------------
// Group members that go or are suspended, and a host that is one no longer.

#[test]
fn the_code_of_a_suspended_group_member_is_closed() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.answer(SECOND, CONVEY_EXCHANGE, ISSUE);
    host.event(Event::SuspensionChanged { device: device(FIRST), suspended: false });
    assert_eq!(host.open_codes(), 2);
    host.event(Event::SuspensionChanged { device: device(FIRST), suspended: true });
    assert_eq!(host.open_codes(), 1);
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Revoked);
    assert_eq!(host.state(SECOND, CONVEY_EXCHANGE), CodeState::Open);
}

#[test]
fn a_group_member_that_is_gone_keeps_only_the_origin_of_its_new_device() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.close(CodeCloseReason::Used, device(WRITE));
    host.answer(SECOND, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    // A request that waits for its record when the group state comes.
    host.ask(SECOND, LEAVE_EXCHANGE, LEAVE);
    host.take_group_state(&[device(THIRD)]);
    assert_eq!(host.open_codes(), 0);
    host.store_all();
    assert_eq!(host.host.origin_of(&device(WRITE)), Some(conveyed_by(FIRST)));
    assert_eq!(host.stored.len(), 1);
    let not_allowed = |exchange| error(exchange, ErrorCode::NOT_ALLOWED, Some(LogCause::MembershipNotAllowed));
    assert_eq!(host.sent(), [not_allowed(LEAVE_EXCHANGE)]);
    assert_eq!(host.answer(SECOND, LAST_EXCHANGE, ISSUE), [not_allowed(LAST_EXCHANGE)]);
    // Nothing is known of its earlier code.
    assert_eq!(host.state(SECOND, CONVEY_EXCHANGE), CodeState::Unknown);
    // The one that is still a group member may go on.
    assert_eq!(host.answer(THIRD, SHORT_EXCHANGE, &short(SHORT_CODE)), [empty(SHORT_EXCHANGE)]);
    // Once the new device is decided about, the entry is free for another group member.
    host.take_group_state(&[device(THIRD), newcomer()]);
    host.store_all();
    for member in [newcomer(), device(SECOND)] {
        host.host.allow(&member, true, false).unwrap();
    }
    assert_eq!(host.host.allow(&device(FIRST), true, false), Err(Refusal::NoRoom));
}

#[test]
fn a_group_state_that_cannot_be_read_decides_nothing() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.bench.device.host.fault = Some(Status::WrongState);
    host.take_group_state(&[]);
    assert_eq!(host.open_codes(), 1);
}

#[test]
fn a_device_that_is_the_host_no_longer_forgets_everything() {
    let mut host = HostBench::new();
    host.answer(FIRST, CONVEY_EXCHANGE, &convey(READ, newcomer()));
    host.answer(SECOND, LEAVE_EXCHANGE, LEAVE);
    host.ask(THIRD, ISSUE_EXCHANGE, ISSUE);
    host.bench.device.group.is_host = false;
    host.event(Event::HostLost);
    host.store_all();
    assert!(host.stored.is_empty());
    assert_eq!(host.sent(), [error(ISSUE_EXCHANGE, ErrorCode::NOT_SUPPORTED, Some(LogCause::NotHost))]);
    assert_eq!(host.host.origin_of(&code_number(SUITE, &[READ; 32]).unwrap()), None);
}

#[test]
fn a_request_taken_after_the_host_has_changed_is_not_supported() {
    let mut host = HostBench::new();
    host.bench.message(FIRST, 1, MEMBERSHIP_REQUEST, &hex(SHORT_REQUEST));
    let [Seen::Request { request, mode: RequestMode::AtMostOnce, .. }] = host.bench.seen()[..] else {
        panic!("one request expected")
    };
    host.bench.device.group.is_host = false;
    let Bench { device, protocols } = &mut host.bench;
    host.host.take_request(protocols, device, NOW, request).unwrap();
    assert_eq!(host.sent(), [error(SHORT_EXCHANGE, ErrorCode::NOT_SUPPORTED, Some(LogCause::NotHost))]);
}

// -------------------------------------------------------------------------------------------
// The table of group members.

#[test]
fn an_entry_that_holds_nothing_is_given_away() {
    let mut host = HostBench::with(SETTINGS, 1, 1);
    assert_eq!(host.host.allow(&device(FIRST), false, false), Ok(()));
    host.host.allow(&device(FIRST), true, false).unwrap();
    assert_eq!(host.host.allow(&device(SECOND), true, false), Err(Refusal::NoRoom));
    let busy = error(LEAVE_EXCHANGE, ErrorCode::BUSY, Some(LogCause::NoRoomForCode));
    assert_eq!(host.answer(SECOND, LEAVE_EXCHANGE, LEAVE), [busy]);
    // A permission that is withdrawn leaves the code open.
    host.answer(FIRST, CONVEY_EXCHANGE, &short(SHORT_CODE));
    host.host.allow(&device(FIRST), false, false).unwrap();
    assert_eq!(host.host.allow(&device(SECOND), true, false), Err(Refusal::NoRoom));
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Open);
    host.close(CodeCloseReason::TimePassed, KeyReference::NONE);
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Expired);
    assert_eq!(host.host.allow(&device(SECOND), true, false), Ok(()));
    assert_eq!(host.state(FIRST, CONVEY_EXCHANGE), CodeState::Unknown);
}

#[test]
fn codes_are_open_for_some_time() {
    let settings = MembershipSettings { code_seconds: 0, ..SETTINGS };
    assert_eq!(MembershipHost::new(settings, &mut []).err(), Some(Refusal::InvalidArgument));
}
