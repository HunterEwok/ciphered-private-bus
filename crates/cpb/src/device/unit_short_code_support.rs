// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Hosts and new devices whose short bootstrapping codes the tests type, in a cipher suite of each of the
//! two exchanges: SPAKE2+ and SESPAKE (format 8.6).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use super::bootstrap_checks::unnamed_content_start;
use super::bootstrap_codes::OpenCodes;
use super::events::Event;
use super::names::{RecordKind, Rule};
use super::session::MILLISECONDS_PER_SECOND;
use super::short_code_device::WindowCloseReason;
use super::short_code_records::{ShortCodeFailures, counts_in_a_row};
use super::unit_bootstrap_support::{Disk, HOST, HOST_LINE, NEW, PROPOSED_NAME, bootstrap_config, deliver, settle_all};
use super::unit_group_support::TestGroup;
use super::unit_pipes_support::{Node, Passed, collect, device_core_of};
use super::unit_session_support::{START, join_as_host};
use super::unit_support::{Memory, Polled, built_suites, poll_record};
use crate::codec::{AnyMessage, CipherSuite, MIN_PBKDF_ITERATIONS, MessageKind};
use crate::crypto::{Signer, suite_crypto};
use crate::signed::sign_signed;
use crate::status::Status;

/// How long a code typed on the host of a test is open, in seconds.
pub(super) const TYPED_SECONDS: u32 = 1200;
/// How long the window of a new device of a test is open, in seconds.
pub(super) const WINDOW_SECONDS: u32 = 900;

/// The time `seconds` after [`START`], in milliseconds.
pub(super) fn seconds_after_start(seconds: u32) -> u64 {
    let passed = u64::from(seconds).checked_mul(MILLISECONDS_PER_SECOND).unwrap();
    START.checked_add(passed).unwrap()
}

/// A suite with SPAKE2+ and the one with SESPAKE, as far as this build has them.
pub(super) fn short_code_suites() -> Vec<CipherSuite> {
    let with_codes = || built_suites().into_iter().filter(|suite| suite.lengths().short_code_digits.is_some());
    let one_of = |in_a_row: bool| with_codes().find(|suite| counts_in_a_row(*suite) == in_a_row);
    [one_of(false), one_of(true)].into_iter().flatten().collect()
}

/// The suite with SESPAKE, if this build has it.
pub(super) fn sespake() -> Option<CipherSuite> {
    short_code_suites().into_iter().find(|suite| counts_in_a_row(*suite))
}

/// The cores of a test in `memories`, with device keys of `suite`: a host whose group holds it alone, and
/// new devices.
pub(super) fn host_and_new_of(suite: CipherSuite, memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes: Vec<Node<'_>> = memories
        .iter_mut()
        .enumerate()
        .map(|(position, memory)| device_core_of(suite, memory, bootstrap_config(), position))
        .collect();
    let group = TestGroup::new(suite, &[nodes[HOST].public.clone()], HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    settle_all(&mut nodes);
    nodes[HOST].event_kinds();
    (nodes, group)
}

/// Issues a short code on `node`, whose records go to `disk`; its digits.
pub(super) fn issue_short(node: &mut Node<'_>, disk: &mut Disk) -> Vec<u8> {
    let mut digits = vec![0; crate::device::short_code_records::MAX_SHORT_CODE_DIGITS];
    let mut issued = node.core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits);
    if issued == Err(Status::SeedNotStored) {
        store_to(node, disk);
        issued = node.core.issue_short_code(MIN_PBKDF_ITERATIONS, &mut digits);
    }
    let count = issued.unwrap();
    digits.truncate(count);
    store_to(node, disk);
    digits
}

/// Another code than `digits`, one that format 8.6 allows.
pub(super) fn other_code(digits: &[u8]) -> Vec<u8> {
    let mut other = digits.to_vec();
    other.reverse();
    if other == digits {
        let last = other.last_mut().unwrap();
        *last = if *last == b'0' { b'5' } else { b'0' };
    }
    other
}

/// Types `digits` on the host `node`; the number of the code.
pub(super) fn type_code(node: &mut Node<'_>, digits: &[u8]) -> u32 {
    node.core.enter_short_code(START, TYPED_SECONDS, digits).unwrap()
}

/// Opens the window of `node`.
pub(super) fn open_window(node: &mut Node<'_>) {
    node.core.open_short_code_window(START, WINDOW_SECONDS, PROPOSED_NAME).unwrap();
}

/// Confirms every record waiting in `node` as written, on `disk`; what they were.
pub(super) fn store_to(node: &mut Node<'_>, disk: &mut Disk) -> Vec<RecordKind> {
    let mut kinds = Vec::new();
    while let Some(polled) = poll_record(&mut node.core) {
        node.core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        kinds.push(polled.kind);
        disk.apply(polled);
    }
    kinds
}

/// Confirms every record of `node`, those of `kind` as not written; how many of these there were.
pub(super) fn store_failing(node: &mut Node<'_>, disk: &mut Disk, kind: RecordKind) -> usize {
    let mut failed: usize = 0;
    while let Some(polled) = poll_record(&mut node.core) {
        let fails = polled.kind == kind;
        let status = if fails { Status::StorageFailed } else { Status::Ok };
        node.core.confirm_store(polled.store_id, status.value(), 0).unwrap();
        if fails {
            failed = failed.checked_add(1).unwrap();
        } else {
            disk.apply(polled);
        }
    }
    failed
}

/// The next record of `node`, not confirmed yet, which is of `kind`.
pub(super) fn record_of(node: &mut Node<'_>, kind: RecordKind) -> Polled {
    let polled = poll_record(&mut node.core).unwrap();
    assert_eq!(polled.kind, kind);
    polled
}

/// A host and a new device whose short code is typed on the host and whose window is open; the disk of the
/// new device, its digits and the number of the code.
pub(super) fn typed_pair(suite: CipherSuite, memories: &mut [Memory]) -> (Vec<Node<'_>>, Disk, Vec<u8>, u32) {
    let (mut nodes, _) = host_and_new_of(suite, memories);
    let mut disk = Disk::default();
    let digits = issue_short(&mut nodes[NEW], &mut disk);
    let code_id = type_code(&mut nodes[HOST], &digits);
    open_window(&mut nodes[NEW]);
    (nodes, disk, digits, code_id)
}

/// The one message the nodes send now, with the records of every node written before; those of the new
/// device go to `disk`.
pub(super) fn next_message(nodes: &mut [Node<'_>], disk: &mut Disk) -> Passed {
    let mut messages = messages_now(nodes, disk);
    assert_eq!(messages.len(), 1, "{:?}", kinds_of(&messages));
    messages.remove(0)
}

/// Every message the nodes send now, as [`next_message`].
pub(super) fn messages_now(nodes: &mut [Node<'_>], disk: &mut Disk) -> Vec<Passed> {
    for (position, node) in nodes.iter_mut().enumerate() {
        if position == NEW {
            store_to(node, disk);
        } else {
            store_to(node, &mut Disk::default());
        }
    }
    collect(nodes)
}

/// The kinds of `messages`.
pub(super) fn kinds_of(messages: &[Passed]) -> Vec<MessageKind> {
    messages.iter().map(|message| super::unit_bootstrap_support::kind_of(&message.bytes)).collect()
}

/// The node on the other side of `from` in a pair.
pub(super) const fn other_side(from: usize) -> usize {
    if from == HOST { NEW } else { HOST }
}

/// Passes the messages of a pair until the next one is of `kind`: that message, not delivered.
pub(super) fn until(nodes: &mut [Node<'_>], disk: &mut Disk, kind: MessageKind) -> Passed {
    /// The most messages before any one of an exchange.
    const MOST_MESSAGES: usize = 8;
    for _ in 0..MOST_MESSAGES {
        let message = next_message(nodes, disk);
        if kinds_of(core::slice::from_ref(&message)) == [kind] {
            return message;
        }
        assert_eq!(pass(nodes, &message), Ok(()));
    }
    panic!("no message {kind:?}");
}

/// Gives `message` to the other side of a pair; the check, if it was discarded.
pub(super) fn pass(nodes: &mut [Node<'_>], message: &Passed) -> Result<(), Rule> {
    deliver(nodes, other_side(message.from), message.from, &message.bytes)
}

/// The events of a short code that `node` reported since its events were last taken: the counts, and why
/// the window closed.
pub(super) fn short_code_events(node: &mut Node<'_>) -> Vec<(ShortCodeFailures, Option<WindowCloseReason>)> {
    node.take_events();
    node.events
        .drain(..)
        .filter_map(|event| match event {
            Event::ShortCodeAttemptFailed { counts } => Some((counts, None)),
            Event::ShortCodeWindowClosed { counts, reason } => Some((counts, Some(reason))),
            _ => None,
        })
        .collect()
}

/// `failures` failed attempts in `suite`, all of them in a row.
pub(super) const fn all_in_a_row(suite: CipherSuite, failures: u32) -> ShortCodeFailures {
    ShortCodeFailures { failures, in_a_row: if counts_in_a_row(suite) { failures } else { 0 } }
}

/// Gives `message` to the other side of a pair at `now`, as [`pass`].
pub(super) fn pass_at(nodes: &mut [Node<'_>], message: &Passed, now: u64) -> Result<(), Rule> {
    let (address, to) = (nodes[message.from].address, other_side(message.from));
    let length = u64::try_from(message.bytes.len()).unwrap();
    match nodes[to].core.receive(now, &address, length, 0, &message.bytes) {
        Ok(()) => Ok(()),
        Err(status) => {
            assert_eq!(status, Status::Discarded);
            Err(super::unit_pipes_support::discarded_by(&nodes[to].core))
        }
    }
}

/// Brings every node to the time `now`.
pub(super) fn wait_until(nodes: &mut [Node<'_>], now: u64) {
    for node in nodes {
        node.core.handle_timeout(now).unwrap();
    }
}

/// `message` with its last byte changed: one of the tag or of the signature at its end.
pub(super) fn changed_at_end(message: &Passed) -> Passed {
    let mut changed = message.clone();
    let last = changed.bytes.last_mut().unwrap();
    *last = !*last;
    changed
}

/// A field of a message, by whose place in it the tests change its bytes.
pub(super) type FieldOf = for<'a> fn(&AnyMessage<'a>) -> &'a [u8];

/// `message` with the bytes of `field` given to `change`.
pub(super) fn with_field(suite: CipherSuite, message: &Passed, field: FieldOf, change: fn(&mut [u8])) -> Passed {
    let read = AnyMessage::decode(&message.bytes, suite).unwrap();
    let place = field(&read);
    let start = place.as_ptr().addr().checked_sub(message.bytes.as_ptr().addr()).unwrap();
    let end = start.checked_add(place.len()).unwrap();
    let mut changed = message.clone();
    change(&mut changed.bytes[start..end]);
    changed
}

/// Changes the last byte of a field.
pub(super) fn change_last(bytes: &mut [u8]) {
    let last = bytes.last_mut().unwrap();
    *last = !*last;
}

/// Makes a field one that is no point of any curve.
pub(super) fn no_point(bytes: &mut [u8]) {
    bytes.fill(u8::MAX);
}

/// Whether an encapsulation that is no point is refused by `node`: some mechanisms take every one of the
/// right length and derive another secret.
pub(super) fn refuses_encapsulations(node: &Node<'_>, suite: CipherSuite) -> bool {
    let (crypto, lengths, own) = (suite_crypto(suite).unwrap(), suite.lengths(), &node.core.areas);
    let mut encapsulation = vec![0; lengths.encapsulation];
    no_point(&mut encapsulation);
    let private_key = &own.session_private[..crypto.private_lengths().kem_private_key];
    let public_key = &own.session_public[..lengths.session_key];
    crypto.kem_decap(&encapsulation, private_key, public_key, &mut vec![0; lengths.shared_secret]).is_err()
}

/// `message` of `node` with the signature of its bytes, over `group` or, without one, as that of an
/// announcement which names no group.
pub(super) fn signed_again(node: &Node<'_>, suite: CipherSuite, group: Option<&TestGroup>, message: &Passed) -> Passed {
    /// The byte of the random input of the signature.
    const RANDOMNESS_BYTE: u8 = 0x3A;
    let crypto = suite_crypto(suite).unwrap();
    let lengths = crypto.private_lengths().signature(Signer::Device);
    let private = &node.core.areas.device_private[..lengths.private_key];
    let randomness = vec![RANDOMNESS_BYTE; lengths.randomness];
    let mut signed = message.clone();
    let end = signed.bytes.len().checked_sub(suite.lengths().device_signature).unwrap();
    let (content, signature) = signed.bytes.split_at_mut(end);
    if let Some(group) = group {
        sign_signed(crypto, Signer::Device, private, &group.group(), content, &randomness, signature).unwrap();
    } else {
        let start = unnamed_content_start(MessageKind::ShortCodeAnnouncement);
        crypto.sign(Signer::Device, private, &[&start, content], &randomness, signature).unwrap();
    }
    signed
}

/// The counts of the short codes open on the host `node`, in the order they were typed.
pub(super) fn counts_of(node: &Node<'_>) -> Vec<ShortCodeFailures> {
    let mut codes: Vec<_> =
        OpenCodes::short_codes(node.core.code_table).map(|(_, code, counts)| (code.code_id(), counts)).collect();
    codes.sort_by_key(|(code_id, _)| *code_id);
    codes.into_iter().map(|(_, counts)| counts).collect()
}
