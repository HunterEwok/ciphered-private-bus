// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A bootstrapping whose messages come once more, as they were and changed in one field, with a
//! bootstrapping code of the host and with a short code, through the exported functions alone, as a C
//! program drives them.

#![cfg(all(
    feature = "key-in-library",
    feature = "host",
    any(
        feature = "suite-0x0001",
        feature = "suite-0x0002",
        feature = "suite-0x0003",
        feature = "suite-0x0004",
        feature = "suite-0x0005",
        feature = "suite-0x0006"
    )
))]
#![allow(unsafe_code, reason = "each test calls the exported functions with the pointers it makes")]

use cpb::codec::{CipherSuite, MESSAGE_HEADER_LENGTH, MIN_PBKDF_ITERATIONS, REGISTERED_SUITES};
use cpb::crypto::suite_crypto;
use cpb::device::names::Rule;
use cpb::status::Status;

use crate::core_api::CoreLimits;
use crate::device_tests::*;
use crate::made_group_tests::*;
use crate::short_code_api::{cpb_core_enter_short_code, cpb_core_issue_short_code, cpb_core_open_short_code_window};

/// The iterations of a short code of suite 0x0005, the only ones it takes.
const SESPAKE_ITERATIONS: u32 = 2_000;
/// The name the new device proposes.
const NAME: &[u8] = b"kitchen lamp";
/// The first bytes of the candidates of the owner key and of the recovery key.
const OWNER_KEYS: [u8; 2] = [0x20, 0x28];
/// The room of each core for what the test drives.
const LIMITS: CoreLimits = CoreLimits { max_admission_requests: 1, max_bootstrapping_codes: 1, ..GROUP_LIMITS };
/// Bytes of a boot count and of the iterations of PBKDF2.
const NUMBER_LENGTH: usize = 4;
/// Where the minor version stands in the header of a message.
const MINOR_VERSION_PLACE: usize = 1;
/// The bit of a byte that the tests change: not the lowest one, which makes a boot count of 1 no number.
const CHANGED: u8 = 1 << 1;

/// How the new device is bootstrapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Code {
    /// By a bootstrapping code that the host issues.
    Long,
    /// By a short code that the new device issues.
    Short,
}

/// The suites of this build, each with the codes it has.
fn suites_and_codes() -> impl Iterator<Item = (CipherSuite, Code)> {
    let has = |(suite, code): &(CipherSuite, Code)| {
        suite_crypto(*suite).is_some() && (*code == Code::Long || suite.lengths().short_code_digits.is_some())
    };
    REGISTERED_SUITES.into_iter().flat_map(|suite| [(suite, Code::Long), (suite, Code::Short)]).filter(has)
}

/// Whether `suite` checks the short code with SESPAKE.
fn has_sespake(suite: CipherSuite) -> bool {
    suite == CipherSuite::Gost256Gost512KuznyechikMgmStreebog256
}

/// A new device issues a short code and a person types it on the host.
pub(crate) fn type_short_code(suite: CipherSuite, host: &Device, new: &Device) {
    let iterations = if has_sespake(suite) { SESPAKE_ITERATIONS } else { MIN_PBKDF_ITERATIONS };
    let mut digits = vec![0_u8; suite.lengths().short_code_digits.unwrap()];
    let (mut length, mut code_id) = (0, 0);
    // SAFETY: the core is live and the pointers are to values of the test, here and below.
    ok(unsafe {
        cpb_core_issue_short_code(new.core, iterations, digits.as_mut_ptr().cast(), digits.len(), &raw mut length)
    });
    store_all(new.core);
    // SAFETY: as above.
    unsafe {
        ok(cpb_core_open_short_code_window(new.core, TIME, VALID_SECONDS, NAME.as_ptr(), NAME.len()));
        ok(cpb_core_enter_short_code(
            host.core,
            TIME,
            VALID_SECONDS,
            digits.as_ptr().cast(),
            digits.len(),
            &raw mut code_id,
        ));
    }
}

/// The host of a group of `suite`, and a new device that announces itself to it with `code`.
fn host_and_new_device(suite: CipherSuite, code: Code) -> [Device; 2] {
    let devices = [HOST, OTHER].map(|place| device_with_key(suite, place, LIMITS));
    let [host, new] = &devices;
    make_group(suite, host, &owner_keys(suite, OWNER_KEYS));
    match code {
        Code::Long => begin_with_long_code(host, new, NAME),
        Code::Short => type_short_code(suite, host, new),
    }
    store_all(new.core);
    poll_all(host.core);
    // The host's own announcement of its session, which nobody takes.
    sent_by(host);
    devices
}

/// `message` with a bit of the byte at `place` changed.
fn changed(message: &[u8], place: usize) -> Vec<u8> {
    let mut bytes = message.to_vec();
    bytes[place] ^= CHANGED;
    bytes
}

/// The minor version and the last fields of a message of `length` bytes, each with the place of its last
/// byte: `fields` are those fields, from the end of the message, with their lengths.
fn places(length: usize, fields: &[(&'static str, usize)]) -> Vec<(&'static str, usize)> {
    let mut end = length;
    let mut places = vec![("minor_version", MINOR_VERSION_PLACE)];
    for &(name, field) in fields {
        places.push((name, end.checked_sub(1).unwrap()));
        end = end.checked_sub(field).unwrap();
    }
    assert!(end >= MESSAGE_HEADER_LENGTH);
    places
}

/// What a device does with one more message.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    answer: Status,
    /// The check that discarded it.
    check: Option<Rule>,
    /// The messages it sends then.
    sent: Vec<Vec<u8>>,
    /// Whether the state the application sees changed.
    state_changed: bool,
}

impl Seen {
    /// It answers with `message` again.
    fn answered(message: &[u8]) -> Self {
        Self { answer: Status::Ok, check: None, sent: vec![message.to_vec()], state_changed: false }
    }

    /// It discards the message by `check`, sends nothing and changes nothing.
    const fn discarded(check: Rule) -> Self {
        Self { answer: Status::Discarded, check: Some(check), sent: Vec::new(), state_changed: false }
    }
}

/// Gives `to` the whole message `message` from `from`.
fn give(to: &Device, from: &Device, message: &[u8]) -> Seen {
    let version = state_of(to.core).state_version;
    let answer = receive(to, from, u64::try_from(message.len()).unwrap(), 0, message);
    let check = (answer == Status::Discarded).then(|| last_check(to.core));
    store_all(to.core);
    let sent = sent_by(to).into_iter().map(|(_, bytes)| bytes).collect();
    Seen { answer, check, sent, state_changed: state_of(to.core).state_version != version }
}

/// Gives `to` a message of `from` it takes; the messages it answers with.
fn taken(to: &Device, from: &Device, message: &[u8]) -> Vec<Vec<u8>> {
    let seen = give(to, from, message);
    assert_eq!((seen.answer, seen.check), (Status::Ok, None));
    seen.sent
}

/// The one message `device` sends now.
fn only_message(messages: Vec<Vec<u8>>) -> Vec<u8> {
    let [message] = <[Vec<u8>; 1]>::try_from(messages).unwrap();
    message
}

/// The first message of the new device.
fn announcement_of(new: &Device) -> Vec<u8> {
    only_message(sent_by(new).into_iter().map(|(_, bytes)| bytes).collect())
}

/// The fields of the announcement of a new device with `code`, from its end (format 8.2, 8.6).
fn announcement_fields(suite: CipherSuite, code: Code) -> [(&'static str, usize); 6] {
    let lengths = suite.lengths();
    let [last, before] = match code {
        Code::Long => [("binder", lengths.hash), ("code_number", lengths.hash)],
        Code::Short => [("pbkdf_iterations", NUMBER_LENGTH), ("pbkdf_salt", lengths.short_code_salt.unwrap())],
    };
    [
        ("device_signature", lengths.device_signature),
        last,
        before,
        ("boot_count", NUMBER_LENGTH),
        ("session_key", lengths.session_key),
        ("device_key", lengths.device_key),
    ]
}

/// The check by which the host discards the announcement it answered once the field `name` changed.
fn check_of_changed(suite: CipherSuite, code: Code, name: &str) -> Rule {
    match (name, code) {
        ("device_signature" | "minor_version", _) => Rule::Once,
        // The binder is over every other field.
        (_, Code::Long) => Rule::BootstrappingCode,
        ("session_key", Code::Short) => Rule::Session,
        // A higher boot count is that of a later session, which the device did not sign.
        ("boot_count", Code::Short) => Rule::Signature,
        ("pbkdf_iterations", Code::Short) if has_sespake(suite) => Rule::Malformed,
        (_, Code::Short) => Rule::Once,
    }
}

#[test]
#[cfg_attr(miri, ignore = "a host, a new device and the group owner sign and check signatures in every suite")]
fn a_host_answers_the_announcement_of_a_new_device_again_only_as_it_came() {
    for (suite, code) in suites_and_codes() {
        let devices = host_and_new_device(suite, code);
        let [host, new] = &devices;
        let message = announcement_of(new);
        let answer = only_message(taken(host, new, &message));

        assert_eq!(give(host, new, &message), Seen::answered(&answer), "{suite:?}, {code:?}");
        for (name, place) in places(message.len(), &announcement_fields(suite, code)) {
            let expected = Seen::discarded(check_of_changed(suite, code, name));
            assert_eq!(give(host, new, &changed(&message, place)), expected, "{suite:?}, {code:?}, {name}");
        }
        // The bootstrapping goes on as if nothing had come.
        assert_eq!(give(host, new, &message), Seen::answered(&answer), "{suite:?}, {code:?}");
        let reply = only_message(taken(new, host, &answer));
        assert_eq!(receive(host, new, u64::try_from(reply.len()).unwrap(), 0, &reply), Status::Ok);
        settle_whole(&devices);
        assert!(!code_number_of_request(host).is_empty(), "{suite:?}, {code:?}");
    }
}

/// Gives `new` the message of `host` it took once more, as it was and with each of `fields` changed: it
/// discards each by one of `checks`, sends nothing and changes nothing.
fn assert_taken_once(new: &Device, host: &Device, message: &[u8], fields: &[(&'static str, usize)], checks: &[Rule]) {
    let unchanged = [("nothing", message.to_vec())];
    let one_changed = places(message.len(), fields).into_iter().map(|(name, place)| (name, changed(message, place)));
    for (name, bytes) in unchanged.into_iter().chain(one_changed) {
        let seen = give(new, host, &bytes);
        let check = seen.check.filter(|check| checks.contains(check)).unwrap();
        assert_eq!(seen, Seen::discarded(check), "{name}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "a host, a new device and the group owner sign and check signatures in every suite")]
fn a_new_device_takes_each_message_of_the_host_once() {
    for (suite, code) in suites_and_codes() {
        let lengths = suite.lengths();
        let devices = host_and_new_device(suite, code);
        let [host, new] = &devices;
        let answer = only_message(taken(host, new, &announcement_of(new)));
        let reply = only_message(taken(new, host, &answer));
        let signature = ("device_signature", lengths.device_signature);
        assert_taken_once(new, host, &answer, &[signature], &[Rule::Once]);

        let mut to_new = taken(host, new, &reply);
        if code == Code::Short {
            let confirmation = to_new.remove(0);
            let confirmed = taken(new, host, &confirmation);
            let fields = [
                ("confirm_p", lengths.short_code_host_confirmation.unwrap()),
                ("addressee_session", lengths.hash),
                ("addressee", lengths.hash),
            ];
            assert_taken_once(new, host, &confirmation, &fields, &[Rule::Once, Rule::Addressee]);
            // With SESPAKE the new device confirms the code before the host sends the bootstrap packet.
            to_new.extend(confirmed.iter().flat_map(|confirmation| taken(host, new, confirmation)));
        }
        let packet = only_message(to_new);
        let acknowledged = taken(new, host, &packet);
        assert_taken_once(new, host, &packet, &[("sealed_content", 1)], &[Rule::Once, Rule::PacketKey]);
        taken(host, new, &acknowledged[0]);
        assert!(!code_number_of_request(host).is_empty(), "{suite:?}, {code:?}");
    }
}
