// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks of the messages of bootstrapping and the keys of its exchange (format 8.2 to 8.4, 9.9,
//! 10.2, 10.3): each rule fails alone when one value is changed.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_checks::*;
use super::bootstrap_codes::{CodeForm, CodeNames, CodeSecret, ReadCode, code_number};
use super::names::Rule;
use super::unit_group_support::{Bytes, TestGroup, key_pair, key_pair_from};
use super::unit_support::built_suites;
use crate::codec::{
    AnyMessage, BinderInput, BootstrapDeviceAnnouncement, BootstrapHostAnnouncement, BootstrapPacketContent,
    CODE_SECRET_LENGTH, CipherSuite, Element, Exchange, Group, KeyContext, LineIndex, NewDeviceAnnouncement, Number,
    OWN_MINOR_VERSION, ProvenLine, Reader,
};
use crate::crypto::schedule::{PacketKeyInput, PacketKeys, binder};
use crate::crypto::{Signer, SuiteCrypto, suite_crypto};
use crate::signed::tests::sign_signed;

/// The first candidate of the device key of the new device: another than the host's.
const DEVICE_CANDIDATE: u8 = 0x20;
/// The bytes of the code secret.
const SECRET_BYTE: u8 = 0x5A;
/// The bytes of the session public key of the new device, which the checks take as it is.
const SESSION_BYTE: u8 = 0x61;
/// The bytes of a session reference.
const SESSION_REFERENCE_BYTE: u8 = 0x62;
/// The bytes of an encapsulation.
const ENCAPSULATION_BYTE: u8 = 0x63;
/// The bytes of the session reference and of the encapsulation of the new device beside those of the host.
const DEVICE_SESSION_BYTE: u8 = 0x64;
const DEVICE_ENCAPSULATION_BYTE: u8 = 0x65;
/// The bytes of a value changed by a test.
const OTHER_BYTE: u8 = 0x7F;
/// The boot count of the new device.
const BOOT_COUNT: Number = Number::of(3);
/// The boot count of the host.
const HOST_BOOT_COUNT: Number = Number::of(9);
/// The line of the host.
const HOST: LineIndex = LineIndex::of(1);
/// The lines a group state is counted longer by.
const ONE_LINE: u16 = 1;

/// A host, a new device and the group of the host.
struct Scene {
    suite: CipherSuite,
    host_private: Vec<u8>,
    host_public: Vec<u8>,
    device_private: Vec<u8>,
    device_public: Vec<u8>,
    host: Vec<u8>,
    device: Vec<u8>,
    number: Vec<u8>,
    secret: CodeSecret,
    group: TestGroup,
}

impl Scene {
    fn new(suite: CipherSuite) -> Self {
        let crypto = suite_crypto(suite).unwrap();
        let (host_private, host_public) = key_pair(crypto, Signer::Device);
        let (device_private, device_public) = key_pair_from(crypto, Signer::Device, DEVICE_CANDIDATE);
        let secret = CodeSecret::new(&[SECRET_BYTE; CODE_SECRET_LENGTH]).unwrap();
        let members = [vec![OTHER_BYTE; suite.lengths().device_key], host_public.clone()];
        Self {
            suite,
            host: key_reference(crypto, &host_public).unwrap().as_bytes().to_vec(),
            device: key_reference(crypto, &device_public).unwrap().as_bytes().to_vec(),
            number: code_number(crypto, secret.as_bytes()).unwrap().as_bytes().to_vec(),
            group: TestGroup::new(suite, &members, HOST),
            secret,
            host_private,
            host_public,
            device_private,
            device_public,
        }
    }

    fn crypto(&self) -> &'static dyn SuiteCrypto {
        suite_crypto(self.suite).unwrap()
    }

    fn code(&self, form: CodeForm) -> ReadCode<'_> {
        let (group, host) = (self.group.group(), &self.host[..]);
        let names = match form {
            CodeForm::ByHost => CodeNames::ByHost { group, host, new_device: None },
            CodeForm::ByHostNamed => CodeNames::ByHost { group, host, new_device: Some(&self.device) },
            CodeForm::ByDevice => CodeNames::ByDevice { new_device: &self.device },
            CodeForm::Short => panic!("a short code is never read"),
        };
        ReadCode { secret: self.secret.as_bytes(), names }
    }

    fn sign(&self, private: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut signature = vec![0; self.suite.lengths().device_signature];
        let randomness = vec![OTHER_BYTE; self.crypto().private_lengths().signature(Signer::Device).randomness];
        self.crypto().sign(Signer::Device, private, parts, &randomness, &mut signature).unwrap();
        signature
    }

    /// The new device announcement signed for a code that names `signed_names`.
    fn new_device(&self, signed_names: &CodeNames<'_>) -> Vec<u8> {
        let session_key = vec![SESSION_BYTE; self.suite.lengths().session_key];
        let mut bound = vec![0; self.suite.lengths().hash];
        let input = BinderInput { device_key: &self.device_public, session_key: &session_key, boot_count: BOOT_COUNT };
        binder(self.crypto(), self.secret.as_bytes(), &input, &mut bound).unwrap();
        let mut announcement = NewDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device_key: &self.device_public,
            session_key: &session_key,
            boot_count: BOOT_COUNT,
            code_number: &self.number,
            binder: &bound,
            tail: &[],
            device_signature: &[],
        };
        let mut content = Bytes::default();
        let to_be_signed = |sink: &mut dyn crate::codec::Sink| announcement.write_to_be_signed(self.suite, sink);
        write_new_device_content(self.suite, signed_names, &to_be_signed, &mut content).unwrap();
        let signature = self.sign(&self.device_private, &[&content.0]);
        announcement.device_signature = &signature;
        encoded(&AnyMessage::NewDeviceAnnouncement(announcement), self.suite)
    }

    fn check_new_device(&self, form: CodeForm, message: &[u8]) -> Result<Vec<u8>, Refused> {
        let Ok(AnyMessage::NewDeviceAnnouncement(read)) = AnyMessage::decode(message, self.suite) else { panic!() };
        let code = self.code(form);
        let device = check_new_device(self.crypto(), &code, &read)?;
        check_new_device_signature(self.crypto(), &code.names, &read, message)?;
        Ok(device.as_bytes().to_vec())
    }

    fn sign_over_group(&self, private: &[u8], to_be_signed: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; self.suite.lengths().device_signature];
        let randomness = vec![OTHER_BYTE; self.crypto().private_lengths().signature(Signer::Device).randomness];
        let group = self.group.group();
        sign_signed(self.crypto(), Signer::Device, private, &group, to_be_signed, &randomness, &mut signature).unwrap();
        signature
    }
}

fn encoded(message: &AnyMessage<'_>, suite: CipherSuite) -> Vec<u8> {
    let mut out = Bytes::default();
    message.encode(suite, &mut out).unwrap();
    out.0
}

/// The bytes of each fixed-length part of a hash.
fn hash_of(suite: CipherSuite, byte: u8) -> Vec<u8> {
    vec![byte; suite.lengths().hash]
}

const FORMS: [CodeForm; 3] = [CodeForm::ByHost, CodeForm::ByHostNamed, CodeForm::ByDevice];

#[test]
fn a_new_device_announcement_is_taken_for_the_form_it_was_signed_for() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        for signed in FORMS {
            let message = scene.new_device(&scene.code(signed).names);
            for form in FORMS {
                let expected = if form == signed { Ok(scene.device.clone()) } else { Err(Rule::Signature.into()) };
                assert_eq!(scene.check_new_device(form, &message), expected);
            }
        }
    }
}

#[test]
fn a_new_device_announcement_needs_the_code_the_binder_and_the_key_named() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let message = scene.new_device(&scene.code(CodeForm::ByHostNamed).names);
        let Ok(AnyMessage::NewDeviceAnnouncement(read)) = AnyMessage::decode(&message, suite) else { panic!() };
        let check = |code: &ReadCode<'_>, read: &NewDeviceAnnouncement<'_>| {
            check_new_device(scene.crypto(), code, read).unwrap_err()
        };
        let code = scene.code(CodeForm::ByHostNamed);
        let refused = Refused::Rule(Rule::BootstrappingCode);
        let other = hash_of(suite, OTHER_BYTE);
        assert_eq!(check(&code, &NewDeviceAnnouncement { code_number: &other, ..read }), refused);
        assert_eq!(check(&code, &NewDeviceAnnouncement { binder: &other, ..read }), refused);
        assert_eq!(check(&code, &NewDeviceAnnouncement { boot_count: BOOT_COUNT.plus(1), ..read }), refused);
        let CodeNames::ByHost { group, host, .. } = code.names else { panic!() };
        let names = CodeNames::ByHost { group, host, new_device: Some(&other) };
        assert_eq!(check(&ReadCode { names, ..code }, &read), refused);
        let names = CodeNames::ByDevice { new_device: &other };
        assert_eq!(check(&ReadCode { names, ..code }, &read), refused);
    }
}

#[test]
fn a_host_announcement_is_taken_only_as_the_code_says() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let lengths = suite.lengths();
        let session = hash_of(suite, SESSION_REFERENCE_BYTE);
        let own = ExchangeSide { device: &scene.device, session: &session, boot_count: BOOT_COUNT };
        let (session_key, encapsulation) =
            (vec![SESSION_BYTE; lengths.session_key], vec![ENCAPSULATION_BYTE; lengths.encapsulation]);
        let mut announcement = BootstrapHostAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            cipher_suite: suite,
            group: scene.group.group(),
            device_key: &scene.host_public,
            session_key: &session_key,
            boot_count: HOST_BOOT_COUNT,
            code_number: &scene.number,
            addressee: &scene.device,
            addressee_session: &session,
            encapsulation: &encapsulation,
            tail: &[],
            device_signature: &[],
        };
        let mut to_be_signed = Bytes::default();
        announcement.write_to_be_signed(&mut to_be_signed).unwrap();
        let signature = scene.sign_over_group(&scene.host_private, &to_be_signed.0);
        announcement.device_signature = &signature;
        let message = encoded(&AnyMessage::BootstrapHostAnnouncement(announcement), suite);
        let check = |form, read: &BootstrapHostAnnouncement<'_>, message: &[u8]| {
            check_host_answer(scene.crypto(), &scene.code(form), &own, read, message)
        };
        for form in FORMS {
            assert_eq!(check(form, &announcement, &message).unwrap().as_bytes(), scene.host);
        }
        let other = hash_of(suite, OTHER_BYTE);
        let refused = |rule| Err(Refused::Rule(rule));
        for form in FORMS {
            let changed = BootstrapHostAnnouncement { code_number: &other, ..announcement };
            assert_eq!(check(form, &changed, &message), refused(Rule::BootstrappingCode));
            let changed = BootstrapHostAnnouncement { addressee: &other, ..announcement };
            assert_eq!(check(form, &changed, &message), refused(Rule::Addressee));
            let changed = BootstrapHostAnnouncement { addressee_session: &other, ..announcement };
            assert_eq!(check(form, &changed, &message), refused(Rule::Addressee));
            let mut changed = message.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(check(form, &announcement, &changed), refused(Rule::Signature));
        }
        // Another key or Group than the code names; a code of the device names neither.
        let changed = BootstrapHostAnnouncement { device_key: &scene.device_public, ..announcement };
        let next = scene.group.in_next_epoch(Number::FIRST);
        let moved = BootstrapHostAnnouncement { group: next.group(), ..announcement };
        for form in [CodeForm::ByHost, CodeForm::ByHostNamed] {
            assert_eq!(check(form, &changed, &message), refused(Rule::BootstrappingCode));
            assert_eq!(check(form, &moved, &message), refused(Rule::BootstrappingCode));
        }
        assert_eq!(check(CodeForm::ByDevice, &changed, &message), refused(Rule::Signature));
        assert_eq!(check(CodeForm::ByDevice, &moved, &message), refused(Rule::Signature));
    }
}

#[test]
fn a_device_answer_repeats_what_the_host_answered() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let lengths = suite.lengths();
        let session = hash_of(suite, SESSION_REFERENCE_BYTE);
        let own = ExchangeSide { device: &scene.host, session: &session, boot_count: HOST_BOOT_COUNT };
        let (session_key, encapsulation) =
            (vec![SESSION_BYTE; lengths.session_key], vec![ENCAPSULATION_BYTE; lengths.encapsulation]);
        let answered = AnsweredDevice {
            code_number: &scene.number,
            device: &scene.device,
            device_key: &scene.device_public,
            session_key: &session_key,
            boot_count: BOOT_COUNT,
        };
        let mut announcement = BootstrapDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device: &scene.device,
            session_key: &session_key,
            boot_count: BOOT_COUNT,
            code_number: &scene.number,
            addressee: &scene.host,
            addressee_session: &session,
            encapsulation: &encapsulation,
            tail: &[],
            device_signature: &[],
        };
        let mut to_be_signed = Bytes::default();
        announcement.write_to_be_signed(suite, &mut to_be_signed).unwrap();
        let signature = scene.sign_over_group(&scene.device_private, &to_be_signed.0);
        announcement.device_signature = &signature;
        let message = encoded(&AnyMessage::BootstrapDeviceAnnouncement(announcement), suite);
        let check = |read: &BootstrapDeviceAnnouncement<'_>, message: &[u8]| {
            check_device_answer(scene.crypto(), &scene.group.group(), &answered, &own, read, message)
        };
        assert_eq!(check(&announcement, &message), Ok(()));
        let other = hash_of(suite, OTHER_BYTE);
        let other_key = vec![OTHER_BYTE; lengths.session_key];
        let changes = [
            (BootstrapDeviceAnnouncement { code_number: &other, ..announcement }, Rule::BootstrappingCode),
            (BootstrapDeviceAnnouncement { device: &other, ..announcement }, Rule::BootstrappingCode),
            (BootstrapDeviceAnnouncement { session_key: &other_key, ..announcement }, Rule::Session),
            (BootstrapDeviceAnnouncement { boot_count: BOOT_COUNT.plus(1), ..announcement }, Rule::Session),
            (BootstrapDeviceAnnouncement { addressee: &other, ..announcement }, Rule::Addressee),
            (BootstrapDeviceAnnouncement { addressee_session: &other, ..announcement }, Rule::Addressee),
        ];
        for (changed, rule) in changes {
            assert_eq!(check(&changed, &message), Err(Refused::Rule(rule)));
        }
        let mut broken = message.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(check(&announcement, &broken), Err(Refused::Rule(Rule::Signature)));
    }
}

#[test]
fn a_bootstrap_packet_shows_the_group_state_and_the_line_of_its_host() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let state_message = &scene.group.state[..];
        let Ok(AnyMessage::GroupState(group_state)) = AnyMessage::decode(state_message, suite) else { panic!() };
        let line_of = |index| scene.group.proven_line(index);
        let read_line =
            |bytes: &[u8]| ProvenLine::read(&mut Reader::new(bytes), suite).map(|line| line.proof.line_index);
        assert_eq!(read_line(&line_of(HOST)), Ok(HOST));
        let check = |line: &ProvenLine<'_>, host_key: &[u8], group, message: &[u8]| {
            let content = BootstrapPacketContent { group_state, host_line: line.line, host_line_proof: line.proof };
            check_bootstrap_packet(scene.crypto(), &AnsweringHost { group, device_key: host_key }, &content, message)
        };
        let (host_line, other_line) = (line_of(HOST), line_of(LineIndex::FIRST));
        let host_line = ProvenLine::read(&mut Reader::new(&host_line), suite).unwrap();
        let other_line = ProvenLine::read(&mut Reader::new(&other_line), suite).unwrap();
        let group = scene.group.group();
        let refused = |rule| Err(Refused::Rule(rule));
        assert_eq!(check(&host_line, &scene.host_public, group, state_message), Ok(()));
        let next = scene.group.in_next_epoch(Number::FIRST);
        assert_eq!(check(&host_line, &scene.host_public, next.group(), state_message), refused(Rule::Epoch));
        let mut changed = state_message.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(check(&host_line, &scene.host_public, group, &changed), refused(Rule::Signature));
        assert_eq!(check(&other_line, &scene.host_public, group, state_message), refused(Rule::Host));
        assert_eq!(check(&host_line, &scene.device_public, group, state_message), refused(Rule::Host));
        let misplaced = ProvenLine { line: host_line.line, proof: other_line.proof };
        let misplaced =
            ProvenLine { proof: crate::codec::InclusionProof { line_index: HOST, ..misplaced.proof }, ..misplaced };
        let expected = if misplaced.proof == host_line.proof { Ok(()) } else { refused(Rule::InclusionProof) };
        assert_eq!(check(&misplaced, &scene.host_public, group, state_message), expected);
        assert_ne!(misplaced.proof, host_line.proof);
    }
}

#[test]
fn a_bootstrap_packet_proven_for_another_line_count_is_refused() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let check = |line: &[u8], group: &TestGroup| {
            let Ok(AnyMessage::GroupState(group_state)) = AnyMessage::decode(&group.state, suite) else { panic!() };
            let line = ProvenLine::read(&mut Reader::new(line), suite).unwrap();
            let content = BootstrapPacketContent { group_state, host_line: line.line, host_line_proof: line.proof };
            let host = AnsweringHost { group: group.group(), device_key: &scene.host_public };
            check_bootstrap_packet(scene.crypto(), &host, &content, &group.state)
        };
        let host_line = scene.group.proven_line(HOST);
        assert_eq!(check(&host_line, &scene.group), Ok(()));
        // The same lines under the same root, whose number the group owner signed as one more.
        let mut miscounted = scene.group.clone();
        miscounted.line_count_override = Some(scene.group.line_count().checked_add(ONE_LINE).unwrap());
        miscounted.sign();
        assert_eq!(check(&host_line, &miscounted), Err(Refused::Rule(Rule::InclusionProof)));
        // The line of the host in a group state of one line more.
        let mut longer = scene.group.clone();
        longer.lines.push(scene.group.lines[0].clone());
        assert_eq!(check(&longer.proven_line(HOST), &scene.group), Err(Refused::Rule(Rule::InclusionProof)));
    }
}

/// The keys from `sender` to `receiver` over `group`, derived from the inputs of format 10.2 written out here.
fn written_out(
    crypto: &dyn SuiteCrypto,
    group: Group<'_>,
    code: &[u8],
    [sender, receiver]: [&KeyShare<'_>; 2],
) -> PacketKeys {
    let context = KeyContext {
        exchange: Exchange::Bootstrapping,
        cipher_suite: crypto.suite(),
        group,
        sender: sender.side.device,
        sender_session: sender.side.session,
        sender_boot_count: sender.side.boot_count,
        sender_encapsulation: sender.encapsulation,
        receiver: receiver.side.device,
        receiver_session: receiver.side.session,
        receiver_boot_count: receiver.side.boot_count,
        receiver_encapsulation: receiver.encapsulation,
    };
    let input = PacketKeyInput {
        secret_of_sender: sender.secret,
        secret_of_receiver: receiver.secret,
        third_secret: Some(code),
        context,
    };
    PacketKeys::derive(crypto, &input).unwrap()
}

/// `share` with one of its values changed at a time: the secret into `secret`, each reference into `other`.
fn changed_in_each_value<'a>(share: KeyShare<'a>, other: &'a [u8], secret: &'a [u8]) -> [KeyShare<'a>; SHARE_VALUES] {
    let side = share.side;
    [
        KeyShare { side: ExchangeSide { device: other, ..side }, ..share },
        KeyShare { side: ExchangeSide { session: other, ..side }, ..share },
        KeyShare { side: ExchangeSide { boot_count: side.boot_count.plus(1), ..side }, ..share },
        KeyShare { encapsulation: other, ..share },
        KeyShare { secret, ..share },
    ]
}

/// The values of a side that its keys depend on.
const SHARE_VALUES: usize = 5;

#[test]
fn both_sides_derive_the_same_keys_and_each_value_changes_them() {
    for suite in built_suites() {
        let scene = Scene::new(suite);
        let (lengths, crypto) = (suite.lengths(), scene.crypto());
        // No two values of the sides are alike: one taken for another changes the keys.
        let [host_session, device_session] =
            [SESSION_REFERENCE_BYTE, DEVICE_SESSION_BYTE].map(|one| hash_of(suite, one));
        let [host_made, device_made] = [ENCAPSULATION_BYTE, DEVICE_ENCAPSULATION_BYTE].map(|one| hash_of(suite, one));
        let (host_secret, device_secret) = (vec![1; lengths.shared_secret], vec![2; lengths.shared_secret]);
        let host = KeyShare {
            side: ExchangeSide { device: &scene.host, session: &host_session, boot_count: HOST_BOOT_COUNT },
            encapsulation: &host_made,
            secret: &host_secret,
        };
        let device = KeyShare {
            side: ExchangeSide { device: &scene.device, session: &device_session, boot_count: BOOT_COUNT },
            encapsulation: &device_made,
            secret: &device_secret,
        };
        let group = scene.group.group();
        let derive = |group: Group<'_>, code: &[u8], sender: &KeyShare<'_>, receiver: &KeyShare<'_>| {
            let input = exchange_key_input(suite, Exchange::Bootstrapping, group, code, sender, receiver);
            PacketKeys::derive(crypto, &input).unwrap()
        };
        let same = |left: &PacketKeys, right: &PacketKeys| {
            left.key_pointer() == right.key_pointer() && left.key().unwrap() == right.key().unwrap()
        };
        let code = scene.secret.as_bytes();
        for [sender, receiver] in [[&host, &device], [&device, &host]] {
            let keys = derive(group, code, sender, receiver);
            assert!(same(&keys, &written_out(crypto, group, code, [sender, receiver])));
        }
        let sending = derive(group, code, &host, &device);
        // The other direction, another code, another group: other keys.
        assert!(!same(&sending, &derive(group, code, &device, &host)));
        assert!(!same(&sending, &derive(group, &[OTHER_BYTE; CODE_SECRET_LENGTH], &host, &device)));
        let (other, other_key) = (hash_of(suite, OTHER_BYTE), vec![OTHER_BYTE; group.confirming_key.len()]);
        let other_groups = [
            Group { confirming_key: &other_key, ..group },
            Group { epoch: group.epoch.checked_add(1).unwrap(), ..group },
            Group { recovery_key_hash: &other, ..group },
        ];
        assert!(other_groups.iter().all(|changed| !same(&sending, &derive(*changed, code, &host, &device))));
        // Each value of each side.
        let other_secret = vec![OTHER_BYTE; lengths.shared_secret];
        assert!(
            changed_in_each_value(host, &other, &other_secret)
                .iter()
                .all(|changed| !same(&sending, &derive(group, code, changed, &device)))
        );
        assert!(
            changed_in_each_value(device, &other, &other_secret)
                .iter()
                .all(|changed| !same(&sending, &derive(group, code, &host, changed)))
        );
        let shown = format!("{host:?}");
        assert!(shown.contains("encapsulation") && !shown.contains("secret"));
    }
}
