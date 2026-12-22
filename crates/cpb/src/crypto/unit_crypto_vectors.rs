// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The cryptographic vectors of each built cipher suite
//! (`crates/cpb/testdata/vectors-2e9cffb/crypto/`): key derivation, references, binders,
//! signatures, key encapsulation, packets and the owner exchange, through the provider and
//! [`super::schedule`]. The short code is a later part of the core and is not read here.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use serde_json::Value;

use super::hpke::HpkeContext;
use super::schedule::{
    HostResponseKeys, PacketKeyInput, PacketKeys, binder, expand_with_label, packet_nonce, ref_hash,
};
use super::unit_support::{HEX_RADIX, hex_value as hex, source};
use super::{Signer, SuiteCrypto, suite_crypto};
use crate::codec::{
    BinderInput, CipherSuite, Exchange, Group, KdfContext, KeyContext, Label, OwnerRequestInfo, PACKET_HEADER_LENGTH,
    RefHashInput, RefHashValue, SliceWriter, label,
};

/// The size of the buffers the tests encode into: larger than any input of a vector.
const ENCODE_BUFFER: usize = 8192;
/// Bytes of a boot count (format 10.2).
const BOOT_COUNT_BYTES: usize = 4;
/// Bytes before `group` in `KeyContext`: `exchange` and `cipher_suite` (format 10.2).
const KEY_CONTEXT_START: usize = 3;
/// Bytes of `epoch` in `Group` (format 5).
const EPOCH_BYTES: usize = 2;
/// References of Nh bytes between the end of `group` and the sender's boot count: the
/// `next_owner_key_hash` of the group, `sender` and `sender_session`.
const HASHES_BEFORE_SENDER_BOOT: usize = 3;
/// References of Nh bytes between the two boot counts: `sender_encapsulation`, `receiver` and
/// `receiver_session`.
const HASHES_BETWEEN_BOOTS: usize = 3;
/// Bytes of `sequence_number` at the end of `PacketHeader` (format 9.1).
const SEQUENCE_NUMBER_BYTES: usize = 8;

/// How a vector ends: taken, refused, or either (format 3.4 allows both for some signatures).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Valid,
    Invalid,
    Acceptable,
}

fn outcome(case: &Value) -> Outcome {
    match case["result"].as_str().unwrap() {
        "valid" => Outcome::Valid,
        "invalid" => Outcome::Invalid,
        other => {
            assert_eq!(other, "acceptable", "unknown result");
            Outcome::Acceptable
        }
    }
}

/// Checks that `taken` agrees with the result of `case`.
fn agrees(case: &Value, taken: bool, what: &str) {
    match outcome(case) {
        Outcome::Valid => assert!(taken, "{what}: {} must be taken", case["description"]),
        Outcome::Invalid => assert!(!taken, "{what}: {} must be refused", case["description"]),
        Outcome::Acceptable => {}
    }
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

/// The prefix that `KDFLabel` puts before a label (format 10.1): the vectors name a label of
/// `ExpandWithLabel` without it, and a label of `RefHash` whole.
const LABEL_PREFIX: &[u8] = b"CPB ";

/// The label of the bus whose bytes are `text`, its prefix included.
fn label_named(text: &str) -> Label {
    *label::ALL.iter().find(|label| label.bytes() == text.as_bytes()).unwrap()
}

/// The label of the bus that `ExpandWithLabel` takes as `text`, its prefix left out.
fn expansion_label(text: &str) -> Label {
    *label::ALL.iter().find(|label| label.bytes().strip_prefix(LABEL_PREFIX) == Some(text.as_bytes())).unwrap()
}

fn group(vectors: &Value) -> (Vec<u8>, u16, Vec<u8>) {
    let group = &vectors["keys"]["group"];
    (hex(&group["owner_key"]), u16::try_from(number(&group["epoch"])).unwrap(), hex(&group["next_owner_key_hash"]))
}

fn expansions(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let cases = vectors["expand_with_label"].as_array().unwrap();
    for case in cases {
        let context = hex(&case["context"]);
        let mut output = vec![0; usize::try_from(number(&case["length"])).unwrap()];
        let label = expansion_label(case["label"].as_str().unwrap());
        expand_with_label(crypto, &hex(&case["secret"]), label, KdfContext::Bytes(&context), &mut output).unwrap();
        assert_eq!(output, hex(&case["output"]), "{label:?}");
        let mut buffer = [0; ENCODE_BUFFER];
        let mut writer = SliceWriter::new(&mut buffer);
        crate::codec::KdfLabel {
            length: u16::try_from(output.len()).unwrap(),
            label,
            context: KdfContext::Bytes(&context),
        }
        .write(&mut writer)
        .unwrap();
        assert_eq!(writer.as_written(), hex(&case["kdf_label"]));
    }
    cases.len()
}

fn references(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let hash_length = crypto.suite().lengths().hash;
    let cases = vectors["ref_hash"].as_array().unwrap();
    for case in cases {
        let value = hex(&case["value"]);
        let label = label_named(case["label"].as_str().unwrap());
        let mut out = vec![0; hash_length];
        ref_hash(crypto, &RefHashInput { label, value: RefHashValue::Bytes(&value) }, &mut out).unwrap();
        assert_eq!(out, hex(&case["hash"]), "{label:?}");
        // The same value written by a function gives the same reference.
        let write =
            |sink: &mut dyn crate::codec::Sink| sink.put(&value, crate::codec::Place::new("test", "value", "10.4"));
        let mut written = vec![0; hash_length];
        ref_hash(crypto, &RefHashInput { label, value: RefHashValue::Written(&write) }, &mut written).unwrap();
        assert_eq!(written, out);
        let mut buffer = [0; ENCODE_BUFFER];
        let mut writer = SliceWriter::new(&mut buffer);
        RefHashInput { label, value: RefHashValue::Bytes(&value) }.write(&mut writer).unwrap();
        assert_eq!(writer.as_written(), hex(&case["ref_hash_input"]));
    }
    cases.len()
}

fn boot_count(context: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(context[offset..offset.checked_add(BOOT_COUNT_BYTES).unwrap()].try_into().unwrap())
}

fn packet_keys(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let suite = crypto.suite();
    let lengths = suite.lengths();
    let (owner_key, epoch, next_owner_key_hash) = group(vectors);
    let group = Group { owner_key: &owner_key, epoch, next_owner_key_hash: &next_owner_key_hash };
    let devices = &vectors["keys"]["devices"];
    let cases = vectors["packet_keys"].as_array().unwrap();
    for case in cases {
        let exchange = match case["exchange"].as_str().unwrap() {
            "pair" => Exchange::Pair,
            "bootstrapping" => Exchange::Bootstrapping,
            other => {
                assert_eq!(other, "short_code");
                Exchange::ShortCode
            }
        };
        let (sender, receiver) = match case["direction"].as_str().unwrap() {
            "A to B" => (&devices["A"], &devices["B"]),
            other => {
                assert_eq!(other, "B to A");
                (&devices["B"], &devices["A"])
            }
        };
        let expected_context = hex(&case["key_context"]);
        let sum = |parts: &[usize]| parts.iter().try_fold(0_usize, |total, part| total.checked_add(*part)).unwrap();
        let hashes = |count: usize| count.checked_mul(lengths.hash).unwrap();
        let sender_boot_offset =
            sum(&[KEY_CONTEXT_START, lengths.owner_key, EPOCH_BYTES, hashes(HASHES_BEFORE_SENDER_BOOT)]);
        let receiver_boot_offset = sum(&[sender_boot_offset, BOOT_COUNT_BYTES, hashes(HASHES_BETWEEN_BOOTS)]);
        let encapsulation_reference = |field: &str| {
            let encapsulation = hex(&case[field]);
            let mut reference = vec![0; lengths.hash];
            let input =
                RefHashInput { label: label::ENCAPSULATION_REFERENCE, value: RefHashValue::Bytes(&encapsulation) };
            ref_hash(crypto, &input, &mut reference).unwrap();
            reference
        };
        let sender_encapsulation = encapsulation_reference("encapsulation_of_sender");
        let receiver_encapsulation = encapsulation_reference("encapsulation_of_receiver");
        let (sender_key, sender_session) = (hex(&sender["key_ref"]), hex(&sender["session_ref"]));
        let (receiver_key, receiver_session) = (hex(&receiver["key_ref"]), hex(&receiver["session_ref"]));
        let context = KeyContext {
            exchange,
            cipher_suite: suite,
            group,
            sender: &sender_key,
            sender_session: &sender_session,
            sender_boot_count: boot_count(&expected_context, sender_boot_offset),
            sender_encapsulation: &sender_encapsulation,
            receiver: &receiver_key,
            receiver_session: &receiver_session,
            receiver_boot_count: boot_count(&expected_context, receiver_boot_offset),
            receiver_encapsulation: &receiver_encapsulation,
        };
        let mut buffer = [0; ENCODE_BUFFER];
        let mut writer = SliceWriter::new(&mut buffer);
        context.write(&mut writer).unwrap();
        assert_eq!(writer.as_written(), expected_context, "key context {exchange:?}");

        let third = hex(&case["third_part"]);
        let (secret_of_sender, secret_of_receiver) = (hex(&case["secret_of_sender"]), hex(&case["secret_of_receiver"]));
        let mut ikm = [secret_of_sender.clone(), secret_of_receiver.clone(), third.clone()].concat();
        assert_eq!(ikm, hex(&case["ikm"]));
        let mut prk = vec![0; lengths.hash];
        crypto.hkdf_extract(&[], &[&ikm], &mut prk).unwrap();
        assert_eq!(prk, hex(&case["prk"]));
        ikm.fill(0);

        let input = PacketKeyInput {
            secret_of_sender: &secret_of_sender,
            secret_of_receiver: &secret_of_receiver,
            third_secret: (!third.is_empty()).then_some(third.as_slice()),
            context,
        };
        let keys = PacketKeys::derive(crypto, &input).unwrap();
        assert_eq!(keys.key().unwrap(), hex(&case["key"]));
        assert_eq!(keys.iv().unwrap(), hex(&case["iv"]));
        assert_eq!(keys.key_pointer().as_slice(), hex(&case["key_pointer"]));
    }
    cases.len()
}

fn binders(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let suite = crypto.suite();
    let cases = vectors["binders"].as_array().unwrap();
    for case in cases {
        let (device_key, session_key) = (hex(&case["device_key"]), hex(&case["session_key"]));
        let input = BinderInput {
            device_key: &device_key,
            session_key: &session_key,
            boot_count: u32::try_from(number(&case["boot_count"])).unwrap(),
        };
        let mut buffer = [0; ENCODE_BUFFER];
        let mut writer = SliceWriter::new(&mut buffer);
        input.write(suite, &mut writer).unwrap();
        assert_eq!(writer.as_written(), hex(&case["binder_input"]));
        let mut out = vec![0; suite.lengths().hash];
        binder(crypto, &hex(&case["code_secret"]), &input, &mut out).unwrap();
        assert_eq!(out, hex(&case["binder"]));
    }
    cases.len()
}

fn signatures(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let cases = vectors["signatures"].as_array().unwrap();
    for case in cases {
        let signer = match case["signer"].as_str().unwrap() {
            "device" => Signer::Device,
            other => {
                assert_eq!(other, "owner");
                Signer::Owner
            }
        };
        let content = hex(&case["signature_content"]);
        let verified = crypto.verify(signer, &hex(&case["public_key"]), &[&content], &hex(&case["signature"]));
        agrees(case, verified.is_ok(), "signature");
    }
    cases.len()
}

fn key_encapsulation(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let lengths = crypto.suite().lengths();
    let randomness = vec![0; crypto.private_lengths().kem_encapsulation_randomness];
    let cases = vectors["key_encapsulation"].as_array().unwrap();
    for case in cases {
        let mut shared = vec![0; lengths.shared_secret];
        let public = hex(&case["public_key"]);
        if case["operation"].as_str().unwrap() == "Decap" {
            let decapsulated =
                crypto.kem_decap(&hex(&case["encapsulation"]), &hex(&case["private_key"]), &public, &mut shared);
            agrees(case, decapsulated.is_ok(), "Decap");
            if decapsulated.is_ok() {
                assert_eq!(shared, hex(&case["shared_secret"]), "Decap: {}", case["description"]);
            }
        } else {
            assert_eq!(case["operation"].as_str().unwrap(), "Encap");
            let mut enc = vec![0; lengths.encapsulation];
            let encapsulated = crypto.kem_encap(&public, &randomness, &mut shared, &mut enc);
            agrees(case, encapsulated.is_ok(), "Encap");
        }
    }
    cases.len()
}

fn packets(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let lengths = crypto.suite().lengths();
    let cases = vectors["packets"].as_array().unwrap();
    for case in cases {
        let sequence_number = number(&case["sequence_number"]);
        let mut nonce = vec![0; lengths.aead_nonce];
        packet_nonce(&hex(&case["iv"]), sequence_number, &mut nonce).unwrap();
        assert_eq!(nonce, hex(&case["nonce"]));
        let packet = hex(&case["packet"]);
        let (header, sealed) = packet.split_at(PACKET_HEADER_LENGTH);
        if outcome(case) == Outcome::Valid {
            let in_header = &header[PACKET_HEADER_LENGTH - SEQUENCE_NUMBER_BYTES..];
            assert_eq!(u64::from_be_bytes(in_header.try_into().unwrap()), sequence_number);
        }
        let mut record_key = vec![0; lengths.aead_key];
        crypto.record_key(&hex(&case["key"]), sequence_number, &mut record_key).unwrap();
        assert_eq!(record_key, hex(&case["record_key"]));
        let mut buffer = sealed.to_vec();
        let opened = crypto.aead_open(&record_key, &nonce, header, &mut buffer);
        agrees(case, opened.is_ok(), "packet");
        if opened.is_ok() {
            let content = hex(&case["content"]);
            assert_eq!(&buffer[..content.len()], content.as_slice());
            assert_eq!(buffer.len().checked_sub(content.len()), Some(lengths.aead_tag));
        }
    }
    cases.len()
}

/// The recipient of every owner request of the vectors is device B, in the group of the keys.
fn owner_requests(crypto: &dyn SuiteCrypto, vectors: &Value) -> usize {
    let suite = crypto.suite();
    let lengths = suite.lengths();
    let (owner_key, epoch, next_owner_key_hash) = group(vectors);
    let recipient = &vectors["keys"]["devices"]["B"];
    let (recipient_key, recipient_session) = (hex(&recipient["key_ref"]), hex(&recipient["session_ref"]));
    let info = OwnerRequestInfo {
        cipher_suite: suite,
        group: Group { owner_key: &owner_key, epoch, next_owner_key_hash: &next_owner_key_hash },
        recipient: &recipient_key,
        recipient_session: &recipient_session,
    };
    let mut buffer = [0; ENCODE_BUFFER];
    let mut writer = SliceWriter::new(&mut buffer);
    info.write(&mut writer).unwrap();
    let info = writer.as_written();
    let cases = vectors["owner_requests"].as_array().unwrap();
    for case in cases {
        assert_eq!(info, hex(&case["owner_request_info"]).as_slice());
        let request = hex(&case["owner_request"]);
        let aad = hex(&case["aad"]);
        let enc = hex(&case["enc"]);
        assert!(request.starts_with(&aad) && aad.ends_with(&enc));
        let mut ciphertext = request[aad.len()..].to_vec();
        let recipient_private = hex(&case["recipient_private_key"]);
        let recipient_public = hex(&case["recipient_public_key"]);
        let opened = HpkeContext::setup_base_receiver(crypto, &enc, &recipient_private, &recipient_public, info)
            .and_then(|mut context| context.open(crypto, &aad, &mut ciphertext).map(|()| context));
        agrees(case, opened.is_ok(), "owner request");
        let Ok(receiver) = opened else { continue };
        let request_content = hex(&case["content"]);
        assert_eq!(&ciphertext[..request_content.len()], request_content.as_slice());

        let response = &case["host_response"];
        let mut secret = vec![0; lengths.response_nonce];
        receiver.export(crypto, label::HOST_RESPONSE.bytes(), &mut secret).unwrap();
        assert_eq!(secret, hex(&response["secret"]));
        let response_nonce = hex(&response["response_nonce"]);
        let mut prk = vec![0; lengths.hash];
        crypto.hkdf_extract(&[enc.as_slice(), &response_nonce].concat(), &[&secret], &mut prk).unwrap();
        assert_eq!(prk, hex(&response["prk"]));
        let keys = HostResponseKeys::derive(crypto, &receiver, &enc, &response_nonce).unwrap();
        assert_eq!(keys.key().unwrap(), hex(&response["key"]));
        assert_eq!(keys.nonce().unwrap(), hex(&response["nonce"]));
        let host_response = hex(&response["host_response"]);
        let response_aad = hex(&response["aad"]);
        assert!(host_response.starts_with(&response_aad) && response_aad.ends_with(&response_nonce));
        let mut sealed = host_response[response_aad.len()..].to_vec();
        crypto.aead_open(keys.key().unwrap(), keys.nonce().unwrap(), &response_aad, &mut sealed).unwrap();
        let response_content = hex(&response["content"]);
        assert_eq!(&sealed[..response_content.len()], response_content.as_slice());
    }
    cases.len()
}

/// Reads the vectors of `suite` and checks every part the core has.
fn check_suite(suite: CipherSuite, text: &str) {
    let vectors = source(text);
    assert_eq!(
        u16::from_str_radix(vectors["cipher_suite"].as_str().unwrap().trim_start_matches("0x"), HEX_RADIX).unwrap(),
        suite.value()
    );
    let crypto = suite_crypto(suite).unwrap();
    let counts = [
        ("expand_with_label", expansions(crypto, &vectors)),
        ("ref_hash", references(crypto, &vectors)),
        ("packet_keys", packet_keys(crypto, &vectors)),
        ("binders", binders(crypto, &vectors)),
        ("signatures", signatures(crypto, &vectors)),
        ("key_encapsulation", key_encapsulation(crypto, &vectors)),
        ("packets", packets(crypto, &vectors)),
        ("owner_requests", owner_requests(crypto, &vectors)),
    ];
    for (part, count) in counts {
        assert!(count > 0, "{part}: no vectors");
    }
    println!("{suite:?}: {counts:?}");
}

#[cfg(feature = "suite-0x0001")]
#[test]
fn crypto_vectors_of_suite_0x0001() {
    check_suite(
        CipherSuite::P256ChaCha20Poly1305Sha256,
        include_str!("../../testdata/vectors-2e9cffb/crypto/0x0001.json"),
    );
}

#[cfg(feature = "suite-0x0002")]
#[test]
fn crypto_vectors_of_suite_0x0002() {
    check_suite(
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
        include_str!("../../testdata/vectors-2e9cffb/crypto/0x0002.json"),
    );
}

#[cfg(feature = "suite-0x0003")]
#[test]
fn crypto_vectors_of_suite_0x0003() {
    check_suite(
        CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
        include_str!("../../testdata/vectors-2e9cffb/crypto/0x0003.json"),
    );
}

#[cfg(feature = "suite-0x0004")]
#[test]
fn crypto_vectors_of_suite_0x0004() {
    check_suite(
        CipherSuite::MlDsa87MlKem1024Aes256GcmSha384,
        include_str!("../../testdata/vectors-2e9cffb/crypto/0x0004.json"),
    );
}

#[cfg(feature = "suite-0x0005")]
#[test]
fn crypto_vectors_of_suite_0x0005() {
    check_suite(
        CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
        include_str!("../../testdata/vectors-2e9cffb/crypto/0x0005.json"),
    );
}

#[cfg(feature = "suite-0x0006")]
#[test]
fn crypto_vectors_of_suite_0x0006() {
    check_suite(CipherSuite::Sm2Sm4GcmSm3, include_str!("../../testdata/vectors-2e9cffb/crypto/0x0006.json"));
}

/// A refused input leaves no error unnamed: the third secret of a pair exchange is refused.
#[cfg(feature = "suite-0x0001")]
#[test]
fn a_third_secret_in_a_pair_exchange_is_refused() {
    use super::CryptoError;
    use super::schedule::ScheduleError;
    let suite = CipherSuite::P256ChaCha20Poly1305Sha256;
    let crypto = suite_crypto(suite).unwrap();
    let lengths = suite.lengths();
    let owner_key = vec![0; lengths.owner_key];
    let hash = vec![0; lengths.hash];
    let secret = vec![0; lengths.shared_secret];
    let context = KeyContext {
        exchange: Exchange::Pair,
        cipher_suite: suite,
        group: Group { owner_key: &owner_key, epoch: 0, next_owner_key_hash: &hash },
        sender: &hash,
        sender_session: &hash,
        sender_boot_count: 0,
        sender_encapsulation: &hash,
        receiver: &hash,
        receiver_session: &hash,
        receiver_boot_count: 0,
        receiver_encapsulation: &hash,
    };
    let with_third =
        PacketKeyInput { secret_of_sender: &secret, secret_of_receiver: &secret, third_secret: Some(&secret), context };
    assert_eq!(PacketKeys::derive(crypto, &with_third).unwrap_err(), ScheduleError::ThirdSecret);
    let bootstrapping_without = PacketKeyInput {
        third_secret: None,
        context: KeyContext { exchange: Exchange::Bootstrapping, ..context },
        ..with_third
    };
    assert_eq!(PacketKeys::derive(crypto, &bootstrapping_without).unwrap_err(), ScheduleError::ThirdSecret);
    let short_secret = PacketKeyInput { secret_of_sender: &secret[1..], third_secret: None, ..with_third };
    assert_eq!(PacketKeys::derive(crypto, &short_secret).unwrap_err(), ScheduleError::Crypto(CryptoError::Length));
}

/// A third secret of the length its exchange takes, and of no other: `code_secret` (format 8.1)
/// in bootstrapping by a long code, `K_shared` (Npc, format 4.2) by a short code, which a suite
/// without a short code does not take at all.
#[test]
fn a_third_secret_has_the_length_of_its_exchange() {
    use super::schedule::ScheduleError;
    use crate::codec::CODE_SECRET_LENGTH;
    for crypto in crate::codec::REGISTERED_SUITES.into_iter().filter_map(suite_crypto) {
        let suite = crypto.suite();
        let lengths = suite.lengths();
        let owner_key = vec![0; lengths.owner_key];
        let hash = vec![0; lengths.hash];
        let secret = vec![0; lengths.shared_secret];
        let context = KeyContext {
            exchange: Exchange::Bootstrapping,
            cipher_suite: suite,
            group: Group { owner_key: &owner_key, epoch: 0, next_owner_key_hash: &hash },
            sender: &hash,
            sender_session: &hash,
            sender_boot_count: 0,
            sender_encapsulation: &hash,
            receiver: &hash,
            receiver_session: &hash,
            receiver_boot_count: 0,
            receiver_encapsulation: &hash,
        };
        let derived = |exchange, third: &[u8]| {
            let input = PacketKeyInput {
                secret_of_sender: &secret,
                secret_of_receiver: &secret,
                third_secret: Some(third),
                context: KeyContext { exchange, ..context },
            };
            PacketKeys::derive(crypto, &input).map(|_| ())
        };
        let code_secret = vec![0; CODE_SECRET_LENGTH];
        assert_eq!(derived(Exchange::Bootstrapping, &code_secret), Ok(()), "{suite:?}");
        for wrong in [&code_secret[1..], &[code_secret.as_slice(), &[0]].concat()] {
            assert_eq!(derived(Exchange::Bootstrapping, wrong), Err(ScheduleError::ThirdSecret), "{suite:?}");
        }
        match lengths.short_code_host_confirmation {
            Some(shared_length) => {
                let shared = vec![0; shared_length];
                assert_eq!(derived(Exchange::ShortCode, &shared), Ok(()), "{suite:?}");
                for wrong in [&shared[1..], &[shared.as_slice(), &[0]].concat()] {
                    assert_eq!(derived(Exchange::ShortCode, wrong), Err(ScheduleError::ThirdSecret), "{suite:?}");
                }
            }
            None => {
                assert_eq!(derived(Exchange::ShortCode, &code_secret), Err(ScheduleError::ThirdSecret), "{suite:?}");
            }
        }
    }
}
