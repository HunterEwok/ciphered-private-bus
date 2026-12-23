// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `short_code`: the section `short_code` of the vectors of each built
//! cipher suite (`crates/cpb/testdata/vectors-c227b25/crypto/`), on both sides.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use core::num::NonZeroU32;

use serde_json::Value;

use super::super::suite_crypto;
use super::super::unit_support::{hex_value, source};
use super::*;
use crate::codec::CipherSuite;

/// The names that the vectors give the same value in SPAKE2+ and in SESPAKE.
struct Names {
    share_p: &'static str,
    share_v: &'static str,
    host_tag: &'static str,
    new_device_tag: &'static str,
}

const SPAKE2_PLUS_NAMES: Names =
    Names { share_p: "share_p", share_v: "share_v", host_tag: "confirm_p", new_device_tag: "confirm_v" };
const SESPAKE_NAMES: Names = Names { share_p: "u_1", share_v: "u_2", host_tag: "MAC_A", new_device_tag: "MAC_B" };

/// The run of a vector file with what both sides made of it.
struct Run<'v> {
    crypto: &'static dyn ShortCodeCrypto,
    names: Names,
    values: &'v Value,
    /// The random bytes that reduce to `x` and `y`, `alpha` and `beta`.
    host_secret: Vec<u8>,
    new_device_secret: Vec<u8>,
    registration: Vec<u8>,
    code_keys: Vec<u8>,
}

fn stretched_with(run: &Value) -> NonZeroU32 {
    NonZeroU32::new(u32::try_from(run["pbkdf_iterations"].as_u64().unwrap()).unwrap()).unwrap()
}

fn code_keys(crypto: &dyn ShortCodeCrypto, run: &Value, code: &Value) -> Vec<u8> {
    let mut keys = vec![0; crypto.lengths().code_keys];
    let code = code.as_str().unwrap().as_bytes();
    crypto.code_keys(code, &hex_value(&run["pbkdf_salt"]), stretched_with(run), &mut keys).unwrap();
    keys
}

/// The scalar of a vector as the random bytes that reduce to it: big-endian in SPAKE2+,
/// little-endian in SESPAKE.
fn secret_bytes(crypto: &dyn ShortCodeCrypto, sespake: bool, scalar: &Value) -> Vec<u8> {
    let scalar = hex_value(scalar);
    let mut wide = vec![0; crypto.lengths().share_secret];
    if sespake {
        wide[..scalar.len()].copy_from_slice(&scalar);
    } else {
        let start = wide.len().checked_sub(scalar.len()).unwrap();
        wide[start..].copy_from_slice(&scalar);
    }
    wide
}

impl<'v> Run<'v> {
    fn new(crypto: &'static dyn ShortCodeCrypto, values: &'v Value) -> Self {
        let sespake = values["alpha"].is_string();
        let (host, new_device) = if sespake { ("alpha", "beta") } else { ("x", "y") };
        let mut registration = vec![0; crypto.lengths().registration];
        let code = values["code"].as_str().unwrap().as_bytes();
        crypto.register(code, &hex_value(&values["pbkdf_salt"]), stretched_with(values), &mut registration).unwrap();
        Self {
            crypto,
            names: if sespake { SESPAKE_NAMES } else { SPAKE2_PLUS_NAMES },
            values,
            host_secret: secret_bytes(crypto, sespake, &values[host]),
            new_device_secret: secret_bytes(crypto, sespake, &values[new_device]),
            registration,
            code_keys: code_keys(crypto, values, &values["code_typed_on_host"]),
        }
    }

    fn value(&self, name: &str) -> Vec<u8> {
        hex_value(&self.values[name])
    }

    /// The keys and the share of the new device for a share of the host.
    fn new_device(&self, share_p: &[u8]) -> Result<(ShortCodeKeys, Vec<u8>), CryptoError> {
        let mut share_v = vec![0; self.value(self.names.share_v).len()];
        let keys = self.with_transcript(share_p, |transcript| {
            self.crypto.new_device_keys(&self.registration, &self.new_device_secret, transcript, &mut share_v)
        })?;
        Ok((keys, share_v))
    }

    /// The keys of the host that keeps `code_keys`, for a share of the new device.
    fn host(&self, code_keys: &[u8], share_p: &[u8], share_v: &[u8]) -> Result<ShortCodeKeys, CryptoError> {
        self.with_transcript(share_p, |transcript| {
            self.crypto.host_keys(code_keys, &self.host_secret, transcript, share_v)
        })
    }

    fn with_transcript<T>(&self, share_p: &[u8], run: impl FnOnce(&ShortCodeTranscript<'_>) -> T) -> T {
        run(&ShortCodeTranscript {
            context: &self.value("context"),
            host: &self.value("host_key_ref"),
            new_device: &self.value("new_device_key_ref"),
            salt: &self.value("pbkdf_salt"),
            share_p,
        })
    }

    /// The whole exchange, each value against the vector.
    fn check(&self) {
        let (share_p, share_v) = (self.value(self.names.share_p), self.value(self.names.share_v));
        let kept = if self.values["Q_PW"].is_string() {
            [self.value("Q_PW"), self.value("Q_PW")]
        } else {
            let w0 = self.value("w0");
            [[w0.clone(), self.value("L")].concat(), [w0, self.value("w1")].concat()]
        };
        assert_eq!([self.registration.clone(), self.code_keys.clone()], kept);
        let mut made = vec![0; share_p.len()];
        self.crypto.host_share(&self.code_keys, &self.host_secret, &mut made).unwrap();
        assert_eq!(made, share_p);
        let (new_device, made) = self.new_device(&share_p).unwrap();
        assert_eq!(made, share_v);
        let host = self.host(&self.code_keys, &share_p, &share_v).unwrap();
        for keys in [&new_device, &host] {
            assert_eq!(keys.host_tag(), self.value(self.names.host_tag));
            assert_eq!(keys.new_device_tag(), self.value(self.names.new_device_tag));
            assert_eq!(keys.unchecked_shared_key(), self.value("K_shared"));
        }
        new_device.check_host_tag(host.host_tag()).unwrap();
        host.check_new_device_tag(new_device.new_device_tag()).unwrap();
    }

    /// A case that one side refuses: a share it does not take, or a tag that does not verify.
    fn check_refused(&self, refused: &Value) {
        let case = &refused["case"];
        let given = |name: &str| case[name].is_string().then(|| hex_value(&case[name]));
        let share_p = given(self.names.share_p).unwrap_or_else(|| self.value(self.names.share_p));
        let share_v = given(self.names.share_v).unwrap_or_else(|| self.value(self.names.share_v));
        let typed = &case["code_typed_on_host"];
        let host_keys =
            if typed.is_string() { code_keys(self.crypto, self.values, typed) } else { self.code_keys.clone() };
        if typed.is_string() {
            let mut made = vec![0; share_p.len()];
            self.crypto.host_share(&host_keys, &self.host_secret, &mut made).unwrap();
            assert_eq!(made, share_p, "{}", refused["description"]);
        }
        let refusal = match refused["refused_by"].as_str().unwrap() {
            "host" => self.host(&host_keys, &share_p, &share_v).and_then(|keys| {
                self.check_key(&keys, case, "K_A");
                let tag = given(self.names.new_device_tag).unwrap_or_else(|| keys.new_device_tag().to_vec());
                keys.check_new_device_tag(&tag).map(<[u8]>::to_vec)
            }),
            "new device" => self.new_device(&share_p).and_then(|(keys, _)| {
                self.check_key(&keys, case, "K_B");
                let tag = given(self.names.host_tag).unwrap_or_else(|| keys.host_tag().to_vec());
                keys.check_host_tag(&tag).map(<[u8]>::to_vec)
            }),
            other => panic!("unknown side {other}"),
        };
        let expected = if refused["description"].as_str().unwrap().contains("curve")
            || refused["description"].as_str().unwrap().contains("infinity")
        {
            CryptoError::Encoding
        } else {
            CryptoError::Verify
        };
        assert_eq!(refusal, Err(expected), "{}", refused["description"]);
    }

    /// The key that a side derives although it will quit (RFC 8133, Section 4.3, Steps 12 and 17).
    fn check_key(&self, keys: &ShortCodeKeys, case: &Value, name: &str) {
        if case[name].is_string() {
            assert!(keys.quits, "z = 1");
            assert_eq!(keys.unchecked_shared_key(), hex_value(&case[name]), "{}", self.names.share_p);
        }
    }
}

/// Checks the short code of the vectors of `suite` and that there are `refused` refused cases.
fn check_suite(suite: CipherSuite, vectors: &str, refused: usize) {
    let vectors = source(vectors);
    let crypto = suite_crypto(suite).unwrap().short_code().unwrap();
    let run = Run::new(crypto, &vectors["short_code"]["run"]);
    run.check();
    let cases = vectors["short_code"]["refused"].as_array().unwrap();
    for case in cases {
        run.check_refused(case);
    }
    assert_eq!(cases.len(), refused);
}

/// The refused cases of the file of each suite.
const REFUSED_CASES: usize = 8;

#[cfg(feature = "suite-0x0001")]
#[test]
fn short_code_vectors_of_suite_0x0001() {
    check_suite(
        CipherSuite::P256ChaCha20Poly1305Sha256,
        include_str!("../../../testdata/vectors-c227b25/crypto/0x0001.json"),
        REFUSED_CASES,
    );
}

#[cfg(feature = "suite-0x0002")]
#[test]
fn short_code_vectors_of_suite_0x0002() {
    check_suite(
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256,
        include_str!("../../../testdata/vectors-c227b25/crypto/0x0002.json"),
        REFUSED_CASES,
    );
}

#[cfg(feature = "suite-0x0003")]
#[test]
fn short_code_vectors_of_suite_0x0003() {
    check_suite(
        CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256,
        include_str!("../../../testdata/vectors-c227b25/crypto/0x0003.json"),
        REFUSED_CASES,
    );
}

#[cfg(feature = "suite-0x0004")]
#[test]
fn short_code_vectors_of_suite_0x0004() {
    check_suite(
        CipherSuite::MlDsa87MlKem1024Aes256GcmSha384,
        include_str!("../../../testdata/vectors-c227b25/crypto/0x0004.json"),
        REFUSED_CASES,
    );
}

#[cfg(feature = "suite-0x0005")]
#[test]
fn short_code_vectors_of_suite_0x0005() {
    check_suite(
        CipherSuite::Gost256Gost512KuznyechikMgmStreebog256,
        include_str!("../../../testdata/vectors-c227b25/crypto/0x0005.json"),
        REFUSED_CASES,
    );
}

/// A tag is taken only whole and unchanged, and never by a side that quits.
#[test]
fn a_tag_is_checked_whole() {
    const LENGTH: usize = 32;
    const HOST: u8 = 0x11;
    const NEW_DEVICE: u8 = 0x22;
    const SHARED_KEY: u8 = 0x33;
    let mut keys = ShortCodeKeys::new(LENGTH);
    keys.host_tag.fill(HOST);
    keys.new_device_tag.fill(NEW_DEVICE);
    keys.shared_key.fill(SHARED_KEY);
    assert_eq!(keys.check_host_tag(&[HOST; LENGTH]), Ok(&[SHARED_KEY; LENGTH][..]));
    assert_eq!(keys.check_new_device_tag(&[NEW_DEVICE; LENGTH]), Ok(&[SHARED_KEY; LENGTH][..]));
    assert_eq!(keys.check_host_tag(&[NEW_DEVICE; LENGTH]), Err(CryptoError::Verify));
    assert_eq!(keys.check_new_device_tag(&[HOST; LENGTH]), Err(CryptoError::Verify));
    for wrong in [&[HOST; LENGTH][1..], &[HOST; LENGTH + 1], &[]] {
        assert_eq!(keys.check_host_tag(wrong), Err(CryptoError::Verify), "{} bytes", wrong.len());
    }
    keys.quits = true;
    assert_eq!(keys.check_host_tag(&[HOST; LENGTH]), Err(CryptoError::Verify));
    assert_eq!(keys.check_new_device_tag(&[NEW_DEVICE; LENGTH]), Err(CryptoError::Verify));
    assert_eq!(ShortCodeKeys::new(0).check_host_tag(&[]), Err(CryptoError::Verify), "no tag is no proof");
}
