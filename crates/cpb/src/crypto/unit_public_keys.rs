// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Public keys of the suites with short Weierstrass curves of a prime field below 2^256, P-256
//! (suite 0x0001) and curveSM2 (suite 0x0006), at the edge of their encoding: a coordinate equal
//! to the prime of the field is not a key, while the point it stands for, which has `x = 0`, is.
//! Every refusal is the failure of the signature check, and `Encap` refuses the same keys.
//! Suite 0x0005 has the same tests next to its curve arithmetic.

#![cfg(any(feature = "suite-0x0001", feature = "suite-0x0006"))]

use super::unit_support::hex;
use super::{CryptoError, Signer, suite_crypto};
use crate::codec::CipherSuite;

/// Bytes of a coordinate and of an uncompressed point (SEC 1, Section 2.3.3).
const COORDINATE: usize = 32;
const POINT: usize = 65;
/// The first byte of an uncompressed point.
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Seed of the signing key, randomness of the signature and of `Encap`, as repeated bytes.
const SEED_BYTE: u8 = 3;
const SIGNATURE_RANDOMNESS_BYTE: u8 = 4;
const ENCAPSULATION_RANDOMNESS_BYTE: u8 = 5;

/// A curve: its suite, the prime of its field, and the `y` of a point on it with `x = 0`, which
/// exists because `b` is a square in the field (computed outside the crate, checked here by the
/// acceptance of the point).
struct EdgeCurve {
    suite: CipherSuite,
    prime: &'static str,
    zero_x_y: &'static str,
}

/// The curves of the build.
const CURVES: &[EdgeCurve] = &[
    #[cfg(feature = "suite-0x0001")]
    EdgeCurve {
        suite: CipherSuite::P256ChaCha20Poly1305Sha256,
        prime: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        zero_x_y: "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4",
    },
    #[cfg(feature = "suite-0x0006")]
    EdgeCurve {
        suite: CipherSuite::Sm2Sm4GcmSm3,
        prime: "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
        zero_x_y: "02baee16e8c959f0f817757c2930a5e9805192e4636ccf1991dcd1ff0a323eab",
    },
];

/// The uncompressed point of two coordinates.
fn point(x: &[u8], y: &[u8]) -> Vec<u8> {
    assert_eq!((x.len(), y.len()), (COORDINATE, COORDINATE));
    let encoded: Vec<u8> = [&[UNCOMPRESSED_POINT][..], x, y].concat();
    assert_eq!(encoded.len(), POINT);
    encoded
}

/// The point `(0, y)` is a key, under which a signature of another key does not verify; written
/// with `x = p` it is no key, and the signature check fails on the key.
#[test]
fn a_coordinate_equal_to_the_prime_is_refused() {
    let message: &[&[u8]] = &[b"signature content"];
    for curve in CURVES {
        let crypto = suite_crypto(curve.suite).unwrap();
        let lengths = crypto.private_lengths();
        let sizes = lengths.signature(Signer::Device);
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; POINT]);
        crypto
            .signature_key_pair(Signer::Device, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public)
            .unwrap();
        let mut signature = vec![0; curve.suite.lengths().device_signature];
        crypto
            .sign(Signer::Device, &private, message, &vec![SIGNATURE_RANDOMNESS_BYTE; sizes.randomness], &mut signature)
            .unwrap();
        assert_eq!(crypto.verify(Signer::Device, &public, message, &signature), Ok(()));

        let y = hex(curve.zero_x_y);
        let on_the_curve = point(&[0; COORDINATE], &y);
        let at_the_prime = point(&hex(curve.prime), &y);
        assert_eq!(
            crypto.verify(Signer::Device, &on_the_curve, message, &signature),
            Err(CryptoError::Verify),
            "{:?}: (0, y) is a key",
            curve.suite
        );
        assert_eq!(
            crypto.verify(Signer::Device, &at_the_prime, message, &signature),
            Err(CryptoError::Encoding),
            "{:?}: x = p is no key",
            curve.suite
        );

        let randomness = vec![ENCAPSULATION_RANDOMNESS_BYTE; lengths.kem_encapsulation_randomness];
        let (mut shared, mut enc) = (vec![0; curve.suite.lengths().shared_secret], vec![0; POINT]);
        assert_eq!(crypto.kem_encap(&on_the_curve, &randomness, &mut shared, &mut enc), Ok(()));
        assert_eq!(
            crypto.kem_encap(&at_the_prime, &randomness, &mut shared, &mut enc),
            Err(CryptoError::Encoding),
            "{:?}: Encap refuses x = p",
            curve.suite
        );
    }
}
