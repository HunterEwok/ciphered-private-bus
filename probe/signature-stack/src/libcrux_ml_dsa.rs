// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The crate `libcrux-ml-dsa`, its portable code on every target.

use libcrux_ml_dsa::ml_dsa_44::{MLDSA44Signature, MLDSA44SigningKey, MLDSA44VerificationKey};
use libcrux_ml_dsa::ml_dsa_65::{MLDSA65Signature, MLDSA65VerificationKey};
use libcrux_ml_dsa::ml_dsa_87::{MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey};
use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

use crate::{CONTEXT, PUBLIC_44, PUBLIC_65, PUBLIC_87, SEED, SIGNATURE_44, SIGNATURE_65, SIGNATURE_87};

/// Bytes of the encoded private key of ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204, Table 2).
const PRIVATE_44: usize = 2560;
const PRIVATE_65: usize = 4032;
const PRIVATE_87: usize = 4896;

macro_rules! parameter_set {
    (
        $set:ident, $verify:ident, $sign:ident, $public:ident, $private:ident, $signature:ident,
        $public_type:ident, $private_type:ty, $wrap:expr, $signature_type:ident
    ) => {
        pub(crate) fn $verify(public: &[u8; $public], message: &[u8], signature: &[u8; $signature]) -> bool {
            let public = $public_type::new(*public);
            let signature = $signature_type::new(*signature);
            $set::portable::verify(&public, message, CONTEXT, &signature).is_ok()
        }

        pub(crate) fn $sign(
            seed: &[u8; SEED],
            message: &[u8],
            randomness: &[u8; SEED],
            out: &mut [u8; $signature],
        ) -> bool {
            #[inline(never)]
            fn key_of(seed: &[u8; SEED]) -> $private_type {
                let mut private = [0; $private];
                let mut public = [0; $public];
                $set::portable::generate_key_pair_mut(*seed, &mut private, &mut public);
                $wrap(private)
            }

            let key = key_of(seed);
            $set::portable::sign_mut(&key, message, CONTEXT, *randomness, out).is_ok()
        }
    };
}

parameter_set!(
    ml_dsa_44,
    verify_44,
    sign_44,
    PUBLIC_44,
    PRIVATE_44,
    SIGNATURE_44,
    MLDSA44VerificationKey,
    MLDSA44SigningKey,
    MLDSA44SigningKey::new,
    MLDSA44Signature
);
parameter_set!(
    ml_dsa_65,
    verify_65,
    sign_65,
    PUBLIC_65,
    PRIVATE_65,
    SIGNATURE_65,
    MLDSA65VerificationKey,
    [u8; PRIVATE_65],
    core::convert::identity,
    MLDSA65Signature
);
parameter_set!(
    ml_dsa_87,
    verify_87,
    sign_87,
    PUBLIC_87,
    PRIVATE_87,
    SIGNATURE_87,
    MLDSA87VerificationKey,
    MLDSA87SigningKey,
    MLDSA87SigningKey::new,
    MLDSA87Signature
);
