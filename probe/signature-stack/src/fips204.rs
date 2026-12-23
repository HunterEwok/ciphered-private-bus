// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The crate `fips204`.

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_87};

use crate::{CONTEXT, PUBLIC_44, PUBLIC_87, SEED, SIGNATURE_44, SIGNATURE_87};

macro_rules! parameter_set {
    ($set:ident, $verify:ident, $sign:ident, $public:ident, $signature:ident) => {
        pub(crate) fn $verify(public: &[u8; $public], message: &[u8], signature: &[u8; $signature]) -> bool {
            #[inline(never)]
            fn key_of(public: &[u8; $public]) -> Option<$set::PublicKey> {
                $set::PublicKey::try_from_bytes(*public).ok()
            }

            #[inline(never)]
            fn check(key: &$set::PublicKey, message: &[u8], signature: &[u8; $signature]) -> bool {
                key.verify(message, signature, CONTEXT)
            }

            key_of(public).is_some_and(|key| check(&key, message, signature))
        }

        pub(crate) fn $sign(
            seed: &[u8; SEED],
            message: &[u8],
            randomness: &[u8; SEED],
            out: &mut [u8; $signature],
        ) -> bool {
            #[inline(never)]
            fn key_of(seed: &[u8; SEED]) -> $set::PrivateKey {
                $set::KG::keygen_from_seed(seed).1
            }

            #[inline(never)]
            fn make(
                key: &$set::PrivateKey,
                message: &[u8],
                randomness: &[u8; SEED],
                out: &mut [u8; $signature],
            ) -> bool {
                match key.try_sign_with_seed(randomness, message, CONTEXT) {
                    Ok(signature) => {
                        *out = signature;
                        true
                    }
                    Err(_) => false,
                }
            }

            make(&key_of(seed), message, randomness, out)
        }
    };
}

parameter_set!(ml_dsa_44, verify_44, sign_44, PUBLIC_44, SIGNATURE_44);
parameter_set!(ml_dsa_87, verify_87, sign_87, PUBLIC_87, SIGNATURE_87);
