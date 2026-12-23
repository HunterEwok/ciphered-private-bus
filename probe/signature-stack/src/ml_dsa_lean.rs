// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The crate `ml-dsa-lean`, without its feature `zeroize`, which clears more of the stack than a call
//! has used.

use ml_dsa_lean::api;

use crate::{CONTEXT, PUBLIC_44, PUBLIC_87, SEED, SIGNATURE_44, SIGNATURE_87};

/// Bytes of the encoded private key of ML-DSA-44 and of ML-DSA-87 (FIPS 204, Table 2).
const PRIVATE_44: usize = 2560;
const PRIVATE_87: usize = 4896;

macro_rules! parameter_set {
    (
        $verify:ident, $sign:ident, $make_key:ident, $public:ident, $private:ident, $signature:ident
    ) => {
        pub(crate) fn $verify(public: &[u8; $public], message: &[u8], signature: &[u8; $signature]) -> bool {
            api::$verify(public, message, CONTEXT, signature)
        }

        pub(crate) fn $sign(
            seed: &[u8; SEED],
            message: &[u8],
            randomness: &[u8; SEED],
            out: &mut [u8; $signature],
        ) -> bool {
            #[inline(never)]
            fn key_of(seed: &[u8; SEED]) -> [u8; $private] {
                api::$make_key(seed).1
            }

            #[inline(never)]
            fn make(key: &[u8; $private], message: &[u8], randomness: &[u8; SEED], out: &mut [u8; $signature]) -> bool {
                match api::$sign(key, message, CONTEXT, randomness) {
                    Some(signature) => {
                        *out = signature;
                        true
                    }
                    None => false,
                }
            }

            make(&key_of(seed), message, randomness, out)
        }
    };
}

parameter_set!(verify_44, sign_44, keygen_44, PUBLIC_44, PRIVATE_44, SIGNATURE_44);
parameter_set!(verify_87, sign_87, keygen_87, PUBLIC_87, PRIVATE_87, SIGNATURE_87);
