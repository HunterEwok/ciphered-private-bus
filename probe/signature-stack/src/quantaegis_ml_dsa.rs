// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The crate `quantaegis-ml-dsa`, which makes the matrix A again row by row by default.

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_ml_dsa::{MlDsa44, MlDsa87, ml_dsa_44, ml_dsa_87};

use crate::{CONTEXT, PUBLIC_44, PUBLIC_87, SEED, SIGNATURE_44, SIGNATURE_87};

/// Gives its bytes to a request of exactly their length, and refuses every other request.
struct Given<'a>(&'a [u8; SEED]);

impl CryptoRng for Given<'_> {
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<()> {
        if destination.len() != self.0.len() {
            return Err(Error::RngFailure);
        }
        destination.copy_from_slice(self.0);
        Ok(())
    }
}

macro_rules! parameter_set {
    ($set:ident, $type:ident, $verify:ident, $sign:ident, $public:ident, $signature:ident) => {
        pub(crate) fn $verify(public: &[u8; $public], message: &[u8], signature: &[u8; $signature]) -> bool {
            let public = $set::VerifyingKey::from_array(*public);
            let signature = $set::Signature::from_array(*signature);
            public.verify(message, CONTEXT, &signature).is_ok()
        }

        pub(crate) fn $sign(
            seed: &[u8; SEED],
            message: &[u8],
            randomness: &[u8; SEED],
            out: &mut [u8; $signature],
        ) -> bool {
            #[inline(never)]
            fn key_of(seed: &[u8; SEED]) -> $set::SigningKey {
                $type::from_seed(seed).1
            }

            let key = key_of(seed);
            key.sign_into(message, CONTEXT, &mut Given(randomness), out).is_ok()
        }
    };
}

parameter_set!(ml_dsa_44, MlDsa44, verify_44, sign_44, PUBLIC_44, SIGNATURE_44);
parameter_set!(ml_dsa_87, MlDsa87, verify_87, sign_87, PUBLIC_87, SIGNATURE_87);
