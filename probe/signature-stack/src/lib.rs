// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-DSA (FIPS 204) by the implementation that the feature names, behind functions whose stack and
//! size are measured, ML-DSA-65 with two implementations only. Each takes the encoded forms: the public key, the signature and, to sign, the 32-byte
//! seed that the key pair is made from. The parts that need much memory for themselves are never
//! inlined, so that the memory of one is free again before the next begins.

#![no_std]

#[cfg(feature = "fips204")]
#[path = "fips204.rs"]
mod implementation;
#[cfg(feature = "libcrux-ml-dsa")]
#[path = "libcrux_ml_dsa.rs"]
mod implementation;
#[cfg(feature = "ml-dsa")]
#[path = "ml_dsa.rs"]
mod implementation;
#[cfg(feature = "ml-dsa-lean")]
#[path = "ml_dsa_lean.rs"]
mod implementation;
#[cfg(feature = "quantaegis-ml-dsa")]
#[path = "quantaegis_ml_dsa.rs"]
mod implementation;

/// Bytes of the public key and of the signature of ML-DSA-44 (FIPS 204, Table 2).
const PUBLIC_44: usize = 1312;
const SIGNATURE_44: usize = 2420;
/// Bytes of the public key and of the signature of ML-DSA-65 (FIPS 204, Table 2).
#[cfg(any(feature = "libcrux-ml-dsa", feature = "ml-dsa"))]
const PUBLIC_65: usize = 1952;
#[cfg(any(feature = "libcrux-ml-dsa", feature = "ml-dsa"))]
const SIGNATURE_65: usize = 3309;
/// Bytes of the public key and of the signature of ML-DSA-87 (FIPS 204, Table 2).
const PUBLIC_87: usize = 2592;
const SIGNATURE_87: usize = 4627;
/// Bytes of the seed of a key pair, and of the randomness of a signature (FIPS 204, Algorithms 1
/// and 2).
const SEED: usize = 32;
/// The longest message the functions take.
const MESSAGE: usize = 1024;
/// The context string: empty.
const CONTEXT: &[u8] = &[];

/// The first `length` bytes of `message`, or none of them if it has fewer.
fn first(message: &[u8; MESSAGE], length: usize) -> &[u8] {
    message.get(..length).unwrap_or(&[])
}

/// Checks a signature of ML-DSA-44.
#[unsafe(no_mangle)]
pub extern "C" fn probe_verify_44(
    public: &[u8; PUBLIC_44],
    message: &[u8; MESSAGE],
    length: usize,
    signature: &[u8; SIGNATURE_44],
) -> bool {
    implementation::verify_44(public, first(message, length), signature)
}

/// Checks a signature of ML-DSA-65.
#[cfg(any(feature = "libcrux-ml-dsa", feature = "ml-dsa"))]
#[unsafe(no_mangle)]
pub extern "C" fn probe_verify_65(
    public: &[u8; PUBLIC_65],
    message: &[u8; MESSAGE],
    length: usize,
    signature: &[u8; SIGNATURE_65],
) -> bool {
    implementation::verify_65(public, first(message, length), signature)
}

/// Checks a signature of ML-DSA-87.
#[unsafe(no_mangle)]
pub extern "C" fn probe_verify_87(
    public: &[u8; PUBLIC_87],
    message: &[u8; MESSAGE],
    length: usize,
    signature: &[u8; SIGNATURE_87],
) -> bool {
    implementation::verify_87(public, first(message, length), signature)
}

/// Signs with ML-DSA-44.
#[unsafe(no_mangle)]
pub extern "C" fn probe_sign_44(
    seed: &[u8; SEED],
    message: &[u8; MESSAGE],
    length: usize,
    randomness: &[u8; SEED],
    signature: &mut [u8; SIGNATURE_44],
) -> bool {
    implementation::sign_44(seed, first(message, length), randomness, signature)
}

/// Signs with ML-DSA-65.
#[cfg(any(feature = "libcrux-ml-dsa", feature = "ml-dsa"))]
#[unsafe(no_mangle)]
pub extern "C" fn probe_sign_65(
    seed: &[u8; SEED],
    message: &[u8; MESSAGE],
    length: usize,
    randomness: &[u8; SEED],
    signature: &mut [u8; SIGNATURE_65],
) -> bool {
    implementation::sign_65(seed, first(message, length), randomness, signature)
}

/// Signs with ML-DSA-87.
#[unsafe(no_mangle)]
pub extern "C" fn probe_sign_87(
    seed: &[u8; SEED],
    message: &[u8; MESSAGE],
    length: usize,
    randomness: &[u8; SEED],
    signature: &mut [u8; SIGNATURE_87],
) -> bool {
    implementation::sign_87(seed, first(message, length), randomness, signature)
}

/// Stops on a panic.
#[panic_handler]
fn stop_on_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
