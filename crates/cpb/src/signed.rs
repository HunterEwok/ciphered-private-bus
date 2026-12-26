// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Signatures over `SignatureContent` (format 3.4): the cipher suite and the Group in which a
//! message is made, then its to-be-signed bytes. The content is given to the signature algorithm
//! in parts, so no caller copies the message behind the prefix.

use crate::codec::{Group, GroupState, owner_key_confirmation_in, split_signature};
use crate::crypto::{CryptoError, Signer, SuiteCrypto};

/// The parts of `SignatureContent`: `cipher_suite`, the three fields of `group`, `to_be_signed`.
const CONTENT_PARTS: usize = 5;

/// The encoded `cipher_suite` and `epoch`, which the parts borrow.
struct Prefix {
    suite: [u8; 2],
    epoch: [u8; 2],
}

/// Checks the lengths of `group` for the suite of `crypto` and gives the encoded numbers.
fn prefix(crypto: &dyn SuiteCrypto, group: &Group<'_>) -> Result<Prefix, CryptoError> {
    let lengths = crypto.suite().lengths();
    if group.confirming_key.len() != lengths.owner_key || group.recovery_key_hash.len() != lengths.hash {
        return Err(CryptoError::Length);
    }
    Ok(Prefix { suite: crypto.suite().value().to_be_bytes(), epoch: group.epoch.to_be_bytes() })
}

/// The parts of `SignatureContent` for `group` and `to_be_signed`.
fn content<'p>(prefix: &'p Prefix, group: &Group<'p>, to_be_signed: &'p [u8]) -> [&'p [u8]; CONTENT_PARTS] {
    [&prefix.suite, group.confirming_key, &prefix.epoch, group.recovery_key_hash, to_be_signed]
}

/// Verifies `signature` by `signer` with `public_key` over the `SignatureContent` of `group` and
/// `to_be_signed` (format 3.4, 4.9).
///
/// # Errors
///
/// [`CryptoError::Length`] if a field of `group` has the wrong length for the suite, and every
/// error of [`SuiteCrypto::verify`]: each is a signature that does not verify.
pub(crate) fn verify_signed(
    crypto: &dyn SuiteCrypto,
    signer: Signer,
    public_key: &[u8],
    group: &Group<'_>,
    to_be_signed: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let prefix = prefix(crypto, group)?;
    crypto.verify(signer, public_key, &content(&prefix, group, to_be_signed), signature)
}

/// Verifies the group state `state`, whose whole message is `message`, over its own Group (format 6.1):
/// its owner key confirmation with the confirming key of that Group (format 6.10), then its owner
/// signature with the owner key confirmed. The caller checks that the Group is the one it expects.
///
/// # Errors
///
/// [`CryptoError::Length`] if `message` is not the message of `state`, and every error of
/// [`verify_signed`]: each is a group state that does not verify.
pub(crate) fn verify_group_state(
    crypto: &dyn SuiteCrypto,
    state: &GroupState<'_>,
    message: &[u8],
) -> Result<(), CryptoError> {
    let signature_length = crypto.suite().lengths().owner_signature;
    let group = state.group();
    let confirmation = owner_key_confirmation_in(message).ok_or(CryptoError::Length)?;
    let (confirmed, confirming_signature) =
        split_signature(confirmation, signature_length).map_err(|_| CryptoError::Length)?;
    verify_signed(crypto, Signer::Owner, group.confirming_key, &group, confirmed, confirming_signature)?;
    let (to_be_signed, owner_signature) =
        split_signature(message, signature_length).map_err(|_| CryptoError::Length)?;
    verify_signed(crypto, Signer::Owner, state.owner_key(), &group, to_be_signed, owner_signature)
}

#[cfg(test)]
pub(crate) mod tests;
