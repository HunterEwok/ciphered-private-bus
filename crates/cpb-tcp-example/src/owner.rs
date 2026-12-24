// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What belongs to the group owner and not to a device: the owner key, the next owner key and the
//! group copy. They lie in a directory of their own, which can be kept away from the device.

use std::path::Path;

use cpb::device::random::MIN_ENTROPY_LENGTH;
use cpb::device::session::{SIGNING_KEY_NEXT_OWNER, SIGNING_KEY_OWNER, SignatureRequest};
use cpb::owner_key::{make_owner_key_pair, owner_key_pair_lengths, owner_signature_length, sign_with_owner_key};
use cpb::status::Status;

use crate::failure::{Cause, Failure};
use crate::files::{PrivateDirectory, SecretBytes, read_secret};
use crate::random::random_bytes;
use crate::storage::open_directory;

/// The files of the two key pairs: the private key, then the public one.
const OWNER_KEY: (&str, &str) = ("owner.private-key", "owner.public-key");
const NEXT_OWNER_KEY: (&str, &str) = ("next-owner.private-key", "next-owner.public-key");
/// The file of the group copy.
const GROUP_COPY: &str = "group.copy";
/// What the person reads if a file of the owner fails.
const FILES_PHRASE: &str = "The files of the group owner cannot be used.";

/// The two public keys that a group begins with.
#[derive(Debug)]
pub(crate) struct OwnerPublicKeys {
    pub(crate) owner: Vec<u8>,
    pub(crate) next_owner: Vec<u8>,
}

/// The directory of the group owner.
#[derive(Debug)]
pub(crate) struct Owner {
    directory: PrivateDirectory,
}

fn failed(action: &'static str) -> impl Fn(std::io::Error) -> Failure {
    move |error| Failure::system(FILES_PHRASE, action, error)
}

fn key_failure(status: Status, action: &str) -> Failure {
    Failure {
        phrase: "The key of the group owner cannot be used.".to_owned(),
        cause: Cause::LogicalDevice { status, record: action.to_owned() },
    }
}

impl Owner {
    /// Opens the directory; with `create` makes it if there is none.
    pub(crate) fn open(path: &Path, create: bool) -> Result<Self, Failure> {
        Ok(Self { directory: open_directory(path, create)? })
    }

    /// Makes both key pairs in `cipher_suite`.
    ///
    /// # Errors
    ///
    /// Also if the directory holds a key already: it may be the owner key of another group.
    pub(crate) fn make_keys(&self, cipher_suite: u32) -> Result<OwnerPublicKeys, Failure> {
        for (private, _) in [OWNER_KEY, NEXT_OWNER_KEY] {
            if self.directory.file(private).exists() {
                return Err(Failure::program(
                    "This directory already holds the keys of a group owner. Please choose an empty one.",
                    format!("{} exists", self.directory.file(private).display()),
                ));
            }
        }
        Ok(OwnerPublicKeys {
            owner: self.make_pair(cipher_suite, OWNER_KEY)?,
            next_owner: self.make_pair(cipher_suite, NEXT_OWNER_KEY)?,
        })
    }

    fn make_pair(&self, cipher_suite: u32, (private_file, public_file): (&str, &str)) -> Result<Vec<u8>, Failure> {
        let lengths = owner_key_pair_lengths(cipher_suite).map_err(|status| key_failure(status, "lengths of a key"))?;
        let random = random_bytes(MIN_ENTROPY_LENGTH)?;
        let mut private = SecretBytes::zeroed(lengths.private_key);
        let mut public = vec![0; lengths.public_key];
        make_owner_key_pair(cipher_suite, random.as_slice(), private.as_mut_slice(), &mut public)
            .map_err(|status| key_failure(status, "make a key pair"))?;
        for (name, bytes) in [(private_file, private.as_slice()), (public_file, &public)] {
            // The directory held no key, so no earlier file holds a secret.
            self.directory.write(name, bytes).and_then(crate::files::Earlier::erase).map_err(failed("write a key"))?;
        }
        Ok(public)
    }

    /// Signs what the logical device asks for.
    pub(crate) fn sign(&self, request: &SignatureRequest<'_>) -> Result<Vec<u8>, Failure> {
        let (private_file, public_file) = match request.signing_key {
            SIGNING_KEY_OWNER => OWNER_KEY,
            SIGNING_KEY_NEXT_OWNER => NEXT_OWNER_KEY,
            other => {
                let cause = format!("a signature with key {other} is asked for, which is not the group owner's");
                return Err(Failure::program("The device asked for a signature that this program cannot give.", cause));
            }
        };
        let public = std::fs::read(self.directory.file(public_file)).map_err(failed("read a public key"))?;
        if public != request.public_key {
            let cause = format!("{public_file} is not the key that the group names");
            return Err(Failure::program("These are the keys of the owner of another group.", cause));
        }
        let private = read_secret(&self.directory.file(private_file)).map_err(failed("read a private key"))?;
        let suite = u32::from(request.cipher_suite.value());
        let length = owner_signature_length(suite).map_err(|status| key_failure(status, "length of a signature"))?;
        let random = random_bytes(MIN_ENTROPY_LENGTH)?;
        let mut signature = vec![0; length];
        sign_with_owner_key(suite, private.as_slice(), random.as_slice(), request.signed_content, &mut signature)
            .map_err(|status| key_failure(status, "sign"))?;
        Ok(signature)
    }

    /// Keeps the group copy in place of the one before.
    pub(crate) fn save_group_copy(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.directory.write(GROUP_COPY, bytes)?.erase()
    }
}
