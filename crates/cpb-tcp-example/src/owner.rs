// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What belongs to the group owner and not to a device: the owner key with the group copy in one
//! directory, and the recovery key in another one, which only `init-host` opens (`api.md` 5.4, 8.1).

use std::path::Path;

use cpb::device::random::MIN_ENTROPY_LENGTH;
use cpb::device::session::{SIGNING_KEY_CONFIRMING, SIGNING_KEY_OWNER, SIGNING_KEY_RECOVERY, SignatureRequest};
use cpb::owner_key::{make_owner_key_pair, owner_key_pair_lengths, owner_signature_length, sign_with_owner_key};
use cpb::status::Status;

use crate::failure::{Cause, Failure};
use crate::files::{Earlier, PrivateDirectory, SecretBytes, read_secret};
use crate::random::random_bytes;
use crate::storage::open_directory;

/// The files of a key pair: the private key, then the public one. This is the pair of the owner key.
const OWNER_KEY: (&str, &str) = ("owner.private-key", "owner.public-key");
const RECOVERY_KEY: (&str, &str) = ("recovery.private-key", "recovery.public-key");
/// The key that confirms the first owner key and nothing else. It is there until the first group state is
/// approved.
const CONFIRMING_KEY: (&str, &str) = ("confirming.private-key", "confirming.public-key");
/// The file of the group copy.
const GROUP_COPY: &str = "group.copy";
/// What the person reads if a file of the owner fails.
const FILES_PHRASE: &str = "The files of the group owner cannot be used.";
/// What the person reads if the keys do not belong to the group of this device.
pub(crate) const OTHER_GROUP_PHRASE: &str = "These are the keys of the owner of another group.";

/// The public keys that a group begins with (`api.md` 8.2).
#[derive(Debug)]
pub(crate) struct OwnerPublicKeys {
    pub(crate) confirming: Vec<u8>,
    pub(crate) recovery: Vec<u8>,
}

/// Where the group owner keeps what is theirs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OwnerPaths<'a> {
    /// The directory of the owner key and of the group copy.
    pub(crate) owner: &'a Path,
    /// The directory of the recovery key, for the command that needs it.
    pub(crate) recovery: Option<&'a Path>,
}

/// The directories of the group owner.
#[derive(Debug)]
pub(crate) struct Owner {
    directory: PrivateDirectory,
    recovery_directory: Option<PrivateDirectory>,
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
    /// Opens the directories; with `create` makes each if there is none.
    pub(crate) fn open(paths: OwnerPaths<'_>, create: bool) -> Result<Self, Failure> {
        let recovery_directory = paths.recovery.map(|path| open_directory(path, create)).transpose()?;
        Ok(Self { directory: open_directory(paths.owner, create)?, recovery_directory })
    }

    /// The directory of the recovery key.
    fn recovery(&self) -> Result<&PrivateDirectory, Failure> {
        self.recovery_directory.as_ref().ok_or_else(|| {
            let phrase = "This needs the recovery key, which only init-host opens.";
            Failure::program(phrase, "the directory of the recovery key is not given")
        })
    }

    /// Makes the three key pairs in `cipher_suite`: the owner key of the first epoch, the key that confirms
    /// it, and the recovery key.
    ///
    /// # Errors
    ///
    /// Also if a directory holds anything already: it may be what the owner of another group needs.
    pub(crate) fn make_keys(&self, cipher_suite: u32) -> Result<OwnerPublicKeys, Failure> {
        let recovery = self.recovery()?;
        for directory in [&self.directory, recovery] {
            if let Some(name) = directory.names().map_err(failed("list the files"))?.first() {
                return Err(Failure::program(
                    "The directories of a new group owner must be empty. Please choose others.",
                    format!("{} exists", directory.file(name).display()),
                ));
            }
        }
        Self::make_pair(&self.directory, cipher_suite, OWNER_KEY)?;
        Ok(OwnerPublicKeys {
            confirming: Self::make_pair(&self.directory, cipher_suite, CONFIRMING_KEY)?,
            recovery: Self::make_pair(recovery, cipher_suite, RECOVERY_KEY)?,
        })
    }

    fn make_pair(
        directory: &PrivateDirectory,
        cipher_suite: u32,
        (private_file, public_file): (&str, &str),
    ) -> Result<Vec<u8>, Failure> {
        let lengths = owner_key_pair_lengths(cipher_suite).map_err(|status| key_failure(status, "lengths of a key"))?;
        let random = random_bytes(MIN_ENTROPY_LENGTH)?;
        let mut private = SecretBytes::zeroed(lengths.private_key);
        let mut public = vec![0; lengths.public_key];
        make_owner_key_pair(cipher_suite, random.as_slice(), private.as_mut_slice(), &mut public)
            .map_err(|status| key_failure(status, "make a key pair"))?;
        for (name, bytes) in [(private_file, private.as_slice()), (public_file, &public)] {
            // The directory was empty, so no earlier file holds a secret.
            directory.write(name, bytes).and_then(Earlier::erase).map_err(failed("write a key"))?;
        }
        Ok(public)
    }

    /// The public owner key, with which every group state is approved: this program begins no second epoch,
    /// which would have an owner key of its own.
    pub(crate) fn owner_key(&self) -> Result<Vec<u8>, Failure> {
        let (_, public_file) = OWNER_KEY;
        let public = read_secret(&self.directory.file(public_file)).map_err(failed("read the public owner key"))?;
        Ok(public.as_slice().to_vec())
    }

    /// Signs what the logical device asks for.
    pub(crate) fn sign(&self, request: &SignatureRequest<'_>) -> Result<Vec<u8>, Failure> {
        let (directory, (private_file, public_file)) = match request.signing_key {
            SIGNING_KEY_OWNER => (&self.directory, OWNER_KEY),
            SIGNING_KEY_CONFIRMING => (&self.directory, CONFIRMING_KEY),
            SIGNING_KEY_RECOVERY => (self.recovery()?, RECOVERY_KEY),
            other => {
                let cause = format!("a signature with key {other} is asked for, which is not the group owner's");
                return Err(Failure::program("The device asked for a signature that this program cannot give.", cause));
            }
        };
        let public = read_secret(&directory.file(public_file)).map_err(failed("read a public key"))?;
        if public.as_slice() != request.public_key {
            let cause = format!("{public_file} is not the key that the group names");
            return Err(Failure::program(OTHER_GROUP_PHRASE, cause));
        }
        let private = read_secret(&directory.file(private_file)).map_err(failed("read a private key"))?;
        let suite = u32::from(request.cipher_suite.value());
        let length = owner_signature_length(suite).map_err(|status| key_failure(status, "length of a signature"))?;
        let random = random_bytes(MIN_ENTROPY_LENGTH)?;
        let mut signature = vec![0; length];
        sign_with_owner_key(suite, private.as_slice(), random.as_slice(), request.signed_content, &mut signature)
            .map_err(|status| key_failure(status, "sign"))?;
        Ok(signature)
    }

    /// Keeps the group copy in place of the one before, which it gives. The copy holds the confirmation of
    /// the owner key, so the key that made it has nothing more to sign and is erased (`api.md` 8.4). If
    /// that fails, the logical device gives the copy again, and it is tried again.
    pub(crate) fn save_group_copy(&self, bytes: &[u8]) -> std::io::Result<Earlier> {
        let earlier = self.directory.write(GROUP_COPY, bytes)?;
        let (private_file, public_file) = CONFIRMING_KEY;
        for name in [private_file, public_file] {
            self.directory.remove(name)?.erase()?;
        }
        Ok(earlier)
    }
}
