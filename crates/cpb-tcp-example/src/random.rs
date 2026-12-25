// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Random bytes of the operating system, which the first keys of a device are made from.

use std::fs::File;
use std::io::{self, Read};

use crate::failure::Failure;
use crate::files::SecretBytes;

/// The device file that waits, once after a start of the computer, until its generator has its seed.
const WAITING_SOURCE: &str = "/dev/random";
/// The device file of the same generator that never waits.
const SOURCE: &str = "/dev/urandom";
/// Bytes read from [`WAITING_SOURCE`]: one says that the generator is ready.
const READY_CHECK_LENGTH: usize = 1;

/// `length` random bytes suited for keys.
pub(crate) fn random_bytes(length: usize) -> Result<SecretBytes, Failure> {
    read_source(WAITING_SOURCE, READY_CHECK_LENGTH)?;
    read_source(SOURCE, length)
}

fn read_source(source: &str, length: usize) -> Result<SecretBytes, Failure> {
    let read = || -> io::Result<SecretBytes> {
        let mut bytes = SecretBytes::zeroed(length);
        File::open(source)?.read_exact(bytes.as_mut_slice())?;
        Ok(bytes)
    };
    read().map_err(|error| {
        Failure::system("This computer gave no random numbers, which every key needs.", format!("read {source}"), error)
    })
}

#[cfg(test)]
#[path = "unit_random.rs"]
mod unit_random;
