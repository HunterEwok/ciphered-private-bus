// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the tests of the crate write of the messages of a group state and the library itself never
//! does: the bytes their signatures cover. The library reads these messages and checks the
//! signatures over the bytes it received.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::*;

/// Gives a message `write_to_be_signed`: the message from `major_version` up to the signature
/// (format 3.4).
macro_rules! to_be_signed {
    ($($message:ident),+) => {$(
        impl $message<'_> {
            /// Writes `to_be_signed` (format 3.4).
            ///
            /// # Errors
            ///
            /// The message has no encoding, or the sink is full.
            pub(crate) fn write_to_be_signed<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
                self.write_extent(sink, Extent::ToBeSigned)
            }
        }
    )+};
}

to_be_signed!(GroupState, OwnerKeyUpdate, GroupClosure, GroupStateCertificate);
