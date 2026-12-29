// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Why a message is discarded or a value cannot be written, with the place of the text.

/// The rule of the message format that a discarded message breaks (format 3.5), in the order in
/// which Section 3.5 lists them, and the limit of a tail (format 3.3): a later rule is one that a
/// reading reaches after the earlier ones. The interface gives the same rules as `cpb_check` (api.md A.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Check {
    /// The major version differs from the receiver's own (format 3.2, 3.6).
    MajorVersion,
    /// A message kind or packet kind the receiver does not know (format 3.5).
    UnknownKind,
    /// A cipher suite the receiver does not implement or its group does not use (format 3.5, 4.1).
    CipherSuite,
    /// The `length` disagrees with the bytes delivered, or a message inside another runs past
    /// the end of its field (format 3.5, 12).
    Length,
    /// A malformed list, a value outside its field, or bytes beyond the last field (format 2.2,
    /// 3.3, 3.5).
    Malformed,
    /// A tail longer than any minor version adds to one message (format 3.3).
    TailLength,
}

/// A place in the message format: a field of a structure and the section that defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// The structure, as the message format names it.
    pub(crate) structure: &'static str,
    /// The field, as the message format names it, or a short name of the rule.
    pub(crate) field: &'static str,
    /// The section of the message format that states the rule.
    pub(crate) section: &'static str,
}

impl Place {
    /// Names a field of a structure and the section of its rule.
    #[must_use]
    pub(crate) const fn new(structure: &'static str, field: &'static str, section: &'static str) -> Self {
        Self { structure, field, section }
    }
}

/// Why a message was not read: the rule it breaks and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError {
    /// The rule of format 3.5 that the message breaks.
    pub(crate) check: Check,
    /// The field and the section of the rule.
    pub(crate) place: Place,
}

impl DecodeError {
    /// A message that breaks `check` at `place`.
    #[must_use]
    pub(crate) const fn new(check: Check, place: Place) -> Self {
        Self { check, place }
    }

    /// A malformed value at `place`.
    #[must_use]
    pub(crate) const fn malformed(place: Place) -> Self {
        Self::new(Check::Malformed, place)
    }
}

/// What kind of problem keeps a value from being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EncodeProblem {
    /// The output buffer is full.
    BufferTooSmall,
    /// A byte string has another length than its field takes.
    FieldLength,
    /// A number, a list or a set is outside what its field allows, so it has no encoding.
    ValueOutOfRange,
    /// The message would be longer than a length field can say.
    TooLong,
}

/// Why a value could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeError {
    /// What kind of problem it is.
    pub(crate) problem: EncodeProblem,
    /// The field and the section of the rule.
    pub(crate) place: Place,
}

impl EncodeError {
    /// A value that cannot be written at `place` because of `problem`.
    #[must_use]
    pub(crate) const fn new(problem: EncodeProblem, place: Place) -> Self {
        Self { problem, place }
    }
}
