// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! An error of the program: a short phrase for the person, and the cause as it came.

use core::fmt;
use std::io;

use cpb::status::Status;
use cpb_application_protocols::Refusal;

/// What went wrong underneath.
#[derive(Debug)]
pub(crate) enum Cause {
    /// The operating system refused.
    System {
        /// What was being done, with the path or the address.
        action: String,
        /// Its error.
        error: io::Error,
    },
    /// The logical device refused.
    LogicalDevice {
        /// Its status.
        status: Status,
        /// The description of its log record, or what was asked of it if it left none.
        record: String,
    },
    /// The application protocols refused.
    Protocols(Refusal),
    /// This program found it itself.
    Program(String),
}

impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System { action, error } => {
                write!(formatter, "std::io::Error, kind {:?}: {error}; {action}", error.kind())
            }
            Self::LogicalDevice { status, record } => {
                write!(formatter, "cpb::Status, {} ({}): {record}", status.name(), status.value())
            }
            Self::Protocols(refusal) => write!(formatter, "cpb_application_protocols::Refusal, {refusal:?}: {refusal}"),
            Self::Program(text) => formatter.write_str(text),
        }
    }
}

/// An error to show to the person.
#[derive(Debug)]
pub(crate) struct Failure {
    /// What the person reads in every build: short, polite, without details.
    pub(crate) phrase: String,
    /// What lies behind it.
    pub(crate) cause: Cause,
}

impl Failure {
    /// A failure of the operating system while it did `action`.
    pub(crate) fn system(phrase: impl Into<String>, action: impl Into<String>, error: io::Error) -> Self {
        Self { phrase: phrase.into(), cause: Cause::System { action: action.into(), error } }
    }

    /// A failure this program found itself.
    pub(crate) fn program(phrase: impl Into<String>, cause: impl Into<String>) -> Self {
        Self { phrase: phrase.into(), cause: Cause::Program(cause.into()) }
    }

    /// A refusal of the application protocols, with the phrase that fits it.
    pub(crate) fn refused(refusal: Refusal) -> Self {
        let phrase = match refusal {
            Refusal::NotReady | Refusal::NoPeerSession => {
                "The other device is not connected now. Please try again in a moment."
            }
            Refusal::NoRoom | Refusal::StillSending | Refusal::LogicalDeviceBusy => {
                "The device is busy. Please try again in a moment."
            }
            Refusal::TooLong => "This text is too long.",
            Refusal::Suspended | Refusal::PeerSuspended => "One of the two devices is suspended in the group.",
            Refusal::PeerKeyRevoked | Refusal::PeerKeyCopied => {
                "The other device is no longer trusted and cannot be reached."
            }
            Refusal::NotPermitted | Refusal::ResponseNotPermitted => {
                "The group does not permit these two devices to exchange this."
            }
            Refusal::ExchangeNumbersUsed | Refusal::SessionBeganBefore => {
                "This session can ask nothing more. Please stop the program and start it again."
            }
            Refusal::LogicalDevice(Status::GroupClosed) => "The group is closed.",
            _ => "The device could not do this.",
        };
        Self { phrase: phrase.to_owned(), cause: Cause::Protocols(refusal) }
    }
}
