// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Captured devices: devices of the bus whose keys the attacker holds (goals, Outside the Bus). They
//! are not cores of the library under test: the test runs them itself, through a driver that
//! answers each message the network gives them with the messages they send and the steps they took.
//! The simulator only gives them an address and a key reference and carries their messages.

use crate::interface::Destination;

/// One captured device as the network sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedSlot {
    /// Its name in the test.
    pub name: String,
    /// The transport address its messages come from.
    pub address: Vec<u8>,
    /// The key reference of its device key, by which a message for it is found.
    pub key_reference: Vec<u8>,
}

/// What a captured device did with a message or a command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedOutputs {
    /// The messages it sends, each with where it goes.
    pub transmits: Vec<(Destination, Vec<u8>)>,
    /// The steps it took, each as the driver describes it.
    pub events: Vec<String>,
}

/// Runs the captured devices of a world.
pub trait CapturedDevices: std::fmt::Debug {
    /// Gives the captured device at `position` a message from `from_address`.
    ///
    /// # Errors
    ///
    /// The driver failed: the run cannot go on.
    fn receive(&mut self, position: usize, from_address: &[u8], bytes: &[u8]) -> Result<CapturedOutputs, String>;
}
