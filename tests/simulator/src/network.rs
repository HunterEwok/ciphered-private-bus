// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The transport, which the bus treats as under the control of the attacker (format 12): every
//! message in flight waits here until the test delivers it, delays it, repeats it, reorders it,
//! drops it, changes it, or adds one of its own.

use std::collections::VecDeque;

use crate::interface::Destination;

/// Who sent a message or receives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Participant {
    /// The device at this position of the world.
    Device(usize),
    /// The group owner at this position of the world, who has a message given to a device.
    Owner(usize),
    /// The attacker, who sends from any address.
    Attacker,
    /// The captured device at this position of the world, which the test runs itself.
    Captured(usize),
}

/// A message in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Its number in this run, unique.
    pub id: u64,
    /// Who sent it.
    pub from: Participant,
    /// The address it comes from.
    pub from_address: Vec<u8>,
    /// Where the sender wanted it to go.
    pub destination: Destination,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// When it was sent.
    pub sent_at: u64,
}

/// The messages in flight, oldest first.
#[derive(Clone, Debug, Default)]
pub struct Network {
    in_flight: VecDeque<Envelope>,
    next_id: u64,
}

impl Network {
    /// An empty network.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Puts a message in flight and gives its number.
    pub fn send(
        &mut self,
        from: Participant,
        from_address: &[u8],
        destination: Destination,
        bytes: Vec<u8>,
        now: u64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.in_flight.push_back(Envelope {
            id,
            from,
            from_address: from_address.to_vec(),
            destination,
            bytes,
            sent_at: now,
        });
        id
    }

    /// The messages in flight, oldest first.
    pub fn in_flight(&self) -> impl Iterator<Item = &Envelope> {
        self.in_flight.iter()
    }

    /// How many messages are in flight.
    #[must_use]
    pub fn len(&self) -> usize {
        self.in_flight.len()
    }

    /// Whether no message is in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    /// Takes a message out of flight, to deliver it or to drop it.
    pub fn take(&mut self, id: u64) -> Option<Envelope> {
        let position = self.in_flight.iter().position(|envelope| envelope.id == id)?;
        self.in_flight.remove(position)
    }

    /// Puts a message that was taken out of flight back, behind those in flight.
    pub fn put_back(&mut self, envelope: Envelope) {
        self.in_flight.push_back(envelope);
    }

    /// Takes the message at a position of the queue.
    pub fn take_at(&mut self, position: usize) -> Option<Envelope> {
        self.in_flight.remove(position)
    }

    /// Puts a second copy of a message in flight, with a number of its own.
    pub fn duplicate(&mut self, id: u64) -> Option<u64> {
        let copy = self.in_flight.iter().find(|envelope| envelope.id == id)?.clone();
        Some(self.send(copy.from, &copy.from_address, copy.destination, copy.bytes, copy.sent_at))
    }

    /// Changes the bytes of a message in flight.
    pub fn tamper(&mut self, id: u64, change: impl FnOnce(&mut Vec<u8>)) -> bool {
        match self.in_flight.iter_mut().find(|envelope| envelope.id == id) {
            Some(envelope) => {
                change(&mut envelope.bytes);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Network, Participant};
    use crate::interface::Destination;

    #[test]
    fn messages_wait_until_taken() {
        let mut network = Network::new();
        let first = network.send(Participant::Device(0), b"a", Destination::AllDevices, vec![1], 0);
        let second = network.send(Participant::Attacker, b"b", Destination::AllDevices, vec![2], 1);
        assert_eq!(network.len(), 2);
        let copy = network.duplicate(first).unwrap_or_else(|| unreachable!("the message is in flight"));
        assert!(network.tamper(copy, |bytes| bytes.push(9)));
        assert_eq!(network.take(second).map(|envelope| envelope.bytes), Some(vec![2]));
        assert_eq!(network.take(copy).map(|envelope| envelope.bytes), Some(vec![1, 9]));
        assert_eq!(network.take(first).map(|envelope| envelope.bytes), Some(vec![1]));
        assert!(network.is_empty());
    }
}
