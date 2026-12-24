// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The memory of the responder (`application-protocols.md` 3.7): for each pair of a device and an
//! application protocol, the exchange identifiers of its requests and a threshold. Notifications
//! that are taken once each have pairs of their own (3.8).
//!
//! A record is forgotten only by [`Records::make_room`], which raises the threshold of its pair, and
//! the record of a request that is being executed never is. A threshold is never given up for want of
//! room (9.4): it goes only when the session it protects has ended.

use cpb::device::log::KeyReference;

use crate::limits::free_place;
use crate::message::{ErrorCode, ExchangeId};

/// Whose exchange identifiers a pair holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceKind {
    /// Requests of the mode at most once.
    Requests,
    /// Notifications taken once each.
    Notifications,
}

/// A pair of a device and a protocol, with its threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    device: KeyReference,
    protocol: u16,
    kind: SourceKind,
    /// The greatest identifier whose record was forgotten.
    threshold: Option<ExchangeId>,
}

/// How far a request has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// It is being executed.
    Executing,
    /// It was executed or refused.
    Done {
        /// The outgoing message that holds the response or error.
        kept: Option<usize>,
        /// The code of the error, if it was one: it outlives the message.
        code: Option<ErrorCode>,
    },
}

/// The record of one request or notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestRecord {
    source: usize,
    exchange: ExchangeId,
    progress: Progress,
    /// Increases from record to record.
    order: u64,
}

/// What is remembered of an exchange identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remembered {
    /// It has a record.
    Record(Progress),
    /// It has none and is not above the threshold.
    AtOrBelowThreshold,
    /// It was not seen.
    New,
}

/// The two tables.
#[derive(Debug)]
pub(crate) struct Records<'t> {
    pub(crate) sources: &'t mut [Option<Source>],
    pub(crate) records: &'t mut [Option<RequestRecord>],
}

impl Records<'_> {
    /// The place of a pair.
    fn find_source(&self, device: &KeyReference, protocol: u16, kind: SourceKind) -> Option<usize> {
        self.sources.iter().position(|source| {
            source.is_some_and(|source| source.device == *device && source.protocol == protocol && source.kind == kind)
        })
    }

    /// The place of a pair, which is made if there is room; a pair that remembers nothing gives its
    /// place up.
    pub(crate) fn source(&mut self, device: &KeyReference, protocol: u16, kind: SourceKind) -> Option<usize> {
        if let Some(place) = self.find_source(device, protocol, kind) {
            return Some(place);
        }
        let place = free_place(self.sources).or_else(|| {
            (0..self.sources.len()).find(|place| {
                let empty =
                    self.sources.get(*place).is_some_and(|source| source.is_some_and(|s| s.threshold.is_none()));
                empty && !self.records.iter().flatten().any(|record| record.source == *place)
            })
        })?;
        *self.sources.get_mut(place)? = Some(Source { device: *device, protocol, kind, threshold: None });
        Some(place)
    }

    /// What is remembered of `exchange`.
    pub(crate) fn remembered(
        &self,
        device: &KeyReference,
        protocol: u16,
        kind: SourceKind,
        exchange: ExchangeId,
    ) -> Remembered {
        let Some(place) = self.find_source(device, protocol, kind) else { return Remembered::New };
        let record = self.records.iter().flatten().find(|record| record.source == place && record.exchange == exchange);
        if let Some(record) = record {
            return Remembered::Record(record.progress);
        }
        let threshold = self.sources.get(place).copied().flatten().and_then(|source| source.threshold);
        if threshold.is_some_and(|threshold| exchange <= threshold) {
            return Remembered::AtOrBelowThreshold;
        }
        Remembered::New
    }

    /// Whether [`Self::insert`] would find a place for one more record.
    pub(crate) fn have_room(&self) -> bool {
        free_place(self.records).is_some()
            || self.records.iter().flatten().any(|record| matches!(record.progress, Progress::Done { .. }))
    }

    /// Remembers `exchange` of the pair at `source`. Without room for a record the threshold rises to
    /// it, which refuses its copies as well; it gives `false` then.
    pub(crate) fn insert(&mut self, source: usize, exchange: ExchangeId, progress: Progress, order: u64) -> bool {
        let Some(place) = self.make_room(source) else {
            self.raise_threshold(source, exchange);
            return false;
        };
        if let Some(entry) = self.records.get_mut(place) {
            *entry = Some(RequestRecord { source, exchange, progress, order });
        }
        true
    }

    /// The place of a record for the pair at `source`: a free one, or one that the oldest record of a
    /// request that is over gave up.
    fn make_room(&mut self, source: usize) -> Option<usize> {
        if let Some(place) = free_place(self.records) {
            return Some(place);
        }
        let place = self.oldest_done(source)?;
        let forgotten = self.records.get_mut(place)?.take()?;
        self.raise_threshold(forgotten.source, forgotten.exchange);
        Some(place)
    }

    /// The oldest record that may be forgotten, of the device that has the most of them, and of the
    /// device of the pair at `source` if no other has more: one device does not push out what is
    /// remembered for the others.
    fn oldest_done(&self, source: usize) -> Option<usize> {
        let device_at = |source: usize| self.sources.get(source).copied().flatten().map(|source| source.device);
        let device_of = |record: &RequestRecord| device_at(record.source);
        let records_of = |device| self.records.iter().flatten().filter(|record| device_of(record) == device).count();
        let asking = device_at(source);
        self.records
            .iter()
            .enumerate()
            .filter_map(|(place, record)| record.as_ref().map(|record| (place, record)))
            .filter(|(_, record)| matches!(record.progress, Progress::Done { .. }))
            .max_by_key(|(_, record)| {
                let device = device_of(record);
                (records_of(device), device == asking, core::cmp::Reverse(record.order))
            })
            .map(|(place, _)| place)
    }

    fn raise_threshold(&mut self, source: usize, exchange: ExchangeId) {
        if let Some(source) = self.sources.get_mut(source).and_then(Option::as_mut) {
            source.threshold = source.threshold.max(Some(exchange));
        }
    }

    /// Changes the progress of a request that is remembered.
    pub(crate) fn set_progress(
        &mut self,
        device: &KeyReference,
        protocol: u16,
        exchange: ExchangeId,
        progress: Progress,
    ) {
        let Some(place) = self.find_source(device, protocol, SourceKind::Requests) else { return };
        let mut records = self.records.iter_mut().flatten();
        if let Some(record) = records.find(|record| record.source == place && record.exchange == exchange) {
            record.progress = progress;
        }
    }

    /// Whether the outgoing message at `slot` is the response of a record.
    pub(crate) fn keep(&self, slot: usize) -> bool {
        self.records
            .iter()
            .flatten()
            .any(|record| matches!(record.progress, Progress::Done { kept: Some(kept), .. } if kept == slot))
    }

    /// The outgoing message at `slot` is no longer kept.
    pub(crate) fn not_kept(&mut self, slot: usize) {
        for record in self.records.iter_mut().flatten() {
            if let Progress::Done { kept, .. } = &mut record.progress
                && *kept == Some(slot)
            {
                *kept = None;
            }
        }
    }

    /// The session of this device has ended. Every request made for it is refused from now on by its
    /// `responder_boot_count`, so the thresholds of requests go, and with them the records that
    /// neither are being executed nor have a response to give again. The memory of notifications
    /// stays: they do not name the session of their receiver.
    pub(crate) fn session_ended(&mut self) {
        for entry in self.records.iter_mut() {
            let Some(record) = entry else { continue };
            let source = self.sources.get(record.source).copied().flatten();
            let of_request = source.is_some_and(|source| source.kind == SourceKind::Requests);
            if of_request && matches!(record.progress, Progress::Done { kept: None, .. }) {
                *entry = None;
            }
        }
        for place in 0..self.sources.len() {
            let has_records = self.records.iter().flatten().any(|record| record.source == place);
            let Some(entry) = self.sources.get_mut(place) else { continue };
            let Some(source) = entry.as_mut().filter(|source| source.kind == SourceKind::Requests) else { continue };
            source.threshold = None;
            if !has_records {
                *entry = None;
            }
        }
    }

    /// Forgets the notifications of a device that has left the group.
    pub(crate) fn forget_notifications(&mut self, device: &KeyReference) {
        for (place, entry) in self.sources.iter_mut().enumerate() {
            if entry.is_some_and(|source| source.device == *device && source.kind == SourceKind::Notifications) {
                *entry = None;
                for record in self.records.iter_mut() {
                    if record.is_some_and(|record| record.source == place) {
                        *record = None;
                    }
                }
            }
        }
    }
}
