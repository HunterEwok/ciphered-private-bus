// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The records the core asks the application to write, and their confirmation (`api.md` 5.2).
//!
//! A record waits in the table until the application has polled all its parts and confirmed it.
//! The core lends one record at a time, in the order it queued them, and none whose place in
//! nonvolatile memory an earlier record that is not confirmed yet has; the bytes of a record are
//! written from what the core holds when its first part is polled, and stay in the core until its
//! last part.

use crate::codec::Number;
use crate::status::Status;

/// What a queued record holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreContent {
    /// `CPB_RECORD_DEVICE_KEY`, from the device key the core holds.
    DeviceKey,
    /// `CPB_RECORD_BOOT_COUNT_AND_SEED` with this boot count and the working state of the
    /// persistent generator, after the seed of this startup numbered `seed_number`, the latest
    /// made when the record was written.
    BootCountAndSeed {
        /// The boot count.
        boot_count: Option<Number>,
        /// The seed of this startup whose state the record holds; 0 until its first part is
        /// polled.
        seed_number: u32,
    },
    /// `CPB_RECORD_CERTIFICATE_NUMBER`, from the group state certificate the core holds when it
    /// is written (format 6.7).
    CertificateNumber,
    /// `CPB_RECORD_GROUP_STATE`, `CPB_RECORD_OWN_LINE` or `CPB_RECORD_HOST_LINE` of the next
    /// generation, from the area that holds it, under the record index of that generation.
    Generation {
        /// Which of the three.
        kind: super::names::RecordKind,
        /// The generation.
        generation: u32,
    },
    /// `CPB_RECORD_GROUP_STATE` or `CPB_RECORD_OWN_LINE` of the group state held, from its area, written again
    /// with a display name that came after it (see [`super::name_packets`]).
    HeldName {
        /// Which of the two.
        kind: super::names::RecordKind,
        /// The record index of the group state held.
        index: u32,
        /// Its generation.
        generation: u32,
    },
    /// `CPB_RECORD_GROUP` of the epoch held, which a group state of a later epoch brought.
    Group,
    /// `CPB_RECORD_GROUP` of the next epoch, from the area that holds it (format 6.5).
    NextGroup,
    /// `CPB_RECORD_GROUP_STATE_CERTIFICATE`, from the group state certificate the host issued last
    /// when it is written, whose `host_number` this is; 0 until its first part is polled.
    IssuedCertificate {
        /// The host number of the certificate written.
        host_number: Number,
    },
    /// `CPB_RECORD_COPIED_KEY_EVIDENCE` of this slot of the copied keys, from its place (format
    /// 7.3).
    CopiedEvidence {
        /// The slot.
        slot: usize,
    },
    /// `CPB_RECORD_COPIED_KEY_REFERENCE` of this slot of the copied keys.
    CopiedReference {
        /// The slot.
        slot: usize,
    },
    /// The deletion of `CPB_RECORD_COPIED_KEY_EVIDENCE` of this slot, whose evidence the host has.
    DeleteCopiedEvidence {
        /// The slot.
        slot: usize,
    },
    /// `CPB_RECORD_OLDEST_KEPT_EPOCH`: the epoch the oldest update kept leaves (see [`super::kept`]).
    OldestKeptEpoch {
        /// The epoch.
        epoch: u16,
    },
    /// `CPB_RECORD_HOSTED_GROUP` of this epoch.
    HostedGroup {
        /// The epoch.
        epoch: u16,
    },
    /// The deletion of `CPB_RECORD_OWNER_KEY_UPDATE` of the update that leaves this epoch.
    DeleteKeptUpdate {
        /// The epoch.
        epoch: u16,
    },
    /// The deletion of `CPB_RECORD_HOSTED_GROUP` of this epoch.
    DeleteHostedGroup {
        /// The epoch.
        epoch: u16,
    },
    /// The deletion of `CPB_RECORD_OLDEST_KEPT_EPOCH` of a former host.
    DeleteOldestKeptEpoch,
    /// The deletion of `CPB_RECORD_GROUP_STATE_CERTIFICATE` of a former host.
    DeleteIssuedCertificate,
    /// The deletion of `CPB_RECORD_FULL_GROUP_STATE` of a former host.
    DeleteFullGroupState,
    /// `CPB_RECORD_ADMISSION_REQUEST` of this slot, from its place (format 8.5).
    AdmissionRequest {
        /// The slot.
        slot: usize,
    },
    /// The deletion of `CPB_RECORD_ADMISSION_REQUEST` of this slot.
    DeleteAdmissionRequest {
        /// The slot.
        slot: usize,
    },
    /// `CPB_RECORD_SHOWN_GROUP_STATE`: the number of the group state a new device was shown (goal 2).
    ShownGroupState {
        /// The number.
        group_state_number: Number,
    },
    /// The deletion of `CPB_RECORD_SHOWN_GROUP_STATE` of a device that a group state names now.
    DeleteShownGroupState,
    /// `CPB_RECORD_SHORT_CODE_REGISTRATION`, from the area that holds it (format 8.6).
    ShortCodeRegistration {
        /// The number of the code among those issued since the device started.
        issued: u32,
    },
    /// `CPB_RECORD_SHORT_CODE_FAILURES`, from the counts held when it is written (format 8.6).
    ShortCodeFailures {
        /// The version of the counts written.
        version: u32,
    },
    /// The deletion of `CPB_RECORD_SHORT_CODE_REGISTRATION` of a code that nothing takes any more.
    DeleteShortCodeRegistration,
    /// The deletion of `CPB_RECORD_SHORT_CODE_FAILURES` of a device that holds a group.
    DeleteShortCodeFailures,
    /// A record of the management of the group (see [`super::manage_records`]).
    Managed(super::manage_records::ManagedRecord),
    /// `CPB_RECORD_REMOVED`, `CPB_RECORD_UPDATE_UNAVAILABLE` or `CPB_RECORD_GROUP_CLOSURE`: what ended
    /// the part of the device in the group (format 6.6, 7.6, 9.8).
    Ending(super::ending::Ending),
}

/// Where a record that the core deletes once it is of no use any more stands in nonvolatile memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RecordPlace {
    /// There is none.
    #[default]
    None,
    /// It is written.
    Held,
    /// Its deletion is queued.
    Deleting,
    /// Its deletion failed: it is tried again later.
    DeletionFailed,
}

impl RecordPlace {
    /// Takes the confirmation of a deletion. One written since the deletion was queued stands.
    pub(crate) fn deleted(&mut self, written: bool) {
        if *self != Self::Held {
            *self = if written { Self::None } else { Self::DeletionFailed };
        }
    }

    /// Has a deletion that failed tried again, when a session begins.
    pub(crate) fn retry(&mut self) {
        if *self == Self::DeletionFailed {
            *self = Self::Held;
        }
    }
}

/// Where a record stands that the core asks for until it is written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum OwedRecord {
    /// It is written, or none is to be.
    #[default]
    None,
    /// It is to be queued.
    Owed,
    /// It is queued.
    Writing,
    /// It could not be written: it is asked for again later.
    Failed,
}

impl OwedRecord {
    /// Whether it is still to be written.
    pub(crate) fn is_missing(self) -> bool {
        self != Self::None
    }

    /// Takes the confirmation of the record queued. One owed since is still to be written.
    pub(crate) fn confirmed(&mut self, written: bool) {
        if *self == Self::Writing {
            *self = if written { Self::None } else { Self::Failed };
        }
    }

    /// Has a record that failed asked for again: as time passes, or when a session begins.
    pub(crate) fn retry(&mut self) {
        if *self == Self::Failed {
            *self = Self::Owed;
        }
    }
}

/// Where a record is in its life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SlotState {
    /// No record.
    #[default]
    Free,
    /// Queued, no part polled yet.
    Queued,
    /// Its parts are being polled.
    Lending,
    /// Every part polled; it waits for the confirmation.
    Written,
}

/// One entry of the table of records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreSlot {
    state: SlotState,
    store_id: u32,
    order: u64,
    content: Option<StoreContent>,
}

/// The record being lent: its slot, its length, and the offset of its next part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lending {
    /// The slot.
    pub(crate) slot: usize,
    /// The length of the whole record.
    pub(crate) length: usize,
    /// The offset of the next part.
    pub(crate) offset: usize,
}

/// The queue of records over its table.
#[derive(Debug, Default)]
pub(crate) struct StoreQueue {
    last_store_id: u32,
    next_order: u64,
    lending: Option<Lending>,
}

impl StoreQueue {
    /// Whether the table has room for `count` more records.
    #[must_use]
    pub(crate) fn has_room(table: &[StoreSlot], count: usize) -> bool {
        table.iter().filter(|slot| slot.state == SlotState::Free).count() >= count
    }

    /// Queues a record and returns its `store_id`.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_CAPACITY` if the table is full; `CPB_STATUS_NUMBER_EXHAUSTED` once every
    /// `store_id` has been given.
    pub(crate) fn queue(&mut self, table: &mut [StoreSlot], content: StoreContent) -> Result<u32, Status> {
        let slot = table.iter_mut().find(|slot| slot.state == SlotState::Free).ok_or(Status::Capacity)?;
        let store_id = self.last_store_id.checked_add(1).ok_or(Status::NumberExhausted)?;
        let order = self.next_order;
        self.next_order = order.checked_add(1).ok_or(Status::NumberExhausted)?;
        *slot = StoreSlot { state: SlotState::Queued, store_id, order, content: Some(content) };
        self.last_store_id = store_id;
        Ok(store_id)
    }

    /// The record being lent, if its parts are being polled.
    #[must_use]
    pub(crate) const fn lending(&self) -> Option<Lending> {
        self.lending
    }

    /// The queued record to lend next: its slot and what it holds. It is the oldest of those whose place
    /// in nonvolatile memory, as `same_place` tells, no record that waits for its confirmation has: two
    /// requests for one place, carried out in the other order, would leave there the bytes of the earlier.
    #[must_use]
    pub(crate) fn next_queued(
        table: &[StoreSlot],
        same_place: impl Fn(StoreContent, StoreContent) -> bool,
    ) -> Option<(usize, StoreContent)> {
        let waits = |queued: StoreContent| {
            table
                .iter()
                .filter(|slot| slot.state == SlotState::Written)
                .any(|slot| slot.content.is_some_and(|written| same_place(written, queued)))
        };
        table
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.state == SlotState::Queued)
            .filter_map(|(index, slot)| Some((index, slot.order, slot.content?)))
            .filter(|(_, _, content)| !waits(*content))
            .min_by_key(|(_, order, _)| *order)
            .map(|(index, _, content)| (index, content))
    }

    /// Begins lending the record of `slot`, of `length` bytes, which now holds `content`.
    pub(crate) fn begin(&mut self, table: &mut [StoreSlot], slot: usize, length: usize, content: StoreContent) {
        if let Some(entry) = table.get_mut(slot) {
            entry.state = SlotState::Lending;
            entry.content = Some(content);
            self.lending = Some(Lending { slot, length, offset: 0 });
        }
    }

    /// The `store_id` and content of the record of `slot`.
    #[must_use]
    pub(crate) fn entry(table: &[StoreSlot], slot: usize) -> Option<(u32, StoreContent)> {
        let entry = table.get(slot)?;
        Some((entry.store_id, entry.content?))
    }

    /// Moves the offset of the record being lent past a part of `length` bytes; after its last
    /// part, the record waits for its confirmation.
    pub(crate) fn advance(&mut self, table: &mut [StoreSlot], length: usize) {
        let Some(mut lending) = self.lending else {
            return;
        };
        lending.offset = lending.offset.saturating_add(length).min(lending.length);
        if lending.offset == lending.length {
            if let Some(entry) = table.get_mut(lending.slot) {
                entry.state = SlotState::Written;
            }
            self.lending = None;
        } else {
            self.lending = Some(lending);
        }
    }

    /// Takes the confirmation of the record `store_id`, which must have been polled whole, and
    /// frees its slot.
    ///
    /// # Errors
    ///
    /// `CPB_STATUS_INVALID_ARGUMENT` if no record with that `store_id` waits for a confirmation.
    pub(crate) fn confirm(table: &mut [StoreSlot], store_id: u32) -> Result<StoreContent, Status> {
        let slot = table
            .iter_mut()
            .find(|slot| slot.state == SlotState::Written && slot.store_id == store_id)
            .ok_or(Status::InvalidArgument)?;
        let content = slot.content.ok_or(Status::InvalidArgument)?;
        *slot = StoreSlot::default();
        Ok(content)
    }

    /// Whether a record that `wanted` picks is queued and none of its parts polled yet: written
    /// later, it will hold what the core holds then.
    #[must_use]
    pub(crate) fn queued(table: &[StoreSlot], wanted: fn(&StoreContent) -> bool) -> bool {
        table.iter().any(|slot| slot.state == SlotState::Queued && slot.content.as_ref().is_some_and(wanted))
    }

    /// Frees the slots of the queued records that `wanted` picks, none of whose parts was polled:
    /// what they would hold is no longer to be written.
    pub(crate) fn unqueue(table: &mut [StoreSlot], wanted: impl Fn(&StoreContent) -> bool) {
        for slot in table.iter_mut() {
            if slot.state == SlotState::Queued && slot.content.as_ref().is_some_and(&wanted) {
                *slot = StoreSlot::default();
            }
        }
    }

    /// Frees the slots of the records that `wanted` picks and that are not polled whole yet: the parts of
    /// one that were polled are of no use, and no confirmation of it comes.
    pub(crate) fn abandon(&mut self, table: &mut [StoreSlot], wanted: fn(&StoreContent) -> bool) {
        StoreQueue::unqueue(table, wanted);
        let Some(slot) = self.lending.and_then(|lending| table.get_mut(lending.slot)) else { return };
        if slot.content.as_ref().is_some_and(wanted) {
            *slot = StoreSlot::default();
            self.lending = None;
        }
    }

    /// Whether the application has begun to write the record `store_id`, which it has not confirmed: what
    /// that record holds is settled.
    #[must_use]
    pub(crate) fn is_being_written(table: &[StoreSlot], store_id: u32) -> bool {
        table
            .iter()
            .any(|slot| slot.store_id == store_id && matches!(slot.state, SlotState::Lending | SlotState::Written))
    }

    /// Whether a record that `wanted` picks waits to be written or confirmed.
    #[must_use]
    pub(crate) fn holds(table: &[StoreSlot], wanted: impl Fn(&StoreContent) -> bool) -> bool {
        table.iter().any(|slot| slot.state != SlotState::Free && slot.content.as_ref().is_some_and(&wanted))
    }
}
