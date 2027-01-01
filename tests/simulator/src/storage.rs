// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The nonvolatile memory of one device, as the application keeps it (api.md 5.2).
//!
//! The core asks for a record to be written or deleted; the application writes it whole and
//! atomically and then confirms it. Between the request and the confirmation the power may fail:
//! the application then gives back the record it holds, the old one or the new one, both whole.
//! A write or a deletion may also fail, and is then confirmed with `CPB_STATUS_STORAGE_FAILED`: the application
//! holds the old record after it, or the new one, when storage failed once it had carried the request out. The
//! store holds the records as opaque bytes: their contents are the implementation's (format 15 and api.md 5.2
//! give only that a record begins with its kind and the version of its form). The group copy is the
//! one record that leaves the device: its bytes are the `GroupCopy` message itself, with no kind and
//! no version before it (format 11.5), and the application keeps it outside, and never gives it back
//! with the others (api.md 5.2).

use std::collections::BTreeMap;

use cpb_sys::cpb_record_kind;

/// The kind and index that name a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordName {
    /// `cpb_record_kind`.
    pub kind: u32,
    /// The index within the kind.
    pub index: u32,
}

impl RecordName {
    /// Whether it names a group copy, which the application saves outside the device.
    #[must_use]
    pub fn is_group_copy(self) -> bool {
        self.kind == cpb_record_kind::CPB_RECORD_GROUP_COPY.0
    }
}

/// A record as the application holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The version of its form, as `cpb_store` gave it.
    pub version: u16,
    /// Whether it holds a private key or a random seed.
    pub secret: bool,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// What a request of the core asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Write this record, replacing the one of the same name.
    Write(Record),
    /// Delete the record of this name.
    Delete,
}

/// A request of the core that the application has not confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The `store_id` the core gave.
    pub store_id: u32,
    /// The record it names.
    pub name: RecordName,
    /// What it asks.
    pub operation: Operation,
}

/// What the power left of a pending request when it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterPowerLoss {
    /// The write did not happen: the old record, or none.
    Old,
    /// The write happened, but the confirmation never reached the core.
    New,
}

/// The records of one device and the requests of the core it has not confirmed.
#[derive(Clone, Debug, Default)]
pub struct RecordStore {
    records: BTreeMap<RecordName, Record>,
    /// The group copies the application saved outside the device, by their index.
    group_copies: BTreeMap<u32, Record>,
    pending: Vec<Pending>,
    writes: u64,
}

impl RecordStore {
    /// An empty store: a new device.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of the records the store holds, in the order of the names.
    #[must_use]
    pub fn names(&self) -> Vec<RecordName> {
        self.records.keys().copied().collect()
    }

    /// The records the store holds, in the order of their names.
    pub fn records(&self) -> impl Iterator<Item = (&RecordName, &Record)> {
        self.records.iter()
    }

    /// The record of a name, if the store holds one.
    #[must_use]
    pub fn get(&self, name: RecordName) -> Option<&Record> {
        self.records.get(&name)
    }

    /// The group copy the application saved outside the device under `index`, if it holds one.
    #[must_use]
    pub fn group_copy(&self, index: u32) -> Option<&Record> {
        self.group_copies.get(&index)
    }

    /// How many records the store holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the store holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// How many writes and deletes the application has carried out.
    #[must_use]
    pub fn writes(&self) -> u64 {
        self.writes
    }

    /// The requests not yet confirmed, oldest first.
    #[must_use]
    pub fn pending(&self) -> &[Pending] {
        &self.pending
    }

    /// The records that the requests not yet confirmed name, without the requests `asked_now`.
    #[must_use]
    pub fn names_asked_before(&self, asked_now: &[u32]) -> Vec<RecordName> {
        let before = self.pending.iter().filter(|pending| !asked_now.contains(&pending.store_id));
        before.map(|pending| pending.name).collect()
    }

    /// The request not yet confirmed that was made before `store_id` for the record `name`, if one waits.
    #[must_use]
    pub fn asked_earlier(&self, store_id: u32, name: RecordName) -> Option<u32> {
        let mut earlier = self.pending.iter().take_while(|pending| pending.store_id != store_id);
        earlier.find(|pending| pending.name == name).map(|pending| pending.store_id)
    }

    /// Puts a record in the store as the application holds it, whatever the core asked: what
    /// another library, or a damaged memory, left there.
    pub fn put(&mut self, name: RecordName, record: Record) {
        self.records.insert(name, record);
    }

    /// Takes a request of the core; it waits until `commit` or `fail` or a power loss.
    pub fn request(&mut self, pending: Pending) {
        self.pending.push(pending);
    }

    /// Writes the request `store_id` whole, as an atomic write does, and forgets it; the caller then
    /// confirms it to the core, with `CPB_STATUS_STORAGE_FAILED` if storage reports a failure all the same. Returns
    /// false if no such request waits.
    pub fn commit(&mut self, store_id: u32) -> bool {
        let Some(position) = self.pending.iter().position(|pending| pending.store_id == store_id) else {
            return false;
        };
        let pending = self.pending.remove(position);
        self.apply(pending);
        true
    }

    /// Leaves the request `store_id` unwritten, as a write that failed; the caller then confirms it
    /// to the core with `CPB_STATUS_STORAGE_FAILED`. Returns false if no such request waits.
    pub fn fail(&mut self, store_id: u32) -> bool {
        let Some(position) = self.pending.iter().position(|pending| pending.store_id == store_id) else {
            return false;
        };
        self.pending.remove(position);
        true
    }

    /// The power fails: each request not confirmed is either lost or written whole, as `choose`
    /// says for it; nothing is ever half written.
    pub fn lose_power(&mut self, mut choose: impl FnMut(&Pending) -> AfterPowerLoss) {
        for pending in std::mem::take(&mut self.pending) {
            if choose(&pending) == AfterPowerLoss::New {
                self.apply(pending);
            }
        }
    }

    /// Puts back an older copy of the records, as a device restored from a backup would have
    /// (api.md 5.2: the result is evidence that its key is copied, and it stops).
    pub fn restore(&mut self, copy: &Self) {
        self.records.clone_from(&copy.records);
        self.pending.clear();
    }

    fn apply(&mut self, pending: Pending) {
        self.writes = self.writes.saturating_add(1);
        match pending.operation {
            Operation::Write(record) if pending.name.is_group_copy() => {
                self.group_copies.insert(pending.name.index, record);
            }
            Operation::Delete if pending.name.is_group_copy() => {
                self.group_copies.remove(&pending.name.index);
            }
            Operation::Write(record) => {
                self.records.insert(pending.name, record);
            }
            Operation::Delete => {
                self.records.remove(&pending.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use cpb_sys::cpb_record_kind;

    use super::{AfterPowerLoss, Operation, Pending, Record, RecordName, RecordStore};

    const NAME: RecordName = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
    const FORM_VERSION: u16 = 1;
    const RECORD_LENGTH: usize = 4;
    const FIRST_STORE: u32 = 1;
    const SECOND_STORE: u32 = 2;
    const OLD_BYTE: u8 = 0xAA;
    const NEW_BYTE: u8 = 0xBB;

    fn write(store_id: u32, byte: u8) -> Pending {
        Pending {
            store_id,
            name: NAME,
            operation: Operation::Write(Record {
                version: FORM_VERSION,
                secret: true,
                bytes: vec![byte; RECORD_LENGTH],
            }),
        }
    }

    #[test]
    fn a_confirmed_write_replaces_the_record() {
        let mut store = RecordStore::new();
        store.request(write(FIRST_STORE, OLD_BYTE));
        assert!(store.get(NAME).is_none());
        assert!(store.commit(FIRST_STORE));
        store.request(write(SECOND_STORE, NEW_BYTE));
        assert!(store.commit(SECOND_STORE));
        assert_eq!(store.get(NAME).map(|record| record.bytes.clone()), Some(vec![NEW_BYTE; RECORD_LENGTH]));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_failed_write_leaves_the_old_record() {
        let mut store = RecordStore::new();
        store.request(write(FIRST_STORE, OLD_BYTE));
        store.commit(FIRST_STORE);
        store.request(write(SECOND_STORE, NEW_BYTE));
        assert!(store.fail(SECOND_STORE));
        assert_eq!(store.get(NAME).map(|record| record.bytes.clone()), Some(vec![OLD_BYTE; RECORD_LENGTH]));
        assert!(!store.commit(SECOND_STORE));
    }

    #[test]
    fn a_request_asked_now_is_not_among_the_earlier_ones() {
        let mut store = RecordStore::new();
        store.request(write(FIRST_STORE, OLD_BYTE));
        store.request(write(SECOND_STORE, NEW_BYTE));
        assert_eq!(store.names_asked_before(&[SECOND_STORE]), vec![NAME]);
        assert!(store.names_asked_before(&[FIRST_STORE, SECOND_STORE]).is_empty());
        assert_eq!(store.asked_earlier(SECOND_STORE, NAME), Some(FIRST_STORE));
        assert_eq!(store.asked_earlier(FIRST_STORE, NAME), None);
        assert!(store.fail(FIRST_STORE));
        assert!(store.names_asked_before(&[SECOND_STORE]).is_empty());
    }

    #[test]
    fn power_loss_leaves_old_or_new_whole() {
        for (choice, expected) in [(AfterPowerLoss::Old, OLD_BYTE), (AfterPowerLoss::New, NEW_BYTE)] {
            let mut store = RecordStore::new();
            store.request(write(FIRST_STORE, OLD_BYTE));
            store.commit(FIRST_STORE);
            store.request(write(SECOND_STORE, NEW_BYTE));
            store.lose_power(|_| choice);
            assert!(store.pending().is_empty());
            assert_eq!(store.get(NAME).map(|record| record.bytes.clone()), Some(vec![expected; RECORD_LENGTH]));
        }
    }

    #[test]
    fn a_group_copy_is_kept_outside_the_records_of_the_device() {
        let name = RecordName { kind: cpb_record_kind::CPB_RECORD_GROUP_COPY.0, index: 0 };
        let mut store = RecordStore::new();
        store.request(Pending { name, ..write(FIRST_STORE, OLD_BYTE) });
        assert!(store.group_copy(name.index).is_none());
        assert!(store.commit(FIRST_STORE));
        assert!(store.is_empty() && store.names().is_empty() && store.get(name).is_none());
        assert_eq!(
            store.group_copy(name.index).map(|record| record.bytes.clone()),
            Some(vec![OLD_BYTE; RECORD_LENGTH])
        );
        store.request(Pending { store_id: SECOND_STORE, name, operation: Operation::Delete });
        assert!(store.commit(SECOND_STORE));
        assert!(store.group_copy(name.index).is_none());
    }

    #[test]
    fn delete_removes_the_record() {
        let mut store = RecordStore::new();
        store.request(write(FIRST_STORE, OLD_BYTE));
        store.commit(FIRST_STORE);
        store.request(Pending { store_id: SECOND_STORE, name: NAME, operation: Operation::Delete });
        store.commit(SECOND_STORE);
        assert!(store.is_empty());
        assert_eq!(store.writes(), u64::from(SECOND_STORE));
    }
}
