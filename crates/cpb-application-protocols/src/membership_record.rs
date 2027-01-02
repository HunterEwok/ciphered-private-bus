// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the host keeps of a group member in nonvolatile memory for Membership Request: that it is leaving the
//! group (`membership-request.md` 5.2).

/// The version of the record, its first byte.
const RECORD_VERSION: u8 = 1;
/// The device is leaving the group.
const FLAG_LEAVING: u8 = 0x01;
/// The host suspends it because of that.
const FLAG_SUSPENDED_FOR_LEAVING: u8 = 0x02;
/// Every flag that this version knows.
const KNOWN_FLAGS: u8 = FLAG_LEAVING | FLAG_SUSPENDED_FOR_LEAVING;

/// The longest record of one group member, in bytes ([`crate::MembershipHost::poll_record`]): its version and its
/// flags.
pub const MAX_MEMBERSHIP_RECORD_LENGTH: usize = 2 * size_of::<u8>();

/// The record of one group member.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MembershipRecord {
    pub(crate) leaving: bool,
    pub(crate) suspended_for_leaving: bool,
}

impl MembershipRecord {
    /// Writes the record and gives its length; 0 if there is nothing to keep.
    pub(crate) fn write(self, place: &mut [u8; MAX_MEMBERSHIP_RECORD_LENGTH]) -> usize {
        if self == Self::default() {
            return 0;
        }
        let flag = |set: bool, flag: u8| if set { flag } else { 0 };
        *place = [
            RECORD_VERSION,
            flag(self.leaving, FLAG_LEAVING) | flag(self.suspended_for_leaving, FLAG_SUSPENDED_FOR_LEAVING),
        ];
        place.len()
    }

    /// Reads a record; `None` for bytes that are none.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let [RECORD_VERSION, flags] = *bytes else { return None };
        let has = |flag: u8| flags & flag != 0;
        (flags & !KNOWN_FLAGS == 0)
            .then_some(Self { leaving: has(FLAG_LEAVING), suspended_for_leaving: has(FLAG_SUSPENDED_FOR_LEAVING) })
    }
}
