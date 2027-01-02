// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The new device's side of bootstrapping (format 8.1 to 8.4, 9.9; `api.md` 7.2; C.3, rows of the new
//! device).
//!
//! | Step | What the new device does |
//! | --- | --- |
//! | `cpb_core_start_bootstrapping` | begins a session and announces it with a `NewDeviceAnnouncement` |
//! | `BootstrapHostAnnouncement` that answers it | derives the keys and sends a `BootstrapDeviceAnnouncement` |
//! | bootstrap packet | writes what it shows of the group; once written, it is bootstrapped and acknowledges |
//! | the host's addressed session announcement | ends the exchange: the host has the acknowledgement |
//!
//! No message of the exchange is sure to arrive, so the new device sends its last one again until the
//! next step comes: after 1 second, then after twice the time before, at most 60 seconds, as RFC 9147,
//! Section 5.8.2, says for the messages of a handshake ("an initial timer value of 1000 ms and double the
//! value at each retransmission, up to no less than 60 seconds"). Each step begins again with 1 second.
//!
//! | Record of a bootstrapped device | Order |
//! | --- | --- |
//! | `CPB_RECORD_SHOWN_GROUP_STATE`: the number of the group state it was shown | first, alone |
//! | `CPB_RECORD_HOST_LINE`, `CPB_RECORD_GROUP_STATE`, `CPB_RECORD_GROUP` | after it is written |
//!
//! What becomes of them after a restart is in [`super::bootstrap_shown`].

use zeroize::Zeroize;

use super::bootstrap_checks::{
    AnsweringHost, ExchangeSide, check_bootstrap_packet, check_host_answer, write_new_device_content,
};
use super::bootstrap_codes::{CodeNames, CodeSecret, ReadCode, code_number, code_refused, read_code, write_code};
use super::bootstrap_exchange::{
    OWN_EXCHANGE, OtherSide, OwnAnswer, OwnPacket, SECTION_BOOTSTRAPPING, exchange_view, internal,
};
use super::bootstrap_host::refusal;
use super::epoch::names_its_confirming_key;
use super::events::Event;
use super::failure::{Failure, SECTION_ARGUMENTS, SECTION_START, here};
use super::group::{encode_group_record, encode_group_state_record, encode_host_line_record};
use super::log::{KeyReference, MAX_HASH_LENGTH};
use super::manage_records::Leftover;
use super::names::{RecordKind, Rule};
use super::packets::seal_into;
use super::peers::PeerLink;
use super::receive::{Discard, LineFacts, Refusal};
use super::session::{Announcing, held_group};
use super::store::{RecordPlace, StoreContent, StoreQueue};
use super::transmit::TransportAddress;
use super::{Core, Phase, RecordLength};
use crate::codec::{
    AnyMessage, BootstrapAckPacketContent, BootstrapHostAnnouncement, BootstrapPacketContent, CODE_SECRET_LENGTH,
    CipherSuite, Counter, DisplayName, Element, MAX_DISPLAY_NAME_LENGTH, NewDeviceAnnouncement, Number,
    OWN_MINOR_VERSION, PacketContent, ProvenLine, Sink, SliceWriter, label,
};
use crate::crypto::suite_crypto;
use crate::status::Status;

/// The section of the functions of a new device.
const SECTION_FUNCTIONS: &core::ffi::CStr = c"api 7.2";
/// The section of the bootstrapping codes.
const SECTION_CODES: &core::ffi::CStr = c"format 8.1";
/// The section of the bootstrap host announcement.
pub(super) const SECTION_HOST_ANSWER: &core::ffi::CStr = c"format 8.3";
/// The section of the bootstrap packets.
const SECTION_PACKETS: &core::ffi::CStr = c"format 9.9";
/// The section of the records of the device.
const SECTION_SHOWN: &core::ffi::CStr = c"goal 2";

/// The time after which a message that gets no answer is sent again, in milliseconds (RFC 9147, Section
/// 5.8.2).
pub(super) const FIRST_REPEAT_INTERVAL: u64 = 1_000;
/// The longest time between two of them, in milliseconds (RFC 9147, Section 5.8.2).
pub(super) const LONGEST_REPEAT_INTERVAL: u64 = 60_000;
/// How much longer each interval is than the one before (RFC 9147, Section 5.8.2).
const REPEAT_FACTOR: u64 = 2;

/// Bytes of the kind at the start of the content of a packet (format 9.4).
const PACKET_KIND_LENGTH: usize = 1;

/// The generation of the records a new device writes of the group state it was shown: no other was
/// written before.
const SHOWN_GENERATION: u32 = 1;

/// The records of a group state shown that follow `CPB_RECORD_SHOWN_GROUP_STATE`, in the order in which
/// they are queued.
const SHOWN_RECORDS: [StoreContent; 3] = [
    StoreContent::Generation { kind: RecordKind::HostLine, generation: SHOWN_GENERATION },
    StoreContent::Generation { kind: RecordKind::GroupState, generation: SHOWN_GENERATION },
    StoreContent::NextGroup,
];

/// Whether `content` is one of the records of a group state shown.
const fn is_of_group_shown(content: &StoreContent) -> bool {
    matches!(content, StoreContent::ShownGroupState { .. } | StoreContent::Generation { .. } | StoreContent::NextGroup)
}

/// When the last message is sent again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Repeat {
    /// The time; none while no message waits for an answer.
    at: Option<u64>,
    /// The interval after the next message sent, in milliseconds.
    interval: u64,
}

impl Repeat {
    /// Nothing sent yet.
    const NEW: Self = Self { at: None, interval: FIRST_REPEAT_INTERVAL };
}

/// A group state shown whose records are being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShownWriting {
    /// Whether `CPB_RECORD_SHOWN_GROUP_STATE` is written: the others follow it.
    marked: bool,
    /// How many of [`SHOWN_RECORDS`] are queued.
    queued: usize,
    /// How many of them are written.
    written: usize,
    /// Whether the first record is queued.
    mark_queued: bool,
    /// Whether one of the records could not be written: all are asked for again later.
    failed: bool,
    /// The number of the group state.
    group_state_number: Number,
}

impl ShownWriting {
    /// The records of the group state numbered `group_state_number`, none of them queued yet.
    const fn new(group_state_number: Number) -> Self {
        Self { marked: false, queued: 0, written: 0, mark_queued: false, failed: false, group_state_number }
    }
}

/// The bootstrapping a new device began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Bootstrapping {
    /// The cipher suite of its device key, which is that of the code and of the group.
    pub(super) suite: CipherSuite,
    /// Bytes of the code in the area of the own code, followed there by the display name proposed.
    code_length: usize,
    /// Bytes of that name.
    name_length: usize,
    /// Whether it is with the short code of the device, which is not in that area (format 8.6).
    short: bool,
    repeat: Repeat,
    shown: Option<ShownWriting>,
}

impl Bootstrapping {
    /// One in `suite` with the short code of the device, and a display name of `name_length` bytes.
    pub(super) const fn with_short_code(suite: CipherSuite, name_length: usize) -> Self {
        Self { suite, code_length: 0, name_length, short: true, repeat: Repeat::NEW, shown: None }
    }

    /// Whether the device took the bootstrap packet and writes what it shows. While that waits after a write
    /// that failed, the device asks the host for the packet as before.
    pub(super) fn is_shown(&self) -> bool {
        self.shown.is_some_and(|shown| !shown.failed)
    }
}

/// The own code and the display name after it in `area`, as `bootstrapping` has them there.
fn code_and_name<'a>(area: &'a [u8], bootstrapping: &Bootstrapping) -> Option<(&'a [u8], &'a [u8])> {
    let (code, rest) = area.split_at_checked(bootstrapping.code_length)?;
    Some((code, rest.get(..bootstrapping.name_length)?))
}

impl Core<'_> {
    // ---------------------------------------------------------------------------------------
    // The functions of a new device (`api.md` 7.2).

    /// The key reference and the cipher suite of a device that may be bootstrapped now: it holds its
    /// device key and no group, also none in the records given back.
    pub(super) fn check_new_device_state(&mut self) -> Result<(CipherSuite, KeyReference), Failure> {
        let refuse = |status, location| Failure::new(status, SECTION_FUNCTIONS, location);
        self.check_going(SECTION_FUNCTIONS)?;
        let Some(key) = self.device_key.filter(|_| self.loading.is_none()) else {
            return Err(refuse(Status::WrongState, here!()));
        };
        // A device the group owner removed returns only with a new device key (goal 2).
        if self.given_removal().is_some() {
            return Err(refuse(Status::WrongState, here!()));
        }
        let group = if self.phase == Phase::Loading { self.take_given_group(key)? } else { self.group };
        // A host without a group state holds the Group it continues (format 11.2, 11.6).
        if group.is_some() || self.management.without_state.is_some() {
            return Err(refuse(Status::WrongState, here!()));
        }
        let device = self.device_reference().ok_or_else(|| internal(here!()))?;
        Ok((key.suite, device))
    }

    /// Makes a bootstrapping code that names this device and writes it into `out`
    /// (`cpb_core_issue_device_bootstrapping_code`). Gives its length. The core keeps nothing of it: the
    /// application begins with it as with one of the host.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` without a device key, or on a device that holds a group: only a new
    ///   device is bootstrapped; `CPB_STATUS_STOPPED` on a stopped core.
    /// - `CPB_STATUS_BUFFER_TOO_SMALL` if `out` is shorter than [`Self::device_code_length`].
    /// - `CPB_STATUS_NEEDS_ENTROPY` or `CPB_STATUS_SEED_NOT_STORED` before the core has random bytes.
    pub fn issue_device_bootstrapping_code(&mut self, out: &mut [u8]) -> Result<usize, Status> {
        self.call(|core| {
            let result = core.make_device_code(out);
            core.finish(result)
        })
    }

    fn make_device_code(&mut self, out: &mut [u8]) -> Result<usize, Failure> {
        let (suite, device) = self.check_new_device_state()?;
        let length = self.device_code_length().ok_or_else(|| internal(here!()))?;
        let place =
            out.get_mut(..length).ok_or_else(|| Failure::new(Status::BufferTooSmall, SECTION_ARGUMENTS, here!()))?;
        self.ready_random()?;
        let mut drawn = zeroize::Zeroizing::new([0; CODE_SECRET_LENGTH]);
        self.random.fill(&mut *drawn).map_err(|not_ready| not_ready.failure(here!()))?;
        let secret = CodeSecret::new(&*drawn).ok_or_else(|| internal(here!()))?;
        let names = CodeNames::ByDevice { new_device: device.as_bytes() };
        write_code(suite, &secret, &names, &mut SliceWriter::new(place)).map_err(|_| internal(here!()))?;
        self.step(SECTION_CODES, here!());
        Ok(length)
    }

    /// The length of a bootstrapping code this device issues; `None` without a device key.
    #[must_use]
    pub fn device_code_length(&self) -> Option<usize> {
        let suite = self.device_key?.suite;
        let device = self.device_reference()?;
        let secret = CodeSecret::new(&[0; CODE_SECRET_LENGTH])?;
        let mut counter = Counter::new();
        write_code(suite, &secret, &CodeNames::ByDevice { new_device: device.as_bytes() }, &mut counter).ok()?;
        Some(counter.total())
    }

    /// Begins bootstrapping with `code`, that of the host or the own one, proposing the display name
    /// `name`: a new session begins and is announced (`cpb_core_start_bootstrapping`). One begun before
    /// ends.
    ///
    /// # Errors
    ///
    /// - `CPB_STATUS_WRONG_STATE` before the record of the device key is confirmed, or on a device that
    ///   holds a group: only a new device is bootstrapped; `CPB_STATUS_STOPPED` on a stopped core.
    /// - `CPB_STATUS_INVALID_ARGUMENT` for bytes that are no bootstrapping code in the cipher suite of
    ///   the device key, a code that names another device, a name of no or too many bytes, and with
    ///   `CPB_CHECK_RECOVERY_KEY` for a code whose Group names its own confirming key as its recovery key.
    /// - `CPB_STATUS_CAPACITY` for a code of a later minor version whose tail is longer than any may be.
    /// - The errors of [`Self::start_session`].
    pub fn start_bootstrapping(&mut self, now: u64, code: &[u8], name: &[u8]) -> Result<(), Status> {
        self.call(|core| {
            core.take_time(now);
            let result = core.begin_bootstrapping(code, name);
            let result = core.finish(result);
            core.advance_and_log();
            result
        })
    }

    fn begin_bootstrapping(&mut self, code: &[u8], name: &[u8]) -> Result<(), Failure> {
        let invalid = |location| Failure::new(Status::InvalidArgument, SECTION_ARGUMENTS, location);
        let (suite, device) = self.check_new_device_state()?;
        // What the session sends depends on the device key (`api.md` 5.2). A device that creates a group or
        // takes a group copy gets its group so.
        if !self.device_key.is_some_and(|key| key.stored) || self.management.has_change() {
            return Err(Failure::new(Status::WrongState, SECTION_START, here!()));
        }
        if name.is_empty() || name.len() > MAX_DISPLAY_NAME_LENGTH {
            return Err(invalid(here!()));
        }
        let read = read_code(code, suite).map_err(|rule| code_refused(rule, here!()))?;
        if read.names.new_device().is_some_and(|named| named != device.as_bytes()) {
            return Err(invalid(here!()).with_rule(Rule::BootstrappingCode));
        }
        // A code of the host names the Group that the device is to take.
        if let CodeNames::ByHost { group, .. } = read.names {
            let crypto = suite_crypto(suite).ok_or_else(|| internal(here!()))?;
            if names_its_confirming_key(crypto, &group)? {
                return Err(invalid(here!()).with_rule(Rule::RecoveryKey));
            }
        }
        self.begin_session()?;
        let (place, rest) = self.areas.own_code.split_at_mut_checked(code.len()).ok_or_else(|| internal(here!()))?;
        place.copy_from_slice(code);
        rest.get_mut(..name.len()).ok_or_else(|| internal(here!()))?.copy_from_slice(name);
        self.bootstrapping = Some(Bootstrapping {
            suite,
            code_length: code.len(),
            name_length: name.len(),
            short: false,
            repeat: Repeat::NEW,
            shown: None,
        });
        self.step(SECTION_BOOTSTRAPPING, here!());
        Ok(())
    }

    /// Ends the bootstrapping of a device whose group owner creates a group on it or gives it a group copy:
    /// that is its group once the records are written (format 11.2, 11.5). Whether no record of a group
    /// shown is being written any more.
    pub(super) fn end_bootstrapping_for_change(&mut self) -> bool {
        if self.group.is_none() && self.management.without_state.is_none() {
            self.end_exchange(OWN_EXCHANGE);
            if self.bootstrapping.is_some() {
                self.withdraw_announcement();
            }
            self.end_own_bootstrapping();
        }
        // The records written of the group state shown are deleted before the first record of the change.
        !self.writes_shown_records() && !self.deletes_shown_records()
    }

    /// Whether a record of a group state shown to a device that holds no group waits to be written or
    /// confirmed.
    pub(super) fn writes_shown_records(&self) -> bool {
        StoreQueue::holds(self.store_table, is_of_group_shown)
    }

    /// Whether records of a group state shown which the device did not come to hold are still to be deleted.
    fn deletes_shown_records(&self) -> bool {
        self.management.leftovers.has(Leftover::Member) || self.management.leftovers.has(Leftover::Shown)
    }

    /// Whether the records of a group state shown are being written, for the device to hold that group.
    pub(super) fn takes_group_shown(&self) -> bool {
        self.bootstrapping.is_some_and(|bootstrapping| bootstrapping.shown.is_some())
    }

    /// Ends the bootstrapping the device began, if any: the code and what was not written whole of the
    /// group go.
    pub(super) fn end_own_bootstrapping(&mut self) {
        if self.bootstrapping.take().is_some() && self.group.is_none() {
            self.drop_shown();
        }
        self.end_window();
        self.areas.own_code.zeroize();
    }

    /// Drops the group state shown whose records are not all written.
    fn drop_shown(&mut self) {
        StoreQueue::unqueue(self.store_table, is_of_group_shown);
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_host_line = None;
        self.drop_next_group();
        self.delete_shown_records();
    }

    /// Has the records deleted that were written of a group state shown which the device did not come to
    /// hold: beside the records of a group created on it later, or of a group copy given to it, a start
    /// of the device would read them as those of a group member, and beside those of the next group shown
    /// to it, as records of that group.
    pub(super) fn delete_shown_records(&mut self) {
        if self.group.is_some() {
            return;
        }
        let leftovers = &mut self.management.leftovers;
        leftovers.add(Leftover::Member, self.management.member_records.contains(&true));
        // A host without a group state has a Group of its own.
        if self.management.without_state.is_none() {
            let written = [self.shown_record, self.shown_group_record].contains(&RecordPlace::Held);
            leftovers.add(Leftover::Shown, written);
        }
    }

    // ---------------------------------------------------------------------------------------
    // The new device announcement (format 8.2).

    /// Gives `take` the own code as it was read, the own new device announcement, with its signature if
    /// `signed`, and the areas of content to sign and of messages lent.
    fn with_new_device_announcement<T>(
        &mut self,
        signed: bool,
        take: impl FnOnce(&ReadCode<'_>, &NewDeviceAnnouncement<'_>, &mut [u8], &mut [u8]) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let lengths = suite.lengths();
        let bootstrapping = self.bootstrapping.ok_or_else(|| internal(here!()))?;
        let session = self.session.ok_or_else(|| internal(here!()))?;
        let areas = &mut self.areas;
        let (code, _) = code_and_name(areas.own_code, &bootstrapping).ok_or_else(|| internal(here!()))?;
        let code = read_code(code, suite).map_err(|_| internal(here!()))?;
        let number = code_number(crypto, code.secret).map_err(|_| internal(here!()))?;
        let device_key = areas.device_public.get(..lengths.device_key).ok_or_else(|| internal(here!()))?;
        let session_key = areas.session_public.get(..lengths.session_key).ok_or_else(|| internal(here!()))?;
        let boot_count = session.boot_count;
        let mut binder = [0; MAX_HASH_LENGTH];
        let binder = binder.get_mut(..lengths.hash).ok_or_else(|| internal(here!()))?;
        let input = crate::codec::BinderInput { device_key, session_key, boot_count };
        crate::crypto::schedule::binder(crypto, code.secret, &input, binder).map_err(|_| internal(here!()))?;
        let signature = areas.session_signature.get(..lengths.device_signature).ok_or_else(|| internal(here!()))?;
        let announcement = NewDeviceAnnouncement {
            minor_version: OWN_MINOR_VERSION,
            device_key,
            session_key,
            boot_count,
            code_number: number.as_bytes(),
            binder,
            tail: &[],
            device_signature: if signed { signature } else { &[] },
        };
        take(&code, &announcement, areas.signature_content, areas.message_out)
    }

    /// Whether the new device announces itself with its short code (format 8.6).
    pub(super) fn announces_short_code(&self) -> bool {
        self.bootstrapping.is_some_and(|bootstrapping| bootstrapping.short)
    }

    /// Writes the content the device signs for its new device announcement into the area of content to
    /// sign (format 8.2); returns its length.
    pub(super) fn write_new_device_announcement_content(&mut self) -> Result<usize, Failure> {
        if self.announces_short_code() {
            return self.write_short_code_announcement_content();
        }
        let (suite, _) = self.group_crypto()?;
        self.with_new_device_announcement(false, |code, announcement, content, _| {
            let mut writer = SliceWriter::new(content);
            let to_be_signed = |sink: &mut dyn Sink| announcement.write_to_be_signed(suite, sink);
            write_new_device_content(suite, &code.names, &to_be_signed, &mut writer).map_err(|_| internal(here!()))?;
            Ok(writer.written())
        })
    }

    /// Writes the signed new device announcement into the area of messages lent; returns its length.
    pub(super) fn write_new_device_announcement(&mut self) -> Result<usize, Failure> {
        if self.announces_short_code() {
            return self.write_short_code_announcement();
        }
        let (suite, _) = self.group_crypto()?;
        self.with_new_device_announcement(true, |_, announcement, _, message| {
            let mut writer = SliceWriter::new(message);
            AnyMessage::NewDeviceAnnouncement(*announcement)
                .encode(suite, &mut writer)
                .map_err(|_| internal(here!()))?;
            Ok(writer.written())
        })
    }

    // ---------------------------------------------------------------------------------------
    // What the new device takes (format 8.3, 9.9).

    /// Takes a bootstrap host announcement from `from`, whose whole message is `message` (format 8.3; C.3,
    /// new device, `bootstrap_host_announcement`): the device derives the keys and answers once its
    /// signature is made.
    pub(super) fn take_bootstrap_host_announcement(
        &mut self,
        from: &TransportAddress,
        announcement: &BootstrapHostAnnouncement<'_>,
        message: &[u8],
    ) -> Result<(), Refusal> {
        let discard = |rule, section, location| Refusal::Discard(Discard::new(rule, section, location));
        let none = |location| discard(Rule::BootstrappingCode, SECTION_HOST_ANSWER, location);
        let bootstrapping = self.bootstrapping.filter(|own| !own.short).ok_or_else(|| none(here!()))?;
        // Before its announcement is made the device has none a host could answer.
        let session = self.announced_session().ok_or_else(|| none(here!()))?;
        // It answers one host: the first that checks (format 8.4).
        if let Some(exchange) = self.exchange(OWN_EXCHANGE) {
            // The answer it took has the number of its code.
            let of_code = announcement.code_number == exchange.code_number.as_bytes();
            let rule = if of_code { Rule::Once } else { Rule::BootstrappingCode };
            return Err(discard(rule, SECTION_HOST_ANSWER, here!()));
        }
        let (suite, crypto) = self.group_crypto()?;
        let own = self.device_reference().ok_or_else(|| internal(here!()))?;
        let side = ExchangeSide {
            device: own.as_bytes(),
            session: session.reference.as_bytes(),
            boot_count: session.boot_count,
        };
        let (host, secret) = {
            let (code, _) = code_and_name(self.areas.own_code, &bootstrapping).ok_or_else(|| internal(here!()))?;
            let code = read_code(code, suite).map_err(|_| internal(here!()))?;
            let host = check_host_answer(crypto, &code, &side, announcement, message)
                .map_err(|refused| refusal(refused, SECTION_HOST_ANSWER, here!()))?;
            (host, CodeSecret::new(code.secret).ok_or_else(|| internal(here!()))?)
        };
        let host_session = self.reference(label::SESSION_REFERENCE, announcement.session_key)?;
        let length = encode_group_record(
            RecordKind::Group,
            suite,
            &|sink| announcement.group.write(suite, sink),
            self.areas.next_group,
        )
        .map_err(|_| internal(here!()))?;
        self.group_records.next_group = RecordLength::new(length);
        let other = OtherSide {
            device: host,
            device_key: announcement.device_key,
            session: host_session,
            session_key: announcement.session_key,
            boot_count: announcement.boot_count,
            code_number: KeyReference::new(announcement.code_number).ok_or_else(|| internal(here!()))?,
            address: *from,
        };
        if !self.begin_exchange(OWN_EXCHANGE, &other)? {
            self.drop_next_group();
            return Err(Self::session_key_refused(host));
        }
        if !self.take_encapsulation(OWN_EXCHANGE, announcement.encapsulation)? {
            self.end_exchange(OWN_EXCHANGE);
            self.drop_next_group();
            return Err(discard(Rule::Decapsulation, c"format 4.9", here!()));
        }
        self.derive_exchange_keys(OWN_EXCHANGE, secret.as_bytes())?;
        // The code served; only the name is still to be sent.
        if let Some(code) = self.areas.own_code.get_mut(..bootstrapping.code_length) {
            code.zeroize();
        }
        self.restart_repeats();
        self.step(SECTION_HOST_ANSWER, here!());
        Ok(())
    }

    /// Takes the bootstrap packet `content`, whose whole content is `plaintext`, of the exchange of
    /// slot `slot` (format 9.9): what it shows of the group is written, and the device is bootstrapped
    /// after that.
    pub(super) fn take_bootstrap_packet(
        &mut self,
        slot: usize,
        content: &BootstrapPacketContent<'_>,
        plaintext: &[u8],
    ) -> Result<(), Refusal> {
        let (suite, crypto) = self.group_crypto()?;
        let exchange = self.exchange(slot).ok_or_else(|| internal(here!()))?;
        let device = exchange.device;
        let discard = |rule, location| Refusal::Discard(Discard::new(rule, SECTION_PACKETS, location).of(device));
        let bootstrapping = self.bootstrapping.ok_or_else(|| internal(here!()))?;
        if bootstrapping.is_shown() {
            return Err(discard(Rule::Once, here!()));
        }
        // Records of one dropped before may still wait for their confirmation, which must not count for
        // these.
        if self.writes_shown_records() {
            return Err(discard(Rule::Capacity, here!()));
        }
        let mut counter = Counter::new();
        content.group_state.write(suite, &mut counter).map_err(|_| internal(here!()))?;
        let end = PACKET_KIND_LENGTH.saturating_add(counter.total());
        let state_message = plaintext.get(PACKET_KIND_LENGTH..end).ok_or_else(|| internal(here!()))?;
        {
            let bytes = exchange_view(self.areas.exchange_bytes, suite, slot).ok_or_else(|| internal(here!()))?;
            let group = held_group(self.areas.next_group, self.group_records.next_group, &self.config)?;
            let host = AnsweringHost { group, device_key: bytes.device_key };
            check_bootstrap_packet(crypto, &host, content, state_message)
                .map_err(|refused| refusal(refused, SECTION_PACKETS, here!()))?;
        }
        let line = ProvenLine { line: content.host_line, proof: content.host_line_proof };
        let written =
            encode_group_state_record(suite, SHOWN_GENERATION, None, state_message, self.areas.next_group_state)
                .and_then(|state| {
                    let line = encode_host_line_record(suite, SHOWN_GENERATION, &line, self.areas.next_host_line)?;
                    Ok((state, line))
                });
        let Ok((state_length, line_length)) = written else {
            self.drop_shown_records();
            return Err(discard(Rule::Capacity, here!()));
        };
        // What was written of a packet before, whose records failed, may not be of the same group state.
        self.delete_shown_records();
        self.group_records.next_group_state = RecordLength::new(state_length);
        self.group_records.next_host_line = RecordLength::new(line_length);
        self.bootstrapping = Some(Bootstrapping {
            shown: Some(ShownWriting::new(content.group_state.group_state_number)),
            ..bootstrapping
        });
        self.restart_repeats();
        self.step(SECTION_PACKETS, here!());
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // From the bootstrap packet to a bootstrapped device.

    /// Goes on with the group state shown: queues its records as the table of records has room, takes
    /// the group once all are written, and ends the exchange once the host shows that it has the
    /// acknowledgement.
    pub(super) fn advance_group_shown(&mut self) -> Result<(), Failure> {
        let Some(bootstrapping) = self.bootstrapping else { return Ok(()) };
        if self.group.is_some() {
            self.end_acknowledged();
            return Ok(());
        }
        let Some(mut shown) = bootstrapping.shown.filter(|shown| !shown.failed) else { return Ok(()) };
        // The records of this group state take the place of those of one shown before: the deletion
        // of what is left of that one would delete them, and a loss of power would leave records of both.
        if self.deletes_shown_records() {
            return Ok(());
        }
        if !shown.mark_queued && StoreQueue::has_room(self.store_table, 1) {
            let group_state_number = shown.group_state_number;
            self.queue_record(StoreContent::ShownGroupState { group_state_number })?;
            shown.mark_queued = true;
        }
        while shown.marked
            && StoreQueue::has_room(self.store_table, 1)
            && let Some(content) = SHOWN_RECORDS.get(shown.queued)
        {
            self.queue_record(*content)?;
            shown.queued = shown.queued.saturating_add(1);
        }
        self.bootstrapping = Some(Bootstrapping { shown: Some(shown), ..bootstrapping });
        if shown.written == SHOWN_RECORDS.len() && self.events.has_room(self.event_table) {
            return self.hold_group_shown();
        }
        Ok(())
    }

    /// Takes the confirmation of the record `content`, if it is one of a group state shown; `false` if
    /// it is of another writer.
    pub(super) fn shown_record_confirmed(&mut self, content: &StoreContent, written: bool) -> bool {
        if !self.shown_record_stored(content, written) {
            return false;
        }
        // The application may hold also a record whose write it reported failed (`api.md` 5.2).
        if let StoreContent::Generation { kind, .. } = content {
            self.note_member_record(*kind, self.next_index(), true);
        }
        // Its bootstrapping ended while the record was being written.
        if !self.takes_group_shown() {
            self.delete_shown_records();
        }
        true
    }

    /// Counts the record `content` for the group state shown.
    fn shown_record_stored(&mut self, content: &StoreContent, written: bool) -> bool {
        let marks = matches!(content, StoreContent::ShownGroupState { .. });
        if marks {
            self.shown_record = RecordPlace::Held;
        }
        if self.group.is_none() && *content == StoreContent::NextGroup {
            self.shown_group_record = RecordPlace::Held;
        }
        // A bootstrapped device or a group member writes the others for itself, and none is shown to it.
        let Some(shown) = self.bootstrapping.as_mut().and_then(|bootstrapping| bootstrapping.shown.as_mut()) else {
            return self.group.is_none() || marks;
        };
        if shown.failed {
            return true;
        }
        if !written {
            // They are asked for again later, or taken anew from the bootstrap packet, which the host sends
            // again when the device repeats its answer.
            shown.failed = true;
            StoreQueue::unqueue(self.store_table, is_of_group_shown);
            self.arm_repeat();
            return true;
        }
        if marks {
            shown.marked = true;
        } else {
            shown.written = shown.written.saturating_add(1);
        }
        true
    }

    /// Drops what the bootstrap packet showed: the Group of the exchange stays.
    fn drop_shown_records(&mut self) {
        if let Some(bootstrapping) = self.bootstrapping.as_mut() {
            bootstrapping.shown = None;
        }
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_host_line = None;
        self.delete_shown_records();
    }

    /// Has the records of a group state shown asked for again, all of them if the write of one failed, and
    /// the deletion of `CPB_RECORD_SHOWN_GROUP_STATE` if that failed.
    pub(super) fn retry_shown_records(&mut self) {
        self.shown_record.retry();
        // A record still being written would count for the next round; and a window whose time has passed
        // closes.
        if self.writes_shown_records() || self.window_end().is_some_and(|end| end <= self.time) {
            return;
        }
        if let Some(bootstrapping) = self.bootstrapping.as_mut()
            && let Some(shown) = bootstrapping.shown.as_mut().filter(|shown| shown.failed)
        {
            *shown = ShownWriting::new(shown.group_state_number);
            bootstrapping.repeat.at = None;
        }
    }

    /// Holds the group whose records are all written: the device is bootstrapped, reports it, and
    /// acknowledges (format 9.9).
    fn hold_group_shown(&mut self) -> Result<(), Failure> {
        // A group being created on the device, or a group copy it was being given, is of a device without one.
        if self.management.has_change() || self.management.incoming.is_some() {
            self.drop_management();
        }
        self.take_next_group();
        self.areas.swap_generations();
        self.group_records.swap_generations();
        self.held_index = self.next_index();
        self.areas.erase_next_generation();
        self.group_records.next_group_state = None;
        self.group_records.next_host_line = None;
        self.group = Some(self.shown_group()?);
        self.shown_group_record = RecordPlace::None;
        let (device, code_number) = self
            .exchange(OWN_EXCHANGE)
            .map(|exchange| (exchange.device, exchange.code_number))
            .ok_or_else(|| internal(here!()))?;
        self.report(Event::Bootstrapped { device, code_number })?;
        self.end_short_code_with_group();
        if let Some(bootstrapping) = self.bootstrapping.as_mut() {
            bootstrapping.shown = None;
        }
        if let Some(exchange) = self.exchange_mut(OWN_EXCHANGE) {
            exchange.packet = OwnPacket::Owed;
        }
        // One may wait again since the bootstrap packet was taken, if a record could not be written.
        self.drop_waiting_repeat();
        self.step(SECTION_SHOWN, here!());
        Ok(())
    }

    /// Writes the bootstrap acknowledgement of the exchange of slot `slot`, with the display name the
    /// device proposes, into the area of messages lent (format 9.9). Gives its length; `None` if the
    /// key may seal no further packet.
    pub(super) fn write_bootstrap_ack(&mut self, slot: usize) -> Result<Option<usize>, Failure> {
        let (suite, crypto) = self.group_crypto()?;
        let bootstrapping = self.bootstrapping.ok_or_else(|| internal(here!()))?;
        let (_, name) = code_and_name(self.areas.own_code, &bootstrapping).ok_or_else(|| internal(here!()))?;
        let content =
            PacketContent::BootstrapAck(BootstrapAckPacketContent { proposed_display_name: DisplayName(name) });
        let keys = self
            .exchange_table
            .get_mut(slot)
            .and_then(super::bootstrap_exchange::ExchangeSlot::keys_mut)
            .ok_or_else(|| internal(here!()))?;
        seal_into(crypto, suite, keys, &content, self.areas.message_out).map_err(|_| internal(here!()))
    }

    /// After its acknowledgement a bootstrapped device exchanges session announcements with the host
    /// (format 9.9): it holds the session of the host that the exchange named.
    pub(super) fn go_on_after_ack(&mut self) -> Result<(), Failure> {
        let Some(held) = self.group.filter(super::bootstrap::names_no_own_line) else { return Ok(()) };
        let Some(host) = self.exchange(OWN_EXCHANGE).map(|exchange| exchange.device) else { return Ok(()) };
        if self.peer_slot(host.as_bytes()).is_some() {
            return Ok(());
        }
        let link = PeerLink { is_host: true, may_send_to: false, may_receive_from: false };
        let name_hash = Some(self.held_host_name_hash()?);
        self.hold_session_of_exchange(OWN_EXCHANGE, LineFacts { line_index: Some(held.host), link, name_hash })
    }

    /// Ends the exchange and the bootstrapping of a bootstrapped device once the host sent its
    /// addressed session announcement, which it does only after the acknowledgement.
    fn end_acknowledged(&mut self) {
        let Some(host) = self.exchange(OWN_EXCHANGE).map(|exchange| exchange.device) else { return };
        let answered = self
            .peer_slot(host.as_bytes())
            .and_then(|slot| self.peer_table.get(slot))
            .and_then(|entry| entry.peer.as_ref())
            .is_some_and(|peer| peer.pipe.their_secret || peer.pipe.keys.is_some());
        if answered {
            self.end_exchange(OWN_EXCHANGE);
            self.bootstrapping = None;
            self.areas.own_code.zeroize();
            self.step(SECTION_PACKETS, here!());
        }
    }

    // ---------------------------------------------------------------------------------------
    // The repeated messages (RFC 9147, Section 5.8.2).

    /// Begins the intervals again, for the message of the next step.
    pub(super) fn restart_repeats(&mut self) {
        if let Some(bootstrapping) = self.bootstrapping.as_mut() {
            bootstrapping.repeat = Repeat::NEW;
        }
        self.drop_waiting_repeat();
    }

    /// Drops the message of the step before that waits to be sent again: what the device took answers it, and
    /// what it is written from may be erased.
    fn drop_waiting_repeat(&mut self) {
        if let Some(session) = self.session.as_mut()
            && matches!(session.announcing, Announcing::Made { .. })
        {
            session.announcing = Announcing::Made { queued: false };
        }
        if let Some(exchange) = self.exchange_mut(OWN_EXCHANGE)
            && matches!(exchange.answer, OwnAnswer::Signed { .. })
        {
            exchange.answer = OwnAnswer::Signed { queued: false };
        }
    }

    /// Sets the time at which the message sent last is sent again.
    fn arm_repeat(&mut self) {
        let now = self.time;
        if let Some(bootstrapping) = self.bootstrapping.as_mut() {
            let interval = bootstrapping.repeat.interval;
            bootstrapping.repeat = Repeat {
                at: Some(now.saturating_add(interval)),
                interval: interval.saturating_mul(REPEAT_FACTOR).min(LONGEST_REPEAT_INTERVAL),
            };
        }
    }

    /// A message of the own bootstrapping is given to the application: it is sent again unless the
    /// next step comes.
    pub(super) fn own_message_written(&mut self) {
        self.arm_repeat();
    }

    /// The time at which the last message is sent again.
    pub(super) fn own_repeat_time(&self) -> Option<u64> {
        self.bootstrapping?.repeat.at
    }

    /// Sends the last message again if its time has come.
    pub(super) fn repeat_own_message(&mut self) {
        if self.own_repeat_time().is_none_or(|at| at > self.time) {
            return;
        }
        if let Some(bootstrapping) = self.bootstrapping.as_mut() {
            bootstrapping.repeat.at = None;
        }
        let bootstrapped = self.group.is_some();
        match self.exchange_mut(OWN_EXCHANGE) {
            None => {
                if let Some(session) = self.session.as_mut()
                    && matches!(session.announcing, Announcing::Made { .. })
                {
                    session.announcing = Announcing::Made { queued: true };
                }
            }
            Some(exchange) if bootstrapped => {
                if exchange.packet == OwnPacket::Sent {
                    exchange.packet = OwnPacket::Owed;
                }
            }
            Some(exchange) => {
                if matches!(exchange.answer, OwnAnswer::Signed { .. }) {
                    exchange.answer = OwnAnswer::Signed { queued: true };
                }
            }
        }
        self.step(SECTION_BOOTSTRAPPING, here!());
    }
}
