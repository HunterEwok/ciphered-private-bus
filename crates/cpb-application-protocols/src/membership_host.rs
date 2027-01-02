// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The host of Membership Request (`membership-request.md` 3 to 5): who may bring new devices, which code
//! came from whom, and who is leaving the group.

use cpb::codec::CipherSuite;
use cpb::device::bootstrap_codes::{CodeCloseReason, MAX_CODE_NOTE_LENGTH};
use cpb::device::events::Event;
use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::hash::code_number;
use crate::host_device::{CodeNotOpened, HostDevice, WaitingDevice};
use crate::limits::free_place;
use crate::log::{LogCause, LogRecord};
use crate::membership_note::{CodeMeans, CodeNote, CodeOrigin};
use crate::membership_record::{MAX_MEMBERSHIP_RECORD_LENGTH, MembershipRecord};
use crate::membership_request::{
    CodeState, HeldMembershipRequest, MEMBERSHIP_REQUEST, MembershipRequest, issued_code_length,
};
use crate::message::{EXCHANGE_HEADER_LENGTH, ErrorCode, ExchangeId, packets_of};
use crate::refusal::Refusal;
use crate::responder::Answered;
use crate::{ApplicationProtocols, RequestHandle};

/// How the host deals with membership requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipSettings {
    /// How long a code that a group member conveyed or obtained stays open, in seconds; not 0.
    pub code_seconds: u32,
    /// Suspend a device that is leaving until the group owner has removed it or decided that it stays
    /// (`membership-request.md` 5.2).
    pub suspend_leaving_members: bool,
}

/// What the application shows the group owner (`membership-request.md` 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipNotice {
    /// The group member has said that it is leaving the group. Only a group state without it removes it.
    Leaving {
        /// The group member.
        member: KeyReference,
    },
    /// A group member that said it is leaving has begun another session: it is still there.
    StillHere {
        /// The group member.
        member: KeyReference,
    },
}

/// A request to leave, whose answer waits until the record is stored.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    request: RequestHandle,
    /// The record given out last has what the answer says.
    recorded: bool,
}

/// The form of an open code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenForm {
    /// The code of a new device, with its code number.
    OfDevice { number: KeyReference },
    /// A short code, of which the host keeps nothing.
    Short,
    /// A code that the host issued.
    Issued,
}

/// How far the current code of a group member came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// It is open in the logical device under this number.
    Open { code_id: u32, form: OpenForm },
    /// This new device came with it and waits for the decision.
    Awaiting { new_device: KeyReference },
}

/// The one undecided code of a group member (`membership-request.md` 4.2). It is not recorded: a code that is open
/// ends with a restart, and the logical device holds the note of one that a new device came with.
#[derive(Clone, Copy, Debug)]
struct CurrentCode {
    exchange: ExchangeId,
    stage: Stage,
}

/// Whether the record of a group member is in nonvolatile memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Storing {
    /// It is.
    Stored,
    /// It has to be given out.
    Changed,
    /// It was given out and is being stored.
    Given { changed_since: bool },
    /// It was not stored, and is given out again with the next event.
    Failed,
}

/// Whether the host has to suspend a device that is leaving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwedSuspension {
    None,
    Owed,
    /// The logical device refused it, which is logged.
    Refused,
}

/// Which requests for codes the application allows to a group member.
#[derive(Clone, Copy, Debug)]
struct Allowed {
    convey: bool,
    obtain: bool,
}

/// The notices about a group member that the application has not taken.
#[derive(Clone, Copy, Debug)]
struct Notes {
    leaving: bool,
    still_here: bool,
}

/// Whom of an entry the group state names, for one pass over its lines.
#[derive(Clone, Copy, Debug)]
struct Named {
    member: bool,
    new_device: bool,
}

/// What the host holds of one group member, an entry of the table of [`MembershipHost`].
#[derive(Clone, Debug)]
pub struct HostedMember {
    member: KeyReference,
    allowed: Allowed,
    code: Option<CurrentCode>,
    /// The code before, and how it ended.
    earlier: Option<(ExchangeId, CodeState)>,
    leaving: bool,
    suspended_for_leaving: bool,
    suspension: OwedSuspension,
    storing: Storing,
    /// The request that said that the device is leaving.
    leave_request: Option<Waiting>,
    notes: Notes,
    named: Named,
}

impl HostedMember {
    const fn new(member: KeyReference) -> Self {
        Self {
            member,
            allowed: Allowed { convey: false, obtain: false },
            code: None,
            earlier: None,
            leaving: false,
            suspended_for_leaving: false,
            suspension: OwedSuspension::None,
            storing: Storing::Stored,
            leave_request: None,
            notes: Notes { leaving: false, still_here: false },
            named: Named { member: false, new_device: false },
        }
    }

    /// Whether the entry can be given to another group member: at most how a code ended is forgotten. Who brought a
    /// code that awaits the decision is in its note.
    fn is_spare(&self) -> bool {
        !self.allowed.convey
            && !self.allowed.obtain
            && self.open_code().is_none()
            && !self.leaving
            && self.storing == Storing::Stored
            && !self.notes.still_here
    }

    /// What of it has to outlast a restart.
    fn record(&self) -> MembershipRecord {
        MembershipRecord { leaving: self.leaving, suspended_for_leaving: self.suspended_for_leaving }
    }

    /// Changes the entry; its record is given out again if that changes too.
    fn change(&mut self, change: impl FnOnce(&mut Self)) {
        let before = self.record();
        change(self);
        if self.record() != before {
            self.store_again();
        }
    }

    const fn store_again(&mut self) {
        self.storing = match self.storing {
            Storing::Given { .. } => Storing::Given { changed_since: true },
            _ => Storing::Changed,
        };
    }

    /// Ends the current code with this state.
    fn end_code(&mut self, state: CodeState) {
        if let Some(code) = self.code.take() {
            self.earlier = Some((code.exchange, state));
        }
    }

    /// The number of the current code in the logical device, if it is open.
    pub(crate) fn open_code(&self) -> Option<u32> {
        match self.code?.stage {
            Stage::Open { code_id, .. } => Some(code_id),
            Stage::Awaiting { .. } => None,
        }
    }

    /// The new device that came with the current code and waits for the decision.
    fn awaited_device(&self) -> Option<KeyReference> {
        match self.code?.stage {
            Stage::Awaiting { new_device } => Some(new_device),
            Stage::Open { .. } => None,
        }
    }

    /// What has become of the code of `exchange` (`membership-request.md` 3.3).
    fn state_of(&self, exchange: ExchangeId) -> CodeState {
        match (&self.code, self.earlier) {
            (Some(code), _) if code.exchange == exchange => match code.stage {
                Stage::Open { .. } => CodeState::Open,
                Stage::Awaiting { .. } => CodeState::AwaitingDecision,
            },
            (_, Some((earlier, state))) if earlier == exchange => state,
            _ => CodeState::Unknown,
        }
    }

    /// The host holds no admission request of the new device any more, and its group state names it or does not.
    fn decided(&mut self, is_named: bool) {
        self.end_code(if is_named { CodeState::Admitted } else { CodeState::Refused });
    }
}

/// The devices that wait for the decision of the group owner, up to the first that the logical device cannot tell.
/// It does not ask how many can wait: a device that it left out would count as refused.
fn waiting_devices<D: HostDevice>(device: &D) -> impl Iterator<Item = Result<WaitingDevice, Status>> + '_ {
    let mut cannot_tell = false;
    (0..u32::MAX).map_while(move |position| {
        let found = if cannot_tell { None } else { device.waiting_device(position).transpose() };
        cannot_tell = matches!(found, Some(Err(_)));
        found
    })
}

/// The group members of the group state that the host holds.
fn group_members<D: HostDevice>(device: &D) -> impl Iterator<Item = Result<KeyReference, Status>> + '_ {
    (0..=u16::MAX).map_while(|position| device.group_member(position).transpose())
}

/// The notes of the codes with which the waiting devices came, as far as the logical device can tell.
fn notes_of_waiting<D: HostDevice>(device: &D) -> impl Iterator<Item = (CodeNote, KeyReference)> + '_ {
    waiting_devices(device).flatten().filter_map(|waiting| Some((waiting.note?, waiting.device)))
}

/// The error of a device that is not the host.
const NOT_HOST: Answered = Answered { code: ErrorCode::NOT_SUPPORTED, cause: LogCause::NotHost, status: None };
/// The error for a group member that the application has not allowed to bring new devices.
const NOT_ALLOWED: Answered =
    Answered { code: ErrorCode::NOT_ALLOWED, cause: LogCause::MembershipNotAllowed, status: None };

const fn busy(cause: LogCause) -> Answered {
    Answered { code: ErrorCode::BUSY, cause, status: None }
}

/// The error for a code that the logical device did not open (`membership-request.md` 3.5).
fn refused_code(reason: CodeNotOpened) -> Answered {
    let (code, cause) = match reason {
        CodeNotOpened::OpenAlready => (ErrorCode::BUSY, LogCause::CodeOpenAlready),
        CodeNotOpened::NoRoom => (ErrorCode::BUSY, LogCause::NoRoomForCode),
        CodeNotOpened::Malformed => (ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody),
        CodeNotOpened::NotInSuite => (ErrorCode::NOT_SUPPORTED, LogCause::OperationNotSupported),
        CodeNotOpened::Other(_) => (ErrorCode::EXECUTION_FAILED, LogCause::CodeNotOpened),
    };
    Answered { code, cause, status: Some(reason.status()) }
}

/// The host of Membership Request. It executes the requests of the group members, opens and closes their
/// codes in the logical device, notes there who brought each, and remembers who is leaving.
///
/// # Use
///
/// 1. Define the protocol ([`crate::ProtocolDefinition::membership_request`]), make the host with a table of
///    entries, one for each group member that may bring new devices and some for those that leave, and give
///    back the records it gave out before ([`Self::load_record`]), all before the logical device begins a
///    session. Say who may bring new devices ([`Self::allow`]): at first nobody may.
/// 2. Pass every event of the logical device that [`ApplicationProtocols::handle_event`] leaves to the
///    application to [`Self::handle_event`] too.
/// 3. Pass every [`crate::ProtocolEvent::Request`] of [`MEMBERSHIP_REQUEST`] to [`Self::take_request`], once
///    the events of the logical device are taken.
/// 4. After each of these, store the records of [`Self::poll_record`], say so with [`Self::record_stored`],
///    and take the notices of [`Self::poll_notice`]. A record says that a group member is leaving, and the
///    request to leave is answered once it is stored.
/// 5. Show the group owner with each new device who brought its code: [`CodeNote::read`] reads it from the
///    admission request.
#[derive(Debug)]
pub struct MembershipHost<'m> {
    settings: MembershipSettings,
    pub(crate) members: &'m mut [Option<HostedMember>],
}

impl<'m> MembershipHost<'m> {
    /// Makes the host with a table of entries, which it empties.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for codes that are open for no time.
    pub fn new(settings: MembershipSettings, members: &'m mut [Option<HostedMember>]) -> Result<Self, Refusal> {
        if settings.code_seconds == 0 {
            return Err(Refusal::InvalidArgument);
        }
        members.fill(None);
        Ok(Self { settings, members })
    }

    /// Gives back a record that [`Self::poll_record`] gave out for `member` in an earlier run.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] for bytes that are no such record, or for a second one of the same group
    /// member; [`Refusal::NoRoom`] with every entry taken.
    pub fn load_record(&mut self, member: &KeyReference, record: &[u8]) -> Result<(), Refusal> {
        let record = MembershipRecord::read(record).ok_or(Refusal::InvalidArgument)?;
        if self.find(member).is_some_and(|entry| entry.record() != MembershipRecord::default()) {
            return Err(Refusal::InvalidArgument);
        }
        let entry = self.find_or_add(member).ok_or(Refusal::NoRoom)?;
        entry.leaving = record.leaving;
        entry.notes.leaving = record.leaving;
        entry.suspended_for_leaving = record.suspended_for_leaving;
        // The power may have failed after the record was stored and before the suspension was.
        entry.suspension = if record.suspended_for_leaving { OwedSuspension::Owed } else { OwedSuspension::None };
        Ok(())
    }

    /// Says whether the group owner lets `member` convey the codes of new devices, and whether it lets it
    /// obtain codes from the host. At first nobody may. The application stores this itself, and says it again
    /// after a restart. It ends once a group state does not name the device. A code that is open stays so.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoRoom`] with every entry taken.
    pub fn allow(&mut self, member: &KeyReference, may_convey: bool, may_obtain: bool) -> Result<(), Refusal> {
        if !may_convey && !may_obtain && self.find(member).is_none() {
            return Ok(());
        }
        let entry = self.find_or_add(member).ok_or(Refusal::NoRoom)?;
        entry.allowed = Allowed { convey: may_convey, obtain: may_obtain };
        Ok(())
    }

    /// The next record to store in nonvolatile memory under the key reference of its group member, in `record`,
    /// and its length. With the length 0 the record of this group member is deleted. Say with
    /// [`Self::record_stored`] when that is done; until then it gives no other record of this group member.
    #[must_use]
    pub fn poll_record(&mut self, record: &mut [u8; MAX_MEMBERSHIP_RECORD_LENGTH]) -> Option<(KeyReference, usize)> {
        let entry = self.members.iter_mut().flatten().find(|entry| entry.storing == Storing::Changed)?;
        entry.storing = Storing::Given { changed_since: false };
        if let Some(waiting) = entry.leave_request.as_mut() {
            waiting.recorded = true;
        }
        Some((entry.member, entry.record().write(record)))
    }

    /// The next thing to show the group owner. After a restart it tells again of every device that is leaving.
    #[must_use]
    pub fn poll_notice(&mut self) -> Option<MembershipNotice> {
        self.members.iter_mut().flatten().find_map(|entry| {
            let member = entry.member;
            if core::mem::take(&mut entry.notes.leaving) {
                return Some(MembershipNotice::Leaving { member });
            }
            core::mem::take(&mut entry.notes.still_here).then_some(MembershipNotice::StillHere { member })
        })
    }

    fn find(&self, member: &KeyReference) -> Option<&HostedMember> {
        self.members.iter().flatten().find(|entry| entry.member == *member)
    }

    fn find_mut(&mut self, member: &KeyReference) -> Option<&mut HostedMember> {
        self.members.iter_mut().flatten().find(|entry| entry.member == *member)
    }

    /// The entry of `member`, or a new one in place of one that holds nothing.
    fn find_or_add(&mut self, member: &KeyReference) -> Option<&mut HostedMember> {
        let held = self.members.iter().position(|entry| entry.as_ref().is_some_and(|entry| entry.member == *member));
        if let Some(place) = held {
            return self.members.get_mut(place)?.as_mut();
        }
        let spare = || self.members.iter().position(|entry| entry.as_ref().is_some_and(HostedMember::is_spare));
        let place = free_place(self.members).or_else(spare)?;
        Some(self.members.get_mut(place)?.insert(HostedMember::new(*member)))
    }

    // ---------------------------------------------------------------------------------------
    // Requests.

    /// Executes a request of [`MEMBERSHIP_REQUEST`] and answers it, at once or, for one to leave, when its record
    /// is stored. Every error it answers with is in the log of `protocols`.
    ///
    /// The error `busy` can also mean that
    ///
    /// - the earlier code of this group member has just ended, and the event that tells how has not been given to
    ///   [`Self::handle_event`] yet: the same request passes once it has;
    /// - a device wants to leave while every place of the table of members is taken by another one.
    ///
    /// A short code that is open already, from another group member or from a person at the host, is refused with
    /// `busy` too. If this group member itself has a short code open, that one is closed first: the host keeps no
    /// digits, so it cannot tell whether the open code is the earlier one of this member.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for a request that has been answered or is none of this protocol.
    pub fn take_request<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        request: RequestHandle,
    ) -> Result<(), Refusal> {
        protocols.follow(now, &device.state());
        let held = protocols.held_membership_request(request).ok_or(Refusal::NotHeld)?;
        if let Err(error) = self.execute(protocols, device, now, request, &held) {
            protocols.refuse_request(now, request, error)?;
        }
        protocols.go_on(device, now);
        Ok(())
    }

    fn execute<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        held: &HeldMembershipRequest,
    ) -> Result<(), Answered> {
        // The group state may have changed since the request came.
        let group = device.group();
        let suite = group.cipher_suite.filter(|_| group.is_host).ok_or(NOT_HOST)?;
        let body = protocols.request_body(request).unwrap_or(&[]);
        let body =
            MembershipRequest::read(body, suite).map_err(|(code, cause)| Answered { code, cause, status: None })?;
        match body {
            MembershipRequest::CodeState(code) => {
                let awaits = |(note, _): (CodeNote, _)| note.origin.member == held.sender && note.exchange == code;
                let state = if notes_of_waiting(device).any(awaits) {
                    self.take_waiting_devices(device);
                    CodeState::AwaitingDecision
                } else {
                    self.find_mut(&held.sender).map_or(CodeState::Unknown, |entry| {
                        settle(entry, device);
                        entry.state_of(code)
                    })
                };
                // Every one of these requests has a place for its answer.
                let _ = protocols.respond(now, request, &[state.value()]);
                Ok(())
            }
            MembershipRequest::Leave => self.take_leave(protocols, now, request, &held.sender),
            _ => self.take_code_request(protocols, device, now, request, held, suite),
        }
    }

    /// The device is leaving: the answer waits until that is recorded (`membership-request.md` 5.2).
    fn take_leave(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        now: u64,
        request: RequestHandle,
        sender: &KeyReference,
    ) -> Result<(), Answered> {
        let suspends = self.settings.suspend_leaving_members;
        let entry = self.find_or_add(sender).ok_or(busy(LogCause::NoRoomForCode))?;
        if entry.leaving && entry.leave_request.is_none() {
            let _ = protocols.respond(now, request, &[]);
            return Ok(());
        }
        entry.change(|entry| {
            entry.leaving = true;
            entry.suspended_for_leaving = suspends;
        });
        // A later copy takes the place of the one that waits: one answer is enough.
        let recorded = entry.leave_request.is_some_and(|waiting| waiting.recorded);
        if let Some(earlier) = entry.leave_request.replace(Waiting { request, recorded }) {
            protocols.drop_request(earlier.request);
        }
        Ok(())
    }

    /// A request to convey or to issue a code (`membership-request.md` 3.1, 3.2, 4.2).
    fn take_code_request<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        request: RequestHandle,
        held: &HeldMembershipRequest,
        suite: CipherSuite,
    ) -> Result<(), Answered> {
        let seconds = self.settings.code_seconds;
        let body = protocols.request_body(request).unwrap_or(&[]);
        let obtains = matches!(MembershipRequest::read(body, suite), Ok(MembershipRequest::IssueCode));
        let entry = self
            .find_mut(&held.sender)
            .filter(|entry| if obtains { entry.allowed.obtain } else { entry.allowed.convey })
            .ok_or(NOT_ALLOWED)?;
        settle(entry, device);
        let brought = |(note, _): (CodeNote, _)| note.origin.member == held.sender;
        if entry.awaited_device().is_some() || notes_of_waiting(device).any(brought) {
            return Err(busy(LogCause::CodeUndecided));
        }
        let waiting = waiting_devices(device).flatten().count();
        if u32::try_from(waiting).unwrap_or(u32::MAX) >= device.max_waiting_devices() {
            return Err(busy(LogCause::NoRoomForCode));
        }
        if obtains {
            protocols.check_code_fits(suite, held)?;
        }
        let open = |protocols: &mut ApplicationProtocols<'_>, device: &mut D| {
            open_code(protocols, device, now, seconds, request, held, suite)
        };
        let opened = match open(protocols, device) {
            // The room or the code is taken by the earlier code of this group member itself.
            Err(reason @ (CodeNotOpened::NoRoom | CodeNotOpened::OpenAlready))
                if entry.open_code().is_some()
                    && (reason == CodeNotOpened::NoRoom || conveys_open_code(entry, protocols, request, suite)) =>
            {
                close_open_code(entry, device, now)?;
                open(protocols, device)
            }
            opened => opened,
        };
        let (code_id, form) = opened.map_err(refused_code)?;
        if let Err(error) = close_open_code(entry, device, now) {
            // It is not open any more, which is the worst that can have come of the new one too.
            let _ = device.revoke_code(now, code_id);
            return Err(error);
        }
        entry.code = Some(CurrentCode { exchange: held.exchange, stage: Stage::Open { code_id, form } });
        // Every one of these requests has a place for its answer.
        let _ = match form {
            OpenForm::Issued => protocols.send_prepared_response(now, request),
            OpenForm::OfDevice { .. } | OpenForm::Short => protocols.respond(now, request, &[]),
        };
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Records.

    /// Says that the record of `member` given out last is stored, or deleted, if `stored`, and otherwise that it
    /// was not. The request that waited for it is answered now: with the error `execution_failed` if the record
    /// was not stored, and nothing then has happened for the requester. A record that no request waits for is
    /// given out again with the next event.
    ///
    /// # Errors
    ///
    /// [`Refusal::InvalidArgument`] if no record of `member` is given out.
    pub fn record_stored<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        member: &KeyReference,
        stored: bool,
    ) -> Result<(), Refusal> {
        protocols.follow(now, &device.state());
        let entry = self.find_mut(member).ok_or(Refusal::InvalidArgument)?;
        let Storing::Given { changed_since } = entry.storing else { return Err(Refusal::InvalidArgument) };
        let leave_request = entry.leave_request.take_if(|waiting| waiting.recorded).map(|waiting| waiting.request);
        if stored {
            entry.storing = if changed_since { Storing::Changed } else { Storing::Stored };
            if let Some(request) = leave_request {
                // A request that is not held any more, as after a wipe, has no answer.
                let _ = protocols.respond(now, request, &[]);
                entry.notes.leaving = true;
                if entry.suspended_for_leaving {
                    entry.suspension = OwedSuspension::Owed;
                }
            }
        } else {
            not_stored(entry, protocols, now, leave_request);
        }
        self.suspend_owed(protocols, device, now);
        protocols.go_on(device, now);
        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Events of the logical device.

    /// Takes an event of the logical device. It only looks at the event: the application deals with it too.
    pub fn handle_event<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        event: &Event,
    ) {
        for entry in self.members.iter_mut().flatten().filter(|entry| entry.storing == Storing::Failed) {
            entry.storing = Storing::Changed;
        }
        match event {
            Event::BootstrappingCodeClosed { device: new_device, code_id, reason, .. } => {
                self.code_closed(*code_id, *reason, *new_device);
            }
            Event::GroupStateAccepted { .. } => self.take_group_state(protocols, device, now),
            Event::SessionStarted => {
                for entry in self.members.iter_mut().flatten() {
                    settle(entry, device);
                }
                self.take_waiting_devices(device);
            }
            Event::SuspensionChanged { device: member, suspended: true } => {
                if let Some(entry) = self.find_mut(member) {
                    // If it is not open any more, its event is still to come.
                    let _ = close_open_code(entry, device, now);
                }
            }
            Event::PeerSessionStarted { device: member } => {
                if let Some(entry) = self.find_mut(member) {
                    entry.notes.still_here = entry.leaving && entry.leave_request.is_none();
                }
            }
            Event::HostLost => {
                for entry in self.members.iter_mut().flatten() {
                    forget(entry, protocols, now, NOT_HOST);
                    entry.code = None;
                    entry.earlier = None;
                }
            }
            _ => {}
        }
        self.suspend_owed(protocols, device, now);
    }

    /// Takes up the codes of the new devices that wait for the decision, which a restart made this host forget, so
    /// that it can later tell what was decided. Of a code without room here it then says `unknown`.
    fn take_waiting_devices<D: HostDevice>(&mut self, device: &D) {
        for (CodeNote { origin, exchange }, new_device) in notes_of_waiting(device) {
            if let Some(entry) = self.find_or_add(&origin.member).filter(|entry| entry.code.is_none()) {
                entry.code = Some(CurrentCode { exchange, stage: Stage::Awaiting { new_device } });
            }
        }
    }

    fn code_closed(&mut self, code_id: u32, reason: CodeCloseReason, new_device: KeyReference) {
        let entry = self.members.iter_mut().flatten().find(|entry| entry.open_code() == Some(code_id));
        let Some(entry) = entry else { return };
        match reason {
            CodeCloseReason::Used => {
                if let Some(code) = entry.code.as_mut() {
                    code.stage = Stage::Awaiting { new_device };
                }
            }
            CodeCloseReason::TimePassed => entry.end_code(CodeState::Expired),
            CodeCloseReason::FailedChecks => entry.end_code(CodeState::ChecksFailed),
            CodeCloseReason::Revoked | CodeCloseReason::OwnerKeyUpdated => entry.end_code(CodeState::Revoked),
        }
    }

    /// The host holds another group state: it decides about the new devices it names, and about the group
    /// members it does not name any more; and it begins without suspensions.
    fn take_group_state<D: HostDevice>(&mut self, protocols: &mut ApplicationProtocols<'_>, device: &mut D, now: u64) {
        for entry in self.members.iter_mut().flatten() {
            entry.named = Named { member: false, new_device: false };
        }
        for member in group_members(device) {
            // What cannot be read now decides nothing.
            let Ok(member) = member else { return };
            for entry in self.members.iter_mut().flatten() {
                entry.named.member |= entry.member == member;
                entry.named.new_device |= entry.awaited_device() == Some(member);
            }
        }
        for entry in self.members.iter_mut().flatten() {
            if entry.awaited_device().is_some() && is_waiting(entry, device) == Ok(false) {
                entry.decided(entry.named.new_device);
            }
            if !entry.named.member {
                forget(entry, protocols, now, NOT_ALLOWED);
                if close_open_code(entry, device, now).is_ok() {
                    entry.earlier = None;
                }
            } else if entry.suspended_for_leaving && entry.leave_request.is_none() {
                entry.suspension = OwedSuspension::Owed;
            }
        }
    }

    /// Suspends the devices that are leaving and have to be suspended.
    fn suspend_owed<D: HostDevice>(&mut self, protocols: &mut ApplicationProtocols<'_>, device: &mut D, now: u64) {
        for entry in self.members.iter_mut().flatten().filter(|entry| entry.suspension != OwedSuspension::None) {
            if device.peer(&entry.member).is_some_and(|peer| peer.marks.suspended) {
                entry.suspension = OwedSuspension::None;
                continue;
            }
            let Err(status) = device.suspend_member(now, &entry.member) else {
                entry.suspension = OwedSuspension::None;
                continue;
            };
            // It is tried again with every event; the log has the first refusal.
            if entry.suspension == OwedSuspension::Owed {
                protocols.log_membership(now, entry.member, LogCause::SuspensionNotChanged, Some(status));
            }
            entry.suspension = OwedSuspension::Refused;
        }
    }

    /// The group owner has decided that a device that said it is leaving stays: the host forgets that, and lifts
    /// the suspension it made because of it.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHeld`] for a device that is not leaving; [`Refusal::LogicalDevice`] if the suspension was not
    /// lifted: the device is then still held for leaving, and the application calls again.
    pub fn keep_member<D: HostDevice>(
        &mut self,
        protocols: &mut ApplicationProtocols<'_>,
        device: &mut D,
        now: u64,
        member: &KeyReference,
    ) -> Result<(), Refusal> {
        protocols.follow(now, &device.state());
        let entry = self.find_mut(member).filter(|entry| entry.leaving && entry.leave_request.is_none());
        let entry = entry.ok_or(Refusal::NotHeld)?;
        if entry.suspended_for_leaving && entry.suspension == OwedSuspension::None {
            device.cancel_suspension(now, member).map_err(Refusal::LogicalDevice)?;
        }
        entry.change(|entry| {
            entry.leaving = false;
            entry.suspended_for_leaving = false;
        });
        entry.suspension = OwedSuspension::None;
        entry.notes = Notes { leaving: false, still_here: false };
        protocols.go_on(device, now);
        Ok(())
    }
}

/// Opens the code that `request` conveys or asks for, and notes in the logical device who brought it. An issued code
/// is written into the place of the answer.
fn open_code<D: HostDevice>(
    protocols: &mut ApplicationProtocols<'_>,
    device: &mut D,
    now: u64,
    seconds: u32,
    request: RequestHandle,
    held: &HeldMembershipRequest,
    suite: CipherSuite,
) -> Result<(u32, OpenForm), CodeNotOpened> {
    let body = protocols.request_body(request).unwrap_or(&[]);
    let (code_id, form) = match MembershipRequest::read(body, suite).map_err(|_| CodeNotOpened::Malformed)? {
        MembershipRequest::ShortCode(digits) => (device.enter_short_code(now, seconds, digits)?, OpenForm::Short),
        MembershipRequest::DeviceCode(code) => {
            let number = code_number(suite, code.secret).ok_or(CodeNotOpened::Other(Status::NotBuilt))?;
            (device.accept_code(now, seconds, code.message)?, OpenForm::OfDevice { number })
        }
        _ => {
            let mut issued = None;
            let prepared = protocols.prepare_response(request, |place| {
                let (length, code_id) = device.issue_code(now, seconds, place)?;
                issued = Some(code_id);
                Ok(length)
            });
            prepared.unwrap_or(Err(CodeNotOpened::NoRoom))?;
            (issued.ok_or(CodeNotOpened::NoRoom)?, OpenForm::Issued)
        }
    };
    let means = if form == OpenForm::Issued { CodeMeans::Obtained } else { CodeMeans::Conveyed };
    let note = CodeNote { origin: CodeOrigin { member: held.sender, means }, exchange: held.exchange };
    let mut place = [0; MAX_CODE_NOTE_LENGTH];
    let noted = note.write(&mut place).ok_or(Status::Internal).and_then(|note| device.set_code_note(code_id, note));
    if let Err(status) = noted {
        // Nobody could tell the group owner who brought this code.
        let _ = device.revoke_code(now, code_id);
        return Err(CodeNotOpened::Other(status));
    }
    Ok((code_id, form))
}

/// Whether `request` conveys the code that `entry` has open. Of a short code no more is known here than that it is
/// one, and a group member has only one code.
fn conveys_open_code(
    entry: &HostedMember,
    protocols: &ApplicationProtocols<'_>,
    request: RequestHandle,
    suite: CipherSuite,
) -> bool {
    let Some(CurrentCode { stage: Stage::Open { form, .. }, .. }) = entry.code else { return false };
    match MembershipRequest::read(protocols.request_body(request).unwrap_or(&[]), suite) {
        Ok(MembershipRequest::DeviceCode(code)) => {
            code_number(suite, code.secret).is_some_and(|number| form == OpenForm::OfDevice { number })
        }
        Ok(MembershipRequest::ShortCode(_)) => form == OpenForm::Short,
        _ => false,
    }
}

/// Closes the open code of `entry`, if it has one.
fn close_open_code<D: HostDevice>(entry: &mut HostedMember, device: &mut D, now: u64) -> Result<(), Answered> {
    let Some(code_id) = entry.open_code() else { return Ok(()) };
    // A code that is not open any more has an event to come, with a new device perhaps.
    device.revoke_code(now, code_id).map_err(|_| busy(LogCause::CodeUndecided))?;
    entry.end_code(CodeState::Revoked);
    Ok(())
}

/// Whether the new device that came with the current code of `entry` still waits for the decision of the group owner.
fn is_waiting<D: HostDevice>(entry: &HostedMember, device: &D) -> Result<bool, Status> {
    let Some(code) = entry.code else { return Ok(false) };
    for waiting in waiting_devices(device) {
        let note = waiting?.note;
        if note.is_some_and(|note| note.origin.member == entry.member && note.exchange == code.exchange) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Brings the current code of `entry` up to what the logical device holds: no event tells that the group owner
/// refused a new device. What the logical device cannot tell now stays as it is.
fn settle<D: HostDevice>(entry: &mut HostedMember, device: &D) {
    let Some(new_device) = entry.awaited_device() else { return };
    if is_waiting(entry, device) != Ok(false) {
        return;
    }
    let named = group_members(device).find_map(|member| match member {
        Ok(member) => (member == new_device).then_some(Ok(())),
        Err(status) => Some(Err(status)),
    });
    match named {
        Some(Ok(())) => entry.decided(true),
        None => entry.decided(false),
        Some(Err(_)) => {}
    }
}

/// Forgets what only a group member of this host has, and refuses its request that waits.
fn forget(entry: &mut HostedMember, protocols: &mut ApplicationProtocols<'_>, now: u64, error: Answered) {
    if let Some(waiting) = entry.leave_request.take() {
        // A request that is not held any more needs no answer.
        let _ = protocols.refuse_request(now, waiting.request, error);
    }
    entry.allowed = Allowed { convey: false, obtain: false };
    entry.suspension = OwedSuspension::None;
    entry.notes = Notes { leaving: false, still_here: false };
    entry.change(|entry| {
        entry.leaving = false;
        entry.suspended_for_leaving = false;
    });
}

/// The record of `entry` was not stored: the request to leave that waited for it, if one did, fails.
fn not_stored(
    entry: &mut HostedMember,
    protocols: &mut ApplicationProtocols<'_>,
    now: u64,
    leave_request: Option<RequestHandle>,
) {
    let error = Answered { code: ErrorCode::EXECUTION_FAILED, cause: LogCause::RecordNotStored, status: None };
    let Some(request) = leave_request else {
        entry.storing = Storing::Failed;
        protocols.log_membership(now, entry.member, error.cause, None);
        return;
    };
    entry.change(|entry| {
        entry.leaving = false;
        entry.suspended_for_leaving = false;
    });
    // A request that is not held any more needs no answer.
    let _ = protocols.refuse_request(now, request, error);
    // The record may be in the memory all the same, although its writing was reported to have failed.
    entry.storing = Storing::Changed;
}

impl ApplicationProtocols<'_> {
    /// Whether a code that the host issues fits in the response to `held` and in the places of this device.
    fn check_code_fits(&self, suite: CipherSuite, held: &HeldMembershipRequest) -> Result<(), Answered> {
        let length = issued_code_length(suite).saturating_add(EXCHANGE_HEADER_LENGTH);
        let refuse = |code, cause| Err(Answered { code, cause, status: None });
        if packets_of(length) > held.max_response_length {
            return refuse(ErrorCode::RESPONSE_TOO_LONG, LogCause::ResponseTooLong);
        }
        if packets_of(length) > self.limits.longest_message_sent {
            return refuse(ErrorCode::EXECUTION_FAILED, LogCause::NoRoomForAnswer);
        }
        Ok(())
    }

    fn log_membership(&mut self, now: u64, device: KeyReference, cause: LogCause, status: Option<Status>) {
        self.log_message(LogRecord {
            cause,
            device,
            protocol: MEMBERSHIP_REQUEST,
            exchange: None,
            code: None,
            status,
            time: now,
            dropped_before: 0,
        });
    }
}
