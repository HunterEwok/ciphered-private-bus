// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Membership Request (`membership-request.md`): its messages (3) and what a requester sends.
//! [`crate::MembershipHost`] is the host.

use cpb::codec::{CipherSuite, MESSAGE_HEADER_LENGTH, OWN_MAJOR_VERSION};
use cpb::device::log::KeyReference;
use cpb::status::Status;

use crate::log::LogCause;
use crate::logical_device::LogicalDevice;
use crate::message::{ErrorCode, ExchangeId, Reader};
use crate::protocols::{
    Form, Notifications, ONE_PACKET, ProtocolDefinition, RequestMode, RequestModes, RequestResponse,
};
use crate::refusal::Refusal;
use crate::slots::{Incoming, IncomingStage};
use crate::{ApplicationProtocols, RequestHandle};

/// The application protocol number of Membership Request.
pub const MEMBERSHIP_REQUEST: u16 = 0x0005;

/// `MembershipOperation`: `convey_code`.
const OPERATION_CONVEY_CODE: u8 = 0x01;
/// `MembershipOperation`: `issue_code`.
const OPERATION_ISSUE_CODE: u8 = 0x02;
/// `MembershipOperation`: `code_state`.
const OPERATION_CODE_STATE: u8 = 0x03;
/// `MembershipOperation`: `leave`.
const OPERATION_LEAVE: u8 = 0x04;
/// `ConveyedCodeForm`: `device_code`.
const FORM_DEVICE_CODE: u8 = 0x01;
/// `ConveyedCodeForm`: `short_code`.
const FORM_SHORT_CODE: u8 = 0x02;
/// What a request begins with that conveys a short code.
const SHORT_CODE_REQUEST: [u8; 2] = [OPERATION_CONVEY_CODE, FORM_SHORT_CODE];
/// The numbers whose digits run up or down and that are no short code, of eight and of eleven digits
/// (format 8.6).
const RUNNING_DIGITS: [&[u8]; 4] = [b"12345678", b"87654321", b"12345678901", b"10987654321"];
/// Bytes of the body of a request for a code state.
const CODE_STATE_REQUEST_LENGTH: usize = size_of::<u8>() + 2 * size_of::<u32>();

/// `MessageKind` of a `BootstrappingCode` (format 3.4).
const KIND_BOOTSTRAPPING_CODE: u8 = 0x0B;
/// `MessageKind` of a `BootstrappingCodeFromDevice` (format 3.4).
const KIND_BOOTSTRAPPING_CODE_FROM_DEVICE: u8 = 0x0D;
/// `Ncode`: bytes of `code_secret` (format 8.1).
const CODE_SECRET_LENGTH: usize = 32;

impl ProtocolDefinition<'_> {
    /// Membership Request. Every device that defines it answers: one that is not the host answers every
    /// request with `not_supported`, whatever its body is (`membership-request.md` 3), and the
    /// application gets no event of it. The host needs a place for incoming messages
    /// ([`crate::Limits::max_incoming_messages`]), and answers `busy` without one; the other devices need none.
    ///
    /// `longest_response` is the most data packets the device takes in the response to a request: 1, or 3 for a
    /// device that asks for codes in a cipher suite with long signatures ([`crate::ApplicationProtocols::request_code`]),
    /// or 0 for one that sends no request, as the host (`membership-request.md` 6.2).
    #[must_use]
    pub const fn membership_request(longest_response: u32) -> Self {
        Self {
            number: MEMBERSHIP_REQUEST,
            private_name: "",
            form: Form::RequestResponse(RequestResponse {
                longest_request: ONE_PACKET,
                longest_response,
                modes: RequestModes::ByBody(&ModeOfMembershipRequest),
                notifications: Notifications::NotTaken,
            }),
        }
    }
}

/// The mode of a membership request, which its operation tells (`membership-request.md` 3). A request without
/// an operation is refused like one with an unknown operation, and has the mode of such a request.
struct ModeOfMembershipRequest;

impl crate::ModeOfRequest for ModeOfMembershipRequest {
    fn mode_of(&self, first_part: &[u8]) -> Option<RequestMode> {
        Some(match first_part.first() {
            Some(&(OPERATION_CODE_STATE | OPERATION_LEAVE)) => RequestMode::Idempotent,
            _ => RequestMode::AtMostOnce,
        })
    }
}

/// What has become of a code that a group member conveyed or obtained (`membership-request.md` 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeState {
    /// The host waits for a new device with this code, or is bootstrapping one.
    Open,
    /// A new device was bootstrapped with the code and waits for the decision of the group owner.
    AwaitingDecision,
    /// The host has taken a group state that names the new device.
    Admitted,
    /// The group owner refused the new device.
    Refused,
    /// The time of the code passed.
    Expired,
    /// The host closed the short code after failed checks.
    ChecksFailed,
    /// The code was closed before its time.
    Revoked,
    /// The host knows nothing of the code.
    Unknown,
}

impl CodeState {
    /// Every value, in the order of the specification.
    pub const ALL: [Self; 8] = [
        Self::Open,
        Self::AwaitingDecision,
        Self::Admitted,
        Self::Refused,
        Self::Expired,
        Self::ChecksFailed,
        Self::Revoked,
        Self::Unknown,
    ];

    /// Its value in a message.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::Open => 0x01,
            Self::AwaitingDecision => 0x02,
            Self::Admitted => 0x03,
            Self::Refused => 0x04,
            Self::Expired => 0x05,
            Self::ChecksFailed => 0x06,
            Self::Revoked => 0x07,
            Self::Unknown => 0x08,
        }
    }

    /// The state in the body of a response to [`crate::ApplicationProtocols::request_code_state`]. One that
    /// this version does not know is read as [`Self::Unknown`]. `None` for an empty body, which is no such
    /// response.
    #[must_use]
    pub fn read(body: &[u8]) -> Option<Self> {
        let value = *body.first()?;
        Some(Self::ALL.into_iter().find(|state| state.value() == value).unwrap_or(Self::Unknown))
    }
}

/// The body of a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MembershipRequest<'a> {
    /// The code that a new device issued.
    DeviceCode(DeviceCode<'a>),
    /// The digits of the short code of a new device.
    ShortCode(&'a [u8]),
    IssueCode,
    CodeState(ExchangeId),
    Leave,
}

/// A `BootstrappingCodeFromDevice` (format 8.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceCode<'a> {
    /// The whole message.
    pub(crate) message: &'a [u8],
    /// Its `code_secret`.
    pub(crate) secret: &'a [u8],
    /// Its `new_device`.
    pub(crate) new_device: &'a [u8],
}

/// Why a membership request is refused.
type Refused = (ErrorCode, LogCause);

/// The body of a request with a short code in a cipher suite without them, or whose form or operation is unknown or
/// left out (`membership-request.md` 3.5).
const NOT_SUPPORTED: Refused = (ErrorCode::NOT_SUPPORTED, LogCause::OperationNotSupported);
/// A body that does not follow the specification.
const MALFORMED: Refused = (ErrorCode::MALFORMED_REQUEST, LogCause::MalformedBody);

impl<'a> MembershipRequest<'a> {
    /// Reads the body of a request in a group of `suite`.
    pub(crate) fn read(body: &'a [u8], suite: CipherSuite) -> Result<Self, Refused> {
        let mut reader = Reader::new(body);
        match reader.u8().ok_or(NOT_SUPPORTED)? {
            OPERATION_CONVEY_CODE => match reader.u8().ok_or(NOT_SUPPORTED)? {
                FORM_DEVICE_CODE => DeviceCode::read(reader.rest(), suite).map(Self::DeviceCode).ok_or(MALFORMED),
                FORM_SHORT_CODE => {
                    let digits = suite.lengths().short_code_digits.ok_or(NOT_SUPPORTED)?;
                    let code = reader.rest();
                    if is_short_code(code, digits) { Ok(Self::ShortCode(code)) } else { Err(MALFORMED) }
                }
                _ => Err(NOT_SUPPORTED),
            },
            // A later version may add fields behind those of these three (7).
            OPERATION_ISSUE_CODE => Ok(Self::IssueCode),
            OPERATION_CODE_STATE => reader.exchange().map(Self::CodeState).ok_or(MALFORMED),
            OPERATION_LEAVE => Ok(Self::Leave),
            _ => Err(NOT_SUPPORTED),
        }
    }
}

/// Whether `code` is a short bootstrapping code in a cipher suite whose codes have `length` digits: that many
/// digits in ASCII, neither one digit repeated nor digits that run up or down (format 8.6).
fn is_short_code(code: &[u8], length: usize) -> bool {
    let first = code.first();
    code.len() == length
        && code.iter().all(u8::is_ascii_digit)
        && code.iter().any(|digit| Some(digit) != first)
        && !RUNNING_DIGITS.contains(&code)
}

/// The fields of a bootstrapping code of `kind` behind its header, if `message` is one as far as its header
/// says (format 3.2).
fn bootstrapping_code_fields(message: &[u8], kind: u8) -> Option<Reader<'_>> {
    let mut reader = Reader::new(message);
    let is_of_kind = reader.u8()? == OWN_MAJOR_VERSION && reader.u8().is_some() && reader.u8()? == kind;
    let length = usize::try_from(reader.u32()?).ok()?;
    (is_of_kind && length == reader.rest().len()).then_some(reader)
}

impl<'a> DeviceCode<'a> {
    /// Reads `message` as far as the protocol needs it; the logical device checks the rest.
    fn read(message: &'a [u8], suite: CipherSuite) -> Option<Self> {
        let mut fields = bootstrapping_code_fields(message, KIND_BOOTSTRAPPING_CODE_FROM_DEVICE)?;
        let secret = fields.bytes(CODE_SECRET_LENGTH)?;
        Some(Self { message, secret, new_device: fields.bytes(suite.lengths().hash)? })
    }
}

/// The length of a `BootstrappingCode` in a group of `suite` (format 8.1).
pub(crate) const fn issued_code_length(suite: CipherSuite) -> usize {
    /// Its header, `code_secret`, `cipher_suite` and `epoch`.
    const IN_EVERY_SUITE: usize = MESSAGE_HEADER_LENGTH + CODE_SECRET_LENGTH + 2 * size_of::<u16>();
    let lengths = suite.lengths();
    // The confirming key, the hash of the recovery key and the key reference of the host.
    let of_suite = lengths.owner_key.saturating_add(lengths.hash).saturating_add(lengths.hash);
    IN_EVERY_SUITE.saturating_add(of_suite)
}

/// Whether `message` is a `BootstrappingCode` as far as its header and its `code_secret`.
fn is_issued_code(message: &[u8]) -> bool {
    bootstrapping_code_fields(message, KIND_BOOTSTRAPPING_CODE)
        .is_some_and(|mut fields| fields.bytes(CODE_SECRET_LENGTH).is_some())
}

/// Whether `request`, the body of a request, conveys a short code.
pub(crate) fn conveys_short_code(request: &[u8]) -> bool {
    request.starts_with(&SHORT_CODE_REQUEST)
}

/// Why a device in the group of `suite`, which is the host if `is_host`, refuses a request by its body alone.
pub(crate) fn refused_request(body: &[u8], suite: Option<CipherSuite>, is_host: bool) -> Option<Refused> {
    let Some(suite) = suite.filter(|_| is_host) else { return Some((ErrorCode::NOT_SUPPORTED, LogCause::NotHost)) };
    MembershipRequest::read(body, suite).err()
}

/// Whether `body` can be the response to `request`, the body of a request of this device.
pub(crate) fn follows_request(request: &[u8], body: &[u8]) -> bool {
    match request.first() {
        Some(&OPERATION_ISSUE_CODE) => is_issued_code(body),
        Some(&OPERATION_CODE_STATE) => CodeState::read(body).is_some(),
        _ => body.is_empty(),
    }
}

impl ApplicationProtocols<'_> {
    /// Conveys `code`, the whole bootstrapping code that a new device showed or sent outside the bus, to the
    /// `host` of the group. The exchange ends with [`crate::Outcome::Response`] and an empty body once the host
    /// has opened the code; [`Self::request_code_state`] then tells what becomes of it.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHost`] for a group member that is not the host, so that a code goes to nobody else;
    /// [`Refusal::InvalidArgument`] for bytes that are no such code; why it was not sent.
    pub fn send_device_code<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
        code: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        let suite = device.group().cipher_suite.ok_or(Refusal::NotHost)?;
        if DeviceCode::read(code, suite).is_none() {
            return Err(Refusal::InvalidArgument);
        }
        self.begin_membership_exchange(
            device,
            now,
            host,
            ONE_PACKET,
            [&[OPERATION_CONVEY_CODE, FORM_DEVICE_CODE], code],
        )
    }

    /// Conveys the digits of a short bootstrapping code, in ASCII, to the `host` of the group; for the rest as
    /// [`Self::send_device_code`].
    ///
    /// The digits are erased once the exchange has an outcome or is given up, and [`Self::request_message`]
    /// does not give them out. The application does not keep them either: for another request a person
    /// enters them again, while [`Self::repeat_request`] sends another copy of this one
    /// (`membership-request.md` 4.4).
    ///
    /// # Errors
    ///
    /// As [`Self::send_device_code`]; [`Refusal::InvalidArgument`] for another number of digits than the cipher
    /// suite has, and for a number that is no short code, such as one digit repeated (format 8.6);
    /// [`Refusal::LogicalDevice`] with [`Status::NotInSuite`] in a cipher suite without short codes.
    pub fn send_short_code<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
        digits: &[u8],
    ) -> Result<ExchangeId, Refusal> {
        let suite = device.group().cipher_suite.ok_or(Refusal::NotHost)?;
        let length = suite.lengths().short_code_digits.ok_or(Refusal::LogicalDevice(Status::NotInSuite))?;
        if !is_short_code(digits, length) {
            return Err(Refusal::InvalidArgument);
        }
        self.begin_membership_exchange(device, now, host, ONE_PACKET, [&SHORT_CODE_REQUEST, digits])
    }

    /// Asks the `host` of the group for a bootstrapping code for a new device. The body of the response is the
    /// code, which the application passes to the new device outside the bus: it shows it to nobody but the
    /// person who asked for it, and erases it once it is no longer open (`membership-request.md` 3.2). The
    /// response has as many data packets as the definition of the protocol allows, 3 in the cipher suites
    /// 0x0003 and 0x0004.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHost`] for a group member that is not the host; why it was not sent.
    pub fn request_code<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
    ) -> Result<ExchangeId, Refusal> {
        let longest = self.form(MEMBERSHIP_REQUEST).map_or(0, |form| form.longest_response);
        self.begin_membership_exchange(device, now, host, longest, [&[OPERATION_ISSUE_CODE], &[]])
    }

    /// Asks the `host` of the group what has become of a code; `code` is the exchange of this device that
    /// conveyed or obtained it, also one whose response was lost. [`CodeState::read`] reads the body of the
    /// response. The application lengthens the time between questions as it does between copies.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHost`] for a group member that is not the host; why it was not sent.
    pub fn request_code_state<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
        code: ExchangeId,
    ) -> Result<ExchangeId, Refusal> {
        let mut body = [0; CODE_STATE_REQUEST_LENGTH];
        let fields = [OPERATION_CODE_STATE].into_iter().chain(code.boot_count.to_be_bytes());
        for (place, byte) in body.iter_mut().zip(fields.chain(code.exchange_number.to_be_bytes())) {
            *place = byte;
        }
        self.begin_membership_exchange(device, now, host, ONE_PACKET, [&body, &[]])
    }

    /// Tells the `host` that this device is leaving the group, which a person decides on it. Once the exchange
    /// ends with [`crate::Outcome::Response`], the host has recorded it, and the application deletes the
    /// records it stored for the logical device and the device key, and wipes it ([`cpb::device::Core::wipe`]). Until then the device is a group
    /// member (`membership-request.md` 5.1).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHost`] for a group member that is not the host; why it was not sent.
    pub fn send_leave<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
    ) -> Result<ExchangeId, Refusal> {
        self.begin_membership_exchange(device, now, host, ONE_PACKET, [&[OPERATION_LEAVE], &[]])
    }

    fn begin_membership_exchange<D: LogicalDevice>(
        &mut self,
        device: &mut D,
        now: u64,
        host: &KeyReference,
        max_response_length: u32,
        body: [&[u8]; 2],
    ) -> Result<ExchangeId, Refusal> {
        // A device whose session is not held is refused for that.
        if device.peer(host).is_some_and(|peer| !peer.link.is_host) {
            return Err(Refusal::NotHost);
        }
        self.begin_exchange_in_parts(device, now, host, MEMBERSHIP_REQUEST, max_response_length, body)
    }

    /// The request of Membership Request that waits for its answer under this name: its sender, its exchange
    /// and the most data packets of its response.
    pub(crate) fn held_membership_request(&self, request: RequestHandle) -> Option<HeldMembershipRequest> {
        let Incoming { sender, protocol, exchange, stage, .. } =
            self.tables.incoming.get(self.find_request(request)?)?.as_ref()?;
        let IncomingStage::Request { max_response_length, .. } = *stage else { return None };
        (*protocol == MEMBERSHIP_REQUEST).then_some(HeldMembershipRequest {
            sender: *sender,
            exchange: (*exchange)?,
            max_response_length,
        })
    }
}

/// What a membership request says beside its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldMembershipRequest {
    pub(crate) sender: KeyReference,
    pub(crate) exchange: ExchangeId,
    pub(crate) max_response_length: u32,
}
