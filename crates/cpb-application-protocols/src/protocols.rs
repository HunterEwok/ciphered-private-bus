// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application protocols a device uses. One definition decides three things, which thus cannot
//! disagree: what the device takes, the receive limit of the logical device
//! (`application-protocols.md` 7.3) and what the device description says (5.1).

use crate::limits::Limits;
use crate::membership_request::MEMBERSHIP_REQUEST;
use crate::object_transfer::OBJECT_TRANSFER;

/// The application protocol number of Echo.
pub const ECHO: u16 = 0x0001;
/// The application protocol number of Device Description.
pub const DEVICE_DESCRIPTION: u16 = 0x0002;
/// The application protocol number of Transfer Receipt.
pub const TRANSFER_RECEIPT: u16 = 0x0003;
/// `private_use_first`: the first application protocol number for private use.
pub const PRIVATE_USE_FIRST: u16 = 0xF000;
/// The longest `private_name`, in bytes.
pub const MAX_PRIVATE_NAME_LENGTH: usize = 255;
/// The application protocol number that is reserved.
const RESERVED_NUMBER: u16 = 0x0000;
/// Data packets of a message that fits in one.
pub(crate) const ONE_PACKET: u32 = 1;
/// The fewest parts of the name of a private protocol, which begins with a reversed domain name.
const MIN_NAME_PARTS: usize = 2;
/// What separates the parts of the name of a private protocol.
const NAME_SEPARATOR: char = '.';

/// The mode of a request (`application-protocols.md` 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestMode {
    /// Executing the request again changes nothing.
    Idempotent,
    /// The request has an effect that must not be repeated.
    AtMostOnce,
}

/// Tells the mode of a request from its body, as the specification of its protocol says
/// (`application-protocols.md` 3.10). A function `fn(&[u8]) -> Option<RequestMode>` is one.
pub trait ModeOfRequest {
    /// The mode of the request whose body begins with `first_part`, the part in packet 1, at most 1007
    /// bytes; `None` if it does not tell the mode, and the request is then answered with the error
    /// `malformed_request`.
    fn mode_of(&self, first_part: &[u8]) -> Option<RequestMode>;
}

impl<F: Fn(&[u8]) -> Option<RequestMode>> ModeOfRequest for F {
    fn mode_of(&self, first_part: &[u8]) -> Option<RequestMode> {
        self(first_part)
    }
}

/// Which mode the requests of a protocol have.
#[derive(Clone, Copy)]
pub enum RequestModes<'m> {
    /// Every request has this mode.
    All(RequestMode),
    /// The body tells the mode.
    ByBody(&'m (dyn ModeOfRequest + Sync)),
}

impl core::fmt::Debug for RequestModes<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::All(mode) => write!(formatter, "All({mode:?})"),
            Self::ByBody(_) => formatter.write_str("ByBody"),
        }
    }
}

/// Which notifications of a protocol a device takes (`application-protocols.md` 3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Notifications {
    /// None: the protocol defines none, or the device takes none.
    NotTaken,
    /// Every one, also one that has been taken before.
    Every {
        /// The longest, in data packets.
        longest: u32,
    },
    /// Each one once: a copy of one already taken is discarded.
    OnceEach {
        /// The longest, in data packets.
        longest: u32,
    },
}

impl Notifications {
    /// The longest notification the device takes, 0 if none.
    pub(crate) const fn longest(self) -> u32 {
        match self {
            Self::NotTaken => 0,
            Self::Every { longest } | Self::OnceEach { longest } => longest,
        }
    }
}

/// How a protocol uses Request and Response.
#[derive(Clone, Copy, Debug)]
pub struct RequestResponse<'m> {
    /// The longest request the device takes, in data packets; 0 if it answers none.
    pub longest_request: u32,
    /// The largest `max_response_length` the device sends in a request; 0 if it sends none.
    pub longest_response: u32,
    /// The mode of the requests.
    pub modes: RequestModes<'m>,
    /// The notifications the device takes.
    pub notifications: Notifications,
}

/// What the transfers of a protocol carry.
#[derive(Clone, Copy, Debug)]
pub enum Form<'m> {
    /// Messages of Request and Response, version 1.
    RequestResponse(RequestResponse<'m>),
    /// Anything else: the application reads the events of these transfers itself.
    Other {
        /// The longest transfer the device takes, in data packets.
        longest_transfer: u32,
    },
}

/// One application protocol of the device.
#[derive(Clone, Copy, Debug)]
pub struct ProtocolDefinition<'m> {
    /// Its application protocol number.
    pub number: u16,
    /// For a number for private use, its name, such as `com.example.lamp`; otherwise empty.
    pub private_name: &'m str,
    /// What its transfers carry.
    pub form: Form<'m>,
}

impl ProtocolDefinition<'_> {
    /// Echo; `answers` says whether the device answers it, and it can send echo requests in either
    /// case (`application-protocols.md` 4).
    #[must_use]
    pub const fn echo(answers: bool) -> Self {
        Self::one_packet_requests(ECHO, answers)
    }

    /// Device Description; `answers` says whether the device answers requests for its description,
    /// `notifications` which descriptions it takes unasked, and `longest_response` the most data
    /// packets it takes in a response (`application-protocols.md` 5).
    #[must_use]
    pub const fn device_description(answers: bool, notifications: Notifications, longest_response: u32) -> Self {
        Self {
            number: DEVICE_DESCRIPTION,
            private_name: "",
            form: Form::RequestResponse(RequestResponse {
                longest_request: if answers { ONE_PACKET } else { 0 },
                longest_response,
                modes: RequestModes::All(RequestMode::Idempotent),
                notifications,
            }),
        }
    }

    /// Transfer Receipt; `answers` says whether the device answers, and it can ask in either case
    /// (`application-protocols.md` 6).
    #[must_use]
    pub const fn transfer_receipt(answers: bool) -> Self {
        Self::one_packet_requests(TRANSFER_RECEIPT, answers)
    }

    const fn one_packet_requests(number: u16, answers: bool) -> Self {
        Self {
            number,
            private_name: "",
            form: Form::RequestResponse(RequestResponse {
                longest_request: if answers { ONE_PACKET } else { 0 },
                longest_response: ONE_PACKET,
                modes: RequestModes::All(RequestMode::Idempotent),
                notifications: Notifications::NotTaken,
            }),
        }
    }

    /// The longest message the device takes from a device that begins the exchange: a request or a
    /// notification, or a transfer of another form. 0 if it takes none.
    pub(crate) fn longest_taken(&self) -> u32 {
        match self.form {
            Form::RequestResponse(form) => form.longest_request.max(form.notifications.longest()),
            Form::Other { longest_transfer } => longest_transfer,
        }
    }

    /// The receive limit of the protocol: also a response has to be taken
    /// (`application-protocols.md` 7.3).
    pub(crate) fn receive_limit(&self) -> u32 {
        match self.form {
            Form::RequestResponse(form) => self.longest_taken().max(form.longest_response),
            Form::Other { longest_transfer } => longest_transfer,
        }
    }

    /// The longest message that needs a place for incoming messages; 0 if none does. Requests of the
    /// standard protocols are answered at once, and an answer of one packet lies in the place of its
    /// request. Only the host needs a place for a membership request, and a device can become the host later.
    fn longest_put_together(&self, form: &RequestResponse<'_>) -> u32 {
        let request =
            if is_standard(self.number) || self.number == MEMBERSHIP_REQUEST { 0 } else { form.longest_request };
        let response = if form.longest_response > ONE_PACKET { form.longest_response } else { 0 };
        request.max(response).max(form.notifications.longest())
    }

    /// Whether the definition agrees with the specification and with the memory of `limits`.
    pub(crate) fn is_valid(&self, limits: &Limits) -> bool {
        let name_is_valid = if self.number >= PRIVATE_USE_FIRST {
            is_name_of_own_protocol(self.private_name)
        } else {
            self.private_name.is_empty()
        };
        let form_is_valid = match (self.number, self.form) {
            (RESERVED_NUMBER, _) | (ECHO..=MEMBERSHIP_REQUEST, Form::Other { .. }) => false,
            // The standard protocols have idempotent requests of one packet; two of them have only
            // such responses too, and no notifications.
            (ECHO | TRANSFER_RECEIPT, Form::RequestResponse(form))
                if form.longest_response > ONE_PACKET || form.notifications != Notifications::NotTaken =>
            {
                false
            }
            (ECHO..=TRANSFER_RECEIPT, Form::RequestResponse(form))
                if form.longest_request > ONE_PACKET
                    || !matches!(form.modes, RequestModes::All(RequestMode::Idempotent)) =>
            {
                false
            }
            // Its requests are idempotent and have one packet, and it has no notifications.
            (OBJECT_TRANSFER, Form::RequestResponse(form))
                if form.longest_request > ONE_PACKET
                    || form.notifications != Notifications::NotTaken
                    || !matches!(form.modes, RequestModes::All(RequestMode::Idempotent)) =>
            {
                false
            }
            // Its body tells the mode, its requests have one packet, and it has no notifications.
            (MEMBERSHIP_REQUEST, Form::RequestResponse(form))
                if form.longest_request != ONE_PACKET
                    || form.notifications != Notifications::NotTaken
                    || !matches!(form.modes, RequestModes::ByBody(_)) =>
            {
                false
            }
            (_, Form::RequestResponse(form)) => {
                // Every message of the form has to fit in the memory where it is put together.
                let puts_together = self.longest_put_together(&form) > 0;
                let has_place = limits.max_incoming_messages > 0 && limits.max_messages_per_sender > 0;
                // Every request has to have at least an error for an answer, which has one packet.
                let answers = form.longest_request > 0;
                let has_answer = limits.max_outgoing_messages > 0 && limits.longest_message_sent >= ONE_PACKET;
                self.receive_limit() <= limits.longest_message_taken
                    && (!puts_together || has_place)
                    && (!answers || has_answer)
            }
            (_, Form::Other { .. }) => true,
        };
        name_is_valid && form_is_valid
    }
}

/// Whether `protocol` is one of this crate that it answers itself, and whose messages the application
/// does not see.
pub(crate) const fn is_standard(protocol: u16) -> bool {
    matches!(protocol, ECHO..=TRANSFER_RECEIPT)
}

/// Whether `protocol` is one of this crate, which has functions of its own for each message: no other
/// message of it is sent.
pub(crate) const fn has_own_functions(protocol: u16) -> bool {
    is_standard(protocol) || matches!(protocol, OBJECT_TRANSFER | MEMBERSHIP_REQUEST)
}

/// Whether every byte of `name` is one that a `private_name` may have (`application-protocols.md`
/// 5.1).
pub(crate) fn has_name_characters(name: &[u8]) -> bool {
    name.iter().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

/// Whether `name` can be the name of a private protocol of this device: it begins with a reversed
/// domain name, so it has at least two parts, and none is empty.
pub(crate) fn is_name_of_own_protocol(name: &str) -> bool {
    name.len() <= MAX_PRIVATE_NAME_LENGTH
        && has_name_characters(name.as_bytes())
        && name.split(NAME_SEPARATOR).count() >= MIN_NAME_PARTS
        && name.split(NAME_SEPARATOR).all(|part| !part.is_empty())
}
