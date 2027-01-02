// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the protocols tell the application.

use cpb::device::log::KeyReference;

use crate::description::DeviceDescription;
use crate::message::{ErrorCode, ExchangeId, Execution};
use crate::protocols::RequestMode;
use crate::receipt::TransferReceipt;
use crate::refusal::Cause;

/// Whose an event of the logical device was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[must_use = "an event that is for the application is lost if nothing looks at it"]
pub enum Handled {
    /// It was one of a message of the protocols; there is nothing left to do with it.
    Taken,
    /// It is for the application. An event of an outgoing transfer that the application did not open
    /// itself can be ignored.
    ForApplication,
}

/// Names a request that the application executes, until it is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestHandle(pub(crate) u64);

impl RequestHandle {
    /// The name with this value, for a program that keeps names as numbers. One that names no request
    /// is refused where it is used.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Its value.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// How an exchange ended (`application-protocols.md` 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// The body of the response. The application checks that it follows the specification of its
    /// protocol. For [`crate::OBJECT_TRANSFER`] that is done, and [`crate::ObjectReading::take`] or
    /// [`crate::OfferAnswer::read`] reads it: bytes of a range are not the object. For
    /// [`crate::MEMBERSHIP_REQUEST`] it is done too; [`crate::CodeState::read`] reads a code state.
    Response(&'a [u8]),
    /// Echo: the other device returned the data.
    Echo {
        /// The time from the request to the response, by the clock of the application; none if there
        /// was more than one copy, since the response does not tell which one it answers.
        round_trip_time: Option<u64>,
    },
    /// The description of the other device.
    Description(DeviceDescription<'a>),
    /// What the receiver of a transfer knows of it.
    Receipt(TransferReceipt),
    /// The responder answered with an error.
    Error {
        /// The code, by which the application decides.
        code: ErrorCode,
        /// Whether the request was executed. For a code that the specification of the protocol
        /// assigns, that specification says it.
        execution: Execution,
        /// Text of the other device for a log only; nothing may be decided by it. Empty if there is
        /// none, or it is too long or not UTF-8.
        diagnostic: &'a str,
    },
    /// The answer breaks the specification; the request may have been executed.
    NotUnderstood,
}

/// What happened. The bytes of an event are lent until the next call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolEvent<'a> {
    /// An exchange of this device ended.
    ExchangeEnded {
        /// The exchange.
        exchange: ExchangeId,
        /// The responder.
        device: KeyReference,
        /// The application protocol.
        protocol: u16,
        /// How it ended.
        outcome: Outcome<'a>,
        /// What the logical device reported last while the exchange was open.
        cause: Option<Cause>,
    },
    /// Another device sent a request. The application executes it and answers with
    /// [`crate::ApplicationProtocols::send_response`] or
    /// [`crate::ApplicationProtocols::send_error`]; until then the request keeps its places.
    ///
    /// What a request of [`crate::OBJECT_TRANSFER`] asks and how it is answered says
    /// [`crate::ApplicationProtocols::object_request`]. An offer is answered before the next call of
    /// [`crate::ApplicationProtocols::advance`], which declines it otherwise: if a person decides, the
    /// application answers [`crate::OfferAnswer::Noted`] at once.
    ///
    /// A request of [`crate::MEMBERSHIP_REQUEST`] comes only to the host, and
    /// [`crate::MembershipHost::take_request`] executes and answers it. Its body may hold the secret of a
    /// bootstrapping code.
    Request {
        /// The name of the request for the answer.
        request: RequestHandle,
        /// The requester.
        device: KeyReference,
        /// The application protocol.
        protocol: u16,
        /// The exchange.
        exchange: ExchangeId,
        /// The mode of the request. Of the mode at most once this is the only event for all copies.
        mode: RequestMode,
        /// The most data packets the requester takes in the response.
        max_response_length: u32,
        /// The body, also from [`crate::ApplicationProtocols::request_body`] later on.
        body: &'a [u8],
    },
    /// Another device sent a notification.
    Notification {
        /// Its sender.
        device: KeyReference,
        /// The application protocol.
        protocol: u16,
        /// Its identifier.
        exchange: ExchangeId,
        /// The body.
        body: &'a [u8],
    },
    /// Another device sent its description without being asked.
    Description {
        /// Its sender.
        device: KeyReference,
        /// The identifier of the notification.
        exchange: ExchangeId,
        /// What it says of itself.
        description: DeviceDescription<'a>,
    },
}

/// What is known of an exchange that the application stopped waiting for: its outcome is unknown,
/// and the request may have been executed (`application-protocols.md` 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unknown {
    /// Copies sent, those before a restart not counted.
    pub copies: u32,
    /// What the logical device reported last while the exchange was open.
    pub cause: Option<Cause>,
}
