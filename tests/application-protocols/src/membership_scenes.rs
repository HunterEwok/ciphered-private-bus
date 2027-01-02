// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The scenes the tests of docs/spec/membership-request.md share: a host with the library, group members of another
//! maker or with the library that send it membership requests, and new devices.

use cpb_application_protocols_sys::{cpb_code_means, cpb_protocols_status};
use cpb_conformance::Failure;
use cpb_conformance::catalog::{self, SHORT_CODE_WINDOW_SECONDS, remove_member};
use cpb_conformance::group::{admit_held_devices, new_device, reported, step_ok};
use cpb_conformance::short_codes::SESPAKE_SUITE;
use cpb_simulator::Participant;
use cpb_simulator::commands::AdmissionRequest;
use cpb_simulator::device::Device;
use cpb_sys::{CPB_MAX_SHORT_CODE_FAILURES, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_event_kind};

use crate::membership::{MEMBERSHIP_REQUEST, MembershipBody, form};
use crate::membership_calls::read_code_note;
use crate::messages::{ExchangeId, Message, Request};
use crate::protocols::{Ended, HostSetup, MembershipSetup, Setup};
use crate::scenes::{ANSWERER, ASKER, THIRD, told};
use crate::stand::{OK, Stand, everything, suite_of_the_run};

/// The member that sends the requests.
pub const REQUESTER: usize = ASKER;
/// The host.
pub const HOST: usize = ANSWERER;
/// Another group member.
pub const OTHER: usize = THIRD;
/// How long the codes of the tests stay open, in seconds.
pub const CODE_SECONDS: u32 = 600;
/// The display name the new devices of the tests propose.
pub const NEW_NAME: &[u8] = b"new device";
/// The data packets of an issued code where its signatures are long, and elsewhere (membership-request.md 6.2).
const LONG_CODE_PACKETS: u32 = 3;
const SHORT_CODE_PACKETS: u32 = 1;

/// The digits of a short code in the cipher suite of the run; none if it has no short codes.
///
/// # Errors
///
/// The library does not support the suite, or has codes longer than an address.
pub fn short_code_digits() -> Result<Option<usize>, Failure> {
    let digits = catalog::short_code_digits(suite_of_the_run()?);
    let digits = usize::try_from(digits).map_err(|error| error.to_string())?;
    Ok((digits > 0).then_some(digits))
}

/// The data packets of the response to a request for a code in the cipher suite of the run.
///
/// # Errors
///
/// The library does not support the suite.
pub fn issued_code_packets() -> Result<u32, Failure> {
    let long = [
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING,
        cpb_cipher_suite::CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384,
    ];
    Ok(if long.contains(&suite_of_the_run()?) { LONG_CODE_PACKETS } else { SHORT_CODE_PACKETS })
}

/// A host with room for more than most tests need.
#[must_use]
pub const fn roomy_host() -> HostSetup {
    HostSetup {
        max_members: 8,
        code_seconds: CODE_SECONDS,
        suspends_leaving_members: false,
        max_bootstrapping_codes: 4,
        max_admission_requests: 8,
        told_admission_requests: None,
        passes_events_twice: false,
    }
}

/// The protocols of the host.
#[must_use]
pub fn as_host(host: HostSetup) -> Setup {
    Setup { membership: Some(MembershipSetup { longest_response: 0, host: Some(host) }), ..everything() }
}

/// The protocols of a group member that sends membership requests.
///
/// # Errors
///
/// The library does not support the suite of the run.
pub fn as_requester() -> Result<Setup, Failure> {
    let longest_response = issued_code_packets()?;
    Ok(Setup { membership: Some(MembershipSetup { longest_response, host: None }), ..everything() })
}

/// What a new device needs to begin with a code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewCode {
    /// The whole code of the device or of the host.
    Whole(Vec<u8>),
    /// The digits, whose registration the device holds.
    Digits(String),
}

impl NewCode {
    /// The request that conveys it.
    #[must_use]
    pub fn conveyed(&self) -> MembershipBody {
        match self {
            Self::Whole(code) => MembershipBody::device_code(code),
            Self::Digits(digits) => MembershipBody::short_code(digits),
        }
    }
}

/// How the new devices of a test show their codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    /// As a whole code.
    Device,
    /// As digits.
    Short,
}

/// The kinds of codes that the cipher suite of the run has.
///
/// # Errors
///
/// The library does not support the suite.
pub fn code_kinds() -> Result<Vec<CodeKind>, Failure> {
    let digits = short_code_digits()?;
    Ok([Some(CodeKind::Device), digits.map(|_| CodeKind::Short)].into_iter().flatten().collect())
}

/// Digits that differ from `digits` and are a short code as well.
#[must_use]
pub fn other_digits(digits: &str) -> String {
    // The first digit changes and the second stays another than it, so the digits are no run of equal ones, and with the
    // last two equal they are in no order.
    let first = if digits.starts_with('7') { '5' } else { '7' };
    let middle = digits.get(1..digits.len().saturating_sub(2)).unwrap_or_default();
    format!("{first}{middle}00")
}

/// A group whose host runs the library, with group members that send it membership requests.
#[derive(Debug)]
pub struct Scene {
    /// The group.
    pub stand: Stand,
    /// The member that the requests go to: the host, or after a change of the host another.
    pub asked: usize,
    test: String,
    /// The last exchange number that a member of another maker used.
    last_number: u32,
}

impl Scene {
    /// A host and two group members of another maker, whose requests the application of the host allows.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn plain(test: &str, seed: u64, host: HostSetup) -> Result<Self, Failure> {
        let mut scene = Self::with(test, seed, Some(as_host(host)), vec![None, None])?;
        scene.allow_everybody()?;
        Ok(scene)
    }

    /// A host with `host`, or without it one of another maker, and the members of `setups`, of whom the host allows nothing
    /// yet.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn with(test: &str, seed: u64, host: Option<Setup>, setups: Vec<Option<Setup>>) -> Result<Self, Failure> {
        let stand = Stand::hosting(test, seed, host, setups)?;
        Ok(Self { stand, asked: HOST, test: test.to_owned(), last_number: 0 })
    }

    /// The application of the host lets the two members of most tests convey codes and obtain them.
    ///
    /// # Errors
    ///
    /// The library refused.
    pub fn allow_everybody(&mut self) -> Result<(), Failure> {
        for member in [REQUESTER, OTHER] {
            let member = self.stand.reference(member)?;
            self.stand.allow(HOST, &member, true, true)?;
        }
        Ok(())
    }

    /// A host of another maker and a group member that sends it membership requests with the library.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn asking(test: &str, seed: u64) -> Result<Self, Failure> {
        Self::with(test, seed, None, vec![Some(as_requester()?)])
    }

    /// A host and a group member with the library, which the host lets bring devices.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn both(test: &str, seed: u64, host: HostSetup) -> Result<Self, Failure> {
        let mut scene = Self::with(test, seed, Some(as_host(host)), vec![Some(as_requester()?), None])?;
        scene.allow_everybody()?;
        Ok(scene)
    }

    /// The requester with the library sends a request of the document; it stays in flight.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn calls(&mut self, body: &MembershipBody) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let places = (REQUESTER, self.asked);
        match body {
            MembershipBody::Convey { form: form::SHORT_CODE, code } => self.stand.send_short_code(places, code),
            MembershipBody::Convey { code, .. } => self.stand.send_device_code(places, code),
            MembershipBody::Issue => self.stand.request_code(places),
            MembershipBody::State(exchange) => self.stand.request_code_state(places, *exchange),
            MembershipBody::Leave => self.stand.send_leave(places),
        }
    }

    /// As `calls`, for a request that the library has to take; gives its outcome once the network is quiet.
    ///
    /// # Errors
    ///
    /// The library refused it.
    pub fn calls_and_waits(&mut self, body: &MembershipBody) -> Result<(ExchangeId, Option<Ended>), Failure> {
        let exchange = self.has_called(body)?;
        self.stand.settle()?;
        Ok((exchange, self.stand.outcome(REQUESTER, exchange)?))
    }

    /// As `calls`, for a request that the library has to take.
    ///
    /// # Errors
    ///
    /// The library refused it.
    pub fn has_called(&mut self, body: &MembershipBody) -> Result<ExchangeId, Failure> {
        let (status, exchange) = self.calls(body)?;
        self.stand.sent("the call of a membership request", status)?;
        Ok(exchange)
    }

    /// The next request of a member of another maker with these bytes for a body.
    ///
    /// # Errors
    ///
    /// A core has no power.
    pub fn request_of(&mut self, from: usize, body: &[u8]) -> Result<Request, Failure> {
        self.last_number = self.last_number.saturating_add(1);
        self.stand.plain_request(from, self.asked, self.last_number, issued_code_packets()?, body)
    }

    /// Sends a request and takes what comes back until the network is quiet.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn sends(&mut self, from: usize, request: &Request) -> Result<Vec<Message>, Failure> {
        self.stand.plain_message(from, self.asked, MEMBERSHIP_REQUEST, &Message::Request(request.clone()))?;
        self.stand.plain_messages(from)
    }

    /// A member of another maker sends a request with these bytes: its exchange and the answers.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn asks_in_bytes(&mut self, from: usize, body: &[u8]) -> Result<(ExchangeId, Vec<Message>), Failure> {
        let request = self.request_of(from, body)?;
        Ok((request.exchange, self.sends(from, &request)?))
    }

    /// As `asks_in_bytes`, for a request of the document.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn asks(&mut self, from: usize, body: &MembershipBody) -> Result<(ExchangeId, Vec<Message>), Failure> {
        self.asks_in_bytes(from, &body.write())
    }

    /// As `asks`, checking that the one answer is the error with `code`.
    ///
    /// # Errors
    ///
    /// It is not.
    pub fn is_refused(
        &mut self,
        (rows, section): (&[&str], &str),
        from: usize,
        body: &[u8],
        code: u16,
    ) -> Result<ExchangeId, Failure> {
        let (exchange, answers) = self.asks_in_bytes(from, body)?;
        self.stand.check_membership(
            rows,
            section,
            &format!("the request {} gets the error {code:#06x}", crate::messages::hex(body)),
            &told(&answers),
            crate::scenes::code_of(&answers) == Some(code),
        )?;
        Ok(exchange)
    }

    /// As `asks`, checking that the one answer is the empty response of `convey_code` and `leave`.
    ///
    /// # Errors
    ///
    /// It is not.
    pub fn is_taken(
        &mut self,
        (rows, section): (&[&str], &str),
        from: usize,
        body: &MembershipBody,
    ) -> Result<ExchangeId, Failure> {
        let (exchange, answers) = self.asks(from, body)?;
        self.stand.check_membership(
            rows,
            section,
            "the response has an empty body",
            &told(&answers),
            answers == [Message::response(exchange, &[])],
        )?;
        Ok(exchange)
    }

    /// A member asks for a code: its exchange and the code.
    ///
    /// # Errors
    ///
    /// No code came.
    pub fn is_issued(&mut self, rows: &[&str], from: usize) -> Result<(ExchangeId, NewCode), Failure> {
        let (exchange, answers) = self.asks(from, &MembershipBody::Issue)?;
        let code = match answers.as_slice() {
            [Message::Response { exchange: answered, body }] if *answered == exchange => body.clone(),
            _ => Vec::new(),
        };
        self.stand.check_membership(
            rows,
            "3.2",
            "the response is a bootstrapping code",
            &told(&answers),
            !code.is_empty(),
        )?;
        Ok((exchange, NewCode::Whole(code)))
    }

    /// What the host says of the code of an exchange: the one byte of the response to `code_state`.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn state_of(&mut self, from: usize, code: ExchangeId) -> Result<Option<u8>, Failure> {
        let (exchange, answers) = self.asks(from, &MembershipBody::State(code))?;
        Ok(match answers.as_slice() {
            [Message::Response { exchange: answered, body }] if *answered == exchange => match body.as_slice() {
                [state] => Some(*state),
                _ => None,
            },
            _ => None,
        })
    }

    /// Checks that the host says one of `allowed` of the code of an exchange.
    ///
    /// # Errors
    ///
    /// It does not.
    pub fn is_in_state(
        &mut self,
        (rows, section): (&[&str], &str),
        from: usize,
        code: ExchangeId,
        allowed: &[u8],
    ) -> Result<(), Failure> {
        let state = self.state_of(from, code)?;
        self.stand.check_membership(
            rows,
            section,
            &format!("the state of the code of {code} is one of {allowed:02x?}"),
            &format!("{state:02x?}"),
            state.is_some_and(|state| allowed.contains(&state)),
        )
    }

    /// Makes a new device in the cipher suite of the group.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn new_device(&mut self) -> Result<usize, Failure> {
        new_device(&mut self.stand.world, &self.test, "new device", suite_of_the_run()?)
    }

    /// A new device shows a code of the kind.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn shows(&mut self, device: usize, kind: CodeKind) -> Result<NewCode, Failure> {
        let (call, code) = match kind {
            CodeKind::Device => {
                let (call, code) = self.stand.world.issue_device_bootstrapping_code(device)?;
                (call, NewCode::Whole(code))
            }
            CodeKind::Short => {
                let (call, digits) = self.stand.world.issue_short_code(device, CPB_MIN_PBKDF_ITERATIONS)?;
                (call, NewCode::Digits(digits))
            }
        };
        step_ok(&self.stand.world, &self.test, "api.md 7.2, 7.3", call)?;
        Ok(code)
    }

    /// A new device and a code of the kind that it shows.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn device_with_code(&mut self, kind: CodeKind) -> Result<(usize, NewCode), Failure> {
        let device = self.new_device()?;
        Ok((device, self.shows(device, kind)?))
    }

    /// A new device begins with a code, and the network settles.
    ///
    /// # Errors
    ///
    /// The core of the new device refused the code.
    pub fn begins(&mut self, device: usize, code: &NewCode) -> Result<(), Failure> {
        let call = match code {
            NewCode::Whole(code) => self.stand.world.start_bootstrapping(device, code, NEW_NAME)?,
            NewCode::Digits(_) => {
                self.stand.world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, NEW_NAME)?
            }
        };
        step_ok(&self.stand.world, &self.test, "api.md 7.2, 7.3", call)?;
        self.stand.settle()
    }

    /// As `begins`: whether the new device was bootstrapped.
    ///
    /// # Errors
    ///
    /// The core of the new device refused the code.
    pub fn bootstraps(&mut self, device: usize, code: &NewCode) -> Result<bool, Failure> {
        let mark = self.stand.world.mark();
        self.begins(device, code)?;
        let bootstrapped =
            reported(&self.stand.world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_BOOTSTRAPPED);
        if !bootstrapped && matches!(code, NewCode::Digits(_)) {
            // Its attempts would count against the code of the next device.
            let _ = self.stand.world.close_short_code_window(device)?;
            self.stand.settle()?;
        }
        Ok(bootstrapped)
    }

    /// Checks whether a new device comes in with a code: that the host has it open, or not.
    ///
    /// # Errors
    ///
    /// It is the other way.
    pub fn opens(
        &mut self,
        (rows, section): (&[&str], &str),
        device: usize,
        code: &NewCode,
        open: bool,
    ) -> Result<(), Failure> {
        let bootstrapped = self.bootstraps(device, code)?;
        self.stand.check_membership(
            rows,
            section,
            if open { "the host bootstraps the new device" } else { "the host bootstraps no device with this code" },
            &format!("the new device was bootstrapped: {bootstrapped}"),
            bootstrapped == open,
        )
    }

    /// A member conveys a code of the kind, and a new device is bootstrapped with it: the exchange and the device.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn brings(&mut self, from: usize, kind: CodeKind) -> Result<(ExchangeId, usize), Failure> {
        let (device, code) = self.device_with_code(kind)?;
        let exchange = self.is_taken((&[], "3.1"), from, &code.conveyed())?;
        self.opens((&[], "3.1"), device, &code, true)?;
        Ok((exchange, device))
    }

    /// The attempts of a new device after which the host closes a short code whose digits are wrong (format 8.6).
    ///
    /// # Errors
    ///
    /// The library does not support the suite of the run.
    pub fn attempts_that_close() -> Result<u32, Failure> {
        /// The attempt that SESPAKE refuses by its count of attempts in a row.
        const FIRST_REFUSED_BY_ITS_COUNT: u32 = cpb_sys::CPB_MAX_SHORT_CODE_FAILURES_IN_A_ROW + 1;
        let counted_in_a_row = suite_of_the_run()? == SESPAKE_SUITE;
        Ok(if counted_in_a_row { FIRST_REFUSED_BY_ITS_COUNT } else { CPB_MAX_SHORT_CODE_FAILURES })
    }

    /// A new device tries with its own digits while the host holds others, one window for each attempt.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface.
    pub fn fails_attempts(&mut self, device: usize, attempts: u32) -> Result<(), Failure> {
        for _ in 0..attempts {
            let _ = self.stand.world.open_short_code_window(device, SHORT_CODE_WINDOW_SECONDS, NEW_NAME)?;
            self.stand.settle()?;
            let _ = self.stand.world.close_short_code_window(device)?;
        }
        self.stand.settle()
    }

    /// The admission requests that the core of the host holds.
    ///
    /// # Errors
    ///
    /// The host has no power.
    pub fn admission_requests(&mut self) -> Result<Vec<AdmissionRequest>, Failure> {
        let host = self.stand.group.host.device;
        Ok(self.stand.world.admission_requests(host)?.1)
    }

    /// The admission request of a new device.
    ///
    /// # Errors
    ///
    /// The host holds none.
    pub fn admission_request_of(&mut self, device: usize) -> Result<AdmissionRequest, Failure> {
        let reference = self.stand.world.key_reference_of(device)?;
        let request = self.admission_requests()?.into_iter().find(|request| request.device == reference);
        request.ok_or_else(|| Failure::from("the host holds no admission request of the new device"))
    }

    /// The group owner admits every new device that waits.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn admits(&mut self) -> Result<(), Failure> {
        admit_held_devices(&mut self.stand.world, &self.test, &mut self.stand.group)?;
        Ok(())
    }

    /// The group owner refuses a new device.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn refuses(&mut self, device: usize) -> Result<(), Failure> {
        let request = self.admission_request_of(device)?;
        let host = self.stand.group.host.device;
        let call = self.stand.world.drop_admission_request(host, &request.code_number)?;
        step_ok(&self.stand.world, &self.test, "api.md 8.3", call)?;
        self.stand.settle()
    }

    /// The group owner removes a group member.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn removes(&mut self, party: usize) -> Result<(), Failure> {
        let reference = self.stand.reference(party)?;
        let found = self.stand.group.members.iter().find(|member| member.reference == reference).cloned();
        let member = found.ok_or("the group has no such member")?;
        remove_member(&mut self.stand.world, &self.test, &mut self.stand.group, &member)
    }

    /// The time passes, in seconds.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface.
    pub fn passes(&mut self, seconds: u32) -> Result<(), Failure> {
        /// Milliseconds in a second.
        const MILLISECONDS: u64 = 1000;
        let until = self.stand.world.now.saturating_add(u64::from(seconds).saturating_mul(MILLISECONDS));
        for position in 0..self.stand.world.devices.len() {
            if self.stand.world.devices.get(position).is_some_and(Device::is_powered) {
                self.stand.world.tell_time(position, until)?;
            }
        }
        self.stand.settle()
    }

    /// What the admission request of a new device says of who brought its code: the group member and the means, or none
    /// if its note names nobody.
    ///
    /// # Errors
    ///
    /// The host holds no admission request of the device, or the library gave another status.
    pub fn origin_of(&mut self, device: usize) -> Result<Option<(Vec<u8>, cpb_code_means)>, Failure> {
        type Status = cpb_protocols_status;
        let request = self.admission_request_of(device)?;
        match read_code_note(&request.code_note)? {
            (OK, member, means) => Ok(Some((member, means))),
            (Status::CPB_PROTOCOLS_STATUS_EMPTY, ..) => Ok(None),
            (other, ..) => Err(Failure::from(format!("cpb_read_code_note returned {other:?}"))),
        }
    }

    /// A person enters the code of a new device on the host, whose application keeps `note` with it.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn a_person_enters(&mut self, code: &NewCode, note: &[u8]) -> Result<(), Failure> {
        let host = self.stand.group.host.device;
        let world = &mut self.stand.world;
        let (call, opened) = match code {
            NewCode::Whole(code) => world.accept_bootstrapping_code(host, CODE_SECONDS, code)?,
            NewCode::Digits(digits) => world.enter_short_code(host, CODE_SECONDS, digits)?,
        };
        step_ok(world, &self.test, "api.md 7.2, 7.3", call)?;
        if !note.is_empty() {
            let call = world.set_code_note(host, opened.code_id, note)?;
            step_ok(world, &self.test, "api.md 7.2", call)?;
        }
        Ok(())
    }

    /// A person closes the code that the host opened last.
    ///
    /// # Errors
    ///
    /// The host holds none of the numbers that a code of a test has.
    pub fn a_person_closes_the_last_code(&mut self) -> Result<u32, Failure> {
        /// The application learns the number of a code that the library opened only from the event of its end, so the
        /// numbers are tried from the highest that a test reaches.
        const HIGHEST_NUMBER: u32 = 64;
        let host = self.stand.group.host.device;
        for number in (0..=HIGHEST_NUMBER).rev() {
            if self.stand.world.revoke_bootstrapping_code(host, number)?.is_ok() {
                self.stand.settle()?;
                return Ok(number);
            }
        }
        Err(Failure::from("the host holds no code open"))
    }

    /// The name of the test, for the helpers of other packages.
    #[must_use]
    pub fn test(&self) -> String {
        self.test.clone()
    }
}
