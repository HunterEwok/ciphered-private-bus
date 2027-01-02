// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The calls of Membership Request in `include/cpb_application_protocols.h`, and the application of the
//! host: it gives each request to the library, stores the records the library gives, and keeps the notices for the
//! group owner.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use cpb_application_protocols_sys::{
    self as sys, CPB_MAX_MEMBERSHIP_RECORD_LENGTH, cpb_code_means, cpb_code_origin, cpb_code_state, cpb_exchange_id,
    cpb_membership_host, cpb_membership_host_config, cpb_membership_notice, cpb_membership_notice_kind, cpb_protocols,
    cpb_protocols_status,
};
use cpb_conformance::Failure;
use cpb_simulator::device::{Layer, struct_size};
use cpb_simulator::flow::MOST_OUTPUTS_BEFORE_QUIET;
use cpb_simulator::interface::{Violation, key_reference_bytes};
use cpb_simulator::memory::Memory;
use cpb_sys::{cpb_core, cpb_event, cpb_key_reference};

use crate::membership::MEMBERSHIP_REQUEST;
use crate::messages::ExchangeId;
use crate::protocols::{Detail, HostSetup, Offered, Protocols, ProtocolsEvent};
use crate::stand::{OK, Stand, key_reference, pointer_to};

type Status = cpb_protocols_status;

/// A record that the host gave out: the key reference of its group member and its bytes, none if it is to be deleted.
pub type Given = (Vec<u8>, Vec<u8>);

/// The records of the host, each under the key reference of its group member.
pub type Records = BTreeMap<Vec<u8>, Vec<u8>>;

/// What the nonvolatile memory of the host does with a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storing {
    /// It stores it at once.
    Stores,
    /// It fails.
    Fails,
    /// It waits until the test answers it with `answer_records`.
    Waits,
}

/// Something to show the group owner: what it says and of which group member.
pub type Notice = (cpb_membership_notice_kind, Vec<u8>);

/// The host of Membership Request and what its application keeps.
#[derive(Debug)]
struct Inner {
    object: *mut cpb_membership_host,
    core: *mut cpb_core,
    memory: Memory,
    /// The time of the last call.
    now: u64,
    records: Records,
    storing: Storing,
    /// The records given out and not answered yet, each with its group member.
    waiting: Vec<Given>,
    /// Every record given out, each with its group member.
    given: Vec<Given>,
    notices: Vec<Notice>,
    /// How many events of the protocols it has looked at.
    seen: usize,
    /// Whether it gives the requests to the library itself.
    takes_requests: bool,
}

/// The host of Membership Request of a device: a handle the test holds, and a part of the layer above its core.
#[derive(Clone, Debug)]
pub struct MembershipHost(Rc<RefCell<Inner>>);

/// A call of the library that did not do what the application needs of it.
fn refused(function: &'static str, status: Status) -> Violation {
    Violation { function, detail: format!("returned {status:?}") }
}

impl MembershipHost {
    /// Asks the size, gives the memory and makes the host above `core`.
    ///
    /// # Errors
    ///
    /// The status with which the library refused.
    pub fn make(core: *mut cpb_core, setup: HostSetup) -> Result<Self, Status> {
        Self::make_with(core, &config_of(setup), Offered::Fit)
    }

    /// As `make`, with this configuration and this memory.
    ///
    /// # Errors
    ///
    /// The status with which the library refused.
    pub fn make_with(
        core: *mut cpb_core,
        config: &cpb_membership_host_config,
        offered: Offered,
    ) -> Result<Self, Status> {
        // SAFETY: the function takes a number.
        let size = unsafe { sys::cpb_membership_host_size(config.max_members) };
        let (start, given) = offered.place(size);
        let whole = start.saturating_add(given.max(size));
        let mut memory = Memory::new(whole).ok_or(Status::CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL)?;
        let mut object: *mut cpb_membership_host = std::ptr::null_mut();
        // SAFETY: the block holds `start` and the size it is said to have after it; the configuration is whole.
        let status = unsafe {
            let first = memory.as_mut_ptr().cast::<u8>().add(start).cast();
            sys::cpb_membership_host_init(&raw mut object, first, given, config)
        };
        if status != OK {
            return Err(status);
        }
        Ok(Self(Rc::new(RefCell::new(Inner {
            object,
            core,
            memory,
            now: 0,
            records: Records::new(),
            storing: Storing::Stores,
            waiting: Vec::new(),
            given: Vec::new(),
            notices: Vec::new(),
            seen: 0,
            takes_requests: true,
        }))))
    }

    /// Calls a function of the library with the host and its core.
    fn call(&self, function: impl FnOnce(*mut cpb_membership_host, *mut cpb_core) -> Status) -> Status {
        let (object, core) = {
            let inner = self.0.borrow();
            (inner.object, inner.core)
        };
        function(object, core)
    }

    /// `cpb_membership_host_load_record`.
    ///
    /// # Errors
    ///
    /// The key reference does not fit.
    pub fn load_record(&self, member: &[u8], record: &[u8]) -> Result<Status, Failure> {
        let reference = key_reference(member)?;
        // SAFETY: the object is live; the reference and the record are valid for the call.
        let status = self.call(|object, _| unsafe {
            sys::cpb_membership_host_load_record(object, &raw const reference, pointer_to(record), record.len())
        });
        if status == OK {
            self.0.borrow_mut().records.insert(member.to_vec(), record.to_vec());
        }
        Ok(status)
    }

    /// `cpb_membership_host_allow`.
    ///
    /// # Errors
    ///
    /// The key reference does not fit.
    pub fn allow(&self, member: &[u8], may_convey: bool, may_obtain: bool) -> Result<Status, Failure> {
        let member = key_reference(member)?;
        // SAFETY: the object is live; the reference is valid for the call.
        Ok(self.call(|object, _| unsafe {
            sys::cpb_membership_host_allow(object, &raw const member, may_convey, may_obtain)
        }))
    }

    /// `cpb_membership_host_get_origin`: the status, the group member and how it brought the code.
    ///
    /// # Errors
    ///
    /// The library wrote a key reference that is none.
    pub fn origin(&self, code_number: &[u8]) -> Result<(Status, Vec<u8>, cpb_code_means), Failure> {
        let mut origin = cpb_code_origin { struct_size: struct_size::<cpb_code_origin>(), ..Default::default() };
        // SAFETY: the object is live; the number and the origin are valid for the call.
        let status = self.call(|object, _| unsafe {
            sys::cpb_membership_host_get_origin(object, pointer_to(code_number), code_number.len(), &raw mut origin)
        });
        let member = key_reference_bytes("cpb_membership_host_get_origin", &origin.member);
        Ok((status, member.map_err(|violation| violation.to_string())?, origin.means))
    }

    /// `cpb_membership_host_wipe`: the status and the number of bytes the library left that are not zero.
    #[must_use]
    pub fn wipe(&self) -> (Status, usize) {
        // SAFETY: the object is live.
        let status = self.call(|object, _| unsafe { sys::cpb_membership_host_wipe(object) });
        (status, self.0.borrow().memory.written_nonzero_bytes())
    }

    /// What is stored now.
    #[must_use]
    pub fn records(&self) -> Records {
        self.0.borrow().records.clone()
    }

    /// Every record the library gave so far, each with its group member; one without bytes is to be deleted.
    #[must_use]
    pub fn records_given(&self) -> Vec<Given> {
        self.0.borrow().given.clone()
    }

    /// The records given out and not answered yet.
    #[must_use]
    pub fn records_waiting(&self) -> Vec<Given> {
        self.0.borrow().waiting.clone()
    }

    /// The nonvolatile memory writes what waits, and the library does not hear of it: the power fails right after.
    pub fn writes_unheard(&self) {
        let waiting = std::mem::take(&mut self.0.borrow_mut().waiting);
        for record in waiting {
            self.write(record);
        }
    }

    /// Writes a record, or deletes it if it has no bytes.
    fn write(&self, (member, record): Given) {
        let records = &mut self.0.borrow_mut().records;
        if record.is_empty() {
            records.remove(&member);
        } else {
            records.insert(member, record);
        }
    }

    /// Says what the nonvolatile memory does with the records from now on.
    pub fn set_storing(&self, storing: Storing) {
        self.0.borrow_mut().storing = storing;
    }

    /// Says whether the application gives the requests to the library as soon as it has them.
    pub fn set_takes_requests(&self, takes: bool) {
        self.0.borrow_mut().takes_requests = takes;
    }

    /// The notices not taken yet, in order.
    #[must_use]
    pub fn take_notices(&self) -> Vec<Notice> {
        std::mem::take(&mut self.0.borrow_mut().notices)
    }

    /// `cpb_membership_host_take_request`.
    fn take_request(&self, protocols: &Protocols, request: u64) -> Status {
        let now = self.0.borrow().now;
        self.call(|host, core| {
            protocols.call(|object, _| {
                // SAFETY: the host, the protocols and the core are live.
                unsafe { sys::cpb_membership_host_take_request(host, object, core, now, request) }
            })
        })
    }

    /// `cpb_membership_host_poll_record`.
    fn poll_record(&self) -> Result<Option<Given>, Violation> {
        const FUNCTION: &str = "cpb_membership_host_poll_record";
        let mut member = cpb_key_reference::default();
        let mut record = [0u8; CPB_MAX_MEMBERSHIP_RECORD_LENGTH as usize];
        let (bytes, capacity) = (record.as_mut_ptr(), record.len());
        let mut length = 0usize;
        // SAFETY: the object is live; every pointer is valid for the call, and the record holds its capacity.
        let status = self.call(|object, _| unsafe {
            sys::cpb_membership_host_poll_record(object, &raw mut member, bytes, capacity, &raw mut length)
        });
        match status {
            OK => {}
            Status::CPB_PROTOCOLS_STATUS_EMPTY | Status::CPB_PROTOCOLS_STATUS_WRONG_STATE => return Ok(None),
            other => return Err(refused(FUNCTION, other)),
        }
        let member = key_reference_bytes(FUNCTION, &member)?;
        let detail = format!("a record of {length} bytes");
        let record = record.get(..length).ok_or(Violation { function: FUNCTION, detail })?.to_vec();
        if self.0.borrow().waiting.iter().any(|(waiting, _)| *waiting == member) {
            let detail = "a second record of a group member before the first is stored".to_owned();
            return Err(Violation { function: FUNCTION, detail });
        }
        self.0.borrow_mut().given.push((member.clone(), record.clone()));
        Ok(Some((member, record)))
    }

    /// Stores a record, or deletes it if it has no bytes, and tells the library; `stored` says whether it is.
    fn answer_record(&self, protocols: &Protocols, (member, record): Given, stored: bool) -> Status {
        let Ok(reference) = key_reference(&member) else {
            return Status::CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT;
        };
        if stored {
            self.write((member, record));
        }
        let now = self.0.borrow().now;
        self.call(|host, core| {
            protocols.call(|object, _| {
                // SAFETY: the host, the protocols and the core are live; the reference is valid for the call.
                unsafe { sys::cpb_membership_host_record_stored(host, object, core, now, &raw const reference, stored) }
            })
        })
    }

    /// `cpb_membership_host_poll_notice`.
    ///
    /// # Errors
    ///
    /// The library returned what the header does not allow here.
    pub fn poll_notice(&self) -> Result<Option<Notice>, Violation> {
        const FUNCTION: &str = "cpb_membership_host_poll_notice";
        let mut notice =
            cpb_membership_notice { struct_size: struct_size::<cpb_membership_notice>(), ..Default::default() };
        // SAFETY: the object is live; the notice is valid for writing.
        let status = self.call(|object, _| unsafe { sys::cpb_membership_host_poll_notice(object, &raw mut notice) });
        match status {
            OK if cpb_membership_notice_kind::ALL.contains(&notice.kind) => {
                Ok(Some((notice.kind, key_reference_bytes(FUNCTION, &notice.member)?)))
            }
            Status::CPB_PROTOCOLS_STATUS_EMPTY | Status::CPB_PROTOCOLS_STATUS_WRONG_STATE => Ok(None),
            other => Err(refused(FUNCTION, other)),
        }
    }

    /// What the application does once the core has no more events: it gives the library the requests of the protocol,
    /// stores its records and takes its notices. Gives a line for each.
    fn work(&self, protocols: &Protocols) -> Result<Vec<String>, Violation> {
        let mut lines = Vec::new();
        let events = protocols.events_from(self.0.borrow().seen);
        let takes = self.0.borrow().takes_requests;
        self.0.borrow_mut().seen += events.len();
        for event in events {
            if let (MEMBERSHIP_REQUEST, Detail::Request { request, .. }, true) = (event.protocol, event.detail, takes) {
                let status = self.take_request(protocols, request);
                if status != OK {
                    return Err(refused("cpb_membership_host_take_request", status));
                }
                lines.push(format!("the host took the request {}", event.exchange));
            }
        }
        // A record that fails is given out again only with a later event.
        while let Some((member, record)) = self.poll_record()? {
            let storing = self.0.borrow().storing;
            lines.push(format!("a record of {} bytes of a group member: {storing:?}", record.len()));
            if lines.len() > MOST_OUTPUTS_BEFORE_QUIET {
                return Err(Violation {
                    function: "cpb_membership_host_poll_record",
                    detail: format!("{} records and more to come", lines.len()),
                });
            }
            if storing == Storing::Waits {
                self.0.borrow_mut().waiting.push((member, record));
                continue;
            }
            let status = self.answer_record(protocols, (member, record), storing == Storing::Stores);
            if status != OK {
                return Err(refused("cpb_membership_host_record_stored", status));
            }
        }
        while let Some(notice) = self.poll_notice()? {
            lines.push(format!("{:?}", notice.0));
            self.0.borrow_mut().notices.push(notice);
        }
        Ok(lines)
    }
}

/// The configuration of a host above a core with the limits of `setup`.
#[must_use]
pub fn config_of(setup: HostSetup) -> cpb_membership_host_config {
    cpb_membership_host_config {
        struct_size: struct_size::<cpb_membership_host_config>(),
        max_members: setup.max_members,
        max_admission_requests: setup.told_admission_requests.unwrap_or(setup.max_admission_requests),
        code_seconds: setup.code_seconds,
        suspend_leaving_members: setup.suspends_leaving_members,
    }
}

/// The layer above the core of a host: the protocols and the host of Membership Request, which takes the events of the
/// core for both.
#[derive(Debug)]
pub struct HostLayer {
    /// The protocols.
    pub protocols: Protocols,
    /// The host.
    pub host: MembershipHost,
    /// Whether each event goes to the protocols alone first.
    pub passes_events_twice: bool,
}

impl Layer for HostLayer {
    fn take_event(&mut self, core: *mut cpb_core, now: u64, event: &cpb_event) -> Result<(), Violation> {
        if self.passes_events_twice {
            self.protocols.take_event(core, now, event)?;
        }
        self.host.0.borrow_mut().now = now;
        let mut taken = false;
        let status = self.host.call(|host, core| {
            self.protocols.call(|object, _| {
                // SAFETY: the host, the protocols and the core are live; the core has just given the event.
                unsafe { sys::cpb_membership_host_handle_event(host, object, core, now, event, &raw mut taken) }
            })
        });
        // Once wiped, the host takes nothing more.
        if status == OK || status == Status::CPB_PROTOCOLS_STATUS_WRONG_STATE {
            return Ok(());
        }
        let detail = format!(
            "returned {status:?}, with the core status {:?}, for {:?}",
            self.protocols.last_core_status(),
            event.kind
        );
        Err(Violation { function: "cpb_membership_host_handle_event", detail })
    }

    fn poll(&mut self) -> Result<Vec<String>, Violation> {
        let mut lines = self.protocols.poll()?;
        lines.extend(self.host.work(&self.protocols)?);
        // What the host did gives the protocols events and log records of its own.
        lines.extend(self.protocols.poll()?);
        Ok(lines)
    }
}

/// `cpb_read_code_state`.
#[must_use]
pub fn read_code_state(body: &[u8]) -> (Status, cpb_code_state) {
    let mut state = cpb_code_state::default();
    // SAFETY: the body and the state are valid for the call.
    let status = unsafe { sys::cpb_read_code_state(pointer_to(body), body.len(), &raw mut state) };
    (status, state)
}

/// A call that sends a request to the host and makes its exchange.
type Sending<'a> = &'a mut dyn FnMut(
    *mut cpb_protocols,
    *mut cpb_core,
    u64,
    *const cpb_key_reference,
    *mut cpb_exchange_id,
) -> cpb_protocols_status;

impl Stand {
    fn sends_to_host(
        &mut self,
        (from, to): (usize, usize),
        name: &str,
        send: Sending<'_>,
    ) -> Result<(Status, ExchangeId), Failure> {
        let host = key_reference(&self.reference(to)?)?;
        self.call_making(from, name, &mut |object, core, now, exchange| {
            send(object, core, now, &raw const host, exchange)
        })
    }

    /// `cpb_protocols_send_device_code`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_device_code(&mut self, places: (usize, usize), code: &[u8]) -> Result<(Status, ExchangeId), Failure> {
        self.sends_to_host(places, "cpb_protocols_send_device_code", &mut |object, core, now, host, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_device_code(object, core, now, host, pointer_to(code), code.len(), exchange)
            }
        })
    }

    /// `cpb_protocols_send_short_code`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_short_code(&mut self, places: (usize, usize), digits: &[u8]) -> Result<(Status, ExchangeId), Failure> {
        self.sends_to_host(places, "cpb_protocols_send_short_code", &mut |object, core, now, host, exchange| {
            let text = pointer_to(digits).cast::<core::ffi::c_char>();
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_send_short_code(object, core, now, host, text, digits.len(), exchange) }
        })
    }

    /// `cpb_protocols_request_code`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn request_code(&mut self, places: (usize, usize)) -> Result<(Status, ExchangeId), Failure> {
        self.sends_to_host(places, "cpb_protocols_request_code", &mut |object, core, now, host, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_request_code(object, core, now, host, exchange) }
        })
    }

    /// `cpb_protocols_request_code_state`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn request_code_state(
        &mut self,
        places: (usize, usize),
        code: ExchangeId,
    ) -> Result<(Status, ExchangeId), Failure> {
        let code = cpb_exchange_id::from(code);
        self.sends_to_host(places, "cpb_protocols_request_code_state", &mut |object, core, now, host, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_request_code_state(object, core, now, host, &raw const code, exchange) }
        })
    }

    /// `cpb_protocols_send_leave`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_leave(&mut self, places: (usize, usize)) -> Result<(Status, ExchangeId), Failure> {
        self.sends_to_host(places, "cpb_protocols_send_leave", &mut |object, core, now, host, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_send_leave(object, core, now, host, exchange) }
        })
    }

    /// Answers the records the host gave out and that wait: `stored` says whether each is stored. What the host then
    /// sends stays in flight.
    ///
    /// # Errors
    ///
    /// The library did not take an answer.
    pub fn answer_records(&mut self, party: usize, stored: bool) -> Result<usize, Failure> {
        let (host, protocols) = (self.membership_host(party)?, self.protocols(party)?);
        let waiting = std::mem::take(&mut host.0.borrow_mut().waiting);
        let count = waiting.len();
        host.0.borrow_mut().now = self.world.now;
        let position = self.position(party)?;
        for record in waiting {
            let status = host.answer_record(&protocols, record, stored);
            if status != OK {
                return Err(Failure::from(format!("cpb_membership_host_record_stored returned {status:?}")));
            }
            self.world.after_layer_call(position, format!("a record was answered: stored {stored}"))?;
        }
        Ok(count)
    }

    /// `cpb_membership_host_record_stored` for a group member, whether or not a record of it is given out.
    ///
    /// # Errors
    ///
    /// The key reference does not fit.
    pub fn says_stored(&mut self, party: usize, member: &[u8], stored: bool) -> Result<Status, Failure> {
        let (host, protocols) = (self.membership_host(party)?, self.protocols(party)?);
        let (member, now) = (key_reference(member)?, self.world.now);
        Ok(host.call(|host, core| {
            protocols.call(|object, _| {
                // SAFETY: the host, the protocols and the core are live; the reference is valid for the call.
                unsafe { sys::cpb_membership_host_record_stored(host, object, core, now, &raw const member, stored) }
            })
        }))
    }

    /// `cpb_membership_host_take_request` for a request the host reported; what it sends stays in flight.
    ///
    /// # Errors
    ///
    /// The event is no request.
    pub fn host_takes(&mut self, party: usize, event: &ProtocolsEvent) -> Result<Status, Failure> {
        let Detail::Request { request, .. } = event.detail else {
            return Err(Failure::from("only a request is taken"));
        };
        let (host, protocols) = (self.membership_host(party)?, self.protocols(party)?);
        host.0.borrow_mut().now = self.world.now;
        let status = host.take_request(&protocols, request);
        let position = self.position(party)?;
        self.world.after_layer_call(position, format!("the host took a request: {status:?}"))?;
        Ok(status)
    }

    /// `cpb_membership_host_keep_member`; the network settles.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface.
    pub fn keep_member(&mut self, party: usize, member: &[u8]) -> Result<Status, Failure> {
        let (host, protocols) = (self.membership_host(party)?, self.protocols(party)?);
        let (member, now) = (key_reference(member)?, self.world.now);
        let status = host.call(|host, core| {
            protocols.call(|object, _| {
                // SAFETY: the host, the protocols and the core are live; the reference is valid for the call.
                unsafe { sys::cpb_membership_host_keep_member(host, object, core, now, &raw const member) }
            })
        });
        let position = self.position(party)?;
        self.world.after_layer_call(position, format!("the device stays: {status:?}"))?;
        self.settle()?;
        Ok(status)
    }
}
