// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group in the simulator whose members run the application protocols, or stand for a device of
//! another maker: such a member has the bus alone, and the test writes and reads its messages with
//! `crate::messages`. At the end of a test the stand checks what holds in every run: the rules of
//! the messages the library sent (`crate::wire`) and that no request was executed twice.

use std::collections::{BTreeMap, BTreeSet};

use cpb_application_protocols_sys::{
    self as sys, cpb_exchange_id, cpb_notifications_taken, cpb_protocol_form, cpb_protocols, cpb_protocols_limits,
    cpb_protocols_status, cpb_request_mode, cpb_transfer_name, cpb_unknown_outcome,
};
use cpb_conformance::group::{
    self, Group, Member, begin_member_sessions, bootstrap_with_host_code, hosted_group_with, new_device_with,
    settle_network, step_ok,
};
use cpb_conformance::manage::{self, Change};
use cpb_conformance::observe::supported_suites;
use cpb_conformance::{Claim, Failure, Strength, check};
use cpb_simulator::device::{
    DEFAULT_MAX_OPEN_TRANSFERS, DEFAULT_MAX_QUEUED_PACKETS, DEFAULT_RECEIVE_WINDOW, struct_size,
};
use cpb_simulator::interface::copy_bytes;
use cpb_simulator::{DeviceConfig, Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_bytes, cpb_cipher_suite, cpb_core, cpb_core_state, cpb_diagnostics_mode, cpb_key_reference, cpb_peer_state,
    cpb_status,
};

use crate::membership::MEMBERSHIP_REQUEST;
use crate::membership_calls::{HostLayer, MembershipHost};
use crate::messages::{ExchangeId, Message, Request, TransferName, packet_count, packets};
use crate::objects::OBJECT_TRANSFER;
use crate::protocols::{
    Cause, Definition, DescriptionSetup, Detail, Ended, ModeRule, Offered, Protocols, ProtocolsEvent, ProtocolsLog,
    Setup, configuration,
};
use crate::wire::{Taken, broken_rules, transfers_since};

/// The private protocol of the tests that uses the form: the first byte of a request tells its mode.
pub const LAMP: u16 = 0xF001;
/// The private protocol of the tests all requests of which are idempotent.
pub const SENSOR: u16 = 0xF002;
/// The private protocol of the tests that does not use the form.
pub const FILES: u16 = 0xF003;
/// The name of `LAMP`, as Appendix A.2 of the document gives it.
pub const LAMP_NAME: &str = "com.example.lamp";
/// The name of `SENSOR`.
pub const SENSOR_NAME: &str = "com.example.sensor";
/// The name of `FILES`.
pub const FILES_NAME: &str = "com.example.files";
/// The longest request of `LAMP` a device takes, in data packets.
pub const LONGEST_REQUEST: u32 = 2;
/// The longest response of `LAMP` a device asks for, in data packets.
pub const LONGEST_RESPONSE: u32 = 4;
/// The longest notification of `LAMP` a device takes, in data packets.
pub const LONGEST_NOTIFICATION: u32 = 2;
/// The longest transfer of `FILES` a device takes, in data packets.
pub const LONGEST_FILE: u32 = 8;

/// The status of a call that did what it says.
pub const OK: cpb_protocols_status = cpb_protocols_status::CPB_PROTOCOLS_STATUS_OK;

/// How much the protocols of a test hold unless the test is about it.
#[must_use]
pub const fn limits() -> cpb_protocols_limits {
    cpb_protocols_limits {
        max_exchanges: 8,
        longest_request_sent: LONGEST_RESPONSE,
        max_outgoing_messages: 8,
        longest_message_sent: LONGEST_RESPONSE,
        max_incoming_messages: 8,
        longest_message_taken: LONGEST_RESPONSE,
        max_messages_per_sender: 4,
        max_request_records: 8,
        max_request_sources: 8,
        max_remembered_transfers: 4,
        max_protocols: 8,
        max_exceptions: 4,
        max_log_records: 64,
    }
}

/// The definition of `LAMP`.
#[must_use]
pub const fn lamp() -> Definition {
    Definition {
        number: LAMP,
        form: cpb_protocol_form::CPB_PROTOCOL_FORM_REQUEST_RESPONSE,
        private_name: Some(LAMP_NAME),
        longest_request: LONGEST_REQUEST,
        longest_response: LONGEST_RESPONSE,
        mode: ModeRule::FirstByte,
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_ONCE_EACH,
        longest_notification: LONGEST_NOTIFICATION,
        longest_transfer: 0,
    }
}

/// The definition of `SENSOR`, which takes a notification each time it comes.
#[must_use]
pub const fn sensor() -> Definition {
    Definition {
        number: SENSOR,
        private_name: Some(SENSOR_NAME),
        mode: ModeRule::Every(cpb_request_mode::CPB_REQUEST_MODE_IDEMPOTENT),
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_EVERY,
        ..lamp()
    }
}

/// The definition of `FILES`.
#[must_use]
pub const fn files() -> Definition {
    Definition {
        number: FILES,
        form: cpb_protocol_form::CPB_PROTOCOL_FORM_OTHER,
        private_name: Some(FILES_NAME),
        longest_request: 0,
        longest_response: 0,
        notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_NONE,
        longest_notification: 0,
        longest_transfer: LONGEST_FILE,
        ..lamp()
    }
}

/// A device that takes part in everything: the three protocols of the document and the three private
/// ones of the tests.
#[must_use]
pub fn everything() -> Setup {
    Setup {
        limits: limits(),
        memory: Offered::Fit,
        max_open_transfers: DEFAULT_MAX_OPEN_TRANSFERS,
        receive_window: DEFAULT_RECEIVE_WINDOW,
        max_queued_packets: DEFAULT_MAX_QUEUED_PACKETS,
        echo: Some(true),
        description: Some(DescriptionSetup {
            answers: true,
            longest_response: LONGEST_RESPONSE,
            notifications: cpb_notifications_taken::CPB_NOTIFICATIONS_TAKEN_EVERY,
            longest_notification: LONGEST_NOTIFICATION,
        }),
        receipt: Some(true),
        objects: None,
        membership: None,
        texts: [Some("Example"), Some("Lamp 2"), None],
        kind: None,
        definitions: vec![lamp(), sensor(), files()],
        diagnostics: Some(cpb_diagnostics_mode::CPB_DIAGNOSTICS_RELEASE),
    }
}

/// A group member of the stand.
#[derive(Debug)]
struct Party {
    member: Member,
    /// What it defines each time its protocols are made; none for a device of another maker.
    setup: Option<Setup>,
    protocols: Option<Protocols>,
    /// The protocols it had before a restart.
    former: Vec<Protocols>,
    /// The host of Membership Request, where its setup has one.
    host: Option<MembershipHost>,
    /// The group members that its application lets convey codes and obtain them.
    allowed: BTreeMap<Vec<u8>, (bool, bool)>,
    /// The exchanges its application refused with an error, each with the device and the protocol.
    refused: BTreeSet<(Vec<u8>, u16, ExchangeId)>,
    /// The identifiers its library made, in order.
    made: Vec<ExchangeId>,
    /// How far the test has read its incoming transfers in the history, for a device of another maker.
    read: BTreeSet<usize>,
}

impl Party {
    /// Gives a host made anew the records of the one before, and says again what its application allows.
    fn give_back(&mut self, host: &MembershipHost) -> Result<(), Failure> {
        let records = self.host.as_ref().map(MembershipHost::records).unwrap_or_default();
        for (member, record) in records {
            let status = host.load_record(&member, &record)?;
            if status != OK {
                return Err(Failure::from(format!("cpb_membership_host_load_record returned {status:?}")));
            }
        }
        for (member, (convey, obtain)) in &self.allowed {
            let status = host.allow(member, *convey, *obtain)?;
            if status != OK {
                return Err(Failure::from(format!("cpb_membership_host_allow returned {status:?}")));
            }
        }
        self.host = Some(host.clone());
        Ok(())
    }
}

/// Whether the host of a group is among the parties of a stand.
#[derive(Debug)]
enum Host {
    NoParty,
    Party(Option<Box<Setup>>),
}

/// The place of the host among the parties of a stand whose host runs the protocols.
const HOST_PLACE: usize = 1;

/// The core of a device with `setup`; one of another maker has the default limits.
fn core_of(suite: cpb_cipher_suite, setup: Option<&Setup>) -> DeviceConfig {
    let mut config = DeviceConfig::new(suite);
    if let Some(setup) = setup {
        config.limits.max_open_transfers = setup.max_open_transfers;
        config.limits.receive_window = setup.receive_window;
        config.limits.max_queued_packets = setup.max_queued_packets;
        if let Some(host) = setup.membership.and_then(|membership| membership.host) {
            config.limits.max_bootstrapping_codes = host.max_bootstrapping_codes;
            config.limits.max_admission_requests = host.max_admission_requests;
        }
    }
    config
}

/// The group of a test and its members.
#[derive(Debug)]
pub struct Stand {
    /// The simulation.
    pub world: World,
    /// The group.
    pub group: Group,
    test: String,
    parties: Vec<Party>,
    /// Where the history of the protocols begins: after the group was made.
    begin: usize,
    /// The protocols of the form.
    forms: BTreeSet<u16>,
}

/// A call into the protocols: the object, its core and the time of the world.
pub(crate) type Command<'a> = &'a mut dyn FnMut(*mut cpb_protocols, *mut cpb_core, u64) -> cpb_protocols_status;

/// A pointer to bytes for the library: NULL for none, as the header asks.
pub(crate) fn pointer_to<Item>(items: &[Item]) -> *const Item {
    if items.is_empty() { std::ptr::null() } else { items.as_ptr() }
}

/// The device as the library takes its name.
pub(crate) fn key_reference(bytes: &[u8]) -> Result<cpb_key_reference, Failure> {
    let mut reference = cpb_key_reference::default();
    let place = reference.bytes.get_mut(..bytes.len()).ok_or("a key reference that is too long")?;
    place.copy_from_slice(bytes);
    reference.length = u8::try_from(bytes.len()).map_err(|error| error.to_string())?;
    Ok(reference)
}

/// The cipher suite of every test of this package: the one that `CPB_CONFORMANCE_ONLY_SUITE` names, or without it the
/// first that the library supports.
///
/// # Errors
///
/// The library does not support it.
pub fn suite_of_the_run() -> Result<cpb_cipher_suite, Failure> {
    let suite = supported_suites().first().copied();
    suite.ok_or_else(|| Failure::from("the library supports no cipher suite, or not the one that was asked for"))
}

impl Stand {
    /// A group with a member for each of `setups`, where none stands for a device of another maker, all in
    /// sessions they began with their protocols made.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn new(test: &str, seed: u64, setups: Vec<Option<Setup>>) -> Result<Self, Failure> {
        let mut stand = Self::running(test, seed, setups)?;
        begin_member_sessions(&mut stand.world, test, &stand.group)?;
        stand.begin = stand.world.mark();
        Ok(stand)
    }

    /// As `new`, with the protocols made in sessions that were running already.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn running(test: &str, seed: u64, setups: Vec<Option<Setup>>) -> Result<Self, Failure> {
        Self::formed(test, seed, setups, Host::NoParty)
    }

    /// A group whose host is a party too, the second after the first of `setups`; without a setup it is of another maker.
    /// It began a session with its protocols made, as the members did after it.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn hosting(test: &str, seed: u64, host: Option<Setup>, setups: Vec<Option<Setup>>) -> Result<Self, Failure> {
        let mut stand = Self::formed(test, seed, setups, Host::Party(host.map(Box::new)))?;
        let call = stand.world.start_session(stand.group.host.device)?;
        step_ok(&stand.world, test, "api.md 3.1, 4.3", call)?;
        begin_member_sessions(&mut stand.world, test, &stand.group)?;
        stand.begin = stand.world.mark();
        Ok(stand)
    }

    fn formed(test: &str, seed: u64, setups: Vec<Option<Setup>>, host: Host) -> Result<Self, Failure> {
        let mut world = World::new(seed);
        let suite = suite_of_the_run()?;
        let host_config = match &host {
            Host::Party(setup) => core_of(suite, setup.as_deref()),
            Host::NoParty => core_of(suite, None),
        };
        // A host with few places for admission requests admits the members one by one.
        let one_by_one =
            usize::try_from(host_config.limits.max_admission_requests).is_ok_and(|most| most < setups.len());
        let mut group = hosted_group_with(&mut world, test, host_config)?;
        for (number, setup) in (1_usize..).zip(&setups) {
            let name = format!("member {number}");
            let device = new_device_with(&mut world, test, &name, core_of(suite, setup.as_ref()))?;
            bootstrap_with_host_code(&mut world, test, &group, device, name.as_bytes())?;
            if one_by_one {
                group::admit_held_devices(&mut world, test, &mut group)?;
            }
        }
        if !one_by_one {
            group::admit_held_devices(&mut world, test, &mut group)?;
        }
        let mut members: Vec<(Member, Option<Setup>)> = group.members.iter().cloned().zip(setups).collect();
        if let Host::Party(setup) = host {
            members.insert(HOST_PLACE.min(members.len()), (group.host.clone(), setup.map(|setup| *setup)));
        }
        let parties = members.into_iter().map(|(member, setup)| Party {
            member,
            setup,
            protocols: None,
            former: Vec::new(),
            host: None,
            allowed: BTreeMap::new(),
            refused: BTreeSet::new(),
            made: Vec::new(),
            read: BTreeSet::new(),
        });
        let forms = [
            crate::messages::ECHO,
            crate::messages::DEVICE_DESCRIPTION,
            crate::messages::TRANSFER_RECEIPT,
            OBJECT_TRANSFER,
            MEMBERSHIP_REQUEST,
        ];
        let forms = forms.into_iter().chain([LAMP, SENSOR]).collect();
        let begin = world.mark();
        let mut stand = Self { test: test.to_owned(), parties: parties.collect(), begin, forms, group, world };
        for party in 0..stand.parties.len() {
            stand.make_protocols(party)?;
        }
        Ok(stand)
    }

    /// Makes the protocols of a member and defines what its setup names.
    fn make_protocols(&mut self, party: usize) -> Result<(), Failure> {
        let Some(setup) = self.party(party)?.setup.clone() else {
            return Ok(());
        };
        let position = self.position(party)?;
        let device = self.world.devices.get_mut(position).ok_or("no such device")?;
        let config = configuration(setup.limits, &device.config.limits);
        let made = Protocols::make(Some(&mut *device), &config, setup.memory);
        let refused = match &made {
            Ok(protocols) => protocols.define(&setup),
            Err(status) => Some(("cpb_protocols_init", *status)),
        };
        let core = device.core()?;
        if let Ok(protocols) = &made {
            device.layer = Some(Box::new(protocols.clone()));
        }
        self.check(
            &[],
            "1",
            "the protocols of a device are made and defined",
            &refused.map_or_else(|| "made".to_owned(), |(function, status)| format!("{function}: {status:?}")),
            refused.is_none(),
        )?;
        let party = self.party_mut(party)?;
        party.former.extend(party.protocols.take());
        party.protocols = made.ok();
        if let Some(host) = setup.membership.and_then(|membership| membership.host) {
            let passes_events_twice = host.passes_events_twice;
            let host = MembershipHost::make(core, host)
                .map_err(|status| Failure::from(format!("cpb_membership_host_init returned {status:?}")))?;
            party.give_back(&host)?;
            let protocols = party.protocols.clone();
            if let (Some(protocols), Some(device)) = (protocols, self.world.devices.get_mut(position)) {
                device.layer = Some(Box::new(HostLayer { protocols, host, passes_events_twice }));
            }
        }
        Ok(self.world.after_layer_call(position, "the protocols were made".to_owned())?)
    }

    /// Makes the protocols of a member again, in the session it is in.
    ///
    /// # Errors
    ///
    /// The library refused to make or define them.
    pub fn make_again(&mut self, party: usize) -> Result<(), Failure> {
        self.make_protocols(party)
    }

    fn party(&self, party: usize) -> Result<&Party, Failure> {
        self.parties.get(party).ok_or_else(|| Failure::from("no such member"))
    }

    fn party_mut(&mut self, party: usize) -> Result<&mut Party, Failure> {
        self.parties.get_mut(party).ok_or_else(|| Failure::from("no such member"))
    }

    /// The position of a member in the world.
    ///
    /// # Errors
    ///
    /// There is no such member.
    pub fn position(&self, party: usize) -> Result<usize, Failure> {
        Ok(self.party(party)?.member.device)
    }

    /// The key reference of a member.
    ///
    /// # Errors
    ///
    /// There is no such member.
    pub fn reference(&self, party: usize) -> Result<Vec<u8>, Failure> {
        Ok(self.party(party)?.member.reference.clone())
    }

    /// The protocols of a member.
    ///
    /// # Errors
    ///
    /// The member has none.
    pub fn protocols(&self, party: usize) -> Result<Protocols, Failure> {
        self.party(party)?.protocols.clone().ok_or_else(|| Failure::from("this member has no protocols"))
    }

    /// The host of Membership Request of a member.
    ///
    /// # Errors
    ///
    /// The member has none.
    pub fn membership_host(&self, party: usize) -> Result<MembershipHost, Failure> {
        self.party(party)?.host.clone().ok_or_else(|| Failure::from("this member has no host of Membership Request"))
    }

    /// The application of the host lets a group member convey codes and obtain them, now and after a restart.
    ///
    /// # Errors
    ///
    /// The library refused.
    pub fn allow(&mut self, party: usize, member: &[u8], convey: bool, obtain: bool) -> Result<(), Failure> {
        let status = self.membership_host(party)?.allow(member, convey, obtain)?;
        self.party_mut(party)?.allowed.insert(member.to_vec(), (convey, obtain));
        self.check_membership(
            &[],
            "4.1",
            "the application says what a group member may do",
            &format!("{status:?}"),
            status == OK,
        )
    }

    /// The application of the host does not say again after a restart what it allows.
    ///
    /// # Errors
    ///
    /// There is no such member.
    pub fn forget_what_is_allowed(&mut self, party: usize) -> Result<(), Failure> {
        self.party_mut(party)?.allowed.clear();
        Ok(())
    }

    /// Checks one sentence of docs/spec/membership-request.md.
    ///
    /// # Errors
    ///
    /// The library did not do what a required sentence says.
    pub fn check_membership(
        &self,
        rows: &[&str],
        section: &str,
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let section = format!("membership-request.md {section}");
        self.check_as(Strength::Required, (rows, &section), expected, observed, held)
    }

    /// As `check_membership`, for a sentence with SHOULD or RECOMMENDED.
    ///
    /// # Errors
    ///
    /// The result line cannot be written.
    pub fn check_membership_recommended(
        &self,
        rows: &[&str],
        section: &str,
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let section = format!("membership-request.md {section}");
        self.check_as(Strength::Recommended, (rows, &section), expected, observed, held)
    }

    /// Checks one sentence of docs/spec/application-protocols.md.
    ///
    /// # Errors
    ///
    /// The library did not do what a required sentence says.
    pub fn check(
        &self,
        rows: &[&str],
        section: &str,
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let section = format!("application-protocols.md {section}");
        self.check_as(Strength::Required, (rows, &section), expected, observed, held)
    }

    /// Checks one sentence of docs/spec/object-transfer.md.
    ///
    /// # Errors
    ///
    /// The library did not do what a required sentence says.
    pub fn check_object(
        &self,
        rows: &[&str],
        section: &str,
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let section = format!("object-transfer.md {section}");
        self.check_as(Strength::Required, (rows, &section), expected, observed, held)
    }

    /// Checks a sentence the document recommends: a miss is a deviation.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn check_recommended(
        &self,
        rows: &[&str],
        section: &str,
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let section = format!("application-protocols.md {section}");
        self.check_as(Strength::Recommended, (rows, &section), expected, observed, held)
    }

    fn check_as(
        &self,
        strength: Strength,
        (requirements, section): (&[&str], &str),
        expected: &str,
        observed: &str,
        held: bool,
    ) -> Result<(), Failure> {
        let claim = Claim { test: &self.test, requirements, section, expected, strength };
        check(&self.world, claim, observed, held)
    }

    /// Delivers what is in flight until the network is quiet.
    ///
    /// # Errors
    ///
    /// A participant broke a rule of the interface, or the network never went quiet.
    pub fn settle(&mut self) -> Result<(), Failure> {
        settle_network(&mut self.world, &self.test)
    }

    /// Makes a call into the protocols of a member and answers what follows; what the member sends stays
    /// in flight.
    pub(crate) fn call(
        &mut self,
        party: usize,
        name: &str,
        command: Command<'_>,
    ) -> Result<cpb_protocols_status, Failure> {
        let now = self.world.now;
        let status = self.protocols(party)?.call(|object, core| command(object, core, now));
        let position = self.position(party)?;
        self.world.after_layer_call(position, format!("{name} returned {status:?}"))?;
        Ok(status)
    }

    /// As `call`, for a call that makes an identifier: checks that it is new (Section 3.3).
    pub(crate) fn call_making(
        &mut self,
        party: usize,
        name: &str,
        command: &mut dyn FnMut(*mut cpb_protocols, *mut cpb_core, u64, *mut cpb_exchange_id) -> cpb_protocols_status,
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let mut made = cpb_exchange_id::default();
        let boot_count = self.state(party)?.boot_count;
        let status = self.call(party, name, &mut |object, core, now| command(object, core, now, &raw mut made))?;
        let id = ExchangeId::from(made);
        if status == OK {
            let latest = self.party(party)?.made.last().copied();
            self.check(
                &["S-004"],
                "3.3",
                "the identifier of a new exchange or notification has the boot count of the current session and is \
                 greater than all the device made before",
                &format!("{id} after {latest:?}, in the session with the boot count {boot_count}"),
                id.boot_count == boot_count && latest.is_none_or(|latest| latest < id),
            )?;
            self.party_mut(party)?.made.push(id);
        }
        Ok((status, id))
    }

    /// `cpb_protocols_send_request`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn request(
        &mut self,
        from: usize,
        to: usize,
        protocol: u16,
        max_response_length: u32,
        body: &[u8],
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let responder = key_reference(&self.reference(to)?)?;
        self.call_making(from, "cpb_protocols_send_request", &mut |object, core, now, exchange| {
            let (bytes, length) = (pointer_to(body), body.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_request(
                    object,
                    core,
                    now,
                    &raw const responder,
                    protocol,
                    max_response_length,
                    bytes,
                    length,
                    exchange,
                )
            }
        })
    }

    /// `cpb_protocols_send_echo`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn echo(&mut self, from: usize, to: usize, data: &[u8]) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let responder = key_reference(&self.reference(to)?)?;
        self.call_making(from, "cpb_protocols_send_echo", &mut |object, core, now, exchange| {
            let (bytes, length) = (pointer_to(data), data.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_send_echo(object, core, now, &raw const responder, bytes, length, exchange) }
        })
    }

    /// `cpb_protocols_request_description`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn ask_description(
        &mut self,
        from: usize,
        to: usize,
        max_response_length: u32,
        asked: &[u16],
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let responder = key_reference(&self.reference(to)?)?;
        self.call_making(from, "cpb_protocols_request_description", &mut |object, core, now, exchange| {
            let (numbers, count) = (pointer_to(asked), asked.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_request_description(
                    object,
                    core,
                    now,
                    &raw const responder,
                    max_response_length,
                    numbers,
                    count,
                    exchange,
                )
            }
        })
    }

    /// `cpb_protocols_request_receipt`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn ask_receipt(
        &mut self,
        from: usize,
        to: usize,
        transfer: TransferName,
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let receiver = key_reference(&self.reference(to)?)?;
        let name = cpb_transfer_name {
            boot_count: transfer.boot_count,
            group_state_number: transfer.group_state_number,
            transfer_number: transfer.transfer_number,
        };
        self.call_making(from, "cpb_protocols_request_receipt", &mut |object, core, now, exchange| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_request_receipt(object, core, now, &raw const receiver, &raw const name, exchange)
            }
        })
    }

    /// `cpb_protocols_send_notification`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn notify(
        &mut self,
        from: usize,
        to: usize,
        protocol: u16,
        body: &[u8],
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let receiver = key_reference(&self.reference(to)?)?;
        self.call_making(from, "cpb_protocols_send_notification", &mut |object, core, now, notification| {
            let (bytes, length) = (pointer_to(body), body.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_send_notification(
                    object,
                    core,
                    now,
                    &raw const receiver,
                    protocol,
                    bytes,
                    length,
                    notification,
                )
            }
        })
    }

    /// `cpb_protocols_send_description`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn send_description(&mut self, from: usize, to: usize) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let receiver = key_reference(&self.reference(to)?)?;
        self.call_making(from, "cpb_protocols_send_description", &mut |object, core, now, notification| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_send_description(object, core, now, &raw const receiver, notification) }
        })
    }

    /// `cpb_protocols_repeat_request`: the status and the number of copies.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn repeat(&mut self, party: usize, exchange: ExchangeId) -> Result<(cpb_protocols_status, u32), Failure> {
        let exchange = cpb_exchange_id::from(exchange);
        let mut copies = 0u32;
        let status = self.call(party, "cpb_protocols_repeat_request", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_repeat_request(object, core, now, &raw const exchange, &raw mut copies) }
        })?;
        Ok((status, copies))
    }

    /// `cpb_protocols_repeat_notification`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn repeat_notification(
        &mut self,
        party: usize,
        notification: ExchangeId,
    ) -> Result<cpb_protocols_status, Failure> {
        let notification = cpb_exchange_id::from(notification);
        self.call(party, "cpb_protocols_repeat_notification", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_repeat_notification(object, core, now, &raw const notification) }
        })
    }

    /// `cpb_protocols_stop_waiting`: the status, the copies sent and the cause.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn stop_waiting(
        &mut self,
        party: usize,
        exchange: ExchangeId,
    ) -> Result<(cpb_protocols_status, u32, Cause), Failure> {
        let exchange = cpb_exchange_id::from(exchange);
        let mut unknown =
            cpb_unknown_outcome { struct_size: struct_size::<cpb_unknown_outcome>(), ..Default::default() };
        let status = self.call(party, "cpb_protocols_stop_waiting", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_stop_waiting(object, core, now, &raw const exchange, &raw mut unknown) }
        })?;
        Ok((status, unknown.copies, unknown.cause.into()))
    }

    /// `cpb_protocols_get_request_message`: the status and the bytes of the request.
    ///
    /// # Errors
    ///
    /// The library lent no valid bytes.
    pub fn request_message(
        &mut self,
        party: usize,
        exchange: ExchangeId,
    ) -> Result<(cpb_protocols_status, Vec<u8>), Failure> {
        const FUNCTION: &str = "cpb_protocols_get_request_message";
        let exchange = cpb_exchange_id::from(exchange);
        let mut lent = cpb_bytes::default();
        let status = self.protocols(party)?.call(|object, _| {
            // SAFETY: the object is live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_get_request_message(object, &raw const exchange, &raw mut lent) }
        });
        // SAFETY: lent by the call that just returned, or empty as it was before it.
        let bytes = unsafe { copy_bytes(FUNCTION, &lent) }.map_err(|violation| violation.to_string())?;
        Ok((status, bytes))
    }

    /// `cpb_protocols_resume_request`: the status and the exchange.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn resume(
        &mut self,
        from: usize,
        to: usize,
        protocol: u16,
        message: &[u8],
    ) -> Result<(cpb_protocols_status, ExchangeId), Failure> {
        let responder = key_reference(&self.reference(to)?)?;
        let mut exchange = cpb_exchange_id::default();
        let status = self.call(from, "cpb_protocols_resume_request", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_resume_request(
                    object,
                    core,
                    now,
                    &raw const responder,
                    protocol,
                    message.as_ptr(),
                    message.len(),
                    &raw mut exchange,
                )
            }
        })?;
        Ok((status, exchange.into()))
    }

    /// `cpb_protocols_get_longest_request_body`.
    ///
    /// # Errors
    ///
    /// The call did not return `CPB_PROTOCOLS_STATUS_OK`.
    pub fn longest_request_body(&self, party: usize) -> Result<usize, Failure> {
        let mut length = 0usize;
        let status = self.protocols(party)?.call(|object, _| {
            // SAFETY: the object is live; the length is valid for writing.
            unsafe { sys::cpb_protocols_get_longest_request_body(object, &raw mut length) }
        });
        if status == OK {
            Ok(length)
        } else {
            Err(Failure::from(format!("cpb_protocols_get_longest_request_body returned {status:?}")))
        }
    }

    /// `cpb_protocols_get_request_body`: the status and the body.
    ///
    /// # Errors
    ///
    /// The library lent no valid bytes.
    pub fn request_body(&self, party: usize, request: u64) -> Result<(cpb_protocols_status, Vec<u8>), Failure> {
        let mut lent = cpb_bytes::default();
        let status = self.protocols(party)?.call(|object, _| {
            // SAFETY: the object is live; the bytes are valid for writing.
            unsafe { sys::cpb_protocols_get_request_body(object, request, &raw mut lent) }
        });
        // SAFETY: lent by the call that just returned, or empty as it was before it.
        let copied = unsafe { copy_bytes("cpb_protocols_get_request_body", &lent) };
        Ok((status, copied.map_err(|violation| violation.to_string())?))
    }

    /// `cpb_protocols_send_response`: the status and whether the requester takes a response so long.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn respond(
        &mut self,
        party: usize,
        request: u64,
        body: &[u8],
    ) -> Result<(cpb_protocols_status, bool), Failure> {
        let mut taken = false;
        let status = self.call(party, "cpb_protocols_send_response", &mut |object, core, now| {
            let (bytes, length) = (pointer_to(body), body.len());
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_send_response(object, core, now, request, bytes, length, &raw mut taken) }
        })?;
        Ok((status, taken))
    }

    /// `cpb_protocols_send_error` for a request event the member reported.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface, or the cause holds a NUL.
    pub fn refuse(
        &mut self,
        party: usize,
        asked: &ProtocolsEvent,
        error_code: u16,
        cause: Option<&str>,
    ) -> Result<cpb_protocols_status, Failure> {
        let Detail::Request { request, .. } = asked.detail else {
            return Err(Failure::from("only a request is refused"));
        };
        let refused = (asked.device.clone(), asked.protocol, asked.exchange);
        self.party_mut(party)?.refused.insert(refused);
        let text = cause.map(std::ffi::CString::new).transpose().map_err(|error| error.to_string())?;
        self.call(party, "cpb_protocols_send_error", &mut |object, core, now| {
            let cause = text.as_ref().map_or(std::ptr::null(), |text| text.as_ptr());
            // SAFETY: the object and its core are live; the text lives through the call.
            unsafe { sys::cpb_protocols_send_error(object, core, now, request, error_code, cause) }
        })
    }

    /// `cpb_protocols_open_transfer`: the status and the name of the transfer.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn open_transfer(
        &mut self,
        from: usize,
        to: usize,
        max_transfer_length: u32,
        protocol: u16,
    ) -> Result<(cpb_protocols_status, TransferName), Failure> {
        let receiver = key_reference(&self.reference(to)?)?;
        let mut name = cpb_transfer_name::default();
        let status = self.call(from, "cpb_protocols_open_transfer", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe {
                sys::cpb_protocols_open_transfer(
                    object,
                    core,
                    now,
                    &raw const receiver,
                    max_transfer_length,
                    protocol,
                    &raw mut name,
                )
            }
        })?;
        Ok((status, transfer_name(name)))
    }

    /// `cpb_protocols_get_notification_transfer`.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn notification_transfer(
        &self,
        party: usize,
        notification: ExchangeId,
    ) -> Result<(cpb_protocols_status, TransferName), Failure> {
        let notification = cpb_exchange_id::from(notification);
        let mut name = cpb_transfer_name::default();
        let status = self.protocols(party)?.call(|object, _| {
            // SAFETY: the object is live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_get_notification_transfer(object, &raw const notification, &raw mut name) }
        });
        Ok((status, transfer_name(name)))
    }

    /// `cpb_protocols_advance`, once the core has given everything it had to send.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn advance(&mut self, party: usize) -> Result<cpb_protocols_status, Failure> {
        self.call(party, "cpb_protocols_advance", &mut |object, core, now| {
            // SAFETY: the object and its core are live.
            unsafe { sys::cpb_protocols_advance(object, core, now) }
        })
    }

    /// `cpb_protocols_discard_transfer`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn discard_transfer(
        &mut self,
        party: usize,
        sender: usize,
        transfer_number: u32,
    ) -> Result<cpb_protocols_status, Failure> {
        let sender = key_reference(&self.reference(sender)?)?;
        self.call(party, "cpb_protocols_discard_transfer", &mut |object, core, now| {
            // SAFETY: the object and its core are live; every pointer is valid for the call.
            unsafe { sys::cpb_protocols_discard_transfer(object, core, now, &raw const sender, transfer_number) }
        })
    }

    /// `cpb_protocols_set_taken_from`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn set_taken_from(
        &mut self,
        party: usize,
        protocol: u16,
        device: usize,
        taken: bool,
    ) -> Result<cpb_protocols_status, Failure> {
        let device = key_reference(&self.reference(device)?)?;
        self.call(party, "cpb_protocols_set_taken_from", &mut |object, _, _| {
            // SAFETY: the object is live; the reference is valid for the call.
            unsafe { sys::cpb_protocols_set_taken_from(object, protocol, &raw const device, taken) }
        })
    }

    /// `cpb_protocols_set_diagnostics_mode`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn set_diagnostics(
        &mut self,
        party: usize,
        mode: cpb_diagnostics_mode,
    ) -> Result<cpb_protocols_status, Failure> {
        self.call(party, "cpb_protocols_set_diagnostics_mode", &mut |object, _, _| {
            // SAFETY: the object is live.
            unsafe { sys::cpb_protocols_set_diagnostics_mode(object, mode) }
        })
    }

    /// `cpb_protocols_forget_device`.
    ///
    /// # Errors
    ///
    /// The library broke a rule of the interface.
    pub fn forget_device(&mut self, party: usize, device: &[u8]) -> Result<cpb_protocols_status, Failure> {
        let device = key_reference(device)?;
        self.call(party, "cpb_protocols_forget_device", &mut |object, core, _| {
            // SAFETY: the object and its core are live; the reference is valid for the call.
            unsafe { sys::cpb_protocols_forget_device(object, core, &raw const device) }
        })
    }

    /// The events of a member not taken yet.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn events(&self, party: usize) -> Result<Vec<ProtocolsEvent>, Failure> {
        Ok(self.protocols(party)?.take_events())
    }

    /// The log records of a member not taken yet.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn logs(&self, party: usize) -> Result<Vec<ProtocolsLog>, Failure> {
        Ok(self.protocols(party)?.take_logs())
    }

    /// The outcome of `exchange` among the events of a member not taken yet, which are then taken.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn outcome(&self, party: usize, exchange: ExchangeId) -> Result<Option<Ended>, Failure> {
        Ok(self.events(party)?.into_iter().find_map(|event| match event.detail {
            Detail::Ended(ended) if event.exchange == exchange => Some(*ended),
            _ => None,
        }))
    }

    /// The requests among the events of a member not taken yet, which are then taken.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn requests(&self, party: usize) -> Result<Vec<ProtocolsEvent>, Failure> {
        let events = self.events(party)?;
        Ok(events.into_iter().filter(|event| matches!(event.detail, Detail::Request { .. })).collect())
    }

    /// The state snapshot of the core of a member.
    ///
    /// # Errors
    ///
    /// The core has no power.
    pub fn state(&mut self, party: usize) -> Result<cpb_core_state, Failure> {
        let position = self.position(party)?;
        group::state_of(&mut self.world, position)
    }

    /// What the core of a member holds of another.
    ///
    /// # Errors
    ///
    /// The core holds no session of it.
    pub fn peer(&mut self, party: usize, other: usize) -> Result<cpb_peer_state, Failure> {
        let (position, reference) = (self.position(party)?, self.reference(other)?);
        let device = self.world.devices.get_mut(position).ok_or("no such device")?;
        device.peer_named(&reference)?.ok_or_else(|| Failure::from("the core holds no session of the other member"))
    }

    /// A request of a device of another maker with `exchange_number` in its current session, for the
    /// current session of the responder.
    ///
    /// # Errors
    ///
    /// The core of the device has no power or holds no session of the responder.
    pub fn plain_request(
        &mut self,
        from: usize,
        to: usize,
        exchange_number: u32,
        max_response_length: u32,
        body: &[u8],
    ) -> Result<Request, Failure> {
        Ok(Request {
            exchange: ExchangeId::new(self.state(from)?.boot_count, exchange_number),
            responder_boot_count: self.state(to)?.boot_count,
            max_response_length,
            body: body.to_vec(),
        })
    }

    /// A device of another maker opens a transfer: gives its number.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn plain_open(
        &mut self,
        from: usize,
        to: usize,
        protocol: u16,
        max_transfer_length: u32,
    ) -> Result<u32, Failure> {
        let (position, receiver) = (self.position(from)?, self.reference(to)?);
        let (call, transfer) = self.world.open_transfer(position, &receiver, max_transfer_length, protocol)?;
        step_ok(&self.world, &self.test, "api.md 6.1", call)?;
        Ok(transfer)
    }

    /// A device of another maker sends one data packet.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn plain_packet(
        &mut self,
        (from, to): (usize, usize),
        transfer: u32,
        packet: u32,
        last: bool,
        payload: &[u8],
    ) -> Result<(), Failure> {
        let (position, receiver) = (self.position(from)?, self.reference(to)?);
        let call = self.world.send_data(position, &receiver, transfer, packet, last, payload)?;
        step_ok(&self.world, &self.test, "api.md 6.1", call)
    }

    /// A device of another maker sends `payloads`, the last with the end-of-transfer flag, in a transfer of
    /// `max_transfer_length`: gives its number. The packets stay in flight.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn plain_payloads(
        &mut self,
        (from, to): (usize, usize),
        protocol: u16,
        max_transfer_length: u32,
        payloads: &[Vec<u8>],
    ) -> Result<u32, Failure> {
        let transfer = self.plain_open(from, to, protocol, max_transfer_length)?;
        for (number, payload) in (1..).zip(payloads) {
            let last = packet_count_of(payloads) == number;
            self.plain_packet((from, to), transfer, number, last, payload)?;
        }
        Ok(transfer)
    }

    /// A device of another maker sends the bytes of a message as Section 3.2 says and the network settles.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn plain_bytes(&mut self, from: usize, to: usize, protocol: u16, bytes: &[u8]) -> Result<u32, Failure> {
        let transfer = self.plain_payloads((from, to), protocol, packet_count(bytes.len()), &packets(bytes))?;
        self.settle()?;
        Ok(transfer)
    }

    /// As `plain_bytes`, for a message.
    ///
    /// # Errors
    ///
    /// The core refused.
    pub fn plain_message(&mut self, from: usize, to: usize, protocol: u16, message: &Message) -> Result<u32, Failure> {
        self.plain_bytes(from, to, protocol, &message.write())
    }

    /// The transfers a device of another maker took and the test has not read yet, whole or not, in the
    /// order they were opened. It forgets those that are whole.
    ///
    /// # Errors
    ///
    /// The core refused to forget them.
    pub fn plain_taken(&mut self, party: usize) -> Result<Vec<Taken>, Failure> {
        let position = self.position(party)?;
        let mut taken = transfers_since(&self.world, &[position], self.begin);
        let read = &mut self.party_mut(party)?.read;
        taken.retain(|transfer| !read.contains(&transfer.opened_at));
        read.extend(taken.iter().filter(|transfer| transfer.is_whole()).map(|transfer| transfer.opened_at));
        let mut forgotten: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
        for transfer in taken.iter().filter(|transfer| transfer.is_whole()) {
            let last = forgotten.entry(transfer.sender.clone()).or_default();
            *last = transfer.transfer_number.max(*last);
        }
        for (sender, last) in forgotten {
            self.world.forget_transfers(position, &sender, last)?;
        }
        Ok(taken)
    }

    /// The whole messages a device of another maker took and the test has not read yet.
    ///
    /// # Errors
    ///
    /// The core refused to forget their transfers.
    pub fn plain_messages(&mut self, party: usize) -> Result<Vec<Message>, Failure> {
        Ok(self.plain_taken(party)?.iter().filter_map(Taken::message).collect())
    }

    /// A member begins a new session without a restart, and the network settles.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn new_session(&mut self, party: usize) -> Result<(), Failure> {
        let position = self.position(party)?;
        let call = self.world.start_session(position)?;
        step_ok(&self.world, &self.test, "api.md 3.1, 4.3", call)?;
        self.settle()
    }

    /// A member loses its power and starts again with what it had stored, its protocols made anew, and the
    /// network settles.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn restart(&mut self, party: usize) -> Result<(), Failure> {
        let position = self.position(party)?;
        self.world.lose_power(position)?;
        let call = self.world.prepare_device(position, Start::default())?;
        step_ok(&self.world, &self.test, "api.md 3.1", call)?;
        self.make_protocols(party)?;
        self.new_session(party)
    }

    /// The group owner approves the next group state with `changes`, and the network settles.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn next_group_state(&mut self, changes: &[Change<'_>]) -> Result<(), Failure> {
        manage::approve(&mut self.world, &self.test, &self.group, changes)
    }

    /// The group owner permits or forbids transfers from one member to another.
    ///
    /// # Errors
    ///
    /// A step did not give what the texts say.
    pub fn permit(&mut self, from: usize, to: usize, allowed: bool) -> Result<(), Failure> {
        let (sender, receiver) = (self.reference(from)?, self.reference(to)?);
        self.next_group_state(&[Change::Permission { sender: &sender, receiver: &receiver, allowed }])
    }

    /// The host suspends a member, or ends its suspension, and the network settles.
    ///
    /// # Errors
    ///
    /// The host refused.
    pub fn suspend(&mut self, party: usize, suspended: bool) -> Result<(), Failure> {
        let (host, member) = (self.group.host.device, self.reference(party)?);
        let call = if suspended {
            self.world.suspend_member(host, &member)?
        } else {
            self.world.cancel_suspension(host, &member)?
        };
        step_ok(&self.world, &self.test, "api.md 7.1", call)?;
        self.settle()
    }

    /// Takes out of the network everything in flight from one member; the rest stays.
    ///
    /// # Errors
    ///
    /// There is no such member.
    pub fn take_from(&mut self, party: usize) -> Result<Vec<Envelope>, Failure> {
        let sender = Participant::Device(self.position(party)?);
        let ids: Vec<u64> = self
            .world
            .network
            .in_flight()
            .filter(|envelope| envelope.from == sender)
            .map(|envelope| envelope.id)
            .collect();
        Ok(ids.into_iter().filter_map(|id| self.world.network.take(id)).collect())
    }

    /// Delivers `envelopes` to a member in the order given.
    ///
    /// # Errors
    ///
    /// The member broke a rule of the interface.
    pub fn deliver_in_order(&mut self, party: usize, envelopes: &[Envelope]) -> Result<(), Failure> {
        let recipient = Participant::Device(self.position(party)?);
        for envelope in envelopes {
            self.world.deliver_to(envelope, recipient)?;
        }
        Ok(())
    }

    /// The status of the core behind the last refusal of a member, for a result line.
    ///
    /// # Errors
    ///
    /// The member has no protocols.
    pub fn last_core_status(&self, party: usize) -> Result<cpb_status, Failure> {
        Ok(self.protocols(party)?.last_core_status().1)
    }

    /// How often a member executed each request of the mode at most once, in every session so far.
    fn executions(party: &Party) -> BTreeMap<(Vec<u8>, u16, ExchangeId), usize> {
        let mut counted: BTreeMap<_, usize> = BTreeMap::new();
        let events = party.former.iter().chain(&party.protocols).flat_map(Protocols::every_event);
        for event in events {
            if let Detail::Request { mode: cpb_request_mode::CPB_REQUEST_MODE_AT_MOST_ONCE, .. } = event.detail {
                let count = counted.entry((event.device, event.protocol, event.exchange)).or_default();
                *count = count.saturating_add(1);
            }
        }
        counted
    }

    /// Whether the library refused one of the requests of the mode at most once that it also gave to its
    /// application: errors it sent whole, which the application did not choose.
    fn refused_and_executed(&self, party: &Party) -> Vec<String> {
        let executed = Self::executions(party);
        let receivers: Vec<usize> = self.parties.iter().map(|party| party.member.device).collect();
        let sent = transfers_since(&self.world, &receivers, self.begin);
        let sent = sent.iter().filter(|transfer| transfer.sender == party.member.reference);
        let mut found = Vec::new();
        for transfer in sent {
            let Some(Message::Error { exchange, code, .. }) = transfer.message() else { continue };
            let requester = self.parties.iter().find(|other| other.member.device == transfer.receiver);
            let Some(requester) = requester else { continue };
            // The host of Membership Request refuses what the protocols gave it: the application does not choose.
            if transfer.protocol == MEMBERSHIP_REQUEST {
                continue;
            }
            let key = (requester.member.reference.clone(), transfer.protocol, exchange);
            if NOT_EXECUTED.contains(&code) && executed.contains_key(&key) && !party.refused.contains(&key) {
                found.push(format!("the exchange {exchange} was executed and answered with the error {code:#06x}"));
            }
        }
        found
    }

    /// Ends a test: checks what holds in every run.
    ///
    /// # Errors
    ///
    /// The library broke a rule.
    pub fn finish(mut self) -> Result<(), Failure> {
        self.settle()?;
        let refused: Vec<String> = self.parties.iter().flat_map(|party| self.refused_and_executed(party)).collect();
        self.finish_with(&refused)
    }

    /// Ends a test in which a device sent different requests with one identifier, as Section 3.5 forbids: the
    /// responder may refuse one of them and have executed another.
    ///
    /// # Errors
    ///
    /// The library broke a rule.
    pub fn finish_with_reused_identifiers(self) -> Result<(), Failure> {
        self.finish_with(&[])
    }

    fn finish_with(mut self, refused: &[String]) -> Result<(), Failure> {
        self.settle()?;
        let mut twice = Vec::new();
        for party in &self.parties {
            let executed = Self::executions(party).into_iter().filter(|(_, count)| *count > 1);
            twice.extend(executed.map(|((_, _, exchange), count)| format!("{exchange} executed {count} times")));
        }
        self.check(
            &["S-008"],
            "3.4",
            "a request of the mode at most once is executed at most once, however many copies of it are sent",
            &if twice.is_empty() { "none was executed twice".to_owned() } else { twice.join("; ") },
            twice.is_empty(),
        )?;
        self.check(
            &["P-025"],
            "3.7",
            "a request of the mode at most once that the responder refused with an error of lines 7 to 9 is never executed",
            &if refused.is_empty() { "none was both refused and executed".to_owned() } else { refused.join("; ") },
            refused.is_empty(),
        )?;
        let devices: Vec<(usize, Vec<u8>, bool)> = self
            .parties
            .iter()
            .map(|party| (party.member.device, party.member.reference.clone(), party.setup.is_some()))
            .collect();
        let broken = broken_rules(&self.world, self.begin, &devices, &self.forms);
        self.check(
            &["P-002", "P-003", "P-019", "P-016"],
            "2.3, 3.1, 3.2, 3.5, 3.6",
            "every message a device sends has the shape the document gives it, and every answer has its request",
            &if broken.is_empty() { "every message has it".to_owned() } else { broken.join("; ") },
            broken.is_empty(),
        )
    }
}

/// The codes that say the request was not executed (application-protocols.md 3.9).
const NOT_EXECUTED: std::ops::RangeInclusive<u16> =
    crate::messages::code::MALFORMED_REQUEST..=crate::messages::code::BUSY;

/// The number of payloads, as packet numbers count them.
fn packet_count_of(payloads: &[Vec<u8>]) -> u32 {
    u32::try_from(payloads.len()).unwrap_or(u32::MAX)
}

/// A transfer name out of the form of the interface.
const fn transfer_name(name: cpb_transfer_name) -> TransferName {
    TransferName {
        boot_count: name.boot_count,
        group_state_number: name.group_state_number,
        transfer_number: name.transfer_number,
    }
}
