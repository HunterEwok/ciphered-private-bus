// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The values of the interface against the header.

use cpb::device::bootstrap_codes::CodeCloseReason;
use cpb::device::transfers::{Direction, EndReason};
use cpb_application_protocols::{
    Cause, CodeMeans, CodeState, ErrorCode, Execution, LogCause, Notifications, ObjectResult, OfferAnswer, Refusal,
    RequestMode, TransferReceipt,
};

use super::*;
use crate::status::*;

const HEADER: &str = include_str!("../../../include/cpb_application_protocols.h");
const CORE_HEADER: &str = include_str!("../../../include/cpb.h");
const WORKSPACE_MANIFEST: &str = include_str!("../../../Cargo.toml");
const OWN_MANIFEST: &str = include_str!("../Cargo.toml");

/// The text behind a pointer that the library gives.
#[allow(unsafe_code, reason = "reads a text that the library gives")]
fn static_text(text: *const c_char) -> &'static str {
    // SAFETY: the library gives static texts that end in a NUL.
    unsafe { CStr::from_ptr(text) }.to_str().unwrap()
}

/// The value of `#define NAME valueu`.
pub(crate) fn defined(name: &str) -> u32 {
    let prefix = format!("#define {name} ");
    let line = HEADER.lines().chain(CORE_HEADER.lines()).find(|line| line.starts_with(&prefix)).unwrap();
    line[prefix.len()..].trim().trim_end_matches('u').parse().unwrap()
}

/// The value of an enumeration value `NAME = value,`.
pub(crate) fn enumerated(name: &str) -> u32 {
    let prefix = format!("{name} = ");
    let mut lines = HEADER.lines().chain(CORE_HEADER.lines()).map(str::trim);
    let line = lines.find(|line| line.starts_with(&prefix)).unwrap();
    line[prefix.len()..].trim_end_matches(',').parse().unwrap()
}

/// `NotHeld` with the prefix `CPB_PROTOCOLS_STATUS` as `CPB_PROTOCOLS_STATUS_NOT_HELD`.
fn header_name(prefix: &str, variant: &str) -> String {
    let mut name = String::from(prefix);
    for character in variant.chars() {
        if character.is_ascii_uppercase() {
            name.push('_');
        }
        name.push(character.to_ascii_uppercase());
    }
    name
}

/// The names of the values of the header that begin with `prefix`, without the one that only sets the
/// size of the type.
fn names(prefix: &str) -> Vec<&'static str> {
    let names =
        HEADER.lines().filter(|line| line.starts_with("    CPB_")).filter_map(|line| line.trim().split_once(" = "));
    names.map(|(name, _)| name).filter(|name| name.starts_with(prefix) && !name.ends_with("_MAX_ENUM")).collect()
}

#[test]
fn version_is_that_of_the_header() {
    assert_eq!(API_VERSION_MAJOR, defined("CPB_PROTOCOLS_API_VERSION_MAJOR"));
    assert_eq!(API_VERSION_MINOR, defined("CPB_PROTOCOLS_API_VERSION_MINOR"));
    assert_eq!(API_VERSION_PATCH, defined("CPB_PROTOCOLS_API_VERSION_PATCH"));
    assert_eq!(
        cpb_protocols_api_version(),
        API_VERSION_MAJOR << defined("CPB_API_VERSION_MAJOR_SHIFT")
            | API_VERSION_MINOR << defined("CPB_API_VERSION_MINOR_SHIFT")
            | API_VERSION_PATCH
    );
}

#[test]
fn statuses_are_those_of_the_header() {
    let mut texts = Vec::new();
    for status in ProtocolsStatus::ALL {
        let name = header_name("CPB_PROTOCOLS_STATUS", &format!("{status:?}"));
        assert_eq!(enumerated(&name), status.value());
        texts.push(static_text(cpb_protocols_status_text(status.value())));
    }
    assert_eq!(names("CPB_PROTOCOLS_STATUS_").len(), ProtocolsStatus::ALL.len());
    texts.sort_unstable();
    texts.dedup();
    assert_eq!(texts.len(), ProtocolsStatus::ALL.len(), "each status has a text of its own");
    let past_the_last = u32::try_from(ProtocolsStatus::ALL.len()).unwrap();
    assert_eq!(static_text(cpb_protocols_status_text(past_the_last)), "Unknown status.");
    assert!(!cpb_protocols_status_may_pass(past_the_last));
}

#[test]
fn the_statuses_that_may_pass_need_no_person_and_no_change_of_the_program() {
    use ProtocolsStatus as S;
    let passing: Vec<_> =
        ProtocolsStatus::ALL.iter().filter(|status| cpb_protocols_status_may_pass(status.value())).collect();
    for status in [S::Empty, S::NoRoom, S::StillSending, S::NotReady, S::NoPeerSession, S::PeerKeyRevoked, S::CoreBusy]
    {
        assert!(passing.contains(&&status), "{status:?}");
    }
    for status in [S::Ok, S::InvalidArgument, S::WrongState, S::TooLong, S::NotHeld, S::CoreRefused] {
        assert!(!passing.contains(&&status), "{status:?}");
    }
}

#[test]
fn the_refusals_of_the_protocols_have_their_statuses() {
    let refused = |status| Failure::from(Refusal::LogicalDevice(status));
    let status = cpb::status::Status::NotReady;
    assert_eq!((refused(status).status(), refused(status).core_status()), (ProtocolsStatus::CoreRefused, Some(status)));
    for (refusal, expected) in [
        (Refusal::NotHeld, ProtocolsStatus::NotHeld),
        (Refusal::LogicalDeviceBusy, ProtocolsStatus::CoreBusy),
        (Refusal::ResponseNotPermitted, ProtocolsStatus::ResponseNotPermitted),
    ] {
        assert_eq!((Failure::from(refusal).status(), Failure::from(refusal).core_status()), (expected, None));
        assert_eq!(cpb_protocols_status_may_pass(expected.value()), refusal.may_pass());
    }
}

#[test]
fn log_causes_are_those_of_the_header() {
    let listed = names("CPB_PROTOCOLS_LOG_");
    assert_eq!(listed.len(), LOG_CAUSES.len());
    for cause in LOG_CAUSES {
        let value = enumerated(&header_name("CPB_PROTOCOLS_LOG", &format!("{cause:?}")));
        assert_eq!((log_cause(cause), log_cause_of(value)), (value, Some(cause)));
    }
    for none in [0, enumerated("CPB_PROTOCOLS_LOG_SUSPENSION_NOT_CHANGED") + 1, u32::MAX] {
        assert_eq!(log_cause_of(none), None::<LogCause>);
    }
}

#[test]
fn modes_executions_and_receipts_are_those_of_the_header() {
    const LONGEST: u32 = 5;
    let idempotent = enumerated("CPB_REQUEST_MODE_IDEMPOTENT");
    let at_most_once = enumerated("CPB_REQUEST_MODE_AT_MOST_ONCE");
    assert_eq!(REQUEST_MODE_NOT_TOLD, enumerated("CPB_REQUEST_MODE_NOT_TOLD"));
    assert_eq!(
        (request_mode(RequestMode::Idempotent), request_mode(RequestMode::AtMostOnce)),
        (idempotent, at_most_once)
    );
    assert_eq!(request_mode_of(idempotent), Some(RequestMode::Idempotent));
    assert_eq!(request_mode_of(at_most_once), Some(RequestMode::AtMostOnce));
    assert_eq!((request_mode_of(REQUEST_MODE_NOT_TOLD), request_mode_of(at_most_once + 1)), (None, None));
    let of = |name| notifications_of(enumerated(name), || LONGEST);
    assert_eq!(of("CPB_NOTIFICATIONS_TAKEN_NONE"), Some(Notifications::NotTaken));
    assert_eq!(of("CPB_NOTIFICATIONS_TAKEN_EVERY"), Some(Notifications::Every { longest: LONGEST }));
    assert_eq!(of("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH"), Some(Notifications::OnceEach { longest: LONGEST }));
    assert_eq!(notifications_of(enumerated("CPB_NOTIFICATIONS_TAKEN_ONCE_EACH") + 1, || LONGEST), None);
    for value in [Execution::NotExecuted, Execution::PossiblyExecuted, Execution::Executed] {
        assert_eq!(execution(value), enumerated(&header_name("CPB_REQUEST_EXECUTION", &format!("{value:?}"))));
    }
    for value in [TransferReceipt::Complete, TransferReceipt::Incomplete, TransferReceipt::Unknown] {
        assert_eq!(receipt(value), enumerated(&header_name("CPB_TRANSFER_RECEIPT", &format!("{value:?}"))));
    }
}

#[test]
fn values_of_object_transfer_are_those_of_the_header() {
    use crate::application_data_api as data;
    for (answer, name) in OfferAnswer::ALL.into_iter().zip(["NOTED", "STORED_ALREADY", "DECLINED", "TOO_LONG"]) {
        let value = enumerated(&format!("CPB_OBJECT_OFFER_{name}"));
        assert_eq!((u32::from(answer.value()), offer_answer_of(value)), (value, Some(answer)));
    }
    for (result, name) in ObjectResult::ALL.into_iter().zip(["STORED", "MISMATCH", "ABANDONED"]) {
        let value = enumerated(&format!("CPB_OBJECT_RESULT_{name}"));
        assert_eq!((u32::from(result.value()), object_result_of(value)), (value, Some(result)));
    }
    assert_eq!((offer_answer_of(0), object_result_of(0)), (None, None));
    for (code, name) in [
        (ErrorCode::OBJECT_NOT_AVAILABLE, "OBJECT_NOT_AVAILABLE"),
        (ErrorCode::RANGE_NOT_SATISFIABLE, "RANGE_NOT_SATISFIABLE"),
    ] {
        assert_eq!(u32::from(code.value()), enumerated(&format!("CPB_OBJECT_TRANSFER_ERROR_{name}")));
    }
    for (value, name) in [
        (structures::OBJECT_OPERATION_OFFER, "OBJECT_OPERATION_OFFER"),
        (structures::OBJECT_OPERATION_READ, "OBJECT_OPERATION_READ"),
        (structures::OBJECT_OPERATION_RESULT, "OBJECT_OPERATION_RESULT"),
        (structures::READING_OTHER_EXCHANGE, "OBJECT_READING_OTHER_EXCHANGE"),
        (structures::READING_PART, "OBJECT_READING_PART"),
        (structures::READING_WHOLE, "OBJECT_READING_WHOLE"),
        (structures::READING_MISMATCH, "OBJECT_READING_MISMATCH"),
        (structures::READING_TOO_LONG, "OBJECT_READING_TOO_LONG"),
        (structures::READING_REFUSED, "OBJECT_READING_REFUSED"),
        (structures::READING_NOT_UNDERSTOOD, "OBJECT_READING_NOT_UNDERSTOOD"),
        (data::APPLICATION_DATA_NONE, "APPLICATION_DATA_NONE"),
        (data::APPLICATION_DATA_NOT_RECEIVED, "APPLICATION_DATA_NOT_RECEIVED"),
        (data::APPLICATION_DATA_RECEIVED, "APPLICATION_DATA_RECEIVED"),
        (data::APPLICATION_DATA_MALFORMED, "APPLICATION_DATA_MALFORMED"),
    ] {
        assert_eq!(value, enumerated(&format!("CPB_{name}")));
    }
}

#[test]
fn values_of_membership_request_are_those_of_the_header() {
    let listed = names("CPB_CODE_STATE_");
    assert_eq!(listed.len(), CodeState::ALL.len());
    for state in CodeState::ALL {
        let name = header_name("CPB_CODE_STATE", &format!("{state:?}"));
        assert_eq!(u32::from(state.value()), enumerated(&name));
    }
    for means in [CodeMeans::Conveyed, CodeMeans::Obtained] {
        assert_eq!(code_means(means), enumerated(&header_name("CPB_CODE_MEANS", &format!("{means:?}"))));
    }
    for (value, name) in [(structures::NOTICE_LEAVING, "LEAVING"), (structures::NOTICE_STILL_HERE, "STILL_HERE")] {
        assert_eq!(value, enumerated(&format!("CPB_MEMBERSHIP_NOTICE_{name}")));
    }
}

#[test]
fn causes_of_an_unknown_outcome_are_those_of_the_header() {
    let reason = EndReason::SessionEnded;
    let status = cpb::status::Status::NotReady;
    let causes = [
        (Cause::RequestCut(reason), "REQUEST_CUT"),
        (Cause::ResponseCut(reason), "RESPONSE_CUT"),
        (Cause::RequestRefused(status), "REQUEST_REFUSED"),
        (Cause::TransfersRestarted, "TRANSFERS_RESTARTED"),
        (Cause::PeerRestarted, "PEER_RESTARTED"),
        (Cause::PeerKeyRevoked, "PEER_KEY_REVOKED"),
        (Cause::PeerKeyCopied, "PEER_KEY_COPIED"),
        (Cause::PeerSuspended, "PEER_SUSPENDED"),
        (Cause::Suspended, "SUSPENDED"),
        (Cause::Stopped, "STOPPED"),
    ];
    assert_eq!(cause_kind(None), enumerated("CPB_EXCHANGE_CAUSE_NONE"));
    assert_eq!(names("CPB_EXCHANGE_CAUSE_").len(), causes.len() + 1);
    for (cause, name) in causes {
        let fields = structures::CauseFields::from(Some(cause));
        assert_eq!(fields.kind, enumerated(&format!("CPB_EXCHANGE_CAUSE_{name}")));
        let cut = matches!(cause, Cause::RequestCut(_) | Cause::ResponseCut(_));
        assert_eq!(fields.end_reason, if cut { reason.value() } else { 0 });
        let refused = matches!(cause, Cause::RequestRefused(_));
        assert_eq!(fields.core_status, if refused { status.value() } else { 0 });
    }
}

#[test]
fn directions_and_end_reasons_of_the_core_are_read() {
    for direction in [Direction::Outgoing, Direction::Incoming] {
        let value = enumerated(&header_name("CPB_TRANSFER", &format!("{direction:?}")));
        assert_eq!(direction_of(value), Some(direction));
    }
    let listed = CORE_HEADER.lines().filter(|line| line.starts_with("    CPB_TRANSFER_END_"));
    let mut read = 0;
    for line in listed.filter(|line| !line.contains("_MAX_ENUM")) {
        let value = enumerated(line.trim().split_once(" = ").unwrap().0);
        assert_eq!(end_reason_of(value).map(EndReason::value), Some(value), "{line}");
        read += 1;
    }
    assert!(read > 0);
    for reason in CodeCloseReason::ALL {
        let value = enumerated(&header_name("CPB_CODE", &format!("{reason:?}")));
        assert_eq!(close_reason_of(value), Some(reason));
    }
    assert_eq!((direction_of(u32::MAX), end_reason_of(u32::MAX), close_reason_of(u32::MAX)), (None, None, None));
}

#[test]
fn error_codes_have_their_names() {
    let listed = names("CPB_EXCHANGE_ERROR_");
    for name in &listed {
        let code = u16::try_from(enumerated(name)).unwrap();
        let expected = match name.strip_prefix("CPB_EXCHANGE_ERROR_").unwrap() {
            "PROTOCOL_SPECIFIC_FIRST" => "protocol-specific".to_owned(),
            assigned => assigned.to_lowercase(),
        };
        assert_eq!(static_text(cpb_exchange_error_name(code)), expected);
    }
    let last = u16::try_from(listed.len()).unwrap();
    for unassigned in [0, last, u16::try_from(enumerated("CPB_EXCHANGE_ERROR_PROTOCOL_SPECIFIC_FIRST")).unwrap() - 1] {
        assert_eq!(static_text(cpb_exchange_error_name(unassigned)), "unassigned");
    }
    assert_eq!(static_text(cpb_exchange_error_name(ErrorCode::NOT_SUPPORTED.value())), "not_supported");
}

#[test]
fn constants_are_those_of_the_header() {
    use cpb_application_protocols as protocols;
    let length = |name| usize::try_from(defined(name)).unwrap();
    assert_eq!(protocols::MAX_ECHO_DATA_LENGTH, length("CPB_MAX_ECHO_DATA_LENGTH"));
    assert_eq!(protocols::MAX_ASKED_PROTOCOLS, length("CPB_MAX_ASKED_PROTOCOLS"));
    assert_eq!(protocols::MAX_DESCRIPTION_TEXT_LENGTH, length("CPB_MAX_DESCRIPTION_TEXT_LENGTH"));
    assert_eq!(protocols::MAX_OS_NAME_LENGTH, length("CPB_MAX_OS_NAME_LENGTH"));
    assert_eq!(protocols::MAX_OS_VERSION_LENGTH, length("CPB_MAX_OS_VERSION_LENGTH"));
    assert_eq!(protocols::MAX_OBJECT_TEXT_LENGTH, length("CPB_MAX_OBJECT_TEXT_LENGTH"));
    assert_eq!(protocols::APPLICATION_DATA_SALT_LENGTH, length("CPB_APPLICATION_DATA_SALT_LENGTH"));
    assert_eq!(protocols::MAX_ENTRY_NAME_LENGTH, length("CPB_MAX_APPLICATION_DATA_ENTRY_NAME_LENGTH"));
    assert_eq!(protocols::MAX_APPLICATION_DATA_LENGTH, u64::from(defined("CPB_MAX_APPLICATION_DATA_LENGTH")));
    assert_eq!(protocols::MAX_MEMBERSHIP_RECORD_LENGTH, length("CPB_MAX_MEMBERSHIP_RECORD_LENGTH"));
    for (number, name) in [
        (protocols::ECHO, "ECHO"),
        (protocols::DEVICE_DESCRIPTION, "DEVICE_DESCRIPTION"),
        (protocols::TRANSFER_RECEIPT, "TRANSFER_RECEIPT"),
        (protocols::OBJECT_TRANSFER, "OBJECT_TRANSFER"),
        (protocols::MEMBERSHIP_REQUEST, "MEMBERSHIP_REQUEST"),
    ] {
        assert_eq!(u32::from(number), enumerated(&format!("CPB_APPLICATION_PROTOCOL_{name}")));
    }
}

/// The names that the header declares are the ones the crate exports: a name the crate lacks does not
/// link here, and one the header lacks is found by the count.
#[test]
fn every_function_of_the_header_is_exported() {
    let sources = [
        include_str!("lib.rs"),
        include_str!("setup_api.rs"),
        include_str!("exchange_api.rs"),
        include_str!("standard_api.rs"),
        include_str!("object_api.rs"),
        include_str!("application_data_api.rs"),
        include_str!("membership_api.rs"),
    ];
    let exported = |source: &'static str| {
        let lines = source.lines().filter(|line| line.contains("extern \"C\" fn cpb_"));
        lines.map(|line| line.split_once("fn ").unwrap().1.split_once('(').unwrap().0)
    };
    let mut exported: Vec<_> = sources.into_iter().flat_map(exported).collect();
    let declared = |line: &'static str| {
        let name = line.split_once('(')?.0.rsplit([' ', '*']).next()?;
        (!line.starts_with([' ', '/', '#', 't', '}']) && name.starts_with("cpb_")).then_some(name)
    };
    let mut declared: Vec<_> = HEADER.lines().filter_map(declared).collect();
    exported.sort_unstable();
    declared.sort_unstable();
    assert_eq!(exported, declared);
}

/// The lints of this crate are the workspace's, but for unsafe code.
#[test]
fn lints_are_those_of_the_workspace_but_unsafe_code() {
    let entries = |manifest: &'static str, tables: [&str; 2]| -> Vec<&str> {
        let mut entries = Vec::new();
        let mut inside = false;
        for line in manifest.lines() {
            if line.starts_with('[') {
                inside = tables.contains(&line);
            } else if inside && !line.trim().is_empty() && !line.starts_with('#') && !line.starts_with("unsafe_code") {
                entries.push(line);
            }
        }
        entries
    };
    let workspace = entries(WORKSPACE_MANIFEST, ["[workspace.lints.rust]", "[workspace.lints.clippy]"]);
    assert!(!workspace.is_empty());
    assert_eq!(entries(OWN_MANIFEST, ["[lints.rust]", "[lints.clippy]"]), workspace);
    assert!(OWN_MANIFEST.contains("unsafe_code = \"deny\""));
}
