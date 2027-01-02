/* SPDX-License-Identifier: MPL-2.0 */
/* Copyright (C) 2026 HunterEwok */

/*
 * C interface of the Ciphered Private Bus application protocols, for specification version 1.0.0.
 *
 * Built from include/cpb_application_protocols.toml by .github/scripts/check_api.py; do not edit by
 * hand.
 * docs/spec/application-protocols.md describes the protocols.
 */

#ifndef CPB_APPLICATION_PROTOCOLS_H
#define CPB_APPLICATION_PROTOCOLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cpb.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------------------------------------------------- constants */

/**
 * Major version of this interface. A change of the major version may break source and binary
 * compatibility.
 */
#define CPB_PROTOCOLS_API_VERSION_MAJOR 0u

/**
 * Minor version of this interface. From major version 1 on, a later minor version only adds
 * functions, enumeration values and structure fields at the end.
 */
#define CPB_PROTOCOLS_API_VERSION_MINOR 1u

/**
 * Patch number of this interface. It changes no declaration.
 */
#define CPB_PROTOCOLS_API_VERSION_PATCH 0u

/**
 * Bytes of a response or a notification before its body (application-protocols.md 2.2).
 */
#define CPB_EXCHANGE_HEADER_LENGTH 9u

/**
 * Bytes of a request before its body (application-protocols.md 2.2).
 */
#define CPB_REQUEST_HEADER_LENGTH 17u

/**
 * The longest diagnostic of an error, in bytes (application-protocols.md 2.2).
 */
#define CPB_MAX_DIAGNOSTIC_LENGTH 255u

/**
 * The longest data of an echo, in bytes (application-protocols.md 2.2).
 */
#define CPB_MAX_ECHO_DATA_LENGTH 1007u

/**
 * The longest manufacturer, model and software version, in bytes (application-protocols.md 2.2).
 */
#define CPB_MAX_DESCRIPTION_TEXT_LENGTH 128u

/**
 * The appearance of a device that does not state its kind (application-protocols.md 2.2).
 */
#define CPB_APPEARANCE_NOT_STATED 0u

/**
 * The longest name of an operating system, in bytes (application-protocols.md 2.2).
 */
#define CPB_MAX_OS_NAME_LENGTH 32u

/**
 * The longest version of an operating system, in bytes (application-protocols.md 2.2).
 */
#define CPB_MAX_OS_VERSION_LENGTH 32u

/**
 * The most application protocol numbers a request for a description names (application-protocols.md
 * 2.2).
 */
#define CPB_MAX_ASKED_PROTOCOLS 127u

/**
 * The max_transfer_length of a protocol whose limit the device does not state (application-
 * protocols.md 2.2).
 */
#define CPB_TRANSFER_LENGTH_NOT_STATED 0u

/**
 * The longest name of a protocol for private use, in bytes (application-protocols.md 5.1).
 */
#define CPB_MAX_PRIVATE_NAME_LENGTH 255u

/**
 * The longest name and the longest media type of an offer, in bytes (object-transfer.md 3.1).
 */
#define CPB_MAX_OBJECT_TEXT_LENGTH 255u

/**
 * Bytes of the salt of application data (object-transfer.md 6.1).
 */
#define CPB_APPLICATION_DATA_SALT_LENGTH 32u

/**
 * The longest name of an entry, in bytes (object-transfer.md 6.1).
 */
#define CPB_MAX_APPLICATION_DATA_ENTRY_NAME_LENGTH 255u

/**
 * The longest application data, in bytes: max_application_data_length of object-transfer.md 7.2.
 */
#define CPB_MAX_APPLICATION_DATA_LENGTH 65569u

/**
 * The longest record of cpb_membership_host_poll_record, in bytes.
 */
#define CPB_MAX_MEMBERSHIP_RECORD_LENGTH 2u

/**
 * The interface version as cpb_protocols_api_version returns it.
 */
#define CPB_PROTOCOLS_API_VERSION \
    ((CPB_PROTOCOLS_API_VERSION_MAJOR << CPB_API_VERSION_MAJOR_SHIFT) | \
     (CPB_PROTOCOLS_API_VERSION_MINOR << CPB_API_VERSION_MINOR_SHIFT) | \
     CPB_PROTOCOLS_API_VERSION_PATCH)

/* -------------------------------------------------------------- enumerations */

/**
 * The result of a call. A call that is refused sends nothing, and changes nothing but the status
 * that cpb_protocols_last_core_status gives.
 */
typedef enum cpb_protocols_status {
    /**
     * The call did what it says.
     */
    CPB_PROTOCOLS_STATUS_OK = 0,
    /**
     * There is nothing to give now.
     */
    CPB_PROTOCOLS_STATUS_EMPTY = 1,
    /**
     * An argument has a value that the call does not take, a pointer that must not be NULL is NULL,
     * or a struct_size is smaller than the structure of this interface version.
     */
    CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT = 2,
    /**
     * The memory given to init is smaller than cpb_protocols_memory_size says, or the limits need
     * more than the address space has.
     */
    CPB_PROTOCOLS_STATUS_MEMORY_TOO_SMALL = 3,
    /**
     * The memory given to init is not aligned to CPB_MEMORY_ALIGNMENT.
     */
    CPB_PROTOCOLS_STATUS_MISALIGNED_MEMORY = 4,
    /**
     * The protocols were wiped.
     */
    CPB_PROTOCOLS_STATUS_WRONG_STATE = 5,
    /**
     * The buffer for a text is too small; the length needed is given.
     */
    CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL = 6,
    /**
     * The application protocol is not defined, or is not one the call is for.
     */
    CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL = 7,
    /**
     * The definition of the protocol breaks the specification, its messages do not fit in the
     * memory, or the limits leave no place for its messages or for its answers.
     */
    CPB_PROTOCOLS_STATUS_INVALID_DEFINITION = 8,
    /**
     * The message is longer than the memory given for it, or than the protocol allows.
     */
    CPB_PROTOCOLS_STATUS_TOO_LONG = 9,
    /**
     * Every place for it is taken; a place becomes free when an exchange or a message ends. The
     * places of the definitions (cpb_protocols_define_protocol) and of the exceptions
     * (cpb_protocols_set_taken_from) do not become free by themselves.
     */
    CPB_PROTOCOLS_STATUS_NO_ROOM = 10,
    /**
     * The library holds no exchange, request, notification or transfer of this name.
     */
    CPB_PROTOCOLS_STATUS_NOT_HELD = 11,
    /**
     * The last copy of the message is still being sent.
     */
    CPB_PROTOCOLS_STATUS_STILL_SENDING = 12,
    /**
     * The exchange has its outcome already; cpb_protocols_poll_event gives it.
     */
    CPB_PROTOCOLS_STATUS_ALREADY_DECIDED = 13,
    /**
     * The protocols were made in a session of the core that was already running, whose exchange
     * numbers they do not know; start a new session of the core.
     */
    CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE = 14,
    /**
     * Every exchange number of the session is used; start a new session of the core (application-
     * protocols.md 3.3).
     */
    CPB_PROTOCOLS_STATUS_EXCHANGE_NUMBERS_USED = 15,
    /**
     * The core has no group state certificate of this session yet.
     */
    CPB_PROTOCOLS_STATUS_NOT_READY = 16,
    /**
     * There is no pipe to a session of the other device.
     */
    CPB_PROTOCOLS_STATUS_NO_PEER_SESSION = 17,
    /**
     * This device is suspended.
     */
    CPB_PROTOCOLS_STATUS_SUSPENDED = 18,
    /**
     * The other device is suspended, and so cannot answer.
     */
    CPB_PROTOCOLS_STATUS_PEER_SUSPENDED = 19,
    /**
     * The key of the other device is revoked.
     */
    CPB_PROTOCOLS_STATUS_PEER_KEY_REVOKED = 20,
    /**
     * The key of the other device is known to be copied.
     */
    CPB_PROTOCOLS_STATUS_PEER_KEY_COPIED = 21,
    /**
     * The group state does not permit transfers to the other device.
     */
    CPB_PROTOCOLS_STATUS_NOT_PERMITTED = 22,
    /**
     * The group state does not permit transfers from the other device, which therefore cannot
     * answer.
     */
    CPB_PROTOCOLS_STATUS_RESPONSE_NOT_PERMITTED = 23,
    /**
     * The core has no room now for one more transfer.
     */
    CPB_PROTOCOLS_STATUS_CORE_BUSY = 24,
    /**
     * The core refused with the status that cpb_protocols_last_core_status gives.
     */
    CPB_PROTOCOLS_STATUS_CORE_REFUSED = 25,
    /**
     * The library was built without the cipher suite, and so without its hash.
     */
    CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT = 26,
    /**
     * The other device is not the host of the group, and gets no membership request.
     */
    CPB_PROTOCOLS_STATUS_NOT_HOST = 27,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PROTOCOLS_STATUS_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_protocols_status;

/**
 * The application protocol numbers that the message format assigns (format 16.4). The number 0 is
 * reserved, and every other number below CPB_APPLICATION_PROTOCOL_PRIVATE_USE_FIRST is unassigned.
 */
typedef enum cpb_application_protocol {
    /**
     * Echo.
     */
    CPB_APPLICATION_PROTOCOL_ECHO = 1,
    /**
     * Device Description.
     */
    CPB_APPLICATION_PROTOCOL_DEVICE_DESCRIPTION = 2,
    /**
     * Transfer Receipt.
     */
    CPB_APPLICATION_PROTOCOL_TRANSFER_RECEIPT = 3,
    /**
     * Object Transfer (object-transfer.md).
     */
    CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER = 4,
    /**
     * Membership Request (membership-request.md).
     */
    CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST = 5,
    /**
     * The first number for private use.
     */
    CPB_APPLICATION_PROTOCOL_PRIVATE_USE_FIRST = 61440,
    /**
     * The last number for private use.
     */
    CPB_APPLICATION_PROTOCOL_PRIVATE_USE_LAST = 65535,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_APPLICATION_PROTOCOL_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_application_protocol;

/**
 * What the transfers of a protocol carry.
 */
typedef enum cpb_protocol_form {
    /**
     * Messages of Request and Response, version 1.
     */
    CPB_PROTOCOL_FORM_REQUEST_RESPONSE = 1,
    /**
     * Anything else: the application sends the transfers and reads their events itself.
     */
    CPB_PROTOCOL_FORM_OTHER = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PROTOCOL_FORM_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_protocol_form;

/**
 * The mode of a request (application-protocols.md 3.4).
 */
typedef enum cpb_request_mode {
    /**
     * In a definition: the body of each request tells its mode. From a cpb_mode_of_request: this
     * body does not tell it.
     */
    CPB_REQUEST_MODE_NOT_TOLD = 0,
    /**
     * Executing the request again changes nothing.
     */
    CPB_REQUEST_MODE_IDEMPOTENT = 1,
    /**
     * The request has an effect that must not be repeated.
     */
    CPB_REQUEST_MODE_AT_MOST_ONCE = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_REQUEST_MODE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_request_mode;

/**
 * Which notifications of a protocol the device takes (application-protocols.md 3.8).
 */
typedef enum cpb_notifications_taken {
    /**
     * None: the protocol defines none, or the device takes none.
     */
    CPB_NOTIFICATIONS_TAKEN_NONE = 0,
    /**
     * Every one, also one that has been taken before.
     */
    CPB_NOTIFICATIONS_TAKEN_EVERY = 1,
    /**
     * Each one once: a copy of one already taken is discarded.
     */
    CPB_NOTIFICATIONS_TAKEN_ONCE_EACH = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_NOTIFICATIONS_TAKEN_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_notifications_taken;

/**
 * How an exchange ended (application-protocols.md 3.5).
 */
typedef enum cpb_exchange_outcome {
    /**
     * The responder executed the request and sent a response. The application checks that its body
     * follows the specification of its protocol.
     */
    CPB_EXCHANGE_OUTCOME_RESPONSE = 1,
    /**
     * Echo: the other device returned the data.
     */
    CPB_EXCHANGE_OUTCOME_ECHO = 2,
    /**
     * Device Description: the other device described itself.
     */
    CPB_EXCHANGE_OUTCOME_DESCRIPTION = 3,
    /**
     * Transfer Receipt: the receiver told what it knows of the transfer.
     */
    CPB_EXCHANGE_OUTCOME_RECEIPT = 4,
    /**
     * The responder answered with an error.
     */
    CPB_EXCHANGE_OUTCOME_ERROR = 5,
    /**
     * The answer breaks the specification; the request may have been executed.
     */
    CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD = 6,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_EXCHANGE_OUTCOME_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_exchange_outcome;

/**
 * The code of an error (application-protocols.md 3.9 and 10.2). Any other value can arrive too; it
 * then means that the request was possibly executed.
 */
typedef enum cpb_exchange_error_code {
    /**
     * The message or its body does not follow the specification of the protocol.
     */
    CPB_EXCHANGE_ERROR_MALFORMED_REQUEST = 1,
    /**
     * The responder implements the protocol but not this request.
     */
    CPB_EXCHANGE_ERROR_NOT_SUPPORTED = 2,
    /**
     * The application of the responder does not allow this request to this requester.
     */
    CPB_EXCHANGE_ERROR_NOT_ALLOWED = 3,
    /**
     * The request is longer than the responder takes.
     */
    CPB_EXCHANGE_ERROR_REQUEST_TOO_LONG = 4,
    /**
     * The responder has no room to execute the request now.
     */
    CPB_EXCHANGE_ERROR_BUSY = 5,
    /**
     * The response does not fit in max_response_length.
     */
    CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG = 6,
    /**
     * The responder began to execute the request and could not finish.
     */
    CPB_EXCHANGE_ERROR_EXECUTION_FAILED = 7,
    /**
     * The request was executed earlier and its response is no longer kept.
     */
    CPB_EXCHANGE_ERROR_RESPONSE_NOT_KEPT = 8,
    /**
     * The responder does not know whether it executed the request.
     */
    CPB_EXCHANGE_ERROR_OUTCOME_UNKNOWN = 9,
    /**
     * The first code that the specification of a protocol may assign.
     */
    CPB_EXCHANGE_ERROR_PROTOCOL_SPECIFIC_FIRST = 32768,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_EXCHANGE_ERROR_CODE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_exchange_error_code;

/**
 * Whether the request that an error answers was executed (application-protocols.md 3.9).
 */
typedef enum cpb_request_execution {
    /**
     * It was not executed.
     */
    CPB_REQUEST_EXECUTION_NOT_EXECUTED = 1,
    /**
     * It may have been executed.
     */
    CPB_REQUEST_EXECUTION_POSSIBLY_EXECUTED = 2,
    /**
     * It was executed.
     */
    CPB_REQUEST_EXECUTION_EXECUTED = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_REQUEST_EXECUTION_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_request_execution;

/**
 * What the receiver of a transfer knows of it (application-protocols.md 6.1).
 */
typedef enum cpb_transfer_receipt {
    /**
     * Every packet of the transfer was taken. It does not mean that the data are stored, processed
     * or correct.
     */
    CPB_TRANSFER_RECEIPT_COMPLETE = 1,
    /**
     * The transfer is open, and packets of it are missing. They may be on their way.
     */
    CPB_TRANSFER_RECEIPT_INCOMPLETE = 2,
    /**
     * The receiver knows nothing of the transfer. That is no proof that the transfer did not
     * arrive.
     */
    CPB_TRANSFER_RECEIPT_UNKNOWN = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_TRANSFER_RECEIPT_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_transfer_receipt;

/**
 * What the core reported while an exchange waited for its response.
 */
typedef enum cpb_exchange_cause_kind {
    /**
     * Nothing.
     */
    CPB_EXCHANGE_CAUSE_NONE = 0,
    /**
     * The transfer of a copy of the request ended before its last packet; end_reason says why.
     */
    CPB_EXCHANGE_CAUSE_REQUEST_CUT = 1,
    /**
     * The transfer of the response ended before its last packet; end_reason says why.
     */
    CPB_EXCHANGE_CAUSE_RESPONSE_CUT = 2,
    /**
     * The core refused a packet of the request with core_status.
     */
    CPB_EXCHANGE_CAUSE_REQUEST_REFUSED = 3,
    /**
     * A new session of this device, or a new group state, ended the transfers that were open.
     */
    CPB_EXCHANGE_CAUSE_TRANSFERS_RESTARTED = 4,
    /**
     * The other device began a new session.
     */
    CPB_EXCHANGE_CAUSE_PEER_RESTARTED = 5,
    /**
     * The key of the other device was revoked.
     */
    CPB_EXCHANGE_CAUSE_PEER_KEY_REVOKED = 6,
    /**
     * The key of the other device was found to be copied.
     */
    CPB_EXCHANGE_CAUSE_PEER_KEY_COPIED = 7,
    /**
     * The other device was suspended.
     */
    CPB_EXCHANGE_CAUSE_PEER_SUSPENDED = 8,
    /**
     * This device was suspended.
     */
    CPB_EXCHANGE_CAUSE_SUSPENDED = 9,
    /**
     * The core stopped.
     */
    CPB_EXCHANGE_CAUSE_STOPPED = 10,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_EXCHANGE_CAUSE_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_exchange_cause_kind;

/**
 * What happened. The kind names the member of cpb_protocols_event_detail that is set.
 */
typedef enum cpb_protocols_event_kind {
    /**
     * An exchange of this device ended: exchange_ended.
     */
    CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED = 1,
    /**
     * Another device sent a request: request. The application executes it and answers with
     * cpb_protocols_send_response or cpb_protocols_send_error; until then the request keeps its
     * places. A request of Object Transfer (CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER) has answers
     * of its own: cpb_protocols_read_object_request reads it, and cpb_object_operation names them.
     * One of Membership Request (CPB_APPLICATION_PROTOCOL_MEMBERSHIP_REQUEST), which only the host
     * gets, goes to cpb_membership_host_take_request.
     */
    CPB_PROTOCOLS_EVENT_REQUEST = 2,
    /**
     * Another device sent a notification: notification.
     */
    CPB_PROTOCOLS_EVENT_NOTIFICATION = 3,
    /**
     * Another device sent its description without being asked: description.
     */
    CPB_PROTOCOLS_EVENT_DESCRIPTION = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PROTOCOLS_EVENT_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_protocols_event_kind;

/**
 * What a log record tells.
 */
typedef enum cpb_protocols_log_cause {
    /**
     * A message shorter than its header, or of a kind that is not assigned, was discarded.
     */
    CPB_PROTOCOLS_LOG_UNREADABLE_MESSAGE = 1,
    /**
     * A request shorter than its header, or that takes no response, was discarded.
     */
    CPB_PROTOCOLS_LOG_UNREADABLE_REQUEST = 2,
    /**
     * A request or notification was discarded: this device does not take the protocol from the
     * sender.
     */
    CPB_PROTOCOLS_LOG_PROTOCOL_NOT_TAKEN = 3,
    /**
     * A request was discarded: this device cannot send to the requester.
     */
    CPB_PROTOCOLS_LOG_CANNOT_ANSWER = 4,
    /**
     * A copy of a request that is being executed was discarded.
     */
    CPB_PROTOCOLS_LOG_ALREADY_EXECUTING = 5,
    /**
     * A copy of a request was discarded: its response is still being sent.
     */
    CPB_PROTOCOLS_LOG_RESPONSE_STILL_SENDING = 6,
    /**
     * A request was discarded: there is no room to remember its device and protocol.
     */
    CPB_PROTOCOLS_LOG_NO_ROOM_FOR_SOURCE = 7,
    /**
     * A request was discarded: the protocols were made during the session of the core, and do not
     * know what was executed before.
     */
    CPB_PROTOCOLS_LOG_SESSION_BEGAN_BEFORE = 8,
    /**
     * There was no room to send the answer.
     */
    CPB_PROTOCOLS_LOG_NO_ROOM_FOR_ANSWER = 9,
    /**
     * The mode of the request cannot be told from its body.
     */
    CPB_PROTOCOLS_LOG_MODE_NOT_TOLD = 10,
    /**
     * The request is longer than this device takes.
     */
    CPB_PROTOCOLS_LOG_REQUEST_TOO_LONG = 11,
    /**
     * There is no room to execute the request.
     */
    CPB_PROTOCOLS_LOG_NO_ROOM_FOR_REQUEST = 12,
    /**
     * A data packet other than the last is not full.
     */
    CPB_PROTOCOLS_LOG_PACKET_NOT_FULL = 13,
    /**
     * The body does not follow the specification of the protocol.
     */
    CPB_PROTOCOLS_LOG_MALFORMED_BODY = 14,
    /**
     * The description of this device is longer than longest_message_sent.
     */
    CPB_PROTOCOLS_LOG_DESCRIPTION_TOO_LONG = 15,
    /**
     * The response is longer than the requester takes.
     */
    CPB_PROTOCOLS_LOG_RESPONSE_TOO_LONG = 16,
    /**
     * The response of a request that was executed is no longer kept.
     */
    CPB_PROTOCOLS_LOG_RESPONSE_NOT_KEPT = 17,
    /**
     * The exchange identifier is old, or the request belongs to an earlier session.
     */
    CPB_PROTOCOLS_LOG_OLD_REQUEST = 18,
    /**
     * The application answered a request with an error.
     */
    CPB_PROTOCOLS_LOG_ANSWERED_WITH_ERROR = 19,
    /**
     * A response or an error was discarded: no exchange waits for it.
     */
    CPB_PROTOCOLS_LOG_NO_SUCH_EXCHANGE = 20,
    /**
     * The answer to a request was not understood.
     */
    CPB_PROTOCOLS_LOG_RESPONSE_NOT_UNDERSTOOD = 21,
    /**
     * A notification was discarded: this device takes none in this protocol.
     */
    CPB_PROTOCOLS_LOG_NOTIFICATION_NOT_TAKEN = 22,
    /**
     * A notification was discarded: it is longer than this device takes.
     */
    CPB_PROTOCOLS_LOG_NOTIFICATION_TOO_LONG = 23,
    /**
     * A notification was discarded: it has been taken before, or is older than those remembered.
     */
    CPB_PROTOCOLS_LOG_NOTIFICATION_TAKEN_BEFORE = 24,
    /**
     * A message was given up unfinished to make room for another.
     */
    CPB_PROTOCOLS_LOG_MESSAGE_GIVEN_UP = 25,
    /**
     * A message was discarded: there was no room to put it together.
     */
    CPB_PROTOCOLS_LOG_NO_ROOM_FOR_MESSAGE = 26,
    /**
     * An answer or a notification was not sent whole.
     */
    CPB_PROTOCOLS_LOG_NOT_SENT = 27,
    /**
     * The core did not forget a transfer.
     */
    CPB_PROTOCOLS_LOG_TRANSFER_NOT_FORGOTTEN = 28,
    /**
     * A request for an operation that the protocol does not have in this version was refused.
     */
    CPB_PROTOCOLS_LOG_OPERATION_NOT_SUPPORTED = 29,
    /**
     * The application data with the hash of the group state are malformed. They were made so on the
     * host; the record names no device.
     */
    CPB_PROTOCOLS_LOG_MALFORMED_APPLICATION_DATA = 30,
    /**
     * A membership request was refused: this device is not the host.
     */
    CPB_PROTOCOLS_LOG_NOT_HOST = 31,
    /**
     * A membership request was refused: the application does not allow it to this group member
     * (cpb_membership_host_allow), or the device is no group member any more.
     */
    CPB_PROTOCOLS_LOG_MEMBERSHIP_NOT_ALLOWED = 32,
    /**
     * A request for a code was refused: the earlier code of this group member is not decided yet,
     * or an event of the core that tells how it ended is still to come.
     */
    CPB_PROTOCOLS_LOG_CODE_UNDECIDED = 33,
    /**
     * A conveyed code was refused: it is open already, and did not come from this group member.
     */
    CPB_PROTOCOLS_LOG_CODE_OPEN_ALREADY = 34,
    /**
     * A membership request was refused: there is no room for one more bootstrapping code, admission
     * request or group member.
     */
    CPB_PROTOCOLS_LOG_NO_ROOM_FOR_CODE = 35,
    /**
     * The core did not open a bootstrapping code; core_status says why.
     */
    CPB_PROTOCOLS_LOG_CODE_NOT_OPENED = 36,
    /**
     * The application said that a record of Membership Request was not stored.
     */
    CPB_PROTOCOLS_LOG_RECORD_NOT_STORED = 37,
    /**
     * The core did not suspend a device that is leaving; core_status says why. It is tried again
     * with the next events.
     */
    CPB_PROTOCOLS_LOG_SUSPENSION_NOT_CHANGED = 38,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PROTOCOLS_LOG_CAUSE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_protocols_log_cause;

/**
 * The error codes that object-transfer.md 3.4 assigns, beside those of cpb_exchange_error_code. In
 * both cases the request was not executed.
 */
typedef enum cpb_object_transfer_error {
    /**
     * The source does not hold the object, or does not give it to this device; it does not say
     * which.
     */
    CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE = 32769,
    /**
     * The offset is above the length of the object.
     */
    CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE = 32770,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_OBJECT_TRANSFER_ERROR_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_object_transfer_error;

/**
 * What a request of Object Transfer asks (object-transfer.md 3).
 */
typedef enum cpb_object_operation {
    /**
     * A source offers an object; cpb_protocols_answer_object_offer answers.
     */
    CPB_OBJECT_OPERATION_OFFER = 1,
    /**
     * A recipient asks for a range; cpb_protocols_send_object_range answers, or
     * cpb_protocols_send_error with CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE for an object
     * that this device does not hold or does not give to the recipient, or with
     * CPB_EXCHANGE_ERROR_BUSY.
     */
    CPB_OBJECT_OPERATION_READ = 2,
    /**
     * A recipient says how the transfer of an object ended; cpb_protocols_take_object_result
     * answers.
     */
    CPB_OBJECT_OPERATION_RESULT = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_OBJECT_OPERATION_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_object_operation;

/**
 * How a recipient answers an offer (object-transfer.md 3.1).
 */
typedef enum cpb_object_offer_answer {
    /**
     * It has taken note of the offer; it may read the object later, or not at all.
     */
    CPB_OBJECT_OFFER_NOTED = 1,
    /**
     * It holds the object already.
     */
    CPB_OBJECT_OFFER_STORED_ALREADY = 2,
    /**
     * It does not take the object.
     */
    CPB_OBJECT_OFFER_DECLINED = 3,
    /**
     * The object is longer than what it takes.
     */
    CPB_OBJECT_OFFER_TOO_LONG = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_OBJECT_OFFER_ANSWER_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_object_offer_answer;

/**
 * How the transfer of an offered object ended at the recipient (object-transfer.md 3.3).
 */
typedef enum cpb_object_result {
    /**
     * The recipient has the whole object, has checked it and has stored it.
     */
    CPB_OBJECT_RESULT_STORED = 1,
    /**
     * The content that arrived has another hash or length, and the recipient has discarded it. The
     * source compares the content it holds with the object hash before it answers another read.
     */
    CPB_OBJECT_RESULT_MISMATCH = 2,
    /**
     * The recipient will not take the object, or not the rest of it.
     */
    CPB_OBJECT_RESULT_ABANDONED = 3,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_OBJECT_RESULT_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_object_result;

/**
 * What came of a range (object-transfer.md 5).
 */
typedef enum cpb_object_reading_step_kind {
    /**
     * The exchange is not that of the range asked for last, and nothing changed.
     */
    CPB_OBJECT_READING_OTHER_EXCHANGE = 1,
    /**
     * Further bytes of the content, for the application to store. They are not the object yet:
     * until CPB_OBJECT_READING_WHOLE nobody has checked them, and the application uses them for
     * nothing else. It asks for the next range once they are stored.
     */
    CPB_OBJECT_READING_PART = 2,
    /**
     * The last bytes, or none if all had come before; the length and the hash of the whole are
     * right. With these bytes stored, the application has the object.
     */
    CPB_OBJECT_READING_WHOLE = 3,
    /**
     * The content is not the object: two lengths of it differ, or its hash is another. The
     * application discards all it has stored of it. The reading has ended and does not begin again
     * by itself: the application decides whether to begin another one, and with which source.
     */
    CPB_OBJECT_READING_MISMATCH = 4,
    /**
     * The object is longer than greatest_length. The reading has ended.
     */
    CPB_OBJECT_READING_TOO_LONG = 5,
    /**
     * The source answered with an error. The application can ask again, after a longer time each
     * time for CPB_EXCHANGE_ERROR_BUSY, or ask another source.
     */
    CPB_OBJECT_READING_REFUSED = 6,
    /**
     * The answer does not follow the specification. The application can ask again.
     */
    CPB_OBJECT_READING_NOT_UNDERSTOOD = 7,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_OBJECT_READING_STEP_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_object_reading_step_kind;

/**
 * What a device has of the application data of its group state (object-transfer.md 6.4).
 */
typedef enum cpb_application_data_state {
    /**
     * The group has none.
     */
    CPB_APPLICATION_DATA_NONE = 1,
    /**
     * The device does not hold the data of this group state;
     * cpb_object_reading_init_application_data begins to read them. Data of an earlier group state
     * are not those of this one: the group owner may have withdrawn what they allowed.
     */
    CPB_APPLICATION_DATA_NOT_RECEIVED = 2,
    /**
     * The device holds them.
     */
    CPB_APPLICATION_DATA_RECEIVED = 3,
    /**
     * The device holds them, and they are malformed: they were made so on the host, and no other
     * group member has better ones.
     */
    CPB_APPLICATION_DATA_MALFORMED = 4,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_APPLICATION_DATA_STATE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_application_data_state;

/**
 * What has become of a code that a group member conveyed or obtained (membership-request.md 3.3).
 */
typedef enum cpb_code_state {
    /**
     * The host waits for a new device with this code, or is bootstrapping one.
     */
    CPB_CODE_STATE_OPEN = 1,
    /**
     * A new device was bootstrapped with the code and waits for the decision of the group owner.
     */
    CPB_CODE_STATE_AWAITING_DECISION = 2,
    /**
     * The host has taken a group state that names the new device.
     */
    CPB_CODE_STATE_ADMITTED = 3,
    /**
     * The group owner refused the new device.
     */
    CPB_CODE_STATE_REFUSED = 4,
    /**
     * The time of the code passed.
     */
    CPB_CODE_STATE_EXPIRED = 5,
    /**
     * The host closed the short code after failed checks.
     */
    CPB_CODE_STATE_CHECKS_FAILED = 6,
    /**
     * The code was closed before its time.
     */
    CPB_CODE_STATE_REVOKED = 7,
    /**
     * The host knows nothing of the code: it never had it, or has forgotten it since, as after a
     * restart.
     */
    CPB_CODE_STATE_UNKNOWN = 8,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_CODE_STATE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_code_state;

/**
 * How a group member brought a code (membership-request.md 4.3).
 */
typedef enum cpb_code_means {
    /**
     * It conveyed the code of a new device to the host.
     */
    CPB_CODE_MEANS_CONVEYED = 1,
    /**
     * It obtained a code from the host for a new device.
     */
    CPB_CODE_MEANS_OBTAINED = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_CODE_MEANS_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_code_means;

/**
 * What the application of the host shows the group owner (membership-request.md 5.2).
 */
typedef enum cpb_membership_notice_kind {
    /**
     * The group member has said that it is leaving the group. It stays a group member until the
     * group owner approves a group state without it, or decides that it stays
     * (cpb_membership_host_keep_member).
     */
    CPB_MEMBERSHIP_NOTICE_LEAVING = 1,
    /**
     * A group member that said it is leaving has begun another session: it still has its device
     * key.
     */
    CPB_MEMBERSHIP_NOTICE_STILL_HERE = 2,
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_MEMBERSHIP_NOTICE_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_membership_notice_kind;

/* ------------------------------------------------------------ opaque objects */

/**
 * The application protocols of one device. The object lies in memory the application gives and is
 * used from one thread at a time, together with its core.
 */
typedef struct cpb_protocols cpb_protocols;

/**
 * An object hash that is being computed. The object lies in memory the application gives and is
 * used from one thread at a time; it needs no other object.
 */
typedef struct cpb_object_hasher cpb_object_hasher;

/**
 * One object that this device reads, in order and one range at a time. It lies in memory the
 * application gives and keeps no content, only the state of the hash, so its size does not depend
 * on the object. It sets no time and repeats nothing: the application asks for each range with
 * cpb_object_reading_ask, passes each CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED of the protocol to
 * cpb_object_reading_take, and repeats the request or stops waiting as for any exchange. A new
 * session or group state ends neither the object nor the reading: the application asks again, the
 * same source or another.
 */
typedef struct cpb_object_reading cpb_object_reading;

/**
 * The host of Membership Request. It executes the requests of the group members, opens and closes
 * their codes in the core, keeps a note of who brought each with the code there
 * (cpb_core_set_code_note), and remembers who is leaving. It lies in memory the application gives
 * and is used from one thread at a time, together with its protocols and its core. The application
 * makes it before cpb_core_start_session, gives it the records of an earlier run
 * (cpb_membership_host_load_record) and says who may bring new devices (cpb_membership_host_allow).
 * From then on it passes every event of the core to cpb_membership_host_handle_event, which takes
 * the place of cpb_protocols_handle_event, and every CPB_PROTOCOLS_EVENT_REQUEST of the protocol to
 * cpb_membership_host_take_request. After each of these it stores the records of
 * cpb_membership_host_poll_record, says so with cpb_membership_host_record_stored, and takes the
 * notices of cpb_membership_host_poll_notice. With each new device that waits for the group owner
 * it shows who brought its code, which cpb_read_code_note reads.
 */
typedef struct cpb_membership_host cpb_membership_host;

/**
 * Tells the mode of a request from its body, as the specification of the protocol says
 * (application-protocols.md 3.10). CPB_REQUEST_MODE_NOT_TOLD has the request answered with
 * CPB_EXCHANGE_ERROR_MALFORMED_REQUEST. The function calls no function of the library and does not
 * keep the pointer.
 *
 * @param context The mode_context of the definition.
 * @param first_part The part of the body in the first data packet, or NULL when length is 0.
 * @param length Its length in bytes.
 */
typedef cpb_request_mode (*cpb_mode_of_request)(
    void *context,
    const uint8_t *first_part,
    size_t length);

/* ---------------------------------------------------------------- structures */

/**
 * The identifier of an exchange or of a notification, unique for the device that made it
 * (application-protocols.md 3.3).
 */
typedef struct cpb_exchange_id {
    /**
     * The boot count of the device that made it, at the first copy.
     */
    uint32_t boot_count;
    /**
     * The number of the exchange in that session.
     */
    uint32_t exchange_number;
} cpb_exchange_id;

/**
 * A transfer as both its sender and its receiver name it (application-protocols.md 6.1).
 */
typedef struct cpb_transfer_name {
    /**
     * The boot count of the sender when it opened the transfer.
     */
    uint32_t boot_count;
    /**
     * The number of the group state in which it opened it.
     */
    uint32_t group_state_number;
    /**
     * The transfer number.
     */
    uint32_t transfer_number;
} cpb_transfer_name;

/**
 * How much the protocols hold.
 */
typedef struct cpb_protocols_limits {
    /**
     * Exchanges of this device that wait for their outcome or whose outcome has not been polled
     * yet.
     */
    uint32_t max_exchanges;
    /**
     * The longest request the device sends, in data packets.
     */
    uint32_t longest_request_sent;
    /**
     * Responses, errors and notifications that are being sent or are kept for another copy. Each
     * request the application executes has one of these places from the start.
     */
    uint32_t max_outgoing_messages;
    /**
     * The longest response or notification the device sends, in data packets.
     */
    uint32_t longest_message_sent;
    /**
     * Messages that are being put together, that wait to be polled, and requests the application
     * executes.
     */
    uint32_t max_incoming_messages;
    /**
     * The longest message of Request and Response the device takes, in data packets.
     */
    uint32_t longest_message_taken;
    /**
     * The most of max_incoming_messages that come from one device, so that no device can take the
     * places of all (application-protocols.md 9.4).
     */
    uint32_t max_messages_per_sender;
    /**
     * Exchange identifiers remembered as executed or refused, and as taken in notifications.
     */
    uint32_t max_request_records;
    /**
     * Places that remember from which device and in which protocol such identifiers came. A device
     * that sends both requests and notifications of one protocol takes two. A request of the mode
     * at most once is discarded if there is no place for it (application-protocols.md 3.7).
     */
    uint32_t max_request_sources;
    /**
     * Whole transfers remembered for Transfer Receipt beside those the core has open.
     */
    uint32_t max_remembered_transfers;
    /**
     * Application protocols defined.
     */
    uint32_t max_protocols;
    /**
     * Pairs of a device and a protocol that this device does not take from that device
     * (cpb_protocols_set_taken_from).
     */
    uint32_t max_exceptions;
    /**
     * Log records waiting to be polled; the oldest are dropped first.
     */
    uint32_t max_log_records;
} cpb_protocols_limits;

/**
 * The configuration of the protocols of a device.
 */
typedef struct cpb_protocols_config {
    /**
     * sizeof(cpb_protocols_config), set by the caller.
     */
    uint32_t struct_size;
    /**
     * How much the protocols hold.
     */
    cpb_protocols_limits limits;
    /**
     * The max_open_transfers of the limits of the core.
     */
    uint32_t max_open_transfers;
    /**
     * The receive_window of the limits of the core. With another value the library is wrong about
     * which packets of a transfer can still come.
     */
    uint32_t receive_window;
} cpb_protocols_config;

/**
 * One application protocol of the device. The library keeps a pointer to the definition: the
 * application keeps it, its private_name and what mode_context points to, unchanged until it
 * defines the protocol anew or wipes the protocols.
 */
typedef struct cpb_protocol_definition {
    /**
     * sizeof(cpb_protocol_definition), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The application protocol number.
     */
    uint16_t number;
    /**
     * What its transfers carry.
     */
    cpb_protocol_form form;
    /**
     * For a number for private use, the name that begins with the reversed domain name of the
     * designer of the protocol, such as com.example.lamp; NULL or empty for any other number.
     */
    const char *private_name;
    /**
     * Request and Response: the longest request the device takes, in data packets; 0 if it answers
     * none.
     */
    uint32_t longest_request;
    /**
     * Request and Response: the largest max_response_length the device sends in a request; 0 if it
     * sends none.
     */
    uint32_t longest_response;
    /**
     * Request and Response: the mode of every request, or CPB_REQUEST_MODE_NOT_TOLD if
     * mode_of_request tells it.
     */
    cpb_request_mode mode;
    /**
     * Tells the mode of each request; read only if mode is CPB_REQUEST_MODE_NOT_TOLD, and then not
     * NULL.
     */
    cpb_mode_of_request mode_of_request;
    /**
     * Given to mode_of_request.
     */
    void *mode_context;
    /**
     * Request and Response: the notifications the device takes.
     */
    cpb_notifications_taken notifications;
    /**
     * The longest notification the device takes, in data packets; read unless notifications is
     * CPB_NOTIFICATIONS_TAKEN_NONE.
     */
    uint32_t longest_notification;
    /**
     * Another form: the longest transfer the device takes, in data packets.
     */
    uint32_t longest_transfer;
} cpb_protocol_definition;

/**
 * What the core reported last while an exchange waited for its response (application-protocols.md
 * 3.5).
 */
typedef struct cpb_exchange_cause {
    /**
     * What it reported.
     */
    cpb_exchange_cause_kind kind;
    /**
     * Why the transfer ended, for CPB_EXCHANGE_CAUSE_REQUEST_CUT and
     * CPB_EXCHANGE_CAUSE_RESPONSE_CUT.
     */
    cpb_transfer_end_reason end_reason;
    /**
     * The status of the core, for CPB_EXCHANGE_CAUSE_REQUEST_REFUSED.
     */
    cpb_status core_status;
} cpb_exchange_cause;

/**
 * What is known of an exchange that the application stopped waiting for: its outcome is unknown,
 * and the request may have been executed.
 */
typedef struct cpb_unknown_outcome {
    /**
     * sizeof(cpb_unknown_outcome), set by the caller.
     */
    uint32_t struct_size;
    /**
     * Copies sent, those before a restart not counted.
     */
    uint32_t copies;
    /**
     * What the core reported last.
     */
    cpb_exchange_cause cause;
} cpb_unknown_outcome;

/**
 * The description of another device, checked. It is what that device says of itself: an application
 * that shows it to a person says so, and grants nothing on the strength of it (application-
 * protocols.md 5.2).
 */
typedef struct cpb_device_description {
    /**
     * The manufacturer, UTF-8; empty if the device does not state it.
     */
    cpb_bytes manufacturer;
    /**
     * The model, UTF-8; empty if the device does not state it.
     */
    cpb_bytes model;
    /**
     * The software version, UTF-8; empty if the device does not state it.
     */
    cpb_bytes software_version;
    /**
     * The entries of the protocols, for cpb_get_protocol_entry.
     */
    cpb_bytes entries;
    /**
     * The number of entries. If the request named protocols, one without an entry is one the device
     * does not take.
     */
    uint32_t entry_count;
    /**
     * The kind of device, for people: a value of the registry Appearance Values of Bluetooth, which
     * this device may not know, or CPB_APPEARANCE_NOT_STATED. Its ten high bits are a category and
     * its six low bits a subcategory.
     */
    uint16_t appearance;
    /**
     * The name of the operating system without its version: lowercase ASCII letters, digits,
     * periods, underscores and hyphens; empty if the device does not state it.
     */
    cpb_bytes os_name;
    /**
     * The version of the operating system, UTF-8; empty if the device does not state it.
     */
    cpb_bytes os_version;
} cpb_device_description;

/**
 * One application protocol that another device takes from this one.
 */
typedef struct cpb_protocol_entry {
    /**
     * sizeof(cpb_protocol_entry), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The application protocol number.
     */
    uint16_t number;
    /**
     * The most data packets the device takes in one transfer of it, or
     * CPB_TRANSFER_LENGTH_NOT_STATED.
     */
    uint32_t max_transfer_length;
    /**
     * The name of a protocol for private use, ASCII; empty for any other.
     */
    cpb_bytes private_name;
} cpb_protocol_entry;

/**
 * The outcome of an exchange. The fields of other outcomes are zero.
 */
typedef struct cpb_protocols_exchange_ended {
    /**
     * How the exchange ended.
     */
    cpb_exchange_outcome outcome;
    /**
     * What the core reported last while it was open.
     */
    cpb_exchange_cause cause;
    /**
     * CPB_EXCHANGE_OUTCOME_RESPONSE: the body of the response.
     */
    cpb_bytes response;
    /**
     * CPB_EXCHANGE_OUTCOME_ECHO: whether round_trip_time is set. It is not if there was more than
     * one copy, since the response does not tell which one it answers.
     */
    bool round_trip_time_known;
    /**
     * The time from the request to the response, by the clock of the application.
     */
    uint64_t round_trip_time;
    /**
     * CPB_EXCHANGE_OUTCOME_DESCRIPTION: the description.
     */
    cpb_device_description description;
    /**
     * CPB_EXCHANGE_OUTCOME_RECEIPT: the receipt.
     */
    cpb_transfer_receipt receipt;
    /**
     * CPB_EXCHANGE_OUTCOME_ERROR: the code, a cpb_exchange_error_code or any other value.
     */
    uint16_t error_code;
    /**
     * CPB_EXCHANGE_OUTCOME_ERROR: whether the request was executed. For a code that the
     * specification of the protocol assigns, that specification says it.
     */
    cpb_request_execution execution;
    /**
     * CPB_EXCHANGE_OUTCOME_ERROR: text of the other device, UTF-8, for a log only; nothing may be
     * decided by it. Empty if there is none, or it is too long or not UTF-8.
     */
    cpb_bytes diagnostic;
} cpb_protocols_exchange_ended;

/**
 * A request that the application executes.
 */
typedef struct cpb_protocols_request {
    /**
     * The name of the request for the answer.
     */
    uint64_t request;
    /**
     * The mode of the request. Of the mode at most once this is the only event for all copies.
     */
    cpb_request_mode mode;
    /**
     * The most data packets the requester takes in the response.
     */
    uint32_t max_response_length;
    /**
     * The body, which cpb_protocols_get_request_body gives later on too.
     */
    cpb_bytes body;
} cpb_protocols_request;

/**
 * A notification of another device.
 */
typedef struct cpb_protocols_notification {
    /**
     * The body.
     */
    cpb_bytes body;
} cpb_protocols_notification;

/**
 * The detail of an event; the kind of the event names the member.
 */
typedef union cpb_protocols_event_detail {
    /**
     * CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED.
     */
    cpb_protocols_exchange_ended exchange_ended;
    /**
     * CPB_PROTOCOLS_EVENT_REQUEST.
     */
    cpb_protocols_request request;
    /**
     * CPB_PROTOCOLS_EVENT_NOTIFICATION.
     */
    cpb_protocols_notification notification;
    /**
     * CPB_PROTOCOLS_EVENT_DESCRIPTION.
     */
    cpb_device_description description;
} cpb_protocols_event_detail;

/**
 * One event of the protocols.
 */
typedef struct cpb_protocols_event {
    /**
     * sizeof(cpb_protocols_event), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What happened.
     */
    cpb_protocols_event_kind kind;
    /**
     * The other device.
     */
    cpb_key_reference device;
    /**
     * The application protocol.
     */
    uint16_t protocol;
    /**
     * The exchange or notification.
     */
    cpb_exchange_id exchange;
    /**
     * The detail of that kind.
     */
    cpb_protocols_event_detail detail;
} cpb_protocols_event;

/**
 * One log record: what was discarded or refused, and why.
 */
typedef struct cpb_protocols_log_record {
    /**
     * sizeof(cpb_protocols_log_record), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What happened.
     */
    cpb_protocols_log_cause cause;
    /**
     * The other device.
     */
    cpb_key_reference device;
    /**
     * The application protocol.
     */
    uint16_t protocol;
    /**
     * Whether exchange is set.
     */
    bool exchange_known;
    /**
     * The exchange or notification.
     */
    cpb_exchange_id exchange;
    /**
     * The code of the error sent, or 0 if none was.
     */
    uint16_t error_code;
    /**
     * The status of the core behind it, or CPB_STATUS_OK if there is none.
     */
    cpb_status core_status;
    /**
     * The time of the call.
     */
    uint64_t time;
    /**
     * Records dropped since the one polled before, because the table was full.
     */
    uint32_t dropped_before;
} cpb_protocols_log_record;

/**
 * An object hash: Hash of the cipher suite of the group over the content alone (object-transfer.md
 * 2.3). It is made without a label, so it is never used as another hash of the bus, such as a key
 * reference.
 */
typedef struct cpb_object_hash {
    /**
     * Nh of the cipher suite; at most CPB_MAX_HASH_LENGTH.
     */
    uint8_t length;
    /**
     * The hash.
     */
    uint8_t bytes[CPB_MAX_HASH_LENGTH];
} cpb_object_hash;

/**
 * An object that this device offers.
 */
typedef struct cpb_object_offer {
    /**
     * sizeof(cpb_object_offer), set by the caller.
     */
    uint32_t struct_size;
    /**
     * Its object hash.
     */
    cpb_object_hash object;
    /**
     * Its length in bytes.
     */
    uint64_t object_length;
    /**
     * A name to show to a person, at most CPB_MAX_OBJECT_TEXT_LENGTH bytes, or NULL for none.
     */
    const char *name;
    /**
     * Its media type without parameters, such as text/plain, in ASCII and at most
     * CPB_MAX_OBJECT_TEXT_LENGTH bytes, or NULL for none.
     */
    const char *media_type;
} cpb_object_offer;

/**
 * A request of Object Transfer to this device. Fields that the operation does not name are zero.
 */
typedef struct cpb_object_request {
    /**
     * sizeof(cpb_object_request), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What it asks.
     */
    cpb_object_operation operation;
    /**
     * The object.
     */
    cpb_object_hash object;
    /**
     * Offer: the length of the object in bytes, as the source states it.
     */
    uint64_t object_length;
    /**
     * Offer: a name to show to a person, in UTF-8, or empty. Another device chose it: it is no
     * path, and an application that makes a file name of it removes what the file system reads as
     * another directory or a special file (object-transfer.md 9.2).
     */
    cpb_bytes name;
    /**
     * Offer: the media type, in ASCII, or empty. It says what the source claims, not that the
     * content is safe to open.
     */
    cpb_bytes media_type;
    /**
     * Read: the offset of the first byte asked for.
     */
    uint64_t offset;
    /**
     * Read: the most bytes that the response can carry from there on, at least 1. The object may
     * have fewer.
     */
    size_t longest_data;
    /**
     * Result: how the transfer ended. The result of an object that this device did not offer means
     * nothing.
     */
    cpb_object_result result;
} cpb_object_request;

/**
 * What a reading has of its object.
 */
typedef struct cpb_object_reading_state {
    /**
     * sizeof(cpb_object_reading_state), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The object.
     */
    cpb_object_hash object;
    /**
     * Whether object_length is set.
     */
    bool object_length_known;
    /**
     * The length of the object, which an offer or the first response states. The application
     * reserves memory for the object only once it is known.
     */
    uint64_t object_length;
    /**
     * How many bytes have arrived, which the application can show to a person.
     */
    uint64_t offset;
} cpb_object_reading_state;

/**
 * What came of a range.
 */
typedef struct cpb_object_reading_step {
    /**
     * sizeof(cpb_object_reading_step), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What came of it.
     */
    cpb_object_reading_step_kind kind;
    /**
     * Part and whole: where the bytes begin in the object.
     */
    uint64_t offset;
    /**
     * Part and whole: the bytes, valid as long as those of the event or of the call that gave them.
     */
    cpb_bytes data;
    /**
     * Too long: the length of the object, as the source states it, or the number of stored bytes
     * that were given if no length is known.
     */
    uint64_t object_length;
    /**
     * Refused: the code of the error.
     */
    uint16_t error_code;
} cpb_object_reading_step;

/**
 * Application data whose form is checked.
 */
typedef struct cpb_application_data {
    /**
     * sizeof(cpb_application_data), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The salt.
     */
    uint8_t salt[CPB_APPLICATION_DATA_SALT_LENGTH];
    /**
     * The entries as they were given, valid as long as the bytes they were read from.
     */
    cpb_bytes entries;
    /**
     * The number of entries; cpb_get_application_data_entry gives each.
     */
    uint32_t entry_count;
} cpb_application_data;

/**
 * The entry of one application.
 */
typedef struct cpb_application_data_entry {
    /**
     * sizeof(cpb_application_data_entry), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The name of the application, such as com.example.lamp.
     */
    cpb_bytes name;
    /**
     * What the application defines.
     */
    cpb_bytes value;
} cpb_application_data_entry;

/**
 * How the host deals with membership requests.
 */
typedef struct cpb_membership_host_config {
    /**
     * sizeof(cpb_membership_host_config), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The group members about which something is held: one for each that may bring new devices, and
     * some for those that are leaving.
     */
    uint32_t max_members;
    /**
     * max_admission_requests of the cpb_limits with which the core was made. With a smaller number
     * the host refuses new codes earlier than it has to; with a larger one it opens a code while
     * the core has no room for the new device, which then gets no answer until the group owner has
     * decided on another. In neither case is anything lost of a device that waits.
     */
    uint32_t max_admission_requests;
    /**
     * How long a code that a group member conveyed or obtained stays open, in seconds; not 0.
     */
    uint32_t code_seconds;
    /**
     * Whether a device that is leaving is suspended until the group owner has removed it or decided
     * that it stays (membership-request.md 5.2).
     */
    bool suspend_leaving_members;
} cpb_membership_host_config;

/**
 * Who brought the code of a new device (membership-request.md 4.3).
 */
typedef struct cpb_code_origin {
    /**
     * sizeof(cpb_code_origin), set by the caller.
     */
    uint32_t struct_size;
    /**
     * The group member.
     */
    cpb_key_reference member;
    /**
     * How it brought the code.
     */
    cpb_code_means means;
} cpb_code_origin;

/**
 * Something to show the group owner.
 */
typedef struct cpb_membership_notice {
    /**
     * sizeof(cpb_membership_notice), set by the caller.
     */
    uint32_t struct_size;
    /**
     * What it says.
     */
    cpb_membership_notice_kind kind;
    /**
     * The group member it is about.
     */
    cpb_key_reference member;
} cpb_membership_notice;

/* ------------------------------------- Common definitions ------------------------------------- */

/**
 * Version, statuses, and the functions that take no object.
 */

/**
 * Returns the version of the interface the library was built with, in the form of
 * CPB_PROTOCOLS_API_VERSION. Thread-safe: may be called from any thread at any time.
 */
uint32_t cpb_protocols_api_version(void);

/**
 * Returns a short English message for a status, as static text. Thread-safe: may be called from any
 * thread at any time.
 *
 * @param status The status.
 */
const char *cpb_protocols_status_text(cpb_protocols_status status);

/**
 * Says whether the same call can succeed later without a change by a person or in the program. For
 * CPB_PROTOCOLS_STATUS_CORE_REFUSED it says false; cpb_status_class of the status of the core says
 * more. It does not know the call: for CPB_PROTOCOLS_STATUS_NO_ROOM it says true, which does not
 * hold for a definition or an exception. Thread-safe: may be called from any thread at any time.
 *
 * @param status The status.
 */
bool cpb_protocols_status_may_pass(cpb_protocols_status status);

/**
 * Returns the name of an error code in the specification, as static text; the codes it does not
 * assign have a common one. Thread-safe: may be called from any thread at any time.
 *
 * @param error_code The code.
 */
const char *cpb_exchange_error_name(uint16_t error_code);

/* ----------------------------------- Protocols of a device ------------------------------------ */

/**
 * One cpb_protocols serves one core. The application makes it before cpb_core_start_session and
 * defines the protocols the device takes part in. After every call that gives the core input it
 * passes each event it polls from the core to cpb_protocols_handle_event, then polls
 * cpb_protocols_poll_event and cpb_protocols_poll_log until they are empty, and then what the core
 * has to send; after that it calls cpb_protocols_advance, and sends again if the core has more. The
 * library sets no time to wait and sends no copy of a message by itself. A length of a message is
 * in data packets of CPB_MAX_PAYLOAD_LENGTH bytes. Texts that the application gives are UTF-8 and
 * end in a NUL; texts of other devices are lent as cpb_bytes, without a NUL. Bytes that a function
 * or an event lends stay valid until the next call with the same cpb_protocols.
 */

/**
 * Computes the memory the protocols need with this configuration. The application allocates it,
 * aligned to CPB_MEMORY_ALIGNMENT, and keeps it until it wipes the protocols. Thread-safe: may be
 * called from any thread at any time.
 *
 * @param config The configuration.
 * @param size Receives the size in bytes.
 */
cpb_protocols_status cpb_protocols_memory_size(const cpb_protocols_config *config, size_t *size);

/**
 * Makes the protocols of a core in the given memory. No protocol is defined yet. If the core is in
 * a session already, new exchanges and requests of the mode at most once wait until it begins
 * another one (CPB_PROTOCOLS_STATUS_SESSION_BEGAN_BEFORE); cpb_protocols_resume_request does not
 * wait. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols Receives the protocols, which live in memory.
 * @param memory The memory, at least the size cpb_protocols_memory_size returned. Until the wipe
 *     only the library uses it: nothing that any call is given to read or to fill lies in it.
 * @param memory_size The size of memory in bytes.
 * @param config The same configuration as given to cpb_protocols_memory_size.
 * @param core The core the protocols serve. Every later call that takes a core is given the same
 *     one.
 */
cpb_protocols_status cpb_protocols_init(
    cpb_protocols **protocols,
    void *memory,
    size_t memory_size,
    const cpb_protocols_config *config,
    cpb_core *core);

/**
 * Overwrites with zeros everything the protocols hold in the memory given to cpb_protocols_init,
 * with writes the compiler may not remove. It leaves only a mark, by which every later call returns
 * CPB_PROTOCOLS_STATUS_WRONG_STATE; the application may then free or reuse the memory. It does not
 * use the core. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 */
cpb_protocols_status cpb_protocols_wipe(cpb_protocols *protocols);

/**
 * Gives the status of the core behind the last CPB_PROTOCOLS_STATUS_CORE_REFUSED;
 * CPB_PROTOCOLS_STATUS_EMPTY if there was none. After cpb_protocols_init was refused there are no
 * protocols to ask: the core it was given is not live. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param protocols The protocols.
 * @param core_status Receives the status.
 */
cpb_protocols_status cpb_protocols_last_core_status(
    const cpb_protocols *protocols,
    cpb_status *core_status);

/**
 * Defines a protocol, or defines it anew, and sets its receive limit in the core
 * (cpb_core_set_receive_limit). Messages of a protocol that is not defined are not answered. While
 * an exchange of the protocol is open, the receive limit is no smaller than the longest response
 * its request asks for. CPB_PROTOCOLS_STATUS_CORE_REFUSED with CPB_STATUS_CAPACITY if the core has
 * no room for one more receive limit. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param definition The definition, which the application keeps unchanged.
 */
cpb_protocols_status cpb_protocols_define_protocol(
    cpb_protocols *protocols,
    cpb_core *core,
    const cpb_protocol_definition *definition);

/**
 * Says whether this device takes a protocol from another device; it takes every defined protocol
 * from every device at first. A request or notification it does not take is discarded without an
 * answer, as one of a protocol the device does not implement. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param protocol The application protocol number of a defined protocol.
 * @param device The other device.
 * @param taken Whether this device takes the protocol from it.
 */
cpb_protocols_status cpb_protocols_set_taken_from(
    cpb_protocols *protocols,
    uint16_t protocol,
    const cpb_key_reference *device,
    bool taken);

/**
 * Chooses whether the errors this device sends carry the cause as their diagnostic: in debug mode
 * they do, in release mode the diagnostic is empty (application-protocols.md 3.9). The default
 * follows the build of the library; this call is the one way to override it, at any time. An error
 * that is kept for another copy of its request loses its diagnostic with the change to release
 * mode. The cause of an error that the library sends by itself is in cpb_protocols_poll_log in both
 * modes; the cause that the application gives to cpb_protocols_send_error is not, and the
 * application writes it to its own log. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param protocols The protocols.
 * @param mode The mode.
 */
cpb_protocols_status cpb_protocols_set_diagnostics_mode(
    cpb_protocols *protocols,
    cpb_diagnostics_mode mode);

/**
 * Forgets which notifications were taken from a device and what cpb_protocols_set_taken_from said
 * about it. Only for a device that has left the group for good: its key does not come back.
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT while the core holds a session of the device. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param device The device.
 */
cpb_protocols_status cpb_protocols_forget_device(
    cpb_protocols *protocols,
    cpb_core *core,
    const cpb_key_reference *device);

/**
 * Takes one event that cpb_core_poll_event gave, before the next call into the core, because the
 * event lends bytes of the core. The application passes every event of the core. The function reads
 * the event and then calls the core, so the bytes that the event lends are no longer valid when it
 * returns: an application that wants them for itself copies them before. An application with a
 * cpb_membership_host calls cpb_membership_host_handle_event instead, which does the same and tells
 * the host too. If it calls both for one event, the protocols take the event once; if it calls only
 * this function, the host does not learn of closed codes, new group states and new sessions. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param event The event.
 * @param taken Receives whether the event was one of a message of the protocols and needs nothing
 *     more. Any other is for the application, which can ignore one of an outgoing transfer that it
 *     did not open.
 */
cpb_protocols_status cpb_protocols_handle_event(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_event *event,
    bool *taken);

/**
 * Goes on with everything that waits for the core: messages that are not sent yet and transfers to
 * forget. cpb_protocols_handle_event and every call that sends do this too; the application calls
 * it once cpb_core_poll_transmit has given everything, because no event says that the core has room
 * again for the rest of a message. An offer of an object that the application polled before this
 * call and has not answered is declined (cpb_protocols_answer_object_offer). Not thread-safe: call
 * it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 */
cpb_protocols_status cpb_protocols_advance(cpb_protocols *protocols, cpb_core *core, uint64_t now);

/**
 * Gives the next event in the order they happened, or CPB_PROTOCOLS_STATUS_EMPTY. Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param event Receives the event.
 */
cpb_protocols_status cpb_protocols_poll_event(cpb_protocols *protocols, cpb_protocols_event *event);

/**
 * Gives the next log record, the oldest first, or CPB_PROTOCOLS_STATUS_EMPTY. Not thread-safe: call
 * it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param record Receives the record.
 */
cpb_protocols_status cpb_protocols_poll_log(
    cpb_protocols *protocols,
    cpb_protocols_log_record *record);

/**
 * Writes a log record as one line of text for a log, NUL-terminated: the cause, the protocol, the
 * device, the exchange, the error code and the status of the core. Thread-safe: may be called from
 * any thread at any time.
 *
 * @param record The record.
 * @param text The buffer for the text.
 * @param capacity The size of the buffer in bytes.
 * @param length Receives the length of the text without the NUL, or the size needed if the buffer
 *     is too small.
 */
cpb_protocols_status cpb_describe_protocols_log_record(
    const cpb_protocols_log_record *record,
    char *text,
    size_t capacity,
    size_t *length);

/* ------------------------------------------ Requests ------------------------------------------ */

/**
 * What a device does that sends requests (application-protocols.md 3.5). An exchange ends with
 * CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED or with cpb_protocols_stop_waiting.
 */

/**
 * Sends a request of a protocol of the application. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param responder The device that executes the request.
 * @param protocol The application protocol number.
 * @param max_response_length The most data packets of the response, at least 1 and at most the
 *     longest_response of the definition.
 * @param body The body, or NULL when length is 0.
 * @param length The length of the body in bytes, at most cpb_protocols_get_longest_request_body.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_request(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *responder,
    uint16_t protocol,
    uint32_t max_response_length,
    const uint8_t *body,
    size_t length,
    cpb_exchange_id *exchange);

/**
 * Sends another copy of the request of an exchange: the same bytes in a new transfer. An
 * application that repeats requests takes the lack of a response for congestion and lengthens the
 * time between copies. The exchange goes on whatever this call returns. Not thread-safe: call it
 * for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param exchange The exchange.
 * @param copies Receives the number of copies sent.
 */
cpb_protocols_status cpb_protocols_repeat_request(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_exchange_id *exchange,
    uint32_t *copies);

/**
 * Ends an exchange without a response. Its outcome is unknown: the request may have been executed.
 * A response that still comes is discarded. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param exchange The exchange.
 * @param unknown Receives what is known of the exchange.
 */
cpb_protocols_status cpb_protocols_stop_waiting(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_exchange_id *exchange,
    cpb_unknown_outcome *unknown);

/**
 * Lends the whole request of an exchange that has no outcome yet. An application stores it in
 * nonvolatile memory to go on with the exchange after a restart (cpb_protocols_resume_request). Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param exchange The exchange.
 * @param message Receives the request.
 */
cpb_protocols_status cpb_protocols_get_request_message(
    const cpb_protocols *protocols,
    const cpb_exchange_id *exchange,
    cpb_bytes *message);

/**
 * Goes on with an exchange of an earlier session from its request, as
 * cpb_protocols_get_request_message gave it, and sends another copy, also in a session that began
 * before the protocols were made. A request of the mode at most once is not executed again: the
 * copy brings the response that is kept, or an error that says what the responder knows. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param responder The device the request was sent to.
 * @param protocol The application protocol number.
 * @param message The request.
 * @param length The length of the request in bytes.
 * @param exchange Receives the identifier of the exchange, which is that of the request.
 */
cpb_protocols_status cpb_protocols_resume_request(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *responder,
    uint16_t protocol,
    const uint8_t *message,
    size_t length,
    cpb_exchange_id *exchange);

/**
 * Gives the most bytes a request body of this device can have. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param length Receives the length.
 */
cpb_protocols_status cpb_protocols_get_longest_request_body(
    const cpb_protocols *protocols,
    size_t *length);

/* ------------------------------------------ Answers ------------------------------------------- */

/**
 * What a device does that executes requests (application-protocols.md 3.6). Each
 * CPB_PROTOCOLS_EVENT_REQUEST is answered once, with a response or an error.
 */

/**
 * Lends the body of a request that has not been answered yet. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param request The request.
 * @param body Receives the body.
 */
cpb_protocols_status cpb_protocols_get_request_body(
    const cpb_protocols *protocols,
    uint64_t request,
    cpb_bytes *body);

/**
 * Answers a request with a response. CPB_PROTOCOLS_STATUS_TOO_LONG for a response that the
 * requester would take but longest_message_sent does not allow; the request then still waits for
 * its answer. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 * @param body The body, or NULL when length is 0.
 * @param length The length of the body in bytes.
 * @param taken Receives false if the body is longer than the requester takes: it then gets the
 *     error CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG in place of the response (application-protocols.md
 *     3.6).
 */
cpb_protocols_status cpb_protocols_send_response(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request,
    const uint8_t *body,
    size_t length,
    bool *taken);

/**
 * Answers a request with an error. The cause goes to the requester in debug mode only
 * (cpb_protocols_set_diagnostics_mode), cut to CPB_MAX_DIAGNOSTIC_LENGTH bytes; the application
 * writes it to a log of its own in either mode. With CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE
 * of Object Transfer it never goes to the requester, which would learn from it whether this device
 * holds the object. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 * @param error_code The code: a cpb_exchange_error_code, or one that the specification of the
 *     protocol assigns.
 * @param cause The cause in words, or NULL.
 */
cpb_protocols_status cpb_protocols_send_error(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request,
    uint16_t error_code,
    const char *cause);

/* --------------------------------------- Notifications ---------------------------------------- */

/**
 * Messages to which there is no answer (application-protocols.md 3.8).
 */

/**
 * Sends a notification. The sender does not learn whether it arrives. Not thread-safe: call it for
 * one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param protocol The application protocol number.
 * @param body The body, or NULL when length is 0.
 * @param length The length of the body in bytes.
 * @param notification Receives the identifier of the notification.
 */
cpb_protocols_status cpb_protocols_send_notification(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    uint16_t protocol,
    const uint8_t *body,
    size_t length,
    cpb_exchange_id *notification);

/**
 * Sends a notification again: the same bytes in a new transfer. CPB_PROTOCOLS_STATUS_NOT_HELD once
 * another message has taken its place. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param notification The notification.
 */
cpb_protocols_status cpb_protocols_repeat_notification(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_exchange_id *notification);

/* ----------------------- Echo, Device Description and Transfer Receipt ------------------------ */

/**
 * The protocols of application-protocols.md 4, 5 and 6. The library answers them itself.
 */

/**
 * Defines Echo (application-protocols.md 4). The device can send echo requests whether it answers
 * them or not. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param answers Whether the device answers echo requests.
 */
cpb_protocols_status cpb_protocols_define_echo(
    cpb_protocols *protocols,
    cpb_core *core,
    bool answers);

/**
 * Asks another device to return data. The exchange ends with CPB_EXCHANGE_OUTCOME_ECHO if the same
 * data come back. Before a probe, an application looks at the time of the last message from the
 * device, which cpb_core_get_peer gives. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param responder The device that returns the data.
 * @param data The data, or NULL when length is 0.
 * @param length The length of the data in bytes, at most CPB_MAX_ECHO_DATA_LENGTH.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_echo(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *responder,
    const uint8_t *data,
    size_t length,
    cpb_exchange_id *exchange);

/**
 * Defines Device Description (application-protocols.md 5). Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param answers Whether the device answers requests for its description.
 * @param longest_response The most data packets of a description the device asks for; 0 if it asks
 *     for none.
 * @param notifications Which descriptions the device takes unasked.
 * @param longest_notification The most data packets of a description it takes unasked; read unless
 *     notifications is CPB_NOTIFICATIONS_TAKEN_NONE.
 */
cpb_protocols_status cpb_protocols_define_device_description(
    cpb_protocols *protocols,
    cpb_core *core,
    bool answers,
    uint32_t longest_response,
    cpb_notifications_taken notifications,
    uint32_t longest_notification);

/**
 * Sets the texts of the description of this device, each at most CPB_MAX_DESCRIPTION_TEXT_LENGTH
 * bytes. They are empty at first, and an empty one means that the device does not state it. A
 * longer text is CPB_PROTOCOLS_STATUS_TOO_LONG and one that is not UTF-8 is
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT; what was set before then stays. The library keeps the
 * pointers: the application keeps the texts unchanged until it sets others or wipes the protocols.
 * Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param manufacturer The manufacturer, UTF-8, or NULL.
 * @param model The model, UTF-8, or NULL.
 * @param software_version The software version, UTF-8, or NULL.
 */
cpb_protocols_status cpb_protocols_set_description_texts(
    cpb_protocols *protocols,
    const char *manufacturer,
    const char *model,
    const char *software_version);

/**
 * Sets the kind of this device and its operating system in its description. At first the device
 * states neither. A text longer than its limit is CPB_PROTOCOLS_STATUS_TOO_LONG, and a text that is
 * not UTF-8 or a character that the name of an operating system cannot have is
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT; what was set before then stays. The library keeps the
 * pointers: the application keeps the texts unchanged until it sets others or wipes the protocols.
 * Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param appearance A value of the registry Appearance Values of Bluetooth, such as 0x0083 for a
 *     laptop, or CPB_APPEARANCE_NOT_STATED.
 * @param os_name The name of the operating system without its version, as ID in the file os-
 *     release: lowercase ASCII letters, digits, periods, underscores and hyphens, at most
 *     CPB_MAX_OS_NAME_LENGTH bytes; or NULL.
 * @param os_version The version of the operating system, UTF-8, at most CPB_MAX_OS_VERSION_LENGTH
 *     bytes, or NULL.
 */
cpb_protocols_status cpb_protocols_set_device_kind(
    cpb_protocols *protocols,
    uint16_t appearance,
    const char *os_name,
    const char *os_version);

/**
 * Asks another device for its description and for those of the named protocols that it takes from
 * this device. The exchange ends with CPB_EXCHANGE_OUTCOME_DESCRIPTION. A description with one
 * protocol always fits in one data packet; after CPB_EXCHANGE_ERROR_RESPONSE_TOO_LONG the
 * application asks about fewer protocols. A description becomes out of date: an application asks
 * again when the other device begins a new session. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param responder The device that describes itself.
 * @param max_response_length The most data packets of the description, at least 1.
 * @param asked The application protocol numbers to ask about, or NULL when asked_count is 0.
 * @param asked_count How many numbers, at most CPB_MAX_ASKED_PROTOCOLS; 0 asks about every
 *     protocol.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_request_description(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *responder,
    uint32_t max_response_length,
    const uint16_t *asked,
    size_t asked_count,
    cpb_exchange_id *exchange);

/**
 * Sends the description of this device, with every protocol it takes from the receiver, as a
 * notification: to a device that may not send to this one, or when the protocols have changed.
 * CPB_PROTOCOLS_STATUS_TOO_LONG also if its entries take more than 65,535 bytes. Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param notification Receives the identifier of the notification.
 */
cpb_protocols_status cpb_protocols_send_description(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    cpb_exchange_id *notification);

/**
 * Reads one entry of a description, while the bytes the description lends are valid. The entries
 * are in increasing order of number. CPB_PROTOCOLS_STATUS_EMPTY past the last. Thread-safe: may be
 * called from any thread at any time.
 *
 * @param description The description, as an event gave it.
 * @param position The position of the entry, from 0 to entry_count - 1.
 * @param entry Receives the entry.
 */
cpb_protocols_status cpb_get_protocol_entry(
    const cpb_device_description *description,
    uint32_t position,
    cpb_protocol_entry *entry);

/**
 * Defines Transfer Receipt (application-protocols.md 6). The device can ask for receipts whether it
 * gives them or not. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param answers Whether the device gives receipts.
 */
cpb_protocols_status cpb_protocols_define_transfer_receipt(
    cpb_protocols *protocols,
    cpb_core *core,
    bool answers);

/**
 * Begins a transfer of a protocol that is not of Request and Response, nor a standard one, as
 * cpb_core_open_transfer does, and gives the name by which cpb_protocols_request_receipt asks about
 * it. The application sends its packets with cpb_core_send_data. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver.
 * @param max_transfer_length The most data packets, at least 1.
 * @param protocol The application protocol number.
 * @param transfer Receives the name of the transfer.
 */
cpb_protocols_status cpb_protocols_open_transfer(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    uint32_t max_transfer_length,
    uint16_t protocol,
    cpb_transfer_name *transfer);

/**
 * Gives the transfer in which a notification was sent last, for cpb_protocols_request_receipt.
 * CPB_PROTOCOLS_STATUS_NOT_HELD before the core has taken its first packet and once another message
 * has taken its place. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param notification The notification.
 * @param transfer Receives the name of the transfer.
 */
cpb_protocols_status cpb_protocols_get_notification_transfer(
    const cpb_protocols *protocols,
    const cpb_exchange_id *notification,
    cpb_transfer_name *transfer);

/**
 * Asks the receiver of a transfer of this device whether it has arrived whole. The exchange ends
 * with CPB_EXCHANGE_OUTCOME_RECEIPT. The answer changes with time: an application that wants to
 * know again asks anew, and does not repeat a request that has been answered. Not thread-safe: call
 * it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param receiver The receiver of the transfer.
 * @param transfer The transfer.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_request_receipt(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *receiver,
    const cpb_transfer_name *transfer,
    cpb_exchange_id *exchange);

/**
 * Says that the application does not want an open incoming transfer that it reads itself. The core
 * forgets it as soon as no earlier transfer of the same sender is wanted, and a question about it
 * is answered with CPB_TRANSFER_RECEIPT_UNKNOWN. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param sender The sender of the transfer.
 * @param transfer_number The transfer.
 */
cpb_protocols_status cpb_protocols_discard_transfer(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *sender,
    uint32_t transfer_number);

/* -------------------------------------- Object Transfer --------------------------------------- */

/**
 * The protocol of object-transfer.md: a source offers an object, a recipient reads it in ranges and
 * says how the transfer ended. Every message has a function of its own here;
 * cpb_protocols_send_request, cpb_protocols_send_response and cpb_protocols_send_notification
 * refuse the protocol with CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL. A request comes as
 * CPB_PROTOCOLS_EVENT_REQUEST with the number CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER, and
 * cpb_protocols_read_object_request says what it asks. One that does not follow the specification
 * is refused without an event, and an answer that does not follow it ends its exchange with
 * CPB_EXCHANGE_OUTCOME_NOT_UNDERSTOOD. The library keeps no content of an object and sets no pace.
 */

/**
 * Gives the bytes of memory that a cpb_object_hasher needs. Thread-safe: may be called from any
 * thread at any time.
 */
size_t cpb_object_hasher_size(void);

/**
 * Begins an object hash. CPB_PROTOCOLS_STATUS_SUITE_NOT_BUILT for a cipher suite that the library
 * was built without. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param hasher Receives the object, which lives in memory.
 * @param memory The memory, aligned to CPB_MEMORY_ALIGNMENT. Until the finish only the library uses
 *     it.
 * @param memory_size The size of memory in bytes, at least cpb_object_hasher_size.
 * @param cipher_suite The cipher suite of the group.
 */
cpb_protocols_status cpb_object_hasher_init(
    cpb_object_hasher **hasher,
    void *memory,
    size_t memory_size,
    cpb_cipher_suite cipher_suite);

/**
 * Takes the next part of the content. The parts are given in order and have any length. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param hasher The hash.
 * @param content The part, or NULL when length is 0.
 * @param length The length of the part in bytes.
 */
cpb_protocols_status cpb_object_hasher_update(
    cpb_object_hasher *hasher,
    const uint8_t *content,
    size_t length);

/**
 * Gives the hash of everything taken and overwrites the object with zeros, with writes the compiler
 * may not remove. It leaves only a mark, by which every later call returns
 * CPB_PROTOCOLS_STATUS_WRONG_STATE; the application may then free or reuse the memory. An
 * application that gives up a hash calls it too. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param hasher The hash.
 * @param object Receives the object hash.
 */
cpb_protocols_status cpb_object_hasher_finish(cpb_object_hasher *hasher, cpb_object_hash *object);

/**
 * Defines Object Transfer. The device can send offers, reads and results whether it takes them or
 * not. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param answers Whether the device takes offers, reads and results.
 * @param longest_response The most data packets of the response to a read that the device sends, at
 *     least 1; 1 for a device that is only a source (object-transfer.md 7.3).
 */
cpb_protocols_status cpb_protocols_define_object_transfer(
    cpb_protocols *protocols,
    cpb_core *core,
    bool answers,
    uint32_t longest_response);

/**
 * Offers an object. The exchange ends with CPB_EXCHANGE_OUTCOME_RESPONSE, whose response
 * cpb_read_object_offer_answer reads. An offer does not oblige the device to keep the object.
 * CPB_PROTOCOLS_STATUS_TOO_LONG for a name or a media type above CPB_MAX_OBJECT_TEXT_LENGTH. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param recipient The device to which the object is offered.
 * @param offer The object.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_object_offer(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *recipient,
    const cpb_object_offer *offer,
    cpb_exchange_id *exchange);

/**
 * Reads the answer to an offer from the response of its exchange. An answer that this version does
 * not know is read as CPB_OBJECT_OFFER_NOTED, which promises nothing. Thread-safe: may be called
 * from any thread at any time.
 *
 * @param body The response.
 * @param length The length of the response in bytes; 0 is no answer.
 * @param answer Receives the answer.
 */
cpb_protocols_status cpb_read_object_offer_answer(
    const uint8_t *body,
    size_t length,
    cpb_object_offer_answer *answer);

/**
 * Says what a request of Object Transfer asks. CPB_PROTOCOLS_STATUS_NOT_HELD once it is answered,
 * and for a request of another protocol. Not thread-safe: call it for one object from one thread at
 * a time.
 *
 * @param protocols The protocols.
 * @param request The request.
 * @param object_request Receives the request; its texts are lent like the body of the request.
 */
cpb_protocols_status cpb_protocols_read_object_request(
    const cpb_protocols *protocols,
    uint64_t request,
    cpb_object_request *object_request);

/**
 * Answers an offer. The source does not wait for the decision of a person: if a person decides, the
 * application answers CPB_OBJECT_OFFER_NOTED at once, and the reads or the result that follow show
 * the decision. An offer that was polled and is not answered when the application calls
 * cpb_protocols_advance is declined. Only after CPB_OBJECT_OFFER_NOTED does the application send a
 * result. CPB_PROTOCOLS_STATUS_NOT_HELD for a request that has been answered or is no offer. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 * @param answer The answer.
 */
cpb_protocols_status cpb_protocols_answer_object_offer(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request,
    cpb_object_offer_answer answer);

/**
 * Answers a read with the bytes of the object from the offset on. They are of the content that has
 * the object hash; a source that knows that the content has changed since answers with
 * CPB_OBJECT_TRANSFER_ERROR_OBJECT_NOT_AVAILABLE. CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for no data
 * although the object has bytes at the offset, or for data that go beyond its end; the request then
 * still waits for its answer. CPB_PROTOCOLS_STATUS_NOT_HELD for a request that has been answered or
 * is no read. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 * @param object_length The length of the whole object in bytes.
 * @param data The bytes, of which the first is that at the offset, or NULL when length is 0.
 * @param length The number of bytes. Only the first longest_data of the cpb_object_request are
 *     sent.
 * @param sent Receives the number of bytes sent.
 * @param taken Receives false if the offset is above object_length: the recipient then gets the
 *     error CPB_OBJECT_TRANSFER_ERROR_RANGE_NOT_SATISFIABLE.
 */
cpb_protocols_status cpb_protocols_send_object_range(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request,
    uint64_t object_length,
    const uint8_t *data,
    size_t length,
    size_t *sent,
    bool *taken);

/**
 * Takes the result of a transfer and answers it with the empty response.
 * CPB_PROTOCOLS_STATUS_NOT_HELD for a request that has been answered or is no result. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 * @param object Receives the object.
 * @param result Receives how its transfer ended; a value that this version does not know is
 *     CPB_OBJECT_RESULT_ABANDONED.
 */
cpb_protocols_status cpb_protocols_take_object_result(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request,
    cpb_object_hash *object,
    cpb_object_result *result);

/**
 * Tells a source how the transfer of an object ended. The application sends it only for an offer
 * that it answered with CPB_OBJECT_OFFER_NOTED, and CPB_OBJECT_RESULT_STORED only once the object
 * is checked and, if the application keeps it in nonvolatile memory, is there. The exchange ends
 * with CPB_EXCHANGE_OUTCOME_RESPONSE and an empty response. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param source The device that offered the object.
 * @param object The object.
 * @param result How the transfer ended.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_object_result(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *source,
    const cpb_object_hash *object,
    cpb_object_result result,
    cpb_exchange_id *exchange);

/**
 * Gives the bytes of a range that fills the data packets of its response; 0 for no packets. A range
 * has at most 4294967295 bytes, which is the answer for more packets than this range needs. Thread-
 * safe: may be called from any thread at any time.
 *
 * @param data_packets The data packets of the response.
 */
uint32_t cpb_object_range_length(uint32_t data_packets);

/**
 * Gives the bytes of memory that a cpb_object_reading needs. Thread-safe: may be called from any
 * thread at any time.
 */
size_t cpb_object_reading_size(void);

/**
 * Begins to read an object in the group of the core. CPB_PROTOCOLS_STATUS_TOO_LONG for an object
 * longer than greatest_length, CPB_PROTOCOLS_STATUS_NOT_READY for a core without a group. Not
 * thread-safe: call it for one object from one thread at a time.
 *
 * @param reading Receives the reading, which lives in memory.
 * @param memory The memory, aligned to CPB_MEMORY_ALIGNMENT. Until the wipe only the library uses
 *     it.
 * @param memory_size The size of memory in bytes, at least cpb_object_reading_size.
 * @param protocols The protocols.
 * @param core The core.
 * @param object The object.
 * @param greatest_length The most bytes that the device takes of an object.
 * @param object_length The length from the offer, or the one kept before a restart; NULL if it is
 *     not known, and the first response states it then.
 */
cpb_protocols_status cpb_object_reading_init(
    cpb_object_reading **reading,
    void *memory,
    size_t memory_size,
    cpb_protocols *protocols,
    cpb_core *core,
    const cpb_object_hash *object,
    uint64_t greatest_length,
    const uint64_t *object_length);

/**
 * Begins to read the application data of the group state that the core holds (object-transfer.md
 * 6.3); CPB_PROTOCOLS_STATUS_EMPTY if the group has none. The application asks the host first, and
 * after CPB_OBJECT_READING_MISMATCH another group member than the one whose data it was. Data above
 * CPB_MAX_APPLICATION_DATA_LENGTH are a mismatch. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param reading Receives the reading, which lives in memory.
 * @param memory The memory, aligned to CPB_MEMORY_ALIGNMENT. Until the wipe only the library uses
 *     it.
 * @param memory_size The size of memory in bytes, at least cpb_object_reading_size.
 * @param protocols The protocols.
 * @param core The core.
 */
cpb_protocols_status cpb_object_reading_init_application_data(
    cpb_object_reading **reading,
    void *memory,
    size_t memory_size,
    cpb_protocols *protocols,
    cpb_core *core);

/**
 * Gives what the reading has of its object. Not thread-safe: call it for one object from one thread
 * at a time.
 *
 * @param reading The reading.
 * @param state Receives the state.
 */
cpb_protocols_status cpb_object_reading_get_state(
    const cpb_object_reading *reading,
    cpb_object_reading_state *state);

/**
 * Takes the next bytes that the application stored before a restart, in order. With the last of
 * them the whole is checked. More bytes than the length of the object are
 * CPB_OBJECT_READING_MISMATCH; more than greatest_length, while the length is not known, are
 * CPB_OBJECT_READING_TOO_LONG. CPB_PROTOCOLS_STATUS_ALREADY_DECIDED for a reading that has ended.
 * Not thread-safe: call it for one object from one thread at a time.
 *
 * @param reading The reading.
 * @param data The bytes, or NULL when length is 0.
 * @param length The number of bytes.
 * @param step Receives what came of it.
 */
cpb_protocols_status cpb_object_reading_take_stored(
    cpb_object_reading *reading,
    const uint8_t *data,
    size_t length,
    cpb_object_reading_step *step);

/**
 * Asks a source for the next range. It takes the place of a range asked for before, whose answer is
 * then ignored. CPB_PROTOCOLS_STATUS_ALREADY_DECIDED for a reading that has ended;
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for a length of 0, or of more data packets than
 * longest_response of the definition. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param reading The reading.
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param source The source, which may be another one than before.
 * @param length The bytes of the range, which the object may have fewer of; cpb_object_range_length
 *     gives one that fills its packets.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_object_reading_ask(
    cpb_object_reading *reading,
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *source,
    uint32_t length,
    cpb_exchange_id *exchange);

/**
 * Takes the outcome of an exchange of Object Transfer. Not thread-safe: call it for one object from
 * one thread at a time.
 *
 * @param reading The reading.
 * @param event The event CPB_PROTOCOLS_EVENT_EXCHANGE_ENDED, before the next call with the
 *     protocols that gave it.
 * @param step Receives what came of it.
 */
cpb_protocols_status cpb_object_reading_take(
    cpb_object_reading *reading,
    const cpb_protocols_event *event,
    cpb_object_reading_step *step);

/**
 * Overwrites the reading with zeros, with writes the compiler may not remove. It leaves only a
 * mark, by which every later call returns CPB_PROTOCOLS_STATUS_WRONG_STATE; the application may
 * then free or reuse the memory. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param reading The reading.
 */
cpb_protocols_status cpb_object_reading_wipe(cpb_object_reading *reading);

/* -------------------------------------- Application data -------------------------------------- */

/**
 * The list with an entry for each application whose hash the group owner approves with the group
 * state (object-transfer.md 6). The library computes and compares the hash, and reads and writes
 * the list; the application stores it and transfers it as an object.
 */

/**
 * Checks the form of application data and gives their entries. It does not say that the group owner
 * approved them: cpb_protocols_get_application_data_state does.
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for malformed data: cut, with bytes behind the entries,
 * with entries that are not in strictly increasing order of their names, or with a name that has
 * another byte than ASCII letters, digits, hyphens and periods. Whether a name begins with a
 * reversed domain name is not checked here: cpb_change_application_data refuses to write one that
 * does not. Thread-safe: may be called from any thread at any time.
 *
 * @param bytes The data.
 * @param length Their length in bytes.
 * @param data Receives the data.
 */
cpb_protocols_status cpb_read_application_data(
    const uint8_t *bytes,
    size_t length,
    cpb_application_data *data);

/**
 * Gives one entry of application data, in the order of the names, or CPB_PROTOCOLS_STATUS_EMPTY.
 * Thread-safe: may be called from any thread at any time.
 *
 * @param data The data.
 * @param position The position of the entry, from 0.
 * @param entry Receives the entry.
 */
cpb_protocols_status cpb_get_application_data_entry(
    const cpb_application_data *data,
    uint32_t position,
    cpb_application_data_entry *entry);

/**
 * Gives the entry of one application, or CPB_PROTOCOLS_STATUS_EMPTY if there is none: the group
 * owner has then approved nothing for it. Thread-safe: may be called from any thread at any time.
 *
 * @param data The data.
 * @param name The name of the application.
 * @param entry Receives the entry.
 */
cpb_protocols_status cpb_find_application_data_entry(
    const cpb_application_data *data,
    const char *name,
    cpb_application_data_entry *entry);

/**
 * Writes application data with another entry of one application; every other entry stays as it is.
 * Their object hash is what the group owner approves (cpb_core_draft_set_application_data_hash);
 * the application of the host has the data in nonvolatile memory before, and keeps them beside the
 * group copy (object-transfer.md 6.2). CPB_PROTOCOLS_STATUS_EMPTY if nothing changes: the
 * application then leaves the hash as it is, and no device reads the data again.
 * CPB_PROTOCOLS_STATUS_TOO_LONG for data above CPB_MAX_APPLICATION_DATA_LENGTH;
 * CPB_PROTOCOLS_STATUS_BUFFER_TOO_SMALL never for a buffer of that size. Thread-safe: may be called
 * from any thread at any time.
 *
 * @param earlier The data that the group has, or NULL if it has none.
 * @param earlier_length Their length in bytes.
 * @param name The name of the application: it begins with a reversed domain name and has letters,
 *     digits, hyphens and periods, at most CPB_MAX_APPLICATION_DATA_ENTRY_NAME_LENGTH.
 * @param value The value, or NULL to take the entry away.
 * @param salt CPB_APPLICATION_DATA_SALT_LENGTH random bytes that nobody can predict, new for each
 *     change. The salt of earlier is refused, and so are zeros.
 * @param buffer The buffer for the data, apart from every other argument.
 * @param capacity The size of the buffer in bytes.
 * @param length Receives the length of the data.
 */
cpb_protocols_status cpb_change_application_data(
    const uint8_t *earlier,
    size_t earlier_length,
    const char *name,
    const cpb_bytes *value,
    const uint8_t *salt,
    uint8_t *buffer,
    size_t capacity,
    size_t *length);

/**
 * Compares application data that the application has stored with the application data hash of the
 * group state that the core holds now. After every new group state the application asks again.
 * CPB_PROTOCOLS_STATUS_NOT_READY for a core without a group state. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param held The data that the application has, or NULL if it has none.
 * @param length Their length in bytes.
 * @param state Receives the case.
 * @param data Receives the data if the case is CPB_APPLICATION_DATA_RECEIVED, and otherwise none.
 */
cpb_protocols_status cpb_protocols_get_application_data_state(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const uint8_t *held,
    size_t length,
    cpb_application_data_state *state,
    cpb_application_data *data);

/* ------------------------------------- Membership Request ------------------------------------- */

/**
 * The protocol of membership-request.md: a group member brings the bootstrapping code of a new
 * device to the host or obtains one there, asks what has become of it, and says that it is leaving
 * the group. Every message has a function of its own here; cpb_protocols_send_request,
 * cpb_protocols_send_response and cpb_protocols_send_notification refuse the protocol with
 * CPB_PROTOCOLS_STATUS_UNKNOWN_PROTOCOL. A request that a group member sends ends with
 * CPB_EXCHANGE_OUTCOME_RESPONSE, whose body the function that sends it describes, or with an error.
 * On the host a cpb_membership_host executes the requests. On every other device the library
 * answers them with CPB_EXCHANGE_ERROR_NOT_SUPPORTED, without an event. No request changes who is
 * in the group: only the group owner does.
 */

/**
 * Defines Membership Request. The host needs a place for incoming messages (max_incoming_messages)
 * and answers CPB_EXCHANGE_ERROR_BUSY without one; the other devices need none, and answer every
 * request with CPB_EXCHANGE_ERROR_NOT_SUPPORTED, whatever its body is. Not thread-safe: call it for
 * one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param longest_response The most data packets that the device takes in the response to a request:
 *     1, or 3 for a device that asks for codes in CPB_CIPHER_SUITE_MLDSA65_MLDSA87_XWING or
 *     CPB_CIPHER_SUITE_MLDSA87_MLKEM1024_AES256GCM_SHA384, or 0 for one that sends no request, as
 *     the host (membership-request.md 6.2).
 */
cpb_protocols_status cpb_protocols_define_membership_request(
    cpb_protocols *protocols,
    cpb_core *core,
    uint32_t longest_response);

/**
 * Conveys the bootstrapping code that a new device issued
 * (cpb_core_issue_device_bootstrapping_code) and showed or sent outside the bus. The response is
 * empty and means that the host has opened the code; cpb_protocols_request_code_state then tells
 * what becomes of it. CPB_PROTOCOLS_STATUS_NOT_HOST for a device that is not the host, so that a
 * code goes to nobody else; CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for bytes that are no such code.
 * Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param host The host of the group.
 * @param device_code The whole code.
 * @param length Its length in bytes.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_device_code(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *host,
    const uint8_t *device_code,
    size_t length,
    cpb_exchange_id *exchange);

/**
 * Conveys the short bootstrapping code that a new device shows; for the rest as
 * cpb_protocols_send_device_code. The library erases the digits once the exchange has ended, and
 * cpb_protocols_get_request_message does not give them out. The application does not keep them
 * either: for another request a person enters them again, while cpb_protocols_repeat_request sends
 * another copy of this one (membership-request.md 4.4). CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for
 * another number of digits than the cipher suite has, and for a number that is no short code, such
 * as one digit repeated (format.md 8.6); CPB_PROTOCOLS_STATUS_CORE_REFUSED with
 * CPB_STATUS_NOT_IN_SUITE in a cipher suite without short codes. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param host The host of the group.
 * @param digits The digits, in ASCII; they need not end in a NUL.
 * @param length The number of digits.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_short_code(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *host,
    const char *digits,
    size_t length,
    cpb_exchange_id *exchange);

/**
 * Asks the host for a bootstrapping code for a new device. The response is the code, which the new
 * device takes with cpb_core_start_bootstrapping. The application passes it to the new device
 * outside the bus: it shows it to nobody but the person who asked for it, and erases it once it is
 * no longer open (membership-request.md 3.2). CPB_PROTOCOLS_STATUS_NOT_HOST for a device that is
 * not the host. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param host The host of the group.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_request_code(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *host,
    cpb_exchange_id *exchange);

/**
 * Asks the host what has become of a code. cpb_read_code_state reads the response. The application
 * lengthens the time between questions as it does between copies of a request.
 * CPB_PROTOCOLS_STATUS_NOT_HOST for a device that is not the host. Not thread-safe: call it for one
 * object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param host The host of the group.
 * @param code_exchange The exchange of this device that conveyed or obtained the code, also one
 *     whose response was lost.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_request_code_state(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *host,
    const cpb_exchange_id *code_exchange,
    cpb_exchange_id *exchange);

/**
 * Reads the state of a code from the response to cpb_protocols_request_code_state. A state that
 * this version does not know is read as CPB_CODE_STATE_UNKNOWN. Thread-safe: may be called from any
 * thread at any time.
 *
 * @param body The response.
 * @param length The length of the response in bytes; 0 is no state.
 * @param state Receives the state.
 */
cpb_protocols_status cpb_read_code_state(const uint8_t *body, size_t length, cpb_code_state *state);

/**
 * Reads from an admission request who brought the bootstrapping code of the new device. The
 * application shows it with the new device (membership-request.md 4.3). The cpb_membership_host
 * keeps the note with every code that a group member brings, and the core stores it in one record
 * with the new device, so it is there after a restart too. CPB_PROTOCOLS_STATUS_EMPTY for an empty
 * note and for one that no cpb_membership_host of this version wrote: no group member is known to
 * have brought the code. The application then says that it does not know how the code came to the
 * host, unless it knows that from a note that it kept itself with a code that it entered or issued
 * there. Thread-safe: may be called from any thread at any time.
 *
 * @param note code_note of the cpb_admission_request; may be NULL with a length of 0.
 * @param length Its length in bytes.
 * @param origin Receives who brought the code.
 */
cpb_protocols_status cpb_read_code_note(
    const uint8_t *note,
    size_t length,
    cpb_code_origin *origin);

/**
 * Tells the host that this device is leaving the group, which a person decides on it. The response
 * is empty and means that the host has recorded it; the application then deletes the records it
 * stored for the core and the device key, and wipes the core (cpb_core_wipe). Until then the device
 * is a group member (membership-request.md 5.1). CPB_PROTOCOLS_STATUS_NOT_HOST for a device that is
 * not the host. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param host The host of the group.
 * @param exchange Receives the identifier of the exchange.
 */
cpb_protocols_status cpb_protocols_send_leave(
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *host,
    cpb_exchange_id *exchange);

/**
 * Gives the bytes of memory that a cpb_membership_host needs; 0 if they are more than the address
 * space has. Thread-safe: may be called from any thread at any time.
 *
 * @param max_members max_members of the configuration.
 */
size_t cpb_membership_host_size(uint32_t max_members);

/**
 * Makes the host of Membership Request. At first no group member may bring new devices. Not thread-
 * safe: call it for one object from one thread at a time.
 *
 * @param host Receives the host, which lives in memory.
 * @param memory The memory, aligned to CPB_MEMORY_ALIGNMENT. Until the wipe only the library uses
 *     it.
 * @param memory_size The size of memory in bytes, at least cpb_membership_host_size.
 * @param config The configuration.
 */
cpb_protocols_status cpb_membership_host_init(
    cpb_membership_host **host,
    void *memory,
    size_t memory_size,
    const cpb_membership_host_config *config);

/**
 * Gives back a record that cpb_membership_host_poll_record gave out in an earlier run.
 * CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT for bytes that are no such record, or for a second one of
 * the same group member; CPB_PROTOCOLS_STATUS_NO_ROOM if max_members are held. Not thread-safe:
 * call it for one object from one thread at a time.
 *
 * @param host The host.
 * @param member The group member.
 * @param record The record.
 * @param length Its length in bytes.
 */
cpb_protocols_status cpb_membership_host_load_record(
    cpb_membership_host *host,
    const cpb_key_reference *member,
    const uint8_t *record,
    size_t length);

/**
 * Says whether the group owner lets a group member convey the codes of new devices, and whether it
 * lets it obtain codes from the host. The application stores this itself, and says it again after a
 * restart. It ends once a group state does not name the device. A code that is open stays so.
 * CPB_PROTOCOLS_STATUS_NO_ROOM if max_members are held. Not thread-safe: call it for one object
 * from one thread at a time.
 *
 * @param host The host.
 * @param member The group member.
 * @param may_convey Whether it may convey codes.
 * @param may_obtain Whether it may obtain codes.
 */
cpb_protocols_status cpb_membership_host_allow(
    cpb_membership_host *host,
    const cpb_key_reference *member,
    bool may_convey,
    bool may_obtain);

/**
 * Takes one event that cpb_core_poll_event gave, for the host and for its protocols: it takes the
 * place of cpb_protocols_handle_event, and what is said there holds here. Not thread-safe: call it
 * for one object from one thread at a time.
 *
 * @param host The host.
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param event The event.
 * @param taken Receives whether the event was one of a message of the protocols and needs nothing
 *     more. Any other is for the application.
 */
cpb_protocols_status cpb_membership_host_handle_event(
    cpb_membership_host *host,
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_event *event,
    bool *taken);

/**
 * Executes a request of Membership Request and answers it, at once or, for one to leave, when its
 * record is stored. Every error it answers with is in the log of the protocols. The application
 * calls it once it has taken every event of the core: until the event that tells how the earlier
 * code of this group member ended, a request for another code is answered CPB_EXCHANGE_ERROR_BUSY.
 * A device that is leaving is answered so if other devices have every place of max_members. A short
 * code that is open already, from another group member or from a person at the host, is answered so
 * too, and if this group member has a short code open, that one is closed first: the host keeps no
 * digits, so it cannot tell whether the open code is the earlier one of this member.
 * CPB_PROTOCOLS_STATUS_NOT_HELD for a request that has been answered or is none of this protocol.
 * Not thread-safe: call it for one object from one thread at a time.
 *
 * @param host The host.
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param request The request.
 */
cpb_protocols_status cpb_membership_host_take_request(
    cpb_membership_host *host,
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    uint64_t request);

/**
 * Gives the next record to store in nonvolatile memory under the key reference of its group member,
 * or CPB_PROTOCOLS_STATUS_EMPTY. Until cpb_membership_host_record_stored it gives no other record
 * of this group member. A record says that the group member is leaving, and its request is answered
 * only once the record is stored. Not thread-safe: call it for one object from one thread at a
 * time.
 *
 * @param host The host.
 * @param member Receives the group member.
 * @param record Receives the record.
 * @param capacity The size of record in bytes, at least CPB_MAX_MEMBERSHIP_RECORD_LENGTH.
 * @param length Receives the length of the record; 0 if the one of this group member is to be
 *     deleted.
 */
cpb_protocols_status cpb_membership_host_poll_record(
    cpb_membership_host *host,
    cpb_key_reference *member,
    uint8_t *record,
    size_t capacity,
    size_t *length);

/**
 * Says whether the record of a group member given out last is stored, or deleted. The request that
 * waited for it is answered now: with CPB_EXCHANGE_ERROR_EXECUTION_FAILED if it was not stored, and
 * nothing then has happened for the requester. A record that no request waits for is given out
 * again with the next event. CPB_PROTOCOLS_STATUS_INVALID_ARGUMENT if no record of the group member
 * is given out. Not thread-safe: call it for one object from one thread at a time.
 *
 * @param host The host.
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param member The group member.
 * @param stored Whether it is stored.
 */
cpb_protocols_status cpb_membership_host_record_stored(
    cpb_membership_host *host,
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *member,
    bool stored);

/**
 * Gives the next thing to show the group owner, or CPB_PROTOCOLS_STATUS_EMPTY. After a restart it
 * tells again of every device that is leaving. Not thread-safe: call it for one object from one
 * thread at a time.
 *
 * @param host The host.
 * @param notice Receives the notice.
 */
cpb_protocols_status cpb_membership_host_poll_notice(
    cpb_membership_host *host,
    cpb_membership_notice *notice);

/**
 * Says that the group owner has decided that a device that said it is leaving stays. The host
 * forgets that, and lifts the suspension it made because of it. CPB_PROTOCOLS_STATUS_NOT_HELD for a
 * device that is not leaving. CPB_PROTOCOLS_STATUS_CORE_REFUSED if the suspension was not lifted:
 * the device is then still held for leaving, and the application calls again. Not thread-safe: call
 * it for one object from one thread at a time.
 *
 * @param host The host.
 * @param protocols The protocols.
 * @param core The core.
 * @param now The monotonic time in milliseconds.
 * @param member The group member.
 */
cpb_protocols_status cpb_membership_host_keep_member(
    cpb_membership_host *host,
    cpb_protocols *protocols,
    cpb_core *core,
    uint64_t now,
    const cpb_key_reference *member);

/**
 * Overwrites the host with zeros, with writes the compiler may not remove. It leaves only a mark,
 * by which every later call returns CPB_PROTOCOLS_STATUS_WRONG_STATE; the application may then free
 * or reuse the memory. What is recorded stays in nonvolatile memory. Not thread-safe: call it for
 * one object from one thread at a time.
 *
 * @param host The host.
 */
cpb_protocols_status cpb_membership_host_wipe(cpb_membership_host *host);

#ifdef __cplusplus
}
#endif

#endif /* CPB_APPLICATION_PROTOCOLS_H */
