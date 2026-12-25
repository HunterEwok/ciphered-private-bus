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
     * Object Transfer (object-transfer.md). The library does not implement it.
     */
    CPB_APPLICATION_PROTOCOL_OBJECT_TRANSFER = 4,
    /**
     * Membership Request (membership-request.md). The library does not implement it.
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
     * places.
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
    /** Makes the enumeration 32 bits wide; never a value. */
    CPB_PROTOCOLS_LOG_CAUSE_MAX_ENUM = CPB_ENUM_MAX_VALUE
} cpb_protocols_log_cause;

/* ------------------------------------------------------------ opaque objects */

/**
 * The application protocols of one device. The object lies in memory the application gives and is
 * used from one thread at a time, together with its core.
 */
typedef struct cpb_protocols cpb_protocols;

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
 * returns: an application that wants them for itself copies them before. Not thread-safe: call it
 * for one object from one thread at a time.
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
 * again for the rest of a message. Not thread-safe: call it for one object from one thread at a
 * time.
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
 * writes it to a log of its own in either mode. Not thread-safe: call it for one object from one
 * thread at a time.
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

#ifdef __cplusplus
}
#endif

#endif /* CPB_APPLICATION_PROTOCOLS_H */
